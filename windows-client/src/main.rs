//! DevHub pure-Rust Windows Desktop Client entrypoint (`devhub-client.exe`).

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use devhub_windows::config::{normalize_server_url, ClientConfig, ClientMode};
use devhub_windows::gateway::start_gateway;
use devhub_windows::tls_client::probe_server;
use devhub_windows::windows_native::{self, SingleInstanceGuard};

#[derive(Debug, Parser)]
#[command(
    name = "devhub-client",
    version,
    about = "DevHub 纯 Rust Windows 桌面客户端（支持内网 HTTPS TOFU 证书固定、系统托盘与本机服务管理）"
)]
struct Cli {
    /// 指定并连接远程 DevHub HTTPS 服务器地址（例如 https://192.168.1.50:8443）
    #[arg(long)]
    server: Option<String>,

    /// 启动并连接同目录本机 devhub.exe 服务
    #[arg(long)]
    local: bool,

    /// 本机服务监听端口（配合 --local 使用）
    #[arg(long)]
    local_port: Option<u16>,

    /// 本地回环网关绑定端口（0 表示自动分配空闲端口）
    #[arg(long, default_value_t = 0)]
    bind_port: u16,

    /// 指定客户端配置文件路径（默认 %APPDATA%\DevHubClient\client.json）
    #[arg(long)]
    config: Option<PathBuf>,

    /// 启动时强制打开服务器设置页（/__client/）
    #[arg(long)]
    launcher: bool,

    /// 命令行探测指定 DevHub 服务器并输出 JSON 诊断结果（含 TLS SHA-256 指纹）
    #[arg(long)]
    probe: Option<String>,

    /// 禁用 Windows 系统托盘，在前台持续运行直到 Ctrl+C 退出
    #[arg(long)]
    no_tray: bool,

    /// 仅启动本地安全网关，不自动拉起桌面窗口
    #[arg(long)]
    no_window: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(ClientConfig::default_path);
    let mut cfg = ClientConfig::load(&config_path);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            windows_native::show_error_box("DevHub 桌面客户端", &format!("初始化运行时失败: {e}"));
            return ExitCode::FAILURE;
        }
    };

    // One-shot CLI probe mode (cross-platform diagnostics)
    if let Some(probe_url) = cli.probe.as_deref() {
        return rt.block_on(async {
            let target = match normalize_server_url(probe_url) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let pinned = cfg.pinned_certs.get(&target.pin_key()).cloned();
            let result = probe_server(&target, pinned.as_deref(), cfg.allow_self_signed_tls).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
            );
            if result.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        });
    }

    // Apply CLI server / local overrides before starting the gateway
    if let Some(server_raw) = cli.server.as_deref() {
        match normalize_server_url(server_raw) {
            Ok(target) => {
                cfg.mode = ClientMode::Remote;
                cfg.server_url = target.base_url.clone();
                cfg.record_recent(&target.base_url);
                let _ = cfg.save(&config_path);
            }
            Err(e) => {
                windows_native::show_error_box("DevHub 服务器地址无效", &e);
                return ExitCode::FAILURE;
            }
        }
    } else if cli.local {
        cfg.mode = ClientMode::Local;
        if let Some(p) = cli.local_port {
            cfg.local_server_port = p;
        }
        let _ = cfg.save(&config_path);
    }

    // Ensure single running instance on Windows (unless running in explicit headless mode)
    let _singleton = if !cli.no_tray && windows_native::is_windows() {
        match SingleInstanceGuard::acquire() {
            Some(guard) => Some(guard),
            None => {
                windows_native::show_error_box(
                    "DevHub 桌面客户端",
                    "DevHub 桌面客户端已在系统托盘中运行，请双击右下角托盘图标打开窗口。",
                );
                return ExitCode::SUCCESS;
            }
        }
    } else {
        None
    };

    let has_target = cfg.active_upstream().is_some();
    let window_width = cfg.window_width;
    let window_height = cfg.window_height;
    let start_local_auto = cfg.mode == ClientMode::Local;
    let local_path = cfg.local_server_path.clone();
    let local_port = cfg.local_server_port;

    let gateway = match rt.block_on(start_gateway(cfg, config_path, cli.bind_port)) {
        Ok(gw) => gw,
        Err(e) => {
            windows_native::show_error_box("DevHub 启动失败", &e);
            return ExitCode::FAILURE;
        }
    };

    if start_local_auto {
        let _ = rt.block_on(gateway.state.local_server.start(&local_path, local_port));
    }

    let initial_url = if cli.launcher || !has_target {
        format!("{}/__client/", gateway.base_url)
    } else {
        format!("{}/", gateway.base_url)
    };

    if !cli.no_window {
        if let Err(e) = windows_native::launch_app_window(&initial_url, window_width, window_height)
        {
            windows_native::show_error_box("DevHub 启动窗口失败", &e);
        }
    }

    #[cfg(windows)]
    if !cli.no_tray {
        let base_url = gateway.base_url.clone();
        let res = windows_native::run_tray_loop(
            base_url,
            window_width,
            window_height,
            Box::new(move || {
                rt.block_on(gateway.shutdown());
            }),
        );
        return if res.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    println!("DevHub desktop gateway listening on {}", gateway.base_url);
    println!("Launcher UI: {}/__client/", gateway.base_url);
    rt.block_on(async move {
        let _ = tokio::signal::ctrl_c().await;
        gateway.shutdown().await;
    });
    ExitCode::SUCCESS
}
