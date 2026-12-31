//! CLI entrypoint for the DevHub Rust server.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};

use devhub::{build_router, cert, config, crypto, db, http, load_tls_config, AppState};

/// Local/intranet project management platform (Rust rewrite of server.py).
#[derive(Debug, Parser)]
#[command(name = "devhub", version, about = "SQLite project management platform")]
struct Cli {
    /// Path to config.json (defaults to ./config.json)
    #[arg(long, env = "DEVHUB_CONFIG", default_value = "config.json")]
    config: PathBuf,

    /// Override HTTPS port configured in config.json (retries up to 10 consecutive ports)
    #[arg(long)]
    port: Option<u16>,

    /// Path to SQLite database file (defaults to project.db next to config.json or working dir)
    #[arg(long, env = "DEVHUB_DB_PATH")]
    db: Option<PathBuf>,

    /// Static assets root directory (defaults to current working directory)
    #[arg(long, env = "DEVHUB_STATIC_ROOT")]
    static_root: Option<PathBuf>,

    /// Open the DevHub URL in the default browser after startup
    #[arg(long, default_value_t = false)]
    open_browser: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a local self-signed TLS certificate without modifying system trust stores
    GenerateCert {
        /// Output directory for localhost.pem and localhost-key.pem
        #[arg(long, default_value = "certs")]
        directory: PathBuf,
    },
    /// Generate an RSA-3072 PKCS#8 private key for encrypted credential envelopes
    GenerateLoginKey {
        /// Output path for the private key PEM file
        #[arg(long, default_value = "certs/login-private-key.pem")]
        output: PathBuf,
    },
}

fn bind_with_retry(host: &str, first_port: u16) -> Result<(TcpListener, u16), String> {
    let ip: IpAddr = host
        .parse()
        .map_err(|e| format!("Invalid bind host '{host}': {e}"))?;
    let end_port = first_port.saturating_add(9);
    for port in first_port..=end_port {
        let addr = SocketAddr::new(ip, port);
        match TcpListener::bind(addr) {
            Ok(listener) => {
                listener
                    .set_nonblocking(true)
                    .map_err(|e| format!("Cannot configure HTTPS listener: {e}"))?;
                return Ok((listener, port));
            }
            Err(err) if err.kind() == ErrorKind::AddrInUse => continue,
            Err(err) => return Err(format!("Cannot start HTTP server: {err}")),
        }
    }
    Err("Ports are occupied. Close the old server or use --port 8100.".to_string())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = ProcessCommand::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = ProcessCommand::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = ProcessCommand::new("xdg-open").arg(url).spawn();
}

fn default_db_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("project.db"))
        .unwrap_or_else(|| PathBuf::from("project.db"))
}

fn default_static_root() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(unix)]
fn warn_insecure_key_permissions(path: &Path, label: &str) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "[SECURITY WARNING] {label} ({}) has overly permissive mode {:04o}; recommend running `chmod 600 {}`",
                path.display(),
                mode,
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_insecure_key_permissions(_path: &Path, _label: &str) {}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Command::GenerateCert { directory }) => match cert::generate(&directory) {
            Ok(_) => {
                println!(
                    "Local self-signed certificate created. It was NOT added to any system trust store."
                );
                return;
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        },
        Some(Command::GenerateLoginKey { output }) => match crypto::generate_key(&output) {
            Ok(()) => {
                println!(
                    "Login encryption RSA private key created at {}",
                    output.display()
                );
                return;
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        },
        None => {}
    }

    let cfg = match config::load_config(&cli.config) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "Cannot load security configuration: {err}\nCheck TLS and login_encryption key paths in config.json."
            );
            std::process::exit(1);
        }
    };

    warn_insecure_key_permissions(&cfg.tls.keyfile, "TLS private key");
    warn_insecure_key_permissions(
        &cfg.login_encryption.private_key_file,
        "Login encryption private key",
    );

    let tls_config = match load_tls_config(&cfg.tls.certfile, &cfg.tls.keyfile) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "Cannot load security configuration: {err}\nCheck TLS and login_encryption key paths in config.json."
            );
            std::process::exit(1);
        }
    };

    let db_path = cli.db.unwrap_or_else(|| default_db_path(&cli.config));
    let static_root = cli.static_root.unwrap_or_else(default_static_root);

    let state = match AppState::from_config(cfg.clone(), db_path.clone(), static_root) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "Cannot load security configuration: {err}\nCheck TLS and login_encryption key paths in config.json."
            );
            std::process::exit(1);
        }
    };

    if let Err(err) = db::init_db(&db_path, &cfg) {
        eprintln!("Failed to initialize SQLite database: {err}");
        std::process::exit(1);
    }

    let first_port = cli.port.unwrap_or(cfg.port);
    if first_port == 0 {
        eprintln!("Invalid HTTPS port");
        std::process::exit(1);
    }

    let (https_listener, bound_port) = match bind_with_retry(&cfg.host, first_port) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let hostname = if cfg.host == "0.0.0.0" || cfg.host == "::" {
        "localhost"
    } else {
        cfg.host.as_str()
    };
    let local_origin = format!("https://{hostname}:{bound_port}");
    let url = if !cfg.base_origin.is_empty() {
        format!("{}{}", cfg.base_origin, cfg.base_path)
    } else {
        format!("{local_origin}{}", cfg.base_path)
    };

    let redirect_handle = if let Some(redirect_port) = cfg.http_redirect_port {
        let ip: IpAddr = match cfg.host.parse() {
            Ok(ip) => ip,
            Err(err) => {
                eprintln!("Cannot bind HTTP redirect port: {err}");
                std::process::exit(1);
            }
        };
        let redirect_listener = match TcpListener::bind(SocketAddr::new(ip, redirect_port)) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("Cannot bind HTTP redirect port: {err}");
                std::process::exit(1);
            }
        };
        if let Err(err) = redirect_listener.set_nonblocking(true) {
            eprintln!("Cannot bind HTTP redirect port: {err}");
            std::process::exit(1);
        }
        let redirect_router =
            http::redirect::router(url.trim_end_matches('/').to_string(), cfg.base_path.clone());
        let redirect_server = match axum_server::from_tcp(redirect_listener) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("Cannot bind HTTP redirect port: {err}");
                std::process::exit(1);
            }
        };
        let handle = axum_server::Handle::new();
        let handle_clone = handle.clone();
        tokio::spawn(async move {
            let _ = redirect_server
                .handle(handle_clone)
                .serve(redirect_router.into_make_service())
                .await;
        });
        Some(handle)
    } else {
        None
    };

    println!("DevHub: {url}");
    println!("SQLite database: {}", db_path.display());
    println!("Keep this window open. Press Ctrl+C to stop.");
    println!("Token lifetime: {} seconds.", cfg.auth.token_ttl_seconds);

    if cli.open_browser {
        let browser_url = url.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            open_in_browser(&browser_url);
        });
    }

    let maintenance_state = state.clone();
    let maintenance_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate startup tick; init_db already cleaned expired tokens.
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = maintenance_state.run_db(db::run_maintenance).await;
        }
    });

    let https_handle = axum_server::Handle::new();
    let shutdown_https = https_handle.clone();
    let shutdown_redirect = redirect_handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_https.graceful_shutdown(Some(Duration::from_secs(2)));
        if let Some(h) = shutdown_redirect {
            h.graceful_shutdown(Some(Duration::from_secs(2)));
        }
    });

    let shutdown_pool = Arc::clone(&state.pool);
    let app = build_router(state);
    let https_server = match axum_server::from_tcp_rustls(https_listener, tls_config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Cannot start HTTPS server: {err}");
            std::process::exit(1);
        }
    };
    let serve_result = https_server
        .handle(https_handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await;

    maintenance_task.abort();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(conn) = shutdown_pool.get() {
            db::checkpoint_truncate(&conn);
        }
    })
    .await;

    if let Err(err) = serve_result {
        eprintln!("HTTPS server exited with error: {err}");
        std::process::exit(1);
    }
}
