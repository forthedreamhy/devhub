//! Local `devhub.exe` server process discovery, lifecycle management, and health probing.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::config::normalize_server_url;
use crate::tls_client::probe_server;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Serializable status snapshot of the local DevHub server mode.
#[derive(Debug, Clone, Serialize)]
pub struct LocalServerStatus {
    pub running: bool,
    pub managed_by_client: bool,
    pub port: u16,
    pub url: String,
    pub binary_path: Option<String>,
    pub pid: Option<u32>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct LocalServerInner {
    child: Option<Child>,
    port: u16,
    binary_path: Option<PathBuf>,
    last_error: Option<String>,
}

impl Drop for LocalServerInner {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Manages an optional local `devhub.exe` (or `devhub` on Unix) instance for single-machine mode.
#[derive(Clone, Default)]
pub struct LocalServerManager {
    inner: Arc<Mutex<LocalServerInner>>,
}

impl LocalServerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Locate a usable DevHub server binary from an explicit path or sibling locations.
    pub fn discover_binary(custom_path: &str) -> Option<PathBuf> {
        let trimmed = custom_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }

        let names: &[&str] = if cfg!(windows) {
            &["devhub.exe", "devhub-server.exe"]
        } else {
            &["devhub", "devhub-server"]
        };

        let mut search_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                search_dirs.push(dir.to_path_buf());
                if let Some(parent) = dir.parent() {
                    search_dirs.push(parent.to_path_buf());
                    if let Some(grand) = parent.parent() {
                        search_dirs.push(grand.join("target").join("release"));
                        search_dirs.push(grand.join("target").join("debug"));
                    }
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            search_dirs.push(cwd.clone());
            search_dirs.push(cwd.join("target").join("release"));
            search_dirs.push(cwd.join("target").join("debug"));
        }

        for dir in search_dirs {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// Return current status of the managed local server (reaping any exited child).
    pub fn status(&self, custom_path: &str, configured_port: u16) -> LocalServerStatus {
        let discovered = Self::discover_binary(custom_path);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut running = false;
        let mut pid = None;
        if let Some(child) = guard.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    running = true;
                    pid = Some(child.id());
                }
                Ok(Some(code)) => {
                    guard.last_error = Some(format!("本机 DevHub 服务已退出（退出码 {code}）"));
                    guard.child = None;
                }
                Err(e) => {
                    guard.last_error = Some(format!("检查本机服务进程状态失败: {e}"));
                    guard.child = None;
                }
            }
        }

        let effective_port = if running && guard.port != 0 {
            guard.port
        } else {
            configured_port
        };
        let binary_path = guard
            .binary_path
            .as_ref()
            .or(discovered.as_ref())
            .map(|p| p.display().to_string());

        LocalServerStatus {
            running,
            managed_by_client: running,
            port: effective_port,
            url: format!("https://127.0.0.1:{effective_port}"),
            binary_path,
            pid,
            last_error: guard.last_error.clone(),
        }
    }

    /// Start (or attach to an already-running) local DevHub server on `127.0.0.1:<port>`.
    pub async fn start(&self, custom_path: &str, port: u16) -> Result<LocalServerStatus, String> {
        if port == 0 {
            return Err("本机服务端口号无效".to_string());
        }
        let target_url = format!("https://127.0.0.1:{port}");
        let target = normalize_server_url(&target_url)?;

        // Check if a DevHub server is already healthy on this port.
        let existing_probe = probe_server(&target, None, true).await;
        if existing_probe.devhub_ok {
            let mut st = self.status(custom_path, port);
            st.running = true;
            st.port = port;
            st.url = target_url;
            st.last_error = None;
            return Ok(st);
        }

        // Stop any stale managed child running on a different port.
        let _ = self.stop();

        let binary = Self::discover_binary(custom_path).ok_or_else(|| {
            "未在客户端同目录找到 devhub.exe，请将 devhub.exe 与客户端放在同一目录，或在设置中指定路径"
                .to_string()
        })?;

        let work_dir = binary
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let mut cmd = Command::new(&binary);
        cmd.arg("--port")
            .arg(port.to_string())
            .current_dir(work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("启动本机服务 {} 失败: {e}", binary.display()))?;
        let pid = child.id();

        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.child = Some(child);
            guard.port = port;
            guard.binary_path = Some(binary.clone());
            guard.last_error = None;
        }

        // Poll /healthz for up to 10 seconds until the local server finishes bootstrapping TLS/DB.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            // Check whether child exited prematurely.
            let exited_msg = {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(child) = guard.child.as_mut() {
                    match child.try_wait() {
                        Ok(Some(code)) => {
                            guard.child = None;
                            Some(format!("本机 DevHub 启动后异常退出（退出码 {code}）"))
                        }
                        _ => None,
                    }
                } else {
                    Some("本机 DevHub 进程已停止".to_string())
                }
            };
            if let Some(msg) = exited_msg {
                self.set_last_error(Some(msg.clone()));
                return Err(msg);
            }

            let probe = probe_server(&target, None, true).await;
            if probe.devhub_ok {
                return Ok(LocalServerStatus {
                    running: true,
                    managed_by_client: true,
                    port,
                    url: target_url,
                    binary_path: Some(binary.display().to_string()),
                    pid: Some(pid),
                    last_error: None,
                });
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let _ = self.stop();
        let timeout_msg = format!(
            "等待本机 DevHub（端口 {port}）就绪超时，请检查端口占用或同目录 config.json 配置"
        );
        self.set_last_error(Some(timeout_msg.clone()));
        Err(timeout_msg)
    }

    /// Terminate the managed local server process if it is running.
    pub fn stop(&self) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        guard.last_error = None;
        Ok(())
    }

    fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_error = err;
        }
    }
}
