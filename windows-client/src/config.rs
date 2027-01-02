//! Persistent desktop client configuration, server URL normalization,
//! recent server list, and per-origin TLS certificate SHA-256 pinning (TOFU).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

const MAX_RECENT_SERVERS: usize = 8;

/// Operating mode of the Windows desktop client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClientMode {
    /// Connect to an intranet or remote DevHub HTTPS server.
    #[default]
    Remote,
    /// Manage and connect to a local `devhub.exe` server on `127.0.0.1`.
    Local,
}

/// Persistent desktop client settings saved under `%APPDATA%\DevHubClient\client.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub mode: ClientMode,
    /// Normalized server URL (e.g. `https://192.168.1.50:8443` or `https://devhub.local/devhub`).
    pub server_url: String,
    /// Recently connected DevHub server URLs (most recent first).
    pub recent_servers: Vec<String>,
    /// Allow trusting intranet self-signed TLS certificates (with SHA-256 TOFU pinning).
    pub allow_self_signed_tls: bool,
    /// Pinned leaf TLS certificate SHA-256 fingerprints (`host:port` -> `AA:BB:...`).
    pub pinned_certs: BTreeMap<String, String>,
    /// Optional custom path to local `devhub.exe` (when empty, auto-discovers sibling executable).
    pub local_server_path: String,
    /// Port for locally managed DevHub server in `Local` mode.
    pub local_server_port: u16,
    /// Initial desktop window width in logical pixels.
    pub window_width: u32,
    /// Initial desktop window height in logical pixels.
    pub window_height: u32,
    /// Whether to start automatically when Windows signs in.
    pub launch_at_startup: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            mode: ClientMode::Remote,
            server_url: String::new(),
            recent_servers: Vec::new(),
            allow_self_signed_tls: true,
            pinned_certs: BTreeMap::new(),
            local_server_path: String::new(),
            local_server_port: 8443,
            window_width: 1360,
            window_height: 860,
            launch_at_startup: false,
        }
    }
}

/// Parsed and validated DevHub upstream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Normalized URL without trailing slash (e.g. `https://192.168.1.10:8443/devhub`).
    pub base_url: String,
    /// Hostname or IP literal (without IPv6 brackets).
    pub host: String,
    /// TCP port (default 443 for https, 80 for http).
    pub port: u16,
    /// Whether upstream uses TLS (`https://`).
    pub use_tls: bool,
    /// Optional subpath prefix without trailing slash (e.g. `""` or `"/devhub"`).
    pub base_path: String,
}

impl UpstreamTarget {
    /// Key used to store/look up pinned TLS certificates (`host:port`).
    pub fn pin_key(&self) -> String {
        format!("{}:{}", self.host.to_ascii_lowercase(), self.port)
    }

    /// TCP connect authority (`host:port`, bracketing IPv6 addresses).
    pub fn socket_addr_string(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Value for the HTTP `Host` header.
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.use_tls { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Build the upstream path+query for an incoming local request path+query.
    pub fn upstream_path_and_query(&self, incoming_path_and_query: &str) -> String {
        let normalized = if incoming_path_and_query.starts_with('/') {
            incoming_path_and_query
        } else {
            "/"
        };
        if self.base_path.is_empty() {
            normalized.to_string()
        } else if normalized == "/" {
            format!("{}/", self.base_path)
        } else if normalized == self.base_path
            || normalized.starts_with(&format!("{}/", self.base_path))
        {
            normalized.to_string()
        } else {
            format!("{}{}", self.base_path, normalized)
        }
    }

    /// Path to DevHub's read-only health check endpoint.
    pub fn healthz_path(&self) -> String {
        if self.base_path.is_empty() {
            "/healthz".to_string()
        } else {
            format!("{}/healthz", self.base_path)
        }
    }
}

/// Normalize and validate a user-entered DevHub server URL.
///
/// - Automatically prepends `https://` when no scheme is specified.
/// - Allows only `https` (strongly preferred) and loopback `http` (for dev/test).
/// - Strips query, fragment, credentials, and trailing slashes from the base path.
pub fn normalize_server_url(raw: &str) -> Result<UpstreamTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入 DevHub 服务器地址".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("服务器地址不能包含空格或控制字符".to_string());
    }

    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let parsed = Url::parse(&with_scheme).map_err(|_| "服务器地址格式无效".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err("仅支持 https:// 或本机 http:// 服务器地址".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("服务器地址不能包含账号或密码".to_string());
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "服务器地址缺少主机名或 IP".to_string())?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err("服务器地址缺少主机名或 IP".to_string());
    }

    let use_tls = scheme == "https";
    if !use_tls && !is_loopback_host(&host) {
        return Err("远程服务器必须使用 https:// 加密连接".to_string());
    }

    let port = parsed
        .port_or_known_default()
        .unwrap_or(if use_tls { 443 } else { 80 });
    let base_path = parsed.path().trim_end_matches('/').to_string();
    let base_path = if base_path == "/" {
        String::new()
    } else {
        base_path
    };

    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let default_port = if use_tls { 443 } else { 80 };
    let port_part = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let base_url = format!("{scheme}://{formatted_host}{port_part}{base_path}");

    Ok(UpstreamTarget {
        base_url,
        host,
        port,
        use_tls,
        base_path,
    })
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

impl ClientConfig {
    /// Resolve the default platform configuration file path.
    pub fn default_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                if !appdata.trim().is_empty() {
                    return PathBuf::from(appdata)
                        .join("DevHubClient")
                        .join("client.json");
                }
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("devhub-client").join("client.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".config")
                    .join("devhub-client")
                    .join("client.json");
            }
        }
        PathBuf::from("devhub-client.json")
    }

    /// Resolve the persistent browser profile directory for Edge/Chrome app mode.
    pub fn browser_profile_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                if !local.trim().is_empty() {
                    return PathBuf::from(local).join("DevHubClient").join("WebProfile");
                }
            }
        }
        Self::default_path()
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("WebProfile")
    }

    /// Load configuration from disk, returning defaults if the file does not exist.
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str::<Self>(&raw).unwrap_or_default()
    }

    /// Atomically save configuration to disk (creating parent directories as needed).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
            }
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("序列化配置失败: {e}"))?;
        let tmp_path = path.with_extension("json.tmp");
        fs::write(&tmp_path, json.as_bytes()).map_err(|e| format!("写入配置失败: {e}"))?;
        fs::rename(&tmp_path, path).map_err(|e| format!("保存配置文件失败: {e}"))?;
        Ok(())
    }

    /// Record a server URL in the most-recently-used list (deduplicated, capped at 8).
    pub fn record_recent(&mut self, base_url: &str) {
        self.recent_servers.retain(|u| u != base_url);
        self.recent_servers.insert(0, base_url.to_string());
        self.recent_servers.truncate(MAX_RECENT_SERVERS);
    }

    /// Remove a server URL from the recent list.
    pub fn remove_recent(&mut self, base_url: &str) {
        self.recent_servers.retain(|u| u != base_url);
    }

    /// Active upstream target based on current mode and saved server URL.
    pub fn active_upstream(&self) -> Option<UpstreamTarget> {
        match self.mode {
            ClientMode::Remote => {
                if self.server_url.trim().is_empty() {
                    None
                } else {
                    normalize_server_url(&self.server_url).ok()
                }
            }
            ClientMode::Local => {
                normalize_server_url(&format!("https://127.0.0.1:{}", self.local_server_port)).ok()
            }
        }
    }
}
