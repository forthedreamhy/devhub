//! Configuration loading and validation (port of `app_config.py`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use url::Url;

/// Bootstrap administrator account configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAdminConfig {
    pub username: String,
    pub name: String,
}

/// Authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    pub token_ttl_seconds: i64,
}

/// TLS certificate and private key paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub certfile: PathBuf,
    pub keyfile: PathBuf,
}

/// Hybrid login credential encryption configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEncryptionConfig {
    pub private_key_file: PathBuf,
    pub challenge_ttl_seconds: i64,
}

/// Parsed and validated `config.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub http_redirect_port: Option<u16>,
    pub base_url: String,
    pub base_path: String,
    pub base_origin: String,
    pub bootstrap_admin: BootstrapAdminConfig,
    pub auth: AuthConfig,
    pub tls: TlsConfig,
    pub login_encryption: LoginEncryptionConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8443,
            http_redirect_port: Some(8000),
            base_url: String::new(),
            base_path: String::new(),
            base_origin: String::new(),
            bootstrap_admin: BootstrapAdminConfig {
                username: "admin".to_string(),
                name: "管理员".to_string(),
            },
            auth: AuthConfig {
                token_ttl_seconds: 7200,
            },
            tls: TlsConfig {
                certfile: PathBuf::from("certs/localhost.pem"),
                keyfile: PathBuf::from("certs/localhost-key.pem"),
            },
            login_encryption: LoginEncryptionConfig {
                private_key_file: PathBuf::from("certs/login-private-key.pem"),
                challenge_ttl_seconds: 120,
            },
        }
    }
}

fn base_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:/[A-Za-z0-9._~-]+)*$").expect("valid base_path regex"))
}

pub fn username_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_]{3,40}$").expect("valid username regex"))
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn parse_port(value: &Value, field: &str) -> Result<u16, String> {
    if let Some(n) = value.as_i64() {
        if (1..=65535).contains(&n) {
            return Ok(n as u16);
        }
    }
    Err(format!("{field} must be a port number"))
}

/// Load and validate `config.json` with exact `app_config.py` semantics.
pub fn load_config(path: &Path) -> Result<AppConfig, String> {
    let resolved = fs::canonicalize(path).map_err(|e| format!("Failed to resolve config: {e}"))?;
    let base_dir = resolved.parent().unwrap_or_else(|| Path::new("."));
    let content =
        fs::read_to_string(&resolved).map_err(|e| format!("Failed to read config: {e}"))?;
    let root: Value =
        serde_json::from_str(&content).map_err(|e| format!("Invalid JSON in config: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "Configuration must be a JSON object".to_string())?;

    let host = match obj.get("host") {
        None => "127.0.0.1".to_string(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| "host must be a string".to_string())?
            .to_string(),
    };

    let port = match obj.get("port") {
        None => 8443,
        Some(v) => parse_port(v, "port")?,
    };

    let http_redirect_port = match obj.get("http_redirect_port") {
        None => Some(8000),
        Some(Value::Null) => None,
        Some(v) => Some(parse_port(v, "http_redirect_port")?),
    };

    if http_redirect_port == Some(port) {
        return Err("HTTPS and redirect ports must be different".to_string());
    }

    let raw_base_url = match obj.get("base_url") {
        None => "",
        Some(v) => v
            .as_str()
            .ok_or_else(|| "base_url must be an absolute URL or a path prefix".to_string())?,
    };
    let base_url = raw_base_url.trim().trim_end_matches('/').to_string();
    let mut base_path = String::new();
    let mut base_origin = String::new();

    if !base_url.is_empty() {
        if base_url.starts_with('/') {
            if base_url.starts_with("//") || base_url.contains('?') || base_url.contains('#') {
                return Err(
                    "base_url path prefix must be a path without query or fragment".to_string(),
                );
            }
            base_path = base_url.trim_end_matches('/').to_string();
        } else {
            if base_url.contains('?') || base_url.contains('#') {
                return Err(
                    "base_url must use http:// or https:// and must not include credentials, query, or fragment"
                        .to_string(),
                );
            }
            let parsed = Url::parse(&base_url).map_err(|_| {
                "base_url must use http:// or https:// and must not include credentials, query, or fragment"
                    .to_string()
            })?;
            let scheme = parsed.scheme();
            if (scheme != "http" && scheme != "https")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(
                    "base_url must use http:// or https:// and must not include credentials, query, or fragment"
                        .to_string(),
                );
            }
            // Preserve raw netloc (including explicit default port if given) like Python urlsplit.
            let after_scheme = &base_url[scheme.len() + 3..];
            let (netloc, rest_path) = match after_scheme.find('/') {
                Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
                None => (after_scheme, ""),
            };
            if netloc.is_empty() || netloc.contains('@') {
                return Err(
                    "base_url must use http:// or https:// and must not include credentials, query, or fragment"
                        .to_string(),
                );
            }
            base_origin = format!("{scheme}://{netloc}");
            base_path = rest_path.trim_end_matches('/').to_string();
        }
        if !base_path.is_empty()
            && (!base_path_regex().is_match(&base_path)
                || base_path.split('/').any(|part| part == "." || part == ".."))
        {
            return Err(
                "base_url path prefix may contain only simple URL path segments".to_string(),
            );
        }
    }

    let bootstrap_obj = match obj.get("bootstrap_admin") {
        None => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| "bootstrap_admin must be an object".to_string())?,
        ),
    };
    let bootstrap_username = match bootstrap_obj.and_then(|m| m.get("username")) {
        None => "admin".to_string(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| {
                "bootstrap_admin.username must contain 3–40 letters, numbers, or underscores"
                    .to_string()
            })?
            .to_string(),
    };
    if !username_regex().is_match(&bootstrap_username) {
        return Err(
            "bootstrap_admin.username must contain 3–40 letters, numbers, or underscores"
                .to_string(),
        );
    }
    let bootstrap_name = match bootstrap_obj.and_then(|m| m.get("name")) {
        None => "管理员".to_string(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| "bootstrap_admin.name must contain 1–50 characters".to_string())?
            .to_string(),
    };
    if bootstrap_name.trim().is_empty() || bootstrap_name.chars().count() > 50 {
        return Err("bootstrap_admin.name must contain 1–50 characters".to_string());
    }

    let auth_obj = match obj.get("auth") {
        None => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| "auth must be an object".to_string())?,
        ),
    };
    let token_ttl_seconds = match auth_obj.and_then(|m| m.get("token_ttl_seconds")) {
        None => 7200,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 1 => n,
            _ => return Err("auth.token_ttl_seconds must be a positive integer".to_string()),
        },
    };

    let tls_obj = match obj.get("tls") {
        None => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| "tls must be an object".to_string())?,
        ),
    };
    let certfile_raw = tls_obj
        .and_then(|m| m.get("certfile"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "tls.certfile is required".to_string())?;
    let keyfile_raw = tls_obj
        .and_then(|m| m.get("keyfile"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "tls.keyfile is required".to_string())?;

    let login_obj = match obj.get("login_encryption") {
        None => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| "login_encryption must be an object".to_string())?,
        ),
    };
    let challenge_ttl_seconds = match login_obj.and_then(|m| m.get("challenge_ttl_seconds")) {
        None => 120,
        Some(v) => match v.as_i64() {
            Some(n) if (1..=600).contains(&n) => n,
            _ => {
                return Err(
                    "login_encryption.challenge_ttl_seconds must be between 1 and 600".to_string(),
                )
            }
        },
    };
    let private_key_raw = match login_obj.and_then(|m| m.get("private_key_file")) {
        None => "certs/login-private-key.pem",
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "login_encryption.private_key_file is required".to_string())?,
    };

    Ok(AppConfig {
        host,
        port,
        http_redirect_port,
        base_url,
        base_path,
        base_origin,
        bootstrap_admin: BootstrapAdminConfig {
            username: bootstrap_username,
            name: bootstrap_name,
        },
        auth: AuthConfig { token_ttl_seconds },
        tls: TlsConfig {
            certfile: resolve_path(base_dir, certfile_raw),
            keyfile: resolve_path(base_dir, keyfile_raw),
        },
        login_encryption: LoginEncryptionConfig {
            private_key_file: resolve_path(base_dir, private_key_raw),
            challenge_ttl_seconds,
        },
    })
}
