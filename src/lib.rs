//! DevHub Rust backend library.
//!
//! Exposes [`AppState`], [`build_router`], TLS builders, and domain modules for
//! binary entrypoints and end-to-end compatibility integration tests.

pub mod auth;
pub mod availability;
pub mod cert;
pub mod config;
pub mod crypto;
pub mod db;
pub mod defects;
pub mod http;
pub mod password_policy;
pub mod reporting;
pub mod roles;
pub mod task_validation;
pub mod weekly;
pub mod weekly_export;
pub mod work_items;

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use rsa::RsaPrivateKey;
use rustls::crypto::ring;
use rustls::version::{TLS12, TLS13};
use rustls::ServerConfig;

use crate::config::AppConfig;

/// Shared server state passed to HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db_path: PathBuf,
    pub static_root: PathBuf,
    pub login_key: Arc<RsaPrivateKey>,
}

impl AppState {
    /// Construct [`AppState`] by loading the login encryption RSA private key from `config`.
    pub fn from_config(
        config: AppConfig,
        db_path: PathBuf,
        static_root: PathBuf,
    ) -> Result<Self, String> {
        let login_key = crypto::load_private_key(&config.login_encryption.private_key_file)?;
        Ok(Self {
            config: Arc::new(config),
            db_path,
            static_root,
            login_key: Arc::new(login_key),
        })
    }

    /// Construct [`AppState`] directly with a preloaded RSA key (useful in unit/integration tests).
    pub fn with_key(
        config: AppConfig,
        db_path: PathBuf,
        static_root: PathBuf,
        login_key: Arc<RsaPrivateKey>,
    ) -> Self {
        Self {
            config: Arc::new(config),
            db_path,
            static_root,
            login_key,
        }
    }

    pub fn connect(&self) -> rusqlite::Result<rusqlite::Connection> {
        db::connect(&self.db_path)
    }
}

/// Build the Axum application router for DevHub.
pub fn build_router(state: AppState) -> Router {
    http::router(state)
}

/// Load TLS 1.2+ server configuration from PEM certificate chain and private key files.
pub fn load_tls_config(certfile: &Path, keyfile: &Path) -> Result<RustlsConfig, String> {
    let cert_file = File::open(certfile)
        .map_err(|e| format!("Cannot open TLS certfile {}: {e}", certfile.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Invalid TLS certificate PEM {}: {e}", certfile.display()))?;
    if certs.is_empty() {
        return Err(format!("No certificates found in {}", certfile.display()));
    }

    let key_file = File::open(keyfile)
        .map_err(|e| format!("Cannot open TLS keyfile {}: {e}", keyfile.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("Invalid TLS private key PEM {}: {e}", keyfile.display()))?
        .ok_or_else(|| format!("No private key found in {}", keyfile.display()))?;

    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13, &TLS12])
        .map_err(|e| format!("Failed to configure TLS 1.2+ versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Invalid TLS certificate/key pair: {e}"))?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(RustlsConfig::from_config(Arc::new(server_config)))
}
