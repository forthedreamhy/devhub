//! Local self-signed X.509 certificate generation (port of `generate_dev_cert.py`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{Datelike, Duration, Utc};
use rcgen::{
    date_time_ymd, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};

/// Create `localhost.pem` and `localhost-key.pem` inside `directory` without overwriting
/// existing files or modifying system trust stores.
pub fn generate(directory: &Path) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(directory).map_err(|e| {
        format!(
            "Failed to create cert directory {}: {e}",
            directory.display()
        )
    })?;
    let certfile = directory.join("localhost.pem");
    let keyfile = directory.join("localhost-key.pem");
    if certfile.exists() || keyfile.exists() {
        return Err("Certificate/key already exists; existing files were not changed".to_string());
    }

    let mut params = CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])
    .map_err(|e| format!("Failed to build certificate SAN params: {e}"))?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "localhost");
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let now = Utc::now();
    let start = now - Duration::days(1);
    let end = now + Duration::days(365);
    params.not_before = date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = date_time_ymd(end.year(), end.month() as u8, end.day() as u8);

    let key_pair = KeyPair::generate().map_err(|e| format!("Key pair generation failed: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("Self-signed certificate generation failed: {e}"))?;

    let mut key_opts = OpenOptions::new();
    key_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        key_opts.mode(0o600);
    }
    let mut key_stream = key_opts
        .open(&keyfile)
        .map_err(|e| format!("Failed to create key file {}: {e}", keyfile.display()))?;
    key_stream
        .write_all(key_pair.serialize_pem().as_bytes())
        .map_err(|e| format!("Failed to write key file: {e}"))?;

    let mut cert_stream = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&certfile)
        .map_err(|e| format!("Failed to create cert file {}: {e}", certfile.display()))?;
    cert_stream
        .write_all(cert.pem().as_bytes())
        .map_err(|e| format!("Failed to write cert file: {e}"))?;

    Ok((certfile, keyfile))
}
