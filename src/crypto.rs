//! Hybrid credential envelopes: RSA-OAEP-SHA256 + AES-256-GCM with one-use challenges
//! (port of `credential_crypto.py`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::auth::unix_now;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub public_key: String,
    pub expires_in: i64,
    pub algorithm: String,
}

pub fn init_schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS credential_challenges(id TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)",
        [],
    )?;
    db.execute(
        "CREATE INDEX IF NOT EXISTS credential_challenge_expiry ON credential_challenges(expires_at)",
        [],
    )?;
    Ok(())
}

/// Generate an RSA-3072 PKCS#8 private key file without overwriting an existing file.
pub fn generate_key(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create key directory: {e}"))?;
        }
    }
    let key = RsaPrivateKey::new(&mut OsRng, 3072)
        .map_err(|e| format!("Failed to generate RSA-3072 key: {e}"))?;
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("Failed to serialize private key PEM: {e}"))?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("Cannot create private key {}: {e}", path.display()))?;
    file.write_all(pem.as_bytes())
        .map_err(|e| format!("Failed to write private key: {e}"))?;
    Ok(())
}

/// Load a PKCS#8 PEM RSA private key and verify it is at least 2048 bits.
pub fn load_private_key(path: &Path) -> Result<RsaPrivateKey, String> {
    let pem = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
        format!(
            "Cannot read login encryption private key {}: {e}",
            path.display()
        )
    })?);
    let key = RsaPrivateKey::from_pkcs8_pem(&pem)
        .map_err(|e| format!("Invalid PKCS#8 RSA private key {}: {e}", path.display()))?;
    if key.size() * 8 < 2048 {
        return Err(
            "Login encryption requires an RSA private key of at least 2048 bits".to_string(),
        );
    }
    Ok(key)
}

/// Pre-compute the Base64-encoded SPKI DER public key for a loaded RSA private key.
pub fn spki_public_key_b64(private_key: &RsaPrivateKey) -> Result<String, String> {
    let spki = private_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| format!("Failed to encode SPKI public key: {e}"))?;
    Ok(STANDARD.encode(spki.as_bytes()))
}

pub const CHALLENGE_LIMIT_ERR: &str = "CHALLENGE_LIMIT_EXCEEDED";

/// Issue a one-use challenge paired with the server's SPKI DER public key (Base64).
pub fn create_challenge(
    db: &Connection,
    private_key: &RsaPrivateKey,
    challenge_ttl_seconds: i64,
) -> Result<ChallengeResponse, String> {
    create_challenge_bounded(db, private_key, challenge_ttl_seconds, 2000)
}

/// Issue a one-use challenge while bounding maximum unexpired rows in `credential_challenges`.
pub fn create_challenge_bounded(
    db: &Connection,
    private_key: &RsaPrivateKey,
    challenge_ttl_seconds: i64,
    max_active_challenges: i64,
) -> Result<ChallengeResponse, String> {
    let public_key_b64 = spki_public_key_b64(private_key)?;
    create_challenge_with_spki(
        db,
        &public_key_b64,
        challenge_ttl_seconds,
        max_active_challenges,
    )
}

/// Issue a one-use challenge reusing a pre-encoded SPKI Base64 public key (zero RSA/DER work per call).
pub fn create_challenge_with_spki(
    db: &Connection,
    public_key_b64: &str,
    challenge_ttl_seconds: i64,
    max_active_challenges: i64,
) -> Result<ChallengeResponse, String> {
    let mut raw_id = [0u8; 32];
    OsRng.fill_bytes(&mut raw_id);
    let challenge_id = URL_SAFE_NO_PAD.encode(raw_id);
    let now = unix_now();

    db.execute(
        "DELETE FROM credential_challenges WHERE expires_at <= ?1",
        params![now],
    )
    .map_err(|e| e.to_string())?;

    let active_count: i64 = db
        .query_row("SELECT COUNT(*) FROM credential_challenges", [], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())?;
    if active_count >= max_active_challenges {
        return Err(CHALLENGE_LIMIT_ERR.to_string());
    }

    db.execute(
        "INSERT INTO credential_challenges VALUES(?1, ?2)",
        params![&challenge_id, now + challenge_ttl_seconds],
    )
    .map_err(|e| e.to_string())?;

    Ok(ChallengeResponse {
        challenge_id,
        public_key: public_key_b64.to_string(),
        expires_in: challenge_ttl_seconds,
        algorithm: "RSA-OAEP-256+A256GCM".to_string(),
    })
}

fn decode_field(
    obj: &Map<String, Value>,
    name: &str,
    max_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let s = obj
        .get(name)
        .and_then(Value::as_str)
        .ok_or("登录密文校验失败，请重试")?;
    if s.len() > max_len {
        return Err("登录密文校验失败，请重试");
    }
    STANDARD
        .decode(s.as_bytes())
        .map_err(|_| "登录密文校验失败，请重试")
}

/// Atomically consume a one-use challenge inside `BEGIN IMMEDIATE` and decrypt the
/// `RSA-OAEP-SHA256` + `AES-256-GCM` credential envelope.
pub fn decrypt_envelope(
    db: &Connection,
    private_key: &RsaPrivateKey,
    envelope: &Value,
) -> Result<Map<String, Value>, String> {
    let Some(obj) = envelope.as_object() else {
        return Err("接口只接受加密凭据，请刷新页面后重试".to_string());
    };
    if obj.contains_key("username") || obj.contains_key("password") {
        return Err("接口只接受加密凭据，请刷新页面后重试".to_string());
    }

    let challenge_id = match obj.get("challenge_id").and_then(Value::as_str) {
        Some(id) if id.len() <= 128 => id,
        _ => return Err("登录加密凭据无效".to_string()),
    };

    // Consume challenge unconditionally inside BEGIN IMMEDIATE before decrypting.
    db.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| e.to_string())?;
    let row_res: rusqlite::Result<Option<i64>> = (|| {
        let expires_at = db
            .query_row(
                "SELECT expires_at FROM credential_challenges WHERE id = ?1",
                params![challenge_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        db.execute(
            "DELETE FROM credential_challenges WHERE id = ?1",
            params![challenge_id],
        )?;
        Ok(expires_at)
    })();
    match row_res {
        Ok(expires_at) => {
            db.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            if expires_at.is_none_or(|exp| exp <= unix_now()) {
                return Err("登录加密凭据已过期或已使用，请重试".to_string());
            }
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK");
            return Err(err.to_string());
        }
    }

    let wrapped = decode_field(obj, "encrypted_key", 1024).map_err(str::to_string)?;
    let iv = decode_field(obj, "iv", 64).map_err(str::to_string)?;
    let ciphertext = decode_field(obj, "ciphertext", 16384).map_err(str::to_string)?;
    if iv.len() != 12 {
        return Err("登录密文校验失败，请重试".to_string());
    }

    let padding = Oaep::new::<Sha256>();
    let aes_key = Zeroizing::new(
        private_key
            .decrypt(padding, &wrapped)
            .map_err(|_| "登录密文校验失败，请重试".to_string())?,
    );
    if aes_key.len() != 32 {
        return Err("登录密文校验失败，请重试".to_string());
    }

    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|_| "登录密文校验失败，请重试".to_string())?;
    let nonce = Nonce::from_slice(&iv);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: challenge_id.as_bytes(),
                },
            )
            .map_err(|_| "登录密文校验失败，请重试".to_string())?,
    );

    let text = Zeroizing::new(
        std::str::from_utf8(&plaintext)
            .map_err(|_| "登录密文校验失败，请重试".to_string())?
            .to_string(),
    );
    let parsed: Value =
        serde_json::from_str(&text).map_err(|_| "登录密文校验失败，请重试".to_string())?;
    parsed
        .as_object()
        .cloned()
        .ok_or_else(|| "登录密文校验失败，请重试".to_string())
}

/// Protocol interoperability helper for API clients/tests (port of `encrypt_for_test`).
pub fn encrypt_for_test(challenge: &ChallengeResponse, payload: &Value) -> Result<Value, String> {
    use rsa::pkcs8::DecodePublicKey;

    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(aes_key.as_mut());
    OsRng.fill_bytes(&mut iv);

    let spki_der = STANDARD
        .decode(challenge.public_key.as_bytes())
        .map_err(|e| format!("invalid public key base64: {e}"))?;
    let pub_key = RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| format!("invalid SPKI DER public key: {e}"))?;

    let wrapped = pub_key
        .encrypt(&mut OsRng, Oaep::new::<Sha256>(), aes_key.as_ref())
        .map_err(|e| format!("RSA-OAEP encrypt failed: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref()).map_err(|e| e.to_string())?;
    let json_bytes = Zeroizing::new(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &json_bytes,
                aad: challenge.challenge_id.as_bytes(),
            },
        )
        .map_err(|e| format!("AES-GCM encrypt failed: {e}"))?;

    Ok(serde_json::json!({
        "challenge_id": challenge.challenge_id,
        "encrypted_key": STANDARD.encode(wrapped),
        "iv": STANDARD.encode(iv),
        "ciphertext": STANDARD.encode(ciphertext),
    }))
}
