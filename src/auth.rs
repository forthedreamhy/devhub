//! Password hashing (`scrypt` + legacy auto-upgrade) and SHA-256 Bearer token sessions
//! (port of `server.py` authentication helpers).

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::roles;

pub const SCRYPT_N: u32 = 16384;
pub const SCRYPT_LOG_N: u8 = 14;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 5;
pub const SCRYPT_LEGACY_P: u32 = 1;
pub const SCRYPT_DKLEN: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub name: String,
    pub role: String,
    pub roles: Vec<String>,
    pub menus: Vec<String>,
    pub must_change_password: bool,
}

impl AuthUser {
    pub fn has_role(&self, role: &str) -> bool {
        roles::has(&self.roles, role)
    }

    pub fn can_view(&self, menu: &str) -> bool {
        roles::can_view(&self.roles, menu)
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Hash password in `scrypt$16384$8$5$<16B-salt-hex>$<64B-digest-hex>` format (dklen=64).
pub fn password_hash(password: &str) -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    password_hash_with_salt(password, &salt)
}

/// Deterministic helper for tests and password hashing with explicit salt.
pub fn password_hash_with_salt(password: &str, salt: &[u8]) -> String {
    let params =
        scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN).expect("scrypt params");
    let mut digest = Zeroizing::new([0u8; SCRYPT_DKLEN]);
    scrypt::scrypt(password.as_bytes(), salt, &params, digest.as_mut()).expect("scrypt derivation");
    format!(
        "scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${}${}",
        hex::encode(salt),
        hex::encode(digest.as_ref())
    )
}

/// Verify password against modern `scrypt$16384$8$5$...` or legacy `<salt>:<digest>` (`p=1`).
pub fn password_matches(password: &str, saved: &str) -> bool {
    let (p, salt_hex, digest_hex) = if saved.starts_with("scrypt$") {
        let parts: Vec<&str> = saved.split('$').collect();
        if parts.len() != 6 {
            return false;
        }
        let n: u32 = match parts[1].parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let r: u32 = match parts[2].parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let p: u32 = match parts[3].parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        if (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P) {
            return false;
        }
        (p, parts[4], parts[5])
    } else if let Some((s, d)) = saved.split_once(':') {
        (SCRYPT_LEGACY_P, s, d)
    } else {
        return false;
    };

    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    let Ok(expected) = hex::decode(digest_hex).map(Zeroizing::new) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }

    let Ok(params) = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, p, expected.len()) else {
        return false;
    };
    let mut actual = Zeroizing::new(vec![0u8; expected.len()]);
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut actual).is_err() {
        return false;
    }
    bool::from(actual.ct_eq(&expected))
}

/// Generate a random 32-byte URL-safe Bearer token (matches Python `secrets.token_urlsafe(32)`).
pub fn generate_token() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    URL_SAFE_NO_PAD.encode(bytes.as_ref())
}

/// SHA-256 hex digest used as primary key in `auth_tokens`.
pub fn token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Extract Bearer token from an `Authorization` header value.
pub fn extract_bearer(header_value: Option<&str>) -> Option<String> {
    let raw = header_value?;
    let mut parts = raw.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") && token.len() <= 512 {
        Some(token.to_string())
    } else {
        None
    }
}

/// Resolve an active user from a Bearer token, enriching roles and menu permissions.
pub fn authenticate(db: &Connection, token: &str) -> rusqlite::Result<Option<AuthUser>> {
    let digest = token_hash(token);
    let now = unix_now();
    let mut stmt = db.prepare_cached(
        "SELECT u.id, u.username, u.name, u.role, u.must_change_password \
         FROM users u JOIN auth_tokens t ON t.user_id = u.id \
         WHERE t.token_hash = ?1 AND t.expires_at > ?2 AND u.deleted_at IS NULL",
    )?;
    let row: Option<(i64, String, String, String, i64)> = stmt
        .query_row(params![digest, now], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;

    let Some((id, username, name, role, must_change)) = row else {
        return Ok(None);
    };
    let user_roles = roles::roles(db, id)?;
    let menus = roles::menu_permissions(&user_roles);
    Ok(Some(AuthUser {
        id,
        username,
        name,
        role,
        roles: user_roles,
        menus,
        must_change_password: must_change != 0,
    }))
}

/// Revoke all sessions for `user_id`, optionally preserving one active token.
pub fn revoke_sessions(
    db: &Connection,
    user_id: i64,
    keep_token: Option<&str>,
) -> rusqlite::Result<()> {
    if let Some(keep) = keep_token {
        db.execute(
            "DELETE FROM auth_tokens WHERE user_id = ?1 AND token_hash <> ?2",
            params![user_id, token_hash(keep)],
        )?;
    } else {
        db.execute(
            "DELETE FROM auth_tokens WHERE user_id = ?1",
            params![user_id],
        )?;
    }
    Ok(())
}

/// Perform a dummy scrypt verification matching real cost to prevent username enumeration via timing.
pub fn dummy_scrypt_verify(password: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = DUMMY
        .get_or_init(|| password_hash_with_salt("devhub-dummy-timing-equalizer", &[0x5au8; 16]));
    let _ = password_matches(password, hash);
}

/// Extend an active token's absolute expiration (sliding renewal for active sessions).
pub fn refresh_session(db: &Connection, token: &str, ttl: i64) -> rusqlite::Result<Option<i64>> {
    let now = unix_now();
    let new_expires_at = now + ttl;
    let changed = db.execute(
        "UPDATE auth_tokens SET expires_at = ?1 \
         WHERE token_hash = ?2 AND expires_at > ?3 \
         AND EXISTS(SELECT 1 FROM users u WHERE u.id = auth_tokens.user_id AND u.deleted_at IS NULL)",
        params![new_expires_at, token_hash(token), now],
    )?;
    if changed > 0 {
        Ok(Some(new_expires_at))
    } else {
        Ok(None)
    }
}
