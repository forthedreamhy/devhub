//! End-to-end API compatibility test suite (expanding across Phases 1–5).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use devhub::config::{load_config, AppConfig};
use devhub::crypto::ChallengeResponse;
use devhub::{auth, build_router, cert, crypto, db, http, load_tls_config, AppState};
use http_body_util::BodyExt;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rusqlite::params;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

fn shared_test_rsa_key() -> Arc<RsaPrivateKey> {
    static KEY: OnceLock<Arc<RsaPrivateKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(RsaPrivateKey::new(&mut OsRng, 2048).expect("test RSA-2048 key")))
        .clone()
}

struct TestEnv {
    _dir: TempDir,
    state: AppState,
}

impl TestEnv {
    fn new(mut config: AppConfig) -> Self {
        let dir = TempDir::new().expect("temp dir");
        let db_path = dir.path().join("project.db");
        config.login_encryption.private_key_file = dir.path().join("login-key.pem");
        db::init_db(&db_path, &config).expect("init_db");
        let static_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let state = AppState::with_key(config, db_path, static_root, shared_test_rsa_key());
        Self { _dir: dir, state }
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let app = build_router(self.state.clone());
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.oneshot(req).await.expect("router oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    async fn get_json(&self, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
        let (status, headers, bytes) = self.send(Method::GET, uri, token, None).await;
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        if status == StatusCode::UNAUTHORIZED {
            assert_eq!(
                headers
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer realm=\"development-management\"")
            );
        }
        let val: Value = serde_json::from_slice(&bytes).expect("json body");
        (status, val)
    }

    async fn post_json(&self, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
        let (status, headers, bytes) = self.send(Method::POST, uri, token, Some(body)).await;
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let val: Value = serde_json::from_slice(&bytes).expect("json body");
        (status, val)
    }

    async fn envelope(&self, payload: Value) -> Value {
        let (status, challenge_val) = self.get_json("/api/auth/public-key", None).await;
        assert_eq!(status, StatusCode::OK);
        let challenge: ChallengeResponse =
            serde_json::from_value(challenge_val).expect("challenge response");
        assert_eq!(challenge.algorithm, "RSA-OAEP-256+A256GCM");
        crypto::encrypt_for_test(&challenge, &payload).expect("encrypt_for_test")
    }

    async fn login(&self, username: &str, password: &str) -> (StatusCode, Value) {
        let env = self
            .envelope(json!({ "username": username, "password": password }))
            .await;
        self.post_json("/api/login", None, env).await
    }
}

#[test]
fn config_loading_validation_and_base_url_parsing() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.json");

    fs::write(
        &cfg_path,
        json!({
            "tls": { "certfile": "certs/localhost.pem", "keyfile": "certs/localhost-key.pem" }
        })
        .to_string(),
    )
    .unwrap();
    let cfg = load_config(&cfg_path).expect("valid minimal config");
    assert_eq!(cfg.host, "127.0.0.1");
    assert_eq!(cfg.port, 8443);
    assert_eq!(cfg.http_redirect_port, Some(8000));
    assert_eq!(cfg.bootstrap_admin.username, "admin");
    assert_eq!(cfg.bootstrap_admin.name, "管理员");
    assert_eq!(cfg.auth.token_ttl_seconds, 7200);
    assert_eq!(cfg.login_encryption.challenge_ttl_seconds, 120);
    assert!(cfg.tls.certfile.ends_with("certs/localhost.pem"));

    // Path prefix base_url
    fs::write(
        &cfg_path,
        json!({
            "base_url": "/devhub/",
            "http_redirect_port": null,
            "tls": { "certfile": "c.pem", "keyfile": "k.pem" }
        })
        .to_string(),
    )
    .unwrap();
    let cfg = load_config(&cfg_path).expect("base_url path prefix");
    assert_eq!(cfg.base_path, "/devhub");
    assert_eq!(cfg.base_origin, "");
    assert_eq!(cfg.http_redirect_port, None);

    // Full URL base_url
    fs::write(
        &cfg_path,
        json!({
            "base_url": "https://192.168.1.20:9443/devhub/",
            "tls": { "certfile": "c.pem", "keyfile": "k.pem" }
        })
        .to_string(),
    )
    .unwrap();
    let cfg = load_config(&cfg_path).expect("full base_url");
    assert_eq!(cfg.base_origin, "https://192.168.1.20:9443");
    assert_eq!(cfg.base_path, "/devhub");

    // Reject invalid bootstrap_admin, ttl, ports, and base_url
    let invalid_configs = [
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "bootstrap_admin": { "username": "" } }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "bootstrap_admin": { "username": "a b" } }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "bootstrap_admin": { "username": "ok_name", "name": "   " } }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "bootstrap_admin": false }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "auth": { "token_ttl_seconds": 0 } }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "port": 8443, "http_redirect_port": 8443 }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "base_url": "/devhub?x=1" }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "base_url": "/../escape" }),
        json!({ "tls": { "certfile": "c", "keyfile": "k" }, "login_encryption": { "challenge_ttl_seconds": 601 } }),
    ];
    for bad in invalid_configs {
        fs::write(&cfg_path, bad.to_string()).unwrap();
        assert!(load_config(&cfg_path).is_err(), "expected error for {bad}");
    }
}

#[test]
fn cert_and_login_key_generation_and_tls_loading() {
    let dir = TempDir::new().unwrap();
    let cert_dir = dir.path().join("certs");
    let (certfile, keyfile) = cert::generate(&cert_dir).expect("generate dev cert");
    assert!(certfile.exists());
    assert!(keyfile.exists());
    // Refuses to overwrite existing certs
    assert!(cert::generate(&cert_dir).is_err());
    // Loads into rustls TLS 1.2+ config cleanly
    load_tls_config(&certfile, &keyfile).expect("load rustls config");

    let login_key_path = cert_dir.join("login-private-key.pem");
    crypto::generate_key(&login_key_path).expect("generate RSA login key");
    assert!(crypto::generate_key(&login_key_path).is_err());
    let loaded = crypto::load_private_key(&login_key_path).expect("load login key");
    assert!(rsa::traits::PublicKeyParts::size(&loaded) * 8 >= 2048);
}

#[tokio::test]
async fn bootstrap_forced_password_change_and_token_revocation() {
    let mut cfg = AppConfig::default();
    cfg.bootstrap_admin.username = "root_dev".to_string();
    cfg.bootstrap_admin.name = "初始管理员".to_string();
    let env = TestEnv::new(cfg);

    // First login with initial password == username
    let (status, login1) = env.login("root_dev", "root_dev").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login1["must_change_password"], true);
    assert_eq!(login1["user"]["must_change_password"], true);
    assert_eq!(login1["token_type"], "Bearer");
    let token1 = login1["token"].as_str().unwrap().to_string();

    let (status, login2) = env.login("root_dev", "root_dev").await;
    assert_eq!(status, StatusCode::OK);
    let token2 = login2["token"].as_str().unwrap().to_string();

    // /api/me works while must_change_password=true
    let (status, me) = env.get_json("/api/me", Some(&token1)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["user"]["must_change_password"], true);
    assert_eq!(me["user"]["roles"], json!(["admin"]));

    // Business endpoints blocked with 403 PASSWORD_CHANGE_REQUIRED
    for path in ["/api/data", "/api/users", "/api/todos", "/api/bugs"] {
        let (status, err) = env.get_json(path, Some(&token1)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "path={path}");
        assert_eq!(err["code"], "PASSWORD_CHANGE_REQUIRED");
    }

    // Plaintext password change rejected
    let (status, _) = env
        .post_json(
            "/api/account/change-password",
            Some(&token1),
            json!({
                "current_password": "root_dev",
                "new_password": "NewSecret123!",
                "confirm_password": "NewSecret123!"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Weak / mismatched / wrong current rejected
    for (curr, new_pw, confirm) in [
        ("root_dev", "weak", "weak"),
        ("wrong", "NewSecret123!", "NewSecret123!"),
        ("root_dev", "NewSecret123!", "OtherSecret123!"),
    ] {
        let env_body = env
            .envelope(json!({
                "current_password": curr,
                "new_password": new_pw,
                "confirm_password": confirm
            }))
            .await;
        let (status, _) = env
            .post_json("/api/account/change-password", Some(&token1), env_body)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // Valid password change succeeds and revokes ALL tokens
    let env_body = env
        .envelope(json!({
            "current_password": "root_dev",
            "new_password": "NewSecret123!",
            "confirm_password": "NewSecret123!"
        }))
        .await;
    let (status, res) = env
        .post_json("/api/account/change-password", Some(&token1), env_body)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["reauthenticate"], true);

    assert_eq!(
        env.get_json("/api/me", Some(&token1)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.get_json("/api/me", Some(&token2)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Old password rejected, new password works with must_change_password=false
    assert_eq!(
        env.login("root_dev", "root_dev").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, renewed) = env.login("root_dev", "NewSecret123!").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(renewed["must_change_password"], false);
    let new_token = renewed["token"].as_str().unwrap();

    // Logout revokes token
    let (status, _) = env
        .post_json("/api/logout", Some(new_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        env.get_json("/api/me", Some(new_token)).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Unauthenticated /api/me returns {"user": null}
    let (status, anon_me) = env.get_json("/api/me", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(anon_me["user"], Value::Null);
}

#[tokio::test]
async fn legacy_scrypt_hash_upgrades_on_login_and_challenges_are_one_use() {
    let env = TestEnv::new(AppConfig::default());

    // Write a legacy <salt>:<digest> (N=16384, r=8, p=1, dklen=64) hash directly to SQLite
    let salt = [0x42u8; 16];
    let params = scrypt::Params::new(14, 8, 1, 64).unwrap();
    let mut digest = [0u8; 64];
    scrypt::scrypt(b"LegacyPass1!", &salt, &params, &mut digest).unwrap();
    let legacy_hash = format!("{}:{}", hex::encode(salt), hex::encode(digest));
    {
        let db = env.state.connect().unwrap();
        db.execute(
            "UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE id = 1",
            params![&legacy_hash],
        )
        .unwrap();
    }

    // Plaintext rejected
    let (status, _) = env
        .post_json(
            "/api/login",
            None,
            json!({ "username": "admin", "password": "LegacyPass1!" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Tampered ciphertext rejected AND consumes challenge
    let mut tampered = env
        .envelope(json!({ "username": "admin", "password": "LegacyPass1!" }))
        .await;
    let mut raw = STANDARD
        .decode(tampered["ciphertext"].as_str().unwrap())
        .unwrap();
    *raw.last_mut().unwrap() ^= 1;
    tampered["ciphertext"] = Value::String(STANDARD.encode(raw));
    assert_eq!(
        env.post_json("/api/login", None, tampered.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.post_json("/api/login", None, tampered).await.0,
        StatusCode::BAD_REQUEST
    );

    // Expired challenge rejected
    let expired = env
        .envelope(json!({ "username": "admin", "password": "LegacyPass1!" }))
        .await;
    {
        let db = env.state.connect().unwrap();
        db.execute(
            "UPDATE credential_challenges SET expires_at = ?1 WHERE id = ?2",
            params![
                auth::unix_now() - 10,
                expired["challenge_id"].as_str().unwrap()
            ],
        )
        .unwrap();
    }
    assert_eq!(
        env.post_json("/api/login", None, expired).await.0,
        StatusCode::BAD_REQUEST
    );

    // Valid login succeeds once, replay rejected, and legacy hash is upgraded to scrypt$16384$8$5$...
    let envelope = env
        .envelope(json!({ "username": "admin", "password": "LegacyPass1!" }))
        .await;
    let (status, _) = env.post_json("/api/login", None, envelope.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let (replay_status, _) = env.post_json("/api/login", None, envelope).await;
    assert_eq!(replay_status, StatusCode::BAD_REQUEST);

    let upgraded: String = {
        let db = env.state.connect().unwrap();
        db.query_row("SELECT password_hash FROM users WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    assert!(upgraded.starts_with("scrypt$16384$8$5$"));
    assert!(auth::password_matches("LegacyPass1!", &upgraded));
}

#[tokio::test]
async fn node_webcrypto_client_credentials_interoperates_with_rust_server() {
    let env = TestEnv::new(AppConfig::default());
    let (status, challenge) = env.get_json("/api/auth/public-key", None).await;
    assert_eq!(status, StatusCode::OK);

    let script = r#"
const fs = require('fs'), vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const context = { window: {}, crypto: require('node:crypto').webcrypto, TextEncoder, Uint8Array, atob, btoa };
vm.runInNewContext(fs.readFileSync('client_credentials.js', 'utf8'), context);
context.window.DevHubCrypto.encrypt(input.payload, async () => input.challenge)
  .then(value => process.stdout.write(JSON.stringify(value)))
  .catch(err => { console.error(err); process.exit(1); });
"#;

    let mut child = Command::new("node")
        .arg("-e")
        .arg(script)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");

    let input = json!({
        "challenge": challenge,
        "payload": { "username": "admin", "password": "admin" }
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().expect("wait node");
    assert!(
        output.status.success(),
        "node WebCrypto script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("envelope JSON");

    let (status, login_resp) = env.post_json("/api/login", None, envelope).await;
    assert_eq!(status, StatusCode::OK, "login response: {login_resp}");
    assert_eq!(login_resp["user"]["username"], "admin");
}

#[tokio::test]
async fn base_path_static_substitution_308_and_http_redirect_router() {
    let cfg = AppConfig {
        base_url: "/devhub".to_string(),
        base_path: "/devhub".to_string(),
        ..Default::default()
    };
    let env = TestEnv::new(cfg);

    // Exact BASE_PATH without trailing slash -> 308 redirect preserving query
    let (status, headers, _) = env.send(Method::GET, "/devhub?tab=1", None, None).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers.get("location").and_then(|v| v.to_str().ok()),
        Some("/devhub/?tab=1")
    );

    // Trailing slash renders index.html with substituted BASE_PATH placeholders
    let (status, _, bytes) = env.send(Method::GET, "/devhub/", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains(r#"<base href="/devhub/">"#));
    assert!(html.contains(r#"const BASE_PATH="/devhub";"#));

    // Proxy-stripped root path also serves index.html and API endpoints
    let (status, _, _) = env.send(Method::GET, "/", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = env.get_json("/devhub/api/auth/public-key", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = env.get_json("/api/auth/public-key", None).await;
    assert_eq!(status, StatusCode::OK);

    // Plaintext HTTP redirect router: GET -> 302 HTTPS, POST -> 403 JSON
    let redirect = http::redirect::router(
        "https://127.0.0.1:8443/devhub".to_string(),
        "/devhub".to_string(),
    );
    let resp = redirect
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/devhub/tasks?a=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("https://127.0.0.1:8443/devhub/tasks?a=1")
    );

    let post_resp = redirect
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::FORBIDDEN);
}
