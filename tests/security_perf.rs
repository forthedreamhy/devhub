//! Security hardening, sliding session renewal, compression/ETag,
//! SQLite WAL/permissions, and N+1-free performance integration tests.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use devhub::config::AppConfig;
use devhub::crypto::ChallengeResponse;
use devhub::security::{RateLimitConfig, SecurityGuard};
use devhub::{auth, build_router, crypto, db, http, AppState};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rusqlite::params;
use serde_json::{json, Value};
use std::io::Read;
use tempfile::TempDir;
use tower::ServiceExt;

fn shared_key() -> Arc<RsaPrivateKey> {
    static KEY: OnceLock<Arc<RsaPrivateKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(RsaPrivateKey::new(&mut OsRng, 2048).expect("test RSA key")))
        .clone()
}

struct Env {
    dir: TempDir,
    state: AppState,
}

impl Env {
    fn new(guard: SecurityGuard) -> Self {
        let dir = TempDir::new().expect("temp dir");
        let db_path = dir.path().join("project.db");
        let mut config = AppConfig::default();
        config.login_encryption.private_key_file = dir.path().join("login.pem");
        db::init_db(&db_path, &config).expect("init_db");
        let static_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let state =
            AppState::with_key(config, db_path, static_root, shared_key()).with_security(guard);
        Self { dir, state }
    }

    async fn send_raw(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let app = build_router(self.state.clone());
        let resp = app.oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    async fn json(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let (status, headers, bytes) = self.send_raw(req).await;
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, val)
    }

    async fn envelope(&self, payload: Value) -> Value {
        let (status, _, ch_val) = self
            .json(Method::GET, "/api/auth/public-key", None, None)
            .await;
        assert_eq!(status, StatusCode::OK, "challenge fetch failed: {ch_val}");
        let ch: ChallengeResponse = serde_json::from_value(ch_val).unwrap();
        crypto::encrypt_for_test(&ch, &payload).unwrap()
    }
}

#[tokio::test]
async fn security_headers_csp_etag_304_gzip_and_redirect_normalization() {
    let env = Env::new(SecurityGuard::default());

    // 1. Static index.html carries full security headers, CSP, ETag, and no-cache
    let (status, headers, html_bytes) = env
        .send_raw(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers.get("permissions-policy").is_some());
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("object-src 'none'"));
    let etag = headers.get("etag").and_then(|v| v.to_str().ok()).unwrap();
    assert!(etag.starts_with('"') && etag.ends_with('"'));

    // 2. Conditional GET with matching ETag returns 304 Not Modified with empty body
    let (status_304, headers_304, body_304) = env
        .send_raw(
            Request::builder()
                .uri("/")
                .header("if-none-match", etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status_304, StatusCode::NOT_MODIFIED);
    assert!(body_304.is_empty());
    assert_eq!(
        headers_304.get("etag").and_then(|v| v.to_str().ok()),
        Some(etag)
    );

    // 3. Static JS asset supports ETag / 304 and nosniff
    let (js_status, js_headers, _) = env
        .send_raw(
            Request::builder()
                .uri("/client_credentials.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(js_status, StatusCode::OK);
    assert_eq!(
        js_headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let js_etag = js_headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let (js_304, _, _) = env
        .send_raw(
            Request::builder()
                .uri("/client_credentials.js")
                .header("if-none-match", js_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(js_304, StatusCode::NOT_MODIFIED);

    // 4. gzip compression works transparently and reduces index.html size dramatically
    let (gz_status, gz_headers, gz_bytes) = env
        .send_raw(
            Request::builder()
                .uri("/")
                .header("accept-encoding", "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(gz_status, StatusCode::OK);
    assert_eq!(
        gz_headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert!(
        gz_bytes.len() * 3 < html_bytes.len(),
        "expected >3x gzip compression on index.html ({} vs {})",
        gz_bytes.len(),
        html_bytes.len()
    );
    let mut decoder = GzDecoder::new(gz_bytes.as_slice());
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).unwrap();
    assert_eq!(decompressed, html_bytes);

    // 5. Plaintext HTTP redirect collapses multiple leading slashes and includes security headers
    let redirect = http::redirect::router("https://127.0.0.1:8443".to_string(), String::new());
    let resp = redirect
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("///evil.example/path?x=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("https://127.0.0.1:8443/evil.example/path?x=1")
    );
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
}

#[tokio::test]
async fn per_route_body_size_limits_enforced() {
    let env = Env::new(SecurityGuard::default());

    // > 64 KiB rejected with 413 on /api/login
    let payload_70k = vec![b'a'; 70 * 1024];
    let (status, _, _) = env
        .send_raw(
            Request::builder()
                .method(Method::POST)
                .uri("/api/login")
                .header("content-type", "application/json")
                .body(Body::from(payload_70k))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // > 256 KiB rejected with 413 on /api/projects
    let payload_300k = vec![b'b'; 300 * 1024];
    let (status, _, _) = env
        .send_raw(
            Request::builder()
                .method(Method::POST)
                .uri("/api/projects")
                .header("content-type", "application/json")
                .body(Body::from(payload_300k))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 500 KiB payload is NOT 413 on /api/bugs (allowed up to 40 MiB for image uploads; returns 401 unauthenticated)
    let payload_500k = vec![b'c'; 500 * 1024];
    let (status, _, _) = env
        .send_raw(
            Request::builder()
                .method(Method::POST)
                .uri("/api/bugs")
                .header("content-type", "application/json")
                .body(Body::from(payload_500k))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rate_limiting_challenge_cap_and_user_lockout() {
    // 1. Challenge table capacity cap returns 429
    let cap_env = Env::new(SecurityGuard::new(RateLimitConfig {
        public_key_max_per_window: 10,
        max_active_challenges: 2,
        ..Default::default()
    }));
    assert_eq!(
        cap_env
            .json(Method::GET, "/api/auth/public-key", None, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        cap_env
            .json(Method::GET, "/api/auth/public-key", None, None)
            .await
            .0,
        StatusCode::OK
    );
    let (cap_status, cap_headers, _) = cap_env
        .json(Method::GET, "/api/auth/public-key", None, None)
        .await;
    assert_eq!(cap_status, StatusCode::TOO_MANY_REQUESTS);
    assert!(cap_headers.get("retry-after").is_some());

    // 2. Per-IP public-key rate limit returns 429 + Retry-After
    let pk_env = Env::new(SecurityGuard::new(RateLimitConfig {
        public_key_max_per_window: 3,
        public_key_window: Duration::from_secs(60),
        max_active_challenges: 100,
        ..Default::default()
    }));
    for _ in 0..3 {
        assert_eq!(
            pk_env
                .json(Method::GET, "/api/auth/public-key", None, None)
                .await
                .0,
            StatusCode::OK
        );
    }
    let (rl_status, rl_headers, _) = pk_env
        .json(Method::GET, "/api/auth/public-key", None, None)
        .await;
    assert_eq!(rl_status, StatusCode::TOO_MANY_REQUESTS);
    assert!(rl_headers.get("retry-after").is_some());

    // 3. Per-username brute-force lockout engages after threshold failures
    let lock_env = Env::new(SecurityGuard::new(RateLimitConfig {
        public_key_max_per_window: 50,
        login_ip_max_per_window: 50,
        login_user_max_failures: 3,
        login_user_failure_window: Duration::from_secs(600),
        login_user_lockout: Duration::from_secs(300),
        max_active_challenges: 100,
        ..Default::default()
    }));

    // Both nonexistent user and wrong password return identical 401 message
    let ghost = lock_env
        .envelope(json!({ "username": "no_such_user", "password": "WrongPassword1!" }))
        .await;
    let (ghost_status, _, ghost_body) = lock_env
        .json(Method::POST, "/api/login", None, Some(ghost))
        .await;
    assert_eq!(ghost_status, StatusCode::UNAUTHORIZED);
    assert_eq!(ghost_body["error"], "账号或密码不正确");

    for _ in 0..3 {
        let bad = lock_env
            .envelope(json!({ "username": "admin", "password": "WrongPassword1!" }))
            .await;
        let (st, _, body) = lock_env
            .json(Method::POST, "/api/login", None, Some(bad))
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "账号或密码不正确");
    }

    // 4th attempt is locked out even with the valid password
    let valid_while_locked = lock_env
        .envelope(json!({ "username": "admin", "password": "admin" }))
        .await;
    let (lock_status, lock_headers, _) = lock_env
        .json(Method::POST, "/api/login", None, Some(valid_while_locked))
        .await;
    assert_eq!(lock_status, StatusCode::TOO_MANY_REQUESTS);
    assert!(lock_headers.get("retry-after").is_some());

    // After clearing failures (e.g., admin password reset), login succeeds
    lock_env.state.security.clear_login_failures("admin");
    let valid_after_clear = lock_env
        .envelope(json!({ "username": "admin", "password": "admin" }))
        .await;
    let (ok_status, _, _) = lock_env
        .json(Method::POST, "/api/login", None, Some(valid_after_clear))
        .await;
    assert_eq!(ok_status, StatusCode::OK);
}

#[tokio::test]
async fn sliding_session_refresh_and_wal_permissions() {
    let env = Env::new(SecurityGuard::default());

    // Verify SQLite WAL mode & Unix 0600 permissions
    {
        let conn = env.state.connect().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(env.dir.path().join("project.db")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // Initial bootstrap login has must_change_password=true -> refresh blocked with 403
    let login1 = env
        .envelope(json!({ "username": "admin", "password": "admin" }))
        .await;
    let (st, _, res1) = env
        .json(Method::POST, "/api/login", None, Some(login1))
        .await;
    assert_eq!(st, StatusCode::OK);
    let init_token = res1["token"].as_str().unwrap().to_string();

    let (ref_blocked, _, ref_err) = env
        .json(
            Method::POST,
            "/api/auth/refresh",
            Some(&init_token),
            Some(json!({})),
        )
        .await;
    assert_eq!(ref_blocked, StatusCode::FORBIDDEN);
    assert_eq!(ref_err["code"], "PASSWORD_CHANGE_REQUIRED");

    // Change password and login normally
    let chg = env
        .envelope(json!({
            "current_password": "admin",
            "new_password": "StrongPassword#1",
            "confirm_password": "StrongPassword#1"
        }))
        .await;
    assert_eq!(
        env.json(
            Method::POST,
            "/api/account/change-password",
            Some(&init_token),
            Some(chg)
        )
        .await
        .0,
        StatusCode::OK
    );

    let login2 = env
        .envelope(json!({ "username": "admin", "password": "StrongPassword#1" }))
        .await;
    let (st, _, res2) = env
        .json(Method::POST, "/api/login", None, Some(login2))
        .await;
    assert_eq!(st, StatusCode::OK);
    let token = res2["token"].as_str().unwrap().to_string();

    // Artificially shorten expires_at so refresh demonstrably extends it
    {
        let conn = env.state.connect().unwrap();
        let soon = auth::unix_now() + 60;
        conn.execute(
            "UPDATE auth_tokens SET expires_at = ?1 WHERE token_hash = ?2",
            params![soon, auth::token_hash(&token)],
        )
        .unwrap();
    }

    let (ref_ok, _, ref_body) = env
        .json(
            Method::POST,
            "/api/auth/refresh",
            Some(&token),
            Some(json!({})),
        )
        .await;
    assert_eq!(ref_ok, StatusCode::OK);
    assert_eq!(ref_body["ok"], true);
    let new_exp = ref_body["expires_at"].as_i64().unwrap();
    assert!(new_exp >= auth::unix_now() + 7000);

    // Logout revokes token -> subsequent refresh returns 401
    assert_eq!(
        env.json(Method::POST, "/api/logout", Some(&token), Some(json!({})))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        env.json(
            Method::POST,
            "/api/auth/refresh",
            Some(&token),
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn n_plus_one_free_api_data_performance_with_200_tasks_and_50_bugs() {
    let env = Env::new(SecurityGuard::default());
    let now_iso = db::local_now_iso();
    let now_ts = auth::unix_now();

    // Seed realistic medium-large dataset directly in SQLite inside a single transaction
    let admin_token = auth::generate_token();
    {
        let conn = env.state.connect().unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.execute("UPDATE users SET must_change_password = 0 WHERE id = 1", [])
            .unwrap();
        conn.execute(
            "INSERT INTO auth_tokens VALUES(?1, 1, ?2, ?3)",
            params![auth::token_hash(&admin_token), now_ts, now_ts + 7200],
        )
        .unwrap();

        let pw_hash = auth::password_hash("SeedPass123!");
        for i in 1..=10 {
            conn.execute(
                "INSERT INTO users(username, name, role, password_hash, must_change_password) VALUES(?1, ?2, 'dev', ?3, 0)",
                params![format!("dev_{i}"), format!("研发{i}"), &pw_hash],
            )
            .unwrap();
        }
        for p in 1..=5 {
            conn.execute(
                "INSERT INTO projects(name, description, created_at) VALUES(?1, 'desc', ?2)",
                params![format!("项目_{p}"), &now_iso],
            )
            .unwrap();
            let pid = conn.last_insert_rowid();
            for m in 1..=2 {
                conn.execute(
                    "INSERT INTO modules(project_id, name, description) VALUES(?1, ?2, '')",
                    params![pid, format!("模块_{p}_{m}")],
                )
                .unwrap();
            }
        }
        for t in 1..=200 {
            let pid = (t % 5) + 1;
            let mid = (pid - 1) * 2 + (t % 2) + 1;
            let uid = (t % 10) + 2;
            conn.execute(
                "INSERT INTO tasks(title, description, status, start_date, end_date, progress, created_at, project_id, module_id) \
                 VALUES(?1, '批量压测任务说明', '进行中', '2026-10-01', '2026-12-31', ?2, ?3, ?4, ?5)",
                params![format!("压测任务_{t}"), (t * 7) % 100, &now_iso, pid, mid],
            )
            .unwrap();
            let tid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO assignments(task_id, user_id, role) VALUES(?1, ?2, '开发人')",
                params![tid, uid],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO updates(task_id, user_id, percent, note, update_date, created_at) VALUES(?1, ?2, 50, '持续推进', '2026-10-15', ?3)",
                params![tid, uid, &now_iso],
            )
            .unwrap();
        }
        for b in 1..=50 {
            let pid = (b % 5) + 1;
            let uid = (b % 10) + 2;
            conn.execute(
                "INSERT INTO bugs(project_id, module_id, title, description, severity, status, resolution, due_date, created_by, created_at, updated_at) \
                 VALUES(?1, NULL, ?2, '复现步骤说明', '一般', '处理中', '', '2026-12-31', 1, ?3, ?3)",
                params![pid, format!("压测缺陷_{b}"), &now_iso],
            )
            .unwrap();
            let bid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO bug_assignees(bug_id, user_id, role) VALUES(?1, ?2, 'developer')",
                params![bid, uid],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    // Warm pooled connection + prepared statements, then measure /api/data with gzip
    let _ = env
        .json(Method::GET, "/api/notifications", Some(&admin_token), None)
        .await;

    let started = Instant::now();
    let (status, headers, gz_bytes) = env
        .send_raw(
            Request::builder()
                .method(Method::GET)
                .uri("/api/data")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("accept-encoding", "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );

    let mut decoder = GzDecoder::new(gz_bytes.as_slice());
    let mut raw_json = Vec::new();
    decoder.read_to_end(&mut raw_json).unwrap();
    let data: Value = serde_json::from_slice(&raw_json).unwrap();
    assert_eq!(data["tasks"].as_array().unwrap().len(), 200);
    assert_eq!(data["bugs"].as_array().unwrap().len(), 50);
    assert!(data["users"].as_array().unwrap().len() >= 11);
    assert!(
        gz_bytes.len() * 5 < raw_json.len(),
        "expected >5x gzip compression on /api/data JSON ({} vs {})",
        gz_bytes.len(),
        raw_json.len()
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "N+1-free /api/data with 200 tasks & 50 bugs took too long: {elapsed:?}"
    );

    // Measure batched /api/developer-availability as well
    let avail_start = Instant::now();
    let (av_status, _, av_body) = env
        .json(
            Method::GET,
            "/api/developer-availability?start=2026-10-01&end=2026-12-31&include_bugs=1&only_idle=0",
            Some(&admin_token),
            None,
        )
        .await;
    let av_elapsed = avail_start.elapsed();
    assert_eq!(av_status, StatusCode::OK);
    assert_eq!(av_body["total_count"], 10);
    assert!(av_elapsed < Duration::from_millis(200));
}

#[tokio::test]
async fn healthz_works_root_and_base_path_without_creating_challenges() {
    let env = Env::new(SecurityGuard::default());
    let (status, headers, body) = env.json(Method::GET, "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert!(headers.get("strict-transport-security").is_some());

    // /healthz must never insert rows into credential_challenges
    let challenge_count: i64 = env
        .state
        .connect()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM credential_challenges", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(challenge_count, 0);

    // Also verify /healthz under a configured base_url path prefix
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("project.db");
    let mut cfg = AppConfig {
        base_path: "/devhub".to_string(),
        ..Default::default()
    };
    cfg.login_encryption.private_key_file = dir.path().join("login.pem");
    db::init_db(&db_path, &cfg).unwrap();
    let state = AppState::with_key(
        cfg,
        db_path,
        PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        shared_key(),
    );
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .uri("/devhub/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(val["status"], "ok");
}

#[tokio::test]
async fn per_user_active_session_cap_prunes_oldest_tokens() {
    assert_eq!(RateLimitConfig::default().max_sessions_per_user, 20);

    let env = Env::new(SecurityGuard::new(RateLimitConfig {
        public_key_max_per_window: 100,
        login_ip_max_per_window: 100,
        max_sessions_per_user: 5,
        ..Default::default()
    }));

    // Disable must_change_password on admin for clean token verification
    env.state
        .connect()
        .unwrap()
        .execute("UPDATE users SET must_change_password = 0 WHERE id = 1", [])
        .unwrap();

    let mut tokens = Vec::new();
    for _ in 0..8 {
        let env_body = env
            .envelope(json!({ "username": "admin", "password": "admin" }))
            .await;
        let (st, _, res) = env
            .json(Method::POST, "/api/login", None, Some(env_body))
            .await;
        assert_eq!(st, StatusCode::OK);
        tokens.push(res["token"].as_str().unwrap().to_string());
    }

    let stored_count: i64 = env
        .state
        .connect()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM auth_tokens WHERE user_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_count, 5);

    // Oldest 3 sessions must be evicted (401), newest 5 must remain valid (200)
    for old_tok in &tokens[..3] {
        let (st, _, _) = env.json(Method::GET, "/api/me", Some(old_tok), None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    for fresh_tok in &tokens[3..] {
        let (st, _, body) = env
            .json(Method::GET, "/api/me", Some(fresh_tok), None)
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["user"]["username"], "admin");
    }
}

#[tokio::test]
async fn db_maintenance_purges_expired_rows_and_enables_mmap() {
    let env = Env::new(SecurityGuard::default());
    let now = auth::unix_now();
    let conn = env.state.connect().unwrap();

    let mmap_size: i64 = conn
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .unwrap();
    assert!(mmap_size > 0, "expected positive SQLite mmap_size");

    conn.execute(
        "INSERT INTO auth_tokens VALUES('expired_tok', 1, ?1, ?2)",
        params![now - 100, now - 10],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO auth_tokens VALUES('active_tok', 1, ?1, ?2)",
        params![now, now + 3600],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO credential_challenges VALUES('expired_ch', ?1)",
        params![now - 10],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO credential_challenges VALUES('active_ch', ?1)",
        params![now + 120],
    )
    .unwrap();

    let (purged_tokens, purged_challenges) = db::run_maintenance(&conn).unwrap();
    assert_eq!(purged_tokens, 1);
    assert_eq!(purged_challenges, 1);

    let remaining_tokens: i64 = conn
        .query_row("SELECT COUNT(*) FROM auth_tokens", [], |r| r.get(0))
        .unwrap();
    let remaining_challenges: i64 = conn
        .query_row("SELECT COUNT(*) FROM credential_challenges", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(remaining_tokens, 1);
    assert_eq!(remaining_challenges, 1);

    db::checkpoint_truncate(&conn);
}

#[tokio::test]
async fn batched_weekly_export_snapshot_and_cached_styles_across_20_reports() {
    use devhub::weekly_export;

    let env = Env::new(SecurityGuard::default());
    let now = auth::unix_now();
    let conn = env.state.connect().unwrap();

    let pw = auth::password_hash("DevPass123!");
    conn.execute(
        "INSERT INTO users(username, name, role, password_hash, must_change_password) VALUES('dev_a', '张三', 'dev', ?1, 0)",
        params![&pw],
    )
    .unwrap();
    let dev_a = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO users(username, name, role, password_hash, must_change_password) VALUES('dev_b', '李四', 'dev', ?1, 0)",
        params![&pw],
    )
    .unwrap();
    let dev_b = conn.last_insert_rowid();

    // Insert 20 weekly reports in reverse chronological order
    let mut ids = Vec::new();
    for i in (1..=20).rev() {
        let week_start = format!("2026-01-{:02}", i);
        let week_end = format!("2026-01-{:02}", i + 6);
        conn.execute(
            "INSERT INTO weekly_requests(title, week_start, week_end, due_at, note, created_by, created_at) \
             VALUES(?1, ?2, ?3, ?4, '', 1, ?5)",
            params![format!("第{i}周周报"), week_start, week_end, now + 3600, now],
        )
        .unwrap();
        let rid = conn.last_insert_rowid();
        ids.push(rid);
        for (uid, text) in [
            (dev_a, format!("张三第{i}周进展")),
            (dev_b, format!("李四第{i}周进展")),
        ] {
            conn.execute(
                "INSERT INTO weekly_entries(request_id, user_id, completed_work, next_plan, issues, read_at, submitted_at, updated_at, content) \
                 VALUES(?1, ?2, '', '', '', ?3, ?3, ?3, ?4)",
                params![rid, uid, now, text],
            )
            .unwrap();
        }
    }

    let reports = weekly_export::snapshot(&conn, Some(&json!(ids))).unwrap();
    assert_eq!(reports.len(), 20);
    assert_eq!(reports[0].week_start, "2026-01-01");
    assert_eq!(reports[19].week_start, "2026-01-20");
    assert_eq!(reports[0].entries.len(), 2);

    // Build twice to verify cached styles.xml produces identical valid OOXML zip archives
    let xlsx1 = weekly_export::build(&reports).unwrap();
    let xlsx2 = weekly_export::build(&reports).unwrap();
    assert_eq!(xlsx1, xlsx2);
    assert!(xlsx1.starts_with(b"PK\x03\x04"));

    // Missing report returns NotFound
    assert!(matches!(
        weekly_export::snapshot(&conn, Some(&json!([ids[0], 999999]))),
        Err(weekly_export::ExportError::NotFound(_))
    ));
}
