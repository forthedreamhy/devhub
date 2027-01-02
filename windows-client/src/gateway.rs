//! Loopback (`127.0.0.1`) TLS-terminating reverse proxy & built-in desktop control plane.
//!
//! Security hardening:
//! - Strictly binds to `127.0.0.1` (W3C Secure Context so Web Crypto works seamlessly).
//! - Rejects non-loopback `Host` headers (`403`) to prevent DNS-rebinding attacks.
//! - Protects all mutating `/__client/api/*` endpoints with a per-session random CSRF token
//!   (`X-DevHub-Client-Token`).
//! - Enforces TLS 1.2+ with SHA-256 TOFU certificate pinning against upstream DevHub servers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::config::{normalize_server_url, ClientConfig, ClientMode, UpstreamTarget};
use crate::launcher_ui::{render_launcher_html, render_offline_html, CLIENT_BRIDGE_SNIPPET};
use crate::local_server::{LocalServerManager, LocalServerStatus};
use crate::tls_client::{probe_server, send_request};
use crate::windows_native;

const MAX_PROXY_BODY_BYTES: usize = 42 * 1024 * 1024;
const CSRF_HEADER: &str = "x-devhub-client-token";

/// Shared state for the local loopback gateway.
#[derive(Clone)]
pub struct GatewayState {
    pub config: Arc<RwLock<ClientConfig>>,
    pub config_path: PathBuf,
    pub csrf_token: String,
    pub local_server: LocalServerManager,
}

/// Handle to a running loopback gateway server.
pub struct RunningGateway {
    pub addr: SocketAddr,
    pub base_url: String,
    pub csrf_token: String,
    pub state: GatewayState,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningGateway {
    /// Gracefully stop the local gateway and any managed local `devhub.exe` server.
    pub async fn shutdown(mut self) {
        let _ = self.state.local_server.stop();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    mode: ClientMode,
    server_url: String,
    active_url: Option<String>,
    recent_servers: Vec<String>,
    allow_self_signed_tls: bool,
    local_server_path: String,
    local_server_port: u16,
    local_server: LocalServerStatus,
    is_windows: bool,
    launch_at_startup: bool,
    config_path: String,
}

#[derive(Debug, Deserialize)]
struct ProbePayload {
    url: String,
    #[serde(default = "default_true")]
    allow_self_signed_tls: bool,
}

#[derive(Debug, Deserialize)]
struct ConnectPayload {
    url: String,
    #[serde(default = "default_true")]
    allow_self_signed_tls: bool,
    #[serde(default)]
    trust_new_cert: bool,
}

#[derive(Debug, Deserialize)]
struct RemoveRecentPayload {
    url: String,
}

#[derive(Debug, Deserialize)]
struct LocalStartPayload {
    #[serde(default)]
    local_server_path: String,
    #[serde(default = "default_local_port")]
    local_server_port: u16,
}

#[derive(Debug, Deserialize)]
struct AutostartPayload {
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_local_port() -> u16 {
    8443
}

/// Start the loopback HTTP gateway on `127.0.0.1:<bind_port>` (use `0` for an ephemeral port).
pub async fn start_gateway(
    config: ClientConfig,
    config_path: PathBuf,
    bind_port: u16,
) -> Result<RunningGateway, String> {
    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let csrf_token = hex::encode(token_bytes);

    let state = GatewayState {
        config: Arc::new(RwLock::new(config)),
        config_path,
        csrf_token: csrf_token.clone(),
        local_server: LocalServerManager::new(),
    };

    let router = build_router(state.clone());
    let listener = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .map_err(|e| format!("绑定本地回环端口 127.0.0.1:{bind_port} 失败: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("读取本地监听地址失败: {e}"))?;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    Ok(RunningGateway {
        addr,
        base_url,
        csrf_token,
        state,
        shutdown_tx: Some(tx),
        task,
    })
}

fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route(
            "/__client",
            get(|| async { Redirect::temporary("/__client/") }),
        )
        .route("/__client/", get(client_launcher_page))
        .route("/__client/api/status", get(api_status))
        .route("/__client/api/probe", post(api_probe))
        .route("/__client/api/connect", post(api_connect))
        .route("/__client/api/recent/remove", post(api_recent_remove))
        .route("/__client/api/local/start", post(api_local_start))
        .route("/__client/api/local/stop", post(api_local_stop))
        .route("/__client/api/autostart", post(api_autostart))
        .fallback(proxy_handler)
        .layer(DefaultBodyLimit::max(MAX_PROXY_BODY_BYTES))
        .layer(middleware::from_fn(enforce_loopback_host))
        .with_state(state)
}

/// Anti-DNS-rebinding check: accept only `127.0.0.1`, `localhost`, or `[::1]` Host headers.
async fn enforce_loopback_host(req: Request, next: Next) -> Response {
    if let Some(host_val) = req.headers().get(header::HOST) {
        let host_str = host_val.to_str().unwrap_or("").trim();
        if !is_loopback_host_header(host_str) {
            return json_error(StatusCode::FORBIDDEN, "非法 Host 请求头（仅允许本机访问）");
        }
    }
    next.run(req).await
}

fn is_loopback_host_header(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower == "127.0.0.1" || lower == "localhost" || lower == "[::1]" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("127.0.0.1:") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(rest) = lower.strip_prefix("localhost:") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(rest) = lower.strip_prefix("[::1]:") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn verify_csrf(state: &GatewayState, headers: &HeaderMap) -> Result<(), Response> {
    let provided = headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided.len() == state.csrf_token.len()
        && provided
            .bytes()
            .zip(state.csrf_token.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "缺少或无效的客户端 CSRF 校验令牌",
        ))
    }
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

async fn client_launcher_page(State(state): State<GatewayState>) -> Response {
    let mut resp = Html(render_launcher_html(&state.csrf_token)).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn api_status(State(state): State<GatewayState>) -> Json<StatusResponse> {
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let local_status = state
        .local_server
        .status(&cfg.local_server_path, cfg.local_server_port);
    let autostart = if windows_native::is_windows() {
        windows_native::is_autostart_enabled()
    } else {
        cfg.launch_at_startup
    };
    Json(StatusResponse {
        mode: cfg.mode,
        server_url: cfg.server_url.clone(),
        active_url: cfg.active_upstream().map(|t| t.base_url),
        recent_servers: cfg.recent_servers.clone(),
        allow_self_signed_tls: cfg.allow_self_signed_tls,
        local_server_path: cfg.local_server_path.clone(),
        local_server_port: cfg.local_server_port,
        local_server: local_status,
        is_windows: windows_native::is_windows(),
        launch_at_startup: autostart,
        config_path: state.config_path.display().to_string(),
    })
}

async fn api_probe(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<ProbePayload>,
) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    let target = match normalize_server_url(&payload.url) {
        Ok(t) => t,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let pinned = state
        .config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .pinned_certs
        .get(&target.pin_key())
        .cloned();
    let res = probe_server(&target, pinned.as_deref(), payload.allow_self_signed_tls).await;
    Json(res).into_response()
}

async fn api_connect(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<ConnectPayload>,
) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    let target = match normalize_server_url(&payload.url) {
        Ok(t) => t,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let existing_pin = if payload.trust_new_cert {
        None
    } else {
        state
            .config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .pinned_certs
            .get(&target.pin_key())
            .cloned()
    };

    let probe = probe_server(
        &target,
        existing_pin.as_deref(),
        payload.allow_self_signed_tls,
    )
    .await;
    if !probe.ok {
        return json_error(
            StatusCode::BAD_GATEWAY,
            probe
                .error
                .unwrap_or_else(|| "无法连接到 DevHub 服务器".to_string()),
        );
    }

    let save_res = {
        let mut cfg = state.config.write().unwrap_or_else(|p| p.into_inner());
        cfg.mode = ClientMode::Remote;
        cfg.server_url = target.base_url.clone();
        cfg.allow_self_signed_tls = payload.allow_self_signed_tls;
        cfg.record_recent(&target.base_url);
        if let Some(fp) = probe.cert_sha256.clone() {
            cfg.pinned_certs.insert(target.pin_key(), fp);
        }
        cfg.save(&state.config_path)
    };
    if let Err(e) = save_res {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "ok": true,
        "active_url": target.base_url,
        "cert_sha256": probe.cert_sha256,
        "latency_ms": probe.latency_ms,
    }))
    .into_response()
}

async fn api_recent_remove(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<RemoveRecentPayload>,
) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    let save_res = {
        let mut cfg = state.config.write().unwrap_or_else(|p| p.into_inner());
        cfg.remove_recent(payload.url.trim());
        cfg.save(&state.config_path)
    };
    if let Err(e) = save_res {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn api_local_start(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<LocalStartPayload>,
) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    let status = match state
        .local_server
        .start(&payload.local_server_path, payload.local_server_port)
        .await
    {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_GATEWAY, e),
    };

    let target = match normalize_server_url(&status.url) {
        Ok(t) => t,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let probe = probe_server(&target, None, true).await;

    let save_res = {
        let mut cfg = state.config.write().unwrap_or_else(|p| p.into_inner());
        cfg.mode = ClientMode::Local;
        cfg.local_server_path = payload.local_server_path;
        cfg.local_server_port = payload.local_server_port;
        cfg.allow_self_signed_tls = true;
        if let Some(fp) = probe.cert_sha256 {
            cfg.pinned_certs.insert(target.pin_key(), fp);
        }
        cfg.save(&state.config_path)
    };
    if let Err(e) = save_res {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "ok": true,
        "local_server": status,
    }))
    .into_response()
}

async fn api_local_stop(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    if let Err(e) = state.local_server.stop() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn api_autostart(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<AutostartPayload>,
) -> Response {
    if let Err(resp) = verify_csrf(&state, &headers) {
        return resp;
    }
    if let Err(e) = windows_native::set_autostart(payload.enabled) {
        return json_error(StatusCode::BAD_REQUEST, e);
    }
    let save_res = {
        let mut cfg = state.config.write().unwrap_or_else(|p| p.into_inner());
        cfg.launch_at_startup = payload.enabled;
        cfg.save(&state.config_path)
    };
    if let Err(e) = save_res {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(serde_json::json!({ "ok": true, "enabled": payload.enabled })).into_response()
}

/// Reverse-proxy all normal requests (`/`, `/api/*`, static assets) to the active DevHub server.
async fn proxy_handler(State(state): State<GatewayState>, req: Request) -> Response {
    let (target, expected_pin, allow_self_signed) = {
        let cfg = state.config.read().unwrap_or_else(|p| p.into_inner());
        let Some(t) = cfg.active_upstream() else {
            return Redirect::temporary("/__client/").into_response();
        };
        let pin = cfg.pinned_certs.get(&t.pin_key()).cloned();
        (t, pin, cfg.allow_self_signed_tls)
    };

    let method = req.method().as_str().to_string();
    let incoming_pq = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let upstream_pq = target.upstream_path_and_query(&incoming_pq);

    let wants_json = incoming_pq.starts_with("/api/")
        || req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|a| a.contains("application/json") && !a.contains("text/html"))
            .unwrap_or(false);

    let mut fwd_headers = Vec::new();
    for (k, v) in req.headers() {
        if let Ok(val_str) = v.to_str() {
            fwd_headers.push((k.as_str().to_string(), val_str.to_string()));
        }
    }

    let body_bytes = match to_bytes(req.into_body(), MAX_PROXY_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "请求体超过上限"),
    };

    let upstream = match send_request(
        &target,
        &method,
        &upstream_pq,
        &fwd_headers,
        &body_bytes,
        expected_pin.clone(),
        allow_self_signed,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            let cert_mismatch = err.contains("指纹发生变化");
            if wants_json {
                return json_error(StatusCode::BAD_GATEWAY, err);
            }
            let mut resp =
                Html(render_offline_html(&target.base_url, &err, cert_mismatch)).into_response();
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            return resp;
        }
    };

    // TOFU: pin first observed leaf certificate fingerprint automatically on successful HTTPS connect.
    if expected_pin.is_none() && allow_self_signed {
        if let Some(fp) = upstream.cert_sha256 {
            if let Ok(mut cfg) = state.config.write() {
                cfg.pinned_certs.insert(target.pin_key(), fp);
                let _ = cfg.save(&state.config_path);
            }
        }
    }

    let is_html = upstream.status == 200
        && upstream.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("text/html")
        });

    let final_body = if is_html {
        inject_bridge_and_rewrite_html(&upstream.body, &target)
    } else {
        upstream.body
    };

    let status = StatusCode::from_u16(upstream.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (k, v) in upstream.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "content-length"
                | "strict-transport-security"
                | "content-security-policy-report-only"
        ) {
            continue;
        }
        if is_html && lower == "etag" {
            continue;
        }
        let rewritten_val = if lower == "location" {
            rewrite_location(&v, &target)
        } else {
            v
        };
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&rewritten_val),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder = builder.header(header::CONTENT_LENGTH, final_body.len());

    builder
        .body(Body::from(final_body))
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "构造代理响应失败"))
}

fn rewrite_location(location: &str, target: &UpstreamTarget) -> String {
    if let Some(rest) = location.strip_prefix(&target.base_url) {
        return if rest.is_empty() {
            "/".to_string()
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        };
    }
    if !target.base_path.is_empty() {
        if location == target.base_path {
            return "/".to_string();
        }
        if let Some(rest) = location.strip_prefix(&format!("{}/", target.base_path)) {
            return format!("/{rest}");
        }
    }
    location.to_string()
}

fn inject_bridge_and_rewrite_html(raw_body: &[u8], target: &UpstreamTarget) -> Vec<u8> {
    let Ok(mut html) = String::from_utf8(raw_body.to_vec()) else {
        return raw_body.to_vec();
    };
    if !target.base_path.is_empty() {
        let base_tag_from = format!("<base href=\"{}/\">", target.base_path);
        html = html.replace(&base_tag_from, "<base href=\"/\">");
    }
    if let Some(idx) = html.rfind("</body>") {
        html.insert_str(idx, CLIENT_BRIDGE_SNIPPET);
    } else if let Some(idx) = html.rfind("</BODY>") {
        html.insert_str(idx, CLIENT_BRIDGE_SNIPPET);
    } else {
        html.push_str(CLIENT_BRIDGE_SNIPPET);
    }
    html.into_bytes()
}
