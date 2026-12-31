//! HTTP router assembly, `base_url` path normalization, authentication helpers,
//! security response headers, rate-limit responses, and HTTP compression.

pub mod redirect;
pub mod routes;
pub mod static_files;

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY, RETRY_AFTER, STRICT_TRANSPORT_SECURITY,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde::Serialize;
use serde_json::{json, Map, Value};
use tower_http::compression::CompressionLayer;

use crate::auth::{self, AuthUser};
use crate::AppState;

/// Default maximum request body size (256 KiB) for regular JSON endpoints.
/// Auth routes override to 64 KiB; bug creation/update overrides to 40 MiB for image uploads.
pub const DEFAULT_BODY_BYTES: usize = 256 * 1024;
pub const AUTH_BODY_BYTES: usize = 64 * 1024;
pub const BUG_UPLOAD_BODY_BYTES: usize = 40 * 1024 * 1024;

static PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");

/// Attach defense-in-depth HTTP security headers to all HTTPS responses.
pub fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        PERMISSIONS_POLICY.clone(),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    headers.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
}

/// Safely extract peer IP from Axum's `ConnectInfo<SocketAddr>` extension (falling back to `"local"` in unit tests).
pub fn client_ip(extensions: &Extensions) -> String {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "local".to_string())
}

/// Strip configured `base_path` prefix if present (port of `server.py::app_path`).
pub fn app_path<'a>(raw_path: &'a str, base_path: &str) -> &'a str {
    let path = if raw_path.is_empty() { "/" } else { raw_path };
    if !base_path.is_empty() {
        if path == base_path {
            return "/";
        }
        if let Some(rest) = path.strip_prefix(base_path) {
            if rest.starts_with('/') {
                return if rest.is_empty() { "/" } else { rest };
            }
        }
    }
    path
}

/// Build a JSON HTTP response with standard DevHub security headers.
pub fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_security_headers(headers);
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"development-management\""),
        );
    }
    resp
}

pub fn json_ok<T: Serialize>(payload: &T) -> Response {
    json_response(StatusCode::OK, payload)
}

pub fn json_error(status: StatusCode, msg: impl AsRef<str>) -> Response {
    json_response(status, &json!({ "error": msg.as_ref() }))
}

pub fn json_rate_limited(retry_after_secs: u64, msg: impl AsRef<str>) -> Response {
    let mut resp = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({
            "error": msg.as_ref(),
            "retry_after": retry_after_secs,
        }),
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

pub fn password_change_required(user: &AuthUser) -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "error": "首次登录必须先修改密码",
            "code": "PASSWORD_CHANGE_REQUIRED",
            "must_change_password": true,
            "user": user,
        }),
    )
}

/// Parse request body as a JSON object, defaulting to an empty object on empty/malformed bodies
/// (matching `server.py::Handler.body`).
pub fn parse_body_map(bytes: &Bytes) -> Map<String, Value> {
    if bytes.is_empty() {
        return Map::new();
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

pub fn parse_body_value(bytes: &Bytes) -> Value {
    Value::Object(parse_body_map(bytes))
}

/// Extract raw Bearer token from `Authorization` header.
pub fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("authorization").and_then(|v| v.to_str().ok());
    auth::extract_bearer(raw)
}

/// Resolve current authenticated user (if Bearer token is valid and non-expired).
pub fn current_user(state: &AppState, headers: &HeaderMap) -> Result<Option<AuthUser>, Response> {
    let Some(token) = bearer_token(headers) else {
        return Ok(None);
    };
    let db = state
        .connect()
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"))?;
    auth::authenticate(&db, &token)
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "认证查询失败"))
}

/// Require an authenticated user, rejecting `must_change_password=1` unless `allow_must_change` is true.
pub fn require_user(
    state: &AppState,
    headers: &HeaderMap,
    allow_must_change: bool,
) -> Result<AuthUser, Response> {
    let Some(user) = current_user(state, headers)? else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "请先登录"));
    };
    if !allow_must_change && user.must_change_password {
        return Err(password_change_required(&user));
    }
    Ok(user)
}

async fn healthz(State(state): State<AppState>) -> Response {
    match state
        .run_db(|conn| conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)))
        .await
    {
        Ok(Ok(1)) => json_ok(&json!({ "status": "ok" })),
        _ => json_error(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn fallback_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require_user(&state, &headers, false) {
        Ok(_) => json_error(StatusCode::NOT_FOUND, "Not found"),
        Err(resp) => resp,
    }
}

/// Assemble the main DevHub Axum router with `base_url` prefix support, per-route body limits,
/// HTTP compression (`gzip` + `br`), and defense-in-depth security headers.
pub fn router(state: AppState) -> Router {
    let base_path = state.config.base_path.clone();

    let inner = Router::new()
        .route("/healthz", axum::routing::get(healthz))
        .merge(static_files::router())
        .merge(routes::router())
        .fallback(fallback_handler);

    let mounted = if base_path.is_empty() {
        inner
    } else {
        Router::new()
            .route(
                &format!("{base_path}/"),
                axum::routing::get(static_files::serve_index),
            )
            .nest(&base_path, inner.clone())
            .merge(inner)
            .fallback(fallback_handler)
    };

    mounted
        .layer(DefaultBodyLimit::max(DEFAULT_BODY_BYTES))
        .layer(CompressionLayer::new())
        .with_state(state)
}
