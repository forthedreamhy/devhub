//! Plaintext HTTP redirect listener (`GET` -> 302 HTTPS, write methods -> 403 JSON).

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde_json::json;

use crate::http::app_path;

#[derive(Debug, Clone)]
pub struct RedirectState {
    pub https_base_url: String,
    pub base_path: String,
}

async fn handle_redirect(State(state): State<RedirectState>, method: Method, uri: Uri) -> Response {
    if method == Method::GET {
        let stripped = app_path(uri.path(), &state.base_path);
        let suffix = if stripped == "/" { "/" } else { stripped };
        let query = uri
            .query()
            .filter(|q| !q.is_empty())
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let location = format!(
            "{}{}{}",
            state.https_base_url.trim_end_matches('/'),
            suffix,
            query
        );
        let mut resp = StatusCode::FOUND.into_response();
        let headers = resp.headers_mut();
        if let Ok(val) = HeaderValue::from_str(&location) {
            headers.insert(LOCATION, val);
        }
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        return resp;
    }

    if matches!(
        method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) {
        let body = serde_json::to_vec(&json!({
            "error": "请使用 HTTPS 接口传输账号、密码和 Token"
        }))
        .unwrap_or_default();
        let mut resp = (StatusCode::FORBIDDEN, body).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        return resp;
    }

    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

pub fn router(https_base_url: String, base_path: String) -> Router {
    let state = RedirectState {
        https_base_url: https_base_url.trim_end_matches('/').to_string(),
        base_path,
    };
    Router::new().fallback(handle_redirect).with_state(state)
}
