//! Static asset serving (`index.html` with `BASE_PATH` substitution, `client_credentials.js`,
//! `favicon.svg`, `favicon.ico`).

use std::fs;

use axum::extract::{OriginalUri, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::http::json_error;
use crate::AppState;

/// HTML-escape matching Python `html.escape(s, quote=True)`.
fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn static_response(content_type: &'static str, data: Vec<u8>) -> Response {
    let mut resp = (StatusCode::OK, data).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn serve_index(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
) -> Response {
    let base_path = state.config.base_path.as_str();
    if !base_path.is_empty() && orig_uri.path() == base_path {
        let query = orig_uri
            .query()
            .filter(|q| !q.is_empty())
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let location = format!("{base_path}/{query}");
        let mut resp = StatusCode::PERMANENT_REDIRECT.into_response();
        let headers = resp.headers_mut();
        if let Ok(val) = HeaderValue::from_str(&location) {
            headers.insert(LOCATION, val);
        }
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        return resp;
    }

    let path = state.static_root.join("index.html");
    let Ok(raw) = fs::read_to_string(&path) else {
        return json_error(StatusCode::NOT_FOUND, "文件不存在");
    };
    let base_json = serde_json::to_string(base_path).unwrap_or_else(|_| "\"\"".to_string());
    let rendered = raw
        .replace("__DEVHUB_BASE_PATH__", &html_escape(base_path))
        .replace("__DEVHUB_BASE_PATH_JSON__", &base_json);
    static_response("text/html; charset=utf-8", rendered.into_bytes())
}

async fn serve_asset(
    state: AppState,
    filename: &'static str,
    content_type: &'static str,
) -> Response {
    let path = state.static_root.join(filename);
    match fs::read(&path) {
        Ok(bytes) => static_response(content_type, bytes),
        Err(_) => json_error(StatusCode::NOT_FOUND, "文件不存在"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(serve_index))
        .route(
            "/favicon.svg",
            get(|State(state): State<AppState>| serve_asset(state, "favicon.svg", "image/svg+xml")),
        )
        .route(
            "/favicon.ico",
            get(|State(state): State<AppState>| serve_asset(state, "favicon.ico", "image/x-icon")),
        )
        .route(
            "/client_credentials.js",
            get(|State(state): State<AppState>| {
                serve_asset(
                    state,
                    "client_credentials.js",
                    "application/javascript; charset=utf-8",
                )
            }),
        )
}
