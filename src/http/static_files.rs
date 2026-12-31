//! In-memory static asset cache (`index.html` with `BASE_PATH` substitution,
//! `client_credentials.js`, `favicon.svg`, `favicon.ico`), ETag / 304 support,
//! and strict CSP / security headers.

use std::fs;
use std::path::Path;

use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    LOCATION,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use sha2::{Digest, Sha256};

use crate::http::{apply_security_headers, json_error};
use crate::AppState;

const INDEX_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; \
    connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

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

fn compute_etag(bytes: &[u8]) -> HeaderValue {
    let digest = Sha256::digest(bytes);
    let tag = format!("\"{}\"", hex::encode(&digest[..16]));
    HeaderValue::from_str(&tag).expect("hex ETag is valid ASCII")
}

#[derive(Debug, Clone)]
struct CachedAsset {
    bytes: Bytes,
    etag: HeaderValue,
    content_type: &'static str,
    cache_control: &'static str,
    is_html: bool,
}

impl CachedAsset {
    fn from_bytes(
        bytes: Vec<u8>,
        content_type: &'static str,
        cache_control: &'static str,
        is_html: bool,
    ) -> Self {
        let etag = compute_etag(&bytes);
        Self {
            bytes: Bytes::from(bytes),
            etag,
            content_type,
            cache_control,
            is_html,
        }
    }
}

/// Pre-rendered, memory-resident static asset cache eliminating per-request disk I/O.
#[derive(Debug, Default)]
pub struct StaticCache {
    index_html: Option<CachedAsset>,
    client_credentials_js: Option<CachedAsset>,
    favicon_svg: Option<CachedAsset>,
    favicon_ico: Option<CachedAsset>,
}

impl StaticCache {
    pub fn load(static_root: &Path, base_path: &str) -> Self {
        let index_html = fs::read_to_string(static_root.join("index.html"))
            .ok()
            .map(|raw| {
                let base_json =
                    serde_json::to_string(base_path).unwrap_or_else(|_| "\"\"".to_string());
                let rendered = raw
                    .replace("__DEVHUB_BASE_PATH__", &html_escape(base_path))
                    .replace("__DEVHUB_BASE_PATH_JSON__", &base_json);
                CachedAsset::from_bytes(
                    rendered.into_bytes(),
                    "text/html; charset=utf-8",
                    "no-cache",
                    true,
                )
            });

        let client_credentials_js = fs::read(static_root.join("client_credentials.js"))
            .ok()
            .map(|b| {
                CachedAsset::from_bytes(
                    b,
                    "application/javascript; charset=utf-8",
                    "public, max-age=300, must-revalidate",
                    false,
                )
            });

        let favicon_svg = fs::read(static_root.join("favicon.svg")).ok().map(|b| {
            CachedAsset::from_bytes(
                b,
                "image/svg+xml",
                "public, max-age=3600, must-revalidate",
                false,
            )
        });

        let favicon_ico = fs::read(static_root.join("favicon.ico")).ok().map(|b| {
            CachedAsset::from_bytes(
                b,
                "image/x-icon",
                "public, max-age=3600, must-revalidate",
                false,
            )
        });

        Self {
            index_html,
            client_credentials_js,
            favicon_svg,
            favicon_ico,
        }
    }
}

fn etag_matches(req_headers: &HeaderMap, current_etag: &HeaderValue) -> bool {
    let Some(raw) = req_headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(target) = current_etag.to_str() else {
        return false;
    };
    raw.split(',').any(|part| {
        let candidate = part.trim();
        candidate == "*" || candidate == target || candidate.strip_prefix("W/") == Some(target)
    })
}

fn serve_cached(asset: Option<&CachedAsset>, req_headers: &HeaderMap) -> Response {
    let Some(asset) = asset else {
        return json_error(StatusCode::NOT_FOUND, "文件不存在");
    };

    if etag_matches(req_headers, &asset.etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let headers = resp.headers_mut();
        headers.insert(ETAG, asset.etag.clone());
        headers.insert(CACHE_CONTROL, HeaderValue::from_static(asset.cache_control));
        apply_security_headers(headers);
        if asset.is_html {
            headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(INDEX_CSP));
        }
        return resp;
    }

    let mut resp = (StatusCode::OK, asset.bytes.clone()).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(asset.cache_control));
    headers.insert(ETAG, asset.etag.clone());
    apply_security_headers(headers);
    if asset.is_html {
        headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(INDEX_CSP));
    }
    resp
}

pub async fn serve_index(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    req_headers: HeaderMap,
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
        apply_security_headers(headers);
        return resp;
    }

    serve_cached(state.static_cache.index_html.as_ref(), &req_headers)
}

async fn serve_favicon_svg(State(state): State<AppState>, req_headers: HeaderMap) -> Response {
    serve_cached(state.static_cache.favicon_svg.as_ref(), &req_headers)
}

async fn serve_favicon_ico(State(state): State<AppState>, req_headers: HeaderMap) -> Response {
    serve_cached(state.static_cache.favicon_ico.as_ref(), &req_headers)
}

async fn serve_client_credentials(
    State(state): State<AppState>,
    req_headers: HeaderMap,
) -> Response {
    serve_cached(
        state.static_cache.client_credentials_js.as_ref(),
        &req_headers,
    )
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(serve_index))
        .route("/favicon.svg", get(serve_favicon_svg))
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/client_credentials.js", get(serve_client_credentials))
}
