//! Defect tracking routes (`/api/bugs*`).

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Local;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

use crate::defects::{self, DefectError};
use crate::http::{
    apply_security_headers, client_ip, json_error, json_ok, parse_body_map, require_user,
    BUG_UPLOAD_BODY_BYTES,
};
use crate::weekly_export::ExportError;
use crate::{bug_export, security, AppState};

const FILENAME_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn map_defect_err(err: DefectError) -> Response {
    match err {
        DefectError::BadRequest(msg) => json_error(
            StatusCode::BAD_REQUEST,
            if msg.is_empty() {
                "缺陷参数无效"
            } else {
                &msg
            },
        ),
        DefectError::Forbidden(msg) => json_error(StatusCode::FORBIDDEN, msg),
        DefectError::NotFound(msg) => json_error(StatusCode::NOT_FOUND, msg),
        DefectError::Internal(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn list_bugs(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    match state.run_db(move |conn| defects::data(conn, &user)).await {
        Ok(Ok(map)) => json_ok(&Value::Object(map)),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询缺陷失败"),
    }
}

async fn bug_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(bug_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "缺陷不存在");
    };
    match state
        .run_db(move |conn| defects::detail(conn, bug_id, &user))
        .await
    {
        Ok(Ok(Some(detail))) => json_ok(&detail),
        Ok(Ok(None)) => json_error(StatusCode::NOT_FOUND, "缺陷不存在"),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询缺陷详情失败"),
    }
}

async fn create_bug(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let body = parse_body_map(&raw_body);
    let res = state
        .run_db(move |conn| {
            if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
                return Err(DefectError::Internal("事务开启失败".to_string()));
            }
            match defects::save(conn, &body, &user, None) {
                Ok(res) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(DefectError::Internal("保存缺陷失败".to_string()));
                    }
                    Ok(res)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(val)) => json_ok(&val),
        Ok(Err(err)) => map_defect_err(err),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn update_bug(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(bug_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "缺陷参数无效");
    };
    let body = parse_body_map(&raw_body);
    let res = state
        .run_db(move |conn| {
            if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
                return Err(DefectError::Internal("事务开启失败".to_string()));
            }
            match defects::save(conn, &body, &user, Some(bug_id)) {
                Ok(res) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(DefectError::Internal("保存缺陷失败".to_string()));
                    }
                    Ok(res)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(val)) => json_ok(&val),
        Ok(Err(err)) => map_defect_err(err),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn delete_bug(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以删除缺陷");
    }
    let Ok(bug_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "缺陷参数无效");
    };
    let ip = client_ip(&extensions);
    let res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;
            let exists: Option<i64> = conn
                .query_row("SELECT 1 FROM bugs WHERE id=?1", params![bug_id], |r| {
                    r.get(0)
                })
                .optional()
                .unwrap_or(None);
            if exists.is_none() {
                let _ = conn.execute_batch("ROLLBACK");
                return Err((StatusCode::NOT_FOUND, "缺陷不存在"));
            }
            if conn
                .execute("DELETE FROM bugs WHERE id=?1", params![bug_id])
                .is_err()
                || conn.execute_batch("COMMIT").is_err()
            {
                let _ = conn.execute_batch("ROLLBACK");
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "删除缺陷失败"));
            }
            Ok(())
        })
        .await;

    match res {
        Ok(Ok(())) => {
            security::audit_log(
                "bug_delete",
                &user.username,
                &format!("bug:{bug_id}"),
                &ip,
                true,
                "deleted",
            );
            json_ok(&json!({ "ok": true }))
        }
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn export_bugs(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let ip = client_ip(&extensions);
    let body = parse_body_map(&raw_body);
    let uid = user.id;

    let build_res = state
        .run_db(move |conn| -> Result<(Vec<u8>, usize), ExportError> {
            let rows = bug_export::snapshot(conn, &body, uid)?;
            let count = rows.len();
            let bytes = bug_export::build(&rows)?;
            Ok((bytes, count))
        })
        .await;

    let (bytes, count) = match build_res {
        Ok(Ok(res)) => res,
        Ok(Err(ExportError::BadRequest(msg))) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                if msg.is_empty() {
                    "缺陷导出参数无效"
                } else {
                    &msg
                },
            );
        }
        Ok(Err(ExportError::NotFound(msg))) => return json_error(StatusCode::NOT_FOUND, msg),
        Ok(Err(ExportError::Internal(msg))) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    };

    security::audit_log(
        "bug_export",
        &user.username,
        &format!("bugs:{count}"),
        &ip,
        true,
        "xlsx_exported",
    );

    let filename = format!("DevHub-缺陷列表-{}.xlsx", Local::now().format("%Y%m%d"));
    let encoded_name = utf8_percent_encode(&filename, FILENAME_ENCODE_SET).to_string();
    let disposition =
        format!("attachment; filename=\"DevHub-bugs.xlsx\"; filename*=UTF-8''{encoded_name}");

    let mut resp = (StatusCode::OK, bytes).into_response();
    let resp_headers = resp.headers_mut();
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp_headers.insert(CONTENT_DISPOSITION, val);
    }
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_security_headers(resp_headers);
    resp
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/bugs",
            get(list_bugs)
                .post(create_bug)
                .layer(DefaultBodyLimit::max(BUG_UPLOAD_BODY_BYTES)),
        )
        .route("/api/bugs/export", post(export_bugs))
        .route(
            "/api/bugs/{id}",
            get(bug_detail)
                .post(update_bug)
                .layer(DefaultBodyLimit::max(BUG_UPLOAD_BODY_BYTES)),
        )
        .route("/api/bugs/{id}/delete", post(delete_bug))
}
