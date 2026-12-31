//! Weekly report routes (`/api/weekly-requests*`, including `/export`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Local;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rusqlite::params;
use serde_json::json;

use crate::auth::unix_now;
use crate::http::{
    apply_security_headers, client_ip, json_error, json_ok, parse_body_map, require_user,
};
use crate::weekly_export::ExportError;
use crate::{security, weekly, weekly_export, AppState};

const FILENAME_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

async fn weekly_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.can_view("weekly-management") {
        return json_error(StatusCode::FORBIDDEN, "无周报管理菜单权限");
    }
    let Ok(request_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "周报任务不存在");
    };
    match state
        .run_db(move |conn| weekly::detail(conn, request_id))
        .await
    {
        Ok(Ok(Some(detail))) => json_ok(&detail),
        Ok(Ok(None)) => json_error(StatusCode::NOT_FOUND, "周报任务不存在"),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询周报失败"),
    }
}

async fn create_weekly_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以创建周报填写任务");
    }
    let body = parse_body_map(&raw_body);
    let actor_id = user.id;
    let res = state
        .run_db(
            move |conn| -> Result<serde_json::Value, (StatusCode, String)> {
                conn.execute_batch("BEGIN IMMEDIATE").map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "事务开启失败".to_string(),
                    )
                })?;
                match weekly::publish(conn, &body, actor_id) {
                    Ok(result) => {
                        if conn.execute_batch("COMMIT").is_err() {
                            let _ = conn.execute_batch("ROLLBACK");
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "创建失败".to_string(),
                            ));
                        }
                        Ok(result)
                    }
                    Err(msg) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        Err((
                            StatusCode::BAD_REQUEST,
                            if msg.is_empty() {
                                "周报参数无效".to_string()
                            } else {
                                msg
                            },
                        ))
                    }
                }
            },
        )
        .await;

    match res {
        Ok(Ok(result)) => json_ok(&result),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn submit_weekly(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(request_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::FORBIDDEN, "该周报任务未分配给你");
    };
    let body = parse_body_map(&raw_body);
    let uid = user.id;
    match state
        .run_db(move |conn| weekly::submit(conn, request_id, uid, &body))
        .await
    {
        Ok(Ok(Some(res))) => json_ok(&res),
        Ok(Ok(None)) => json_error(StatusCode::FORBIDDEN, "该周报任务未分配给你"),
        Ok(Err(msg)) => json_error(StatusCode::BAD_REQUEST, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn mark_weekly_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(request_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::FORBIDDEN, "该周报任务未分配给你");
    };
    let uid = user.id;
    match state
        .run_db(move |conn| {
            conn.execute(
                "UPDATE weekly_entries SET read_at=COALESCE(read_at,?1) WHERE request_id=?2 AND user_id=?3",
                params![unix_now(), request_id, uid],
            )
            .unwrap_or(0)
        })
        .await
    {
        Ok(changed) if changed > 0 => json_ok(&json!({ "ok": true })),
        Ok(_) => json_error(StatusCode::FORBIDDEN, "该周报任务未分配给你"),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn export_weekly(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以导出周报");
    }
    let ip = client_ip(&extensions);
    let body = parse_body_map(&raw_body);
    let request_ids = body.get("request_ids").cloned();

    let build_res = state
        .run_db(move |conn| -> Result<(Vec<u8>, usize), ExportError> {
            if conn.execute_batch("BEGIN").is_err() {
                return Err(ExportError::Internal("事务开启失败".to_string()));
            }
            let reports = match weekly_export::snapshot(conn, request_ids.as_ref()) {
                Ok(r) => {
                    let _ = conn.execute_batch("COMMIT");
                    r
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(err);
                }
            };
            let count = reports.len();
            let bytes = weekly_export::build(&reports)?;
            Ok((bytes, count))
        })
        .await;

    let (bytes, count) = match build_res {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return map_export_err(err),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    };

    security::audit_log(
        "weekly_export",
        &user.username,
        &format!("reports:{count}"),
        &ip,
        true,
        "xlsx_exported",
    );

    let filename = format!("DevHub-周报汇总-{}.xlsx", Local::now().format("%Y%m%d"));
    let encoded_name = utf8_percent_encode(&filename, FILENAME_ENCODE_SET).to_string();
    let disposition =
        format!("attachment; filename=\"DevHub-weekly.xlsx\"; filename*=UTF-8''{encoded_name}");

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

fn map_export_err(err: ExportError) -> Response {
    match err {
        ExportError::BadRequest(msg) => json_error(
            StatusCode::BAD_REQUEST,
            if msg.is_empty() {
                "周报导出参数无效"
            } else {
                &msg
            },
        ),
        ExportError::NotFound(msg) => json_error(StatusCode::NOT_FOUND, msg),
        ExportError::Internal(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/weekly-requests", post(create_weekly_request))
        .route("/api/weekly-requests/export", post(export_weekly))
        .route("/api/weekly-requests/{id}", get(weekly_detail))
        .route("/api/weekly-requests/{id}/submit", post(submit_weekly))
        .route("/api/weekly-requests/{id}/read", post(mark_weekly_read))
}
