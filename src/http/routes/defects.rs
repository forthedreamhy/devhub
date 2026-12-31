//! Defect tracking routes (`/api/bugs*`).

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

use crate::defects::{self, DefectError};
use crate::http::{
    client_ip, json_error, json_ok, parse_body_map, require_user, BUG_UPLOAD_BODY_BYTES,
};
use crate::{security, AppState};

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

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/bugs",
            get(list_bugs)
                .post(create_bug)
                .layer(DefaultBodyLimit::max(BUG_UPLOAD_BODY_BYTES)),
        )
        .route(
            "/api/bugs/{id}",
            get(bug_detail)
                .post(update_bug)
                .layer(DefaultBodyLimit::max(BUG_UPLOAD_BODY_BYTES)),
        )
        .route("/api/bugs/{id}/delete", post(delete_bug))
}
