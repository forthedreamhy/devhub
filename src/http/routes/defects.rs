//! Defect tracking routes (`/api/bugs*`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

use crate::defects::{self, DefectError};
use crate::http::{json_error, json_ok, parse_body_map, require_user};
use crate::AppState;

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
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    match defects::data(&conn, &user) {
        Ok(map) => json_ok(&Value::Object(map)),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询缺陷失败"),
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
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    match defects::detail(&conn, bug_id, &user) {
        Ok(Some(detail)) => json_ok(&detail),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "缺陷不存在"),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询缺陷详情失败"),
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
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败");
    }
    match defects::save(&conn, &body, &user, None) {
        Ok(res) => {
            if conn.execute_batch("COMMIT").is_err() {
                let _ = conn.execute_batch("ROLLBACK");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "保存缺陷失败");
            }
            json_ok(&res)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            map_defect_err(err)
        }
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
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败");
    }
    match defects::save(&conn, &body, &user, Some(bug_id)) {
        Ok(res) => {
            if conn.execute_batch("COMMIT").is_err() {
                let _ = conn.execute_batch("ROLLBACK");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "保存缺陷失败");
            }
            json_ok(&res)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            map_defect_err(err)
        }
    }
}

async fn delete_bug(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败");
    }
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM bugs WHERE id=?1", params![bug_id], |r| {
            r.get(0)
        })
        .optional()
        .unwrap_or(None);
    if exists.is_none() {
        let _ = conn.execute_batch("ROLLBACK");
        return json_error(StatusCode::NOT_FOUND, "缺陷不存在");
    }
    if conn
        .execute("DELETE FROM bugs WHERE id=?1", params![bug_id])
        .is_err()
        || conn.execute_batch("COMMIT").is_err()
    {
        let _ = conn.execute_batch("ROLLBACK");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "删除缺陷失败");
    }
    json_ok(&json!({ "ok": true }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/bugs", get(list_bugs).post(create_bug))
        .route("/api/bugs/{id}", get(bug_detail).post(update_bug))
        .route("/api/bugs/{id}/delete", post(delete_bug))
}
