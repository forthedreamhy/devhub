//! Progress report request and notification routes (`/api/report-requests*`, `/api/notifications`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::params;
use serde_json::{json, Map, Value};

use crate::auth::unix_now;
use crate::http::{json_error, json_ok, parse_body_map, require_user};
use crate::{reporting, weekly, AppState};

async fn list_notifications(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let res = state
        .run_db(move |conn| -> Result<Value, &'static str> {
            let (notifications, report_requests) =
                reporting::data(conn, &user).map_err(|_| "查询通知失败")?;
            let (weekly_notifications, weekly_requests) =
                weekly::data(conn, &user).map_err(|_| "查询周报通知失败")?;
            let mut map = Map::new();
            map.insert("notifications".into(), Value::Array(notifications));
            map.insert("report_requests".into(), Value::Array(report_requests));
            map.insert(
                "weekly_notifications".into(),
                Value::Array(weekly_notifications),
            );
            map.insert("weekly_requests".into(), Value::Array(weekly_requests));
            Ok(Value::Object(map))
        })
        .await;

    match res {
        Ok(Ok(val)) => json_ok(&val),
        Ok(Err(msg)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn report_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.can_view("project-management") {
        return json_error(StatusCode::FORBIDDEN, "无项目管理菜单权限");
    }
    let Ok(request_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "汇报通知不存在");
    };
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    match reporting::detail(&conn, request_id) {
        Ok(Some(detail)) => json_ok(&detail),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "汇报通知不存在"),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询汇报详情失败"),
    }
}

async fn create_report_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以发布进度汇报");
    }
    let body = parse_body_map(&raw_body);
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败");
    }
    match reporting::publish(&conn, &body, user.id) {
        Ok(result) => {
            if conn.execute_batch("COMMIT").is_err() {
                let _ = conn.execute_batch("ROLLBACK");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "发布失败");
            }
            json_ok(&result)
        }
        Err(msg) => {
            let _ = conn.execute_batch("ROLLBACK");
            json_error(
                StatusCode::BAD_REQUEST,
                if msg.is_empty() {
                    "汇报参数无效"
                } else {
                    &msg
                },
            )
        }
    }
}

async fn mark_report_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(request_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "通知不存在");
    };
    let Ok(conn) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    let changed = conn
        .execute(
            "UPDATE report_notifications SET read_at=COALESCE(read_at,?1) WHERE request_id=?2 AND user_id=?3",
            params![unix_now(), request_id, user.id],
        )
        .unwrap_or(0);
    if changed > 0 {
        json_ok(&json!({ "ok": true }))
    } else {
        json_error(StatusCode::NOT_FOUND, "通知不存在")
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/notifications", get(list_notifications))
        .route("/api/report-requests", post(create_report_request))
        .route("/api/report-requests/{id}", get(report_detail))
        .route("/api/report-requests/{id}/read", post(mark_report_read))
}
