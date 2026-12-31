//! Unified to-do and developer availability routes (`/api/todos`, `/api/developer-availability`).

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::json;

use crate::http::{json_error, json_ok, require_user};
use crate::{availability, work_items, AppState};

async fn get_todos(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    match state
        .run_db(move |conn| work_items::data(conn, &user))
        .await
    {
        Ok(Ok(todos)) => json_ok(&json!({ "todos": todos })),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询待办失败"),
    }
}

async fn get_developer_availability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.can_view("availability") {
        return json_error(StatusCode::FORBIDDEN, "无人员排期菜单权限");
    }
    let start = query.get("start").cloned().unwrap_or_default();
    let end = query.get("end").cloned().unwrap_or_default();
    let include_bugs = query.get("include_bugs").map(String::as_str).unwrap_or("1") == "1";
    let only_idle = query.get("only_idle").map(String::as_str).unwrap_or("1") == "1";

    match state
        .run_db(move |conn| availability::data(conn, &start, &end, include_bugs, only_idle))
        .await
    {
        Ok(Ok(result)) => json_ok(&result),
        Ok(Err(_)) => json_error(
            StatusCode::BAD_REQUEST,
            "请填写有效的起止日期，结束日期不得早于开始日期",
        ),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/todos", get(get_todos)).route(
        "/api/developer-availability",
        get(get_developer_availability),
    )
}
