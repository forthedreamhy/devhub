//! Project and module routes (`/api/projects*`, `/api/modules*`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use rusqlite::{params, ErrorCode, OptionalExtension};
use serde_json::{json, Value};

use crate::http::{client_ip, json_error, json_ok, parse_body_map, require_user};
use crate::{db, security, AppState};

fn body_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn is_constraint_err(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _) if e.code == ErrorCode::ConstraintViolation
    )
}

async fn create_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理项目");
    }
    let body = parse_body_map(&raw_body);
    let name = body_str(body.get("name")).trim().to_string();
    let description = body_str(body.get("description")).trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return json_error(StatusCode::BAD_REQUEST, "项目名称不能为空且不得超过100字");
    }
    let res = state
        .run_db(move |conn| -> Result<i64, (StatusCode, &'static str)> {
            match conn.execute(
                "INSERT INTO projects(name,description,created_at) VALUES(?1,?2,?3)",
                params![name, description, db::local_now_iso()],
            ) {
                Ok(_) => Ok(conn.last_insert_rowid()),
                Err(err) if is_constraint_err(&err) => {
                    Err((StatusCode::CONFLICT, "项目名称已存在"))
                }
                Err(_) => Err((StatusCode::BAD_REQUEST, "项目参数无效")),
            }
        })
        .await;
    match res {
        Ok(Ok(id)) => json_ok(&json!({ "ok": true, "id": id })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn update_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理项目");
    }
    let Ok(project_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "接口不存在");
    };
    let body = parse_body_map(&raw_body);
    let name = body_str(body.get("name")).trim().to_string();
    let description = body_str(body.get("description")).trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return json_error(StatusCode::BAD_REQUEST, "项目名称不能为空且不得超过100字");
    }
    let res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM projects WHERE id=?1",
                    params![project_id],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);
            if exists.is_none() {
                return Err((StatusCode::NOT_FOUND, "项目不存在"));
            }
            match conn.execute(
                "UPDATE projects SET name=?1, description=?2 WHERE id=?3",
                params![name, description, project_id],
            ) {
                Ok(_) => Ok(()),
                Err(err) if is_constraint_err(&err) => {
                    Err((StatusCode::CONFLICT, "项目名称已存在"))
                }
                Err(_) => Err((StatusCode::BAD_REQUEST, "项目参数无效")),
            }
        })
        .await;
    match res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true, "id": project_id })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn delete_project(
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
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理项目");
    }
    let Ok(project_id) = id_str.parse::<i64>() else {
        return json_error(StatusCode::NOT_FOUND, "接口不存在");
    };
    let ip = client_ip(&extensions);
    let actor_id = user.id;
    let actor_name = user.name.clone();
    let actor_username = user.username.clone();

    let res = state
        .run_db(
            move |conn| -> Result<(i64, i64), (StatusCode, &'static str)> {
                conn.execute_batch("BEGIN IMMEDIATE")
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

                let result: Result<(i64, i64), (StatusCode, &'static str)> = (|| {
                    let exists: Option<i64> = conn
                        .query_row(
                            "SELECT 1 FROM projects WHERE id=?1",
                            params![project_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                    if exists.is_none() {
                        return Err((StatusCode::NOT_FOUND, "项目不存在"));
                    }

                    let task_count: i64 = conn
                        .query_row(
                            "SELECT COUNT(*) FROM tasks WHERE project_id=?1",
                            params![project_id],
                            |r| r.get(0),
                        )
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                    let bug_count: i64 = conn
                        .query_row(
                            "SELECT COUNT(*) FROM bugs WHERE project_id=?1",
                            params![project_id],
                            |r| r.get(0),
                        )
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;

                    let deleted_at = db::local_now_iso();
                    let task_ids: Vec<i64> = {
                        let mut stmt = conn
                            .prepare_cached("SELECT id FROM tasks WHERE project_id=?1")
                            .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                        let rows = stmt
                            .query_map(params![project_id], |r| r.get::<_, i64>(0))
                            .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                        rows
                    };

                    for tid in task_ids {
                        db::archive_task(
                            conn,
                            tid,
                            actor_id,
                            &actor_name,
                            &actor_username,
                            &deleted_at,
                        )
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                    }

                    conn.execute("DELETE FROM tasks WHERE project_id=?1", params![project_id])
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                    conn.execute("DELETE FROM projects WHERE id=?1", params![project_id])
                        .map_err(|_| (StatusCode::CONFLICT, "项目删除失败，数据未更改"))?;
                    Ok((task_count, bug_count))
                })();

                match result {
                    Ok(counts) => {
                        if conn.execute_batch("COMMIT").is_err() {
                            let _ = conn.execute_batch("ROLLBACK");
                            return Err((StatusCode::CONFLICT, "项目删除失败，数据未更改"));
                        }
                        Ok(counts)
                    }
                    Err(err) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        Err(err)
                    }
                }
            },
        )
        .await;

    match res {
        Ok(Ok((deleted_tasks, deleted_bugs))) => {
            security::audit_log(
                "project_delete",
                &user.username,
                &format!("project:{project_id}"),
                &ip,
                true,
                &format!("tasks={deleted_tasks},bugs={deleted_bugs}"),
            );
            json_ok(&json!({
                "ok": true,
                "id": project_id,
                "deleted_tasks": deleted_tasks,
                "deleted_bugs": deleted_bugs,
            }))
        }
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn create_module(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理模块");
    }
    let Ok(project_id) = project_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };
    let body = parse_body_map(&raw_body);
    let name = body_str(body.get("name")).trim().to_string();
    let description = body_str(body.get("description")).trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return json_error(StatusCode::BAD_REQUEST, "模块名称不能为空且不得超过100字");
    }

    let res = state
        .run_db(move |conn| -> Result<i64, (StatusCode, &'static str)> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let res: Result<i64, (StatusCode, &'static str)> = (|| {
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM projects WHERE id=?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "模块参数无效"))?;
                if exists.is_none() {
                    return Err((StatusCode::NOT_FOUND, "项目不存在"));
                }
                conn.execute(
                    "INSERT INTO modules(project_id,name,description) VALUES(?1,?2,?3)",
                    params![project_id, name, description],
                )
                .map_err(|err| {
                    if is_constraint_err(&err) {
                        (StatusCode::CONFLICT, "同一项目中模块名称不能重复")
                    } else {
                        (StatusCode::BAD_REQUEST, "模块参数无效")
                    }
                })?;
                Ok(conn.last_insert_rowid())
            })();

            match res {
                Ok(module_id) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "保存失败"));
                    }
                    Ok(module_id)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(module_id)) => json_ok(&json!({ "ok": true, "id": module_id })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn update_module(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(module_id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理模块");
    }
    let Ok(module_id) = module_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };
    let body = parse_body_map(&raw_body);
    let name = body_str(body.get("name")).trim().to_string();
    let description = body_str(body.get("description")).trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return json_error(StatusCode::BAD_REQUEST, "模块名称不能为空且不得超过100字");
    }

    let res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM modules WHERE id=?1",
                        params![module_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "模块参数无效"))?;
                if exists.is_none() {
                    return Err((StatusCode::NOT_FOUND, "模块不存在"));
                }
                conn.execute(
                    "UPDATE modules SET name=?1, description=?2 WHERE id=?3",
                    params![name, description, module_id],
                )
                .map_err(|err| {
                    if is_constraint_err(&err) {
                        (StatusCode::CONFLICT, "同一项目中模块名称不能重复")
                    } else {
                        (StatusCode::BAD_REQUEST, "模块参数无效")
                    }
                })?;
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "保存失败"));
                    }
                    Ok(())
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true, "id": module_id })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn delete_module(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(module_id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理模块");
    }
    let Ok(module_id) = module_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };

    let res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM modules WHERE id=?1",
                        params![module_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "模块参数无效"))?;
                if exists.is_none() {
                    return Err((StatusCode::NOT_FOUND, "模块不存在"));
                }
                conn.execute("DELETE FROM modules WHERE id=?1", params![module_id])
                    .map_err(|_| (StatusCode::BAD_REQUEST, "模块参数无效"))?;
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "保存失败"));
                    }
                    Ok(())
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true, "id": module_id })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/projects", post(create_project))
        .route("/api/projects/{id}", post(update_project))
        .route("/api/projects/{id}/delete", post(delete_project))
        .route("/api/projects/{id}/modules", post(create_module))
        .route("/api/modules/{id}", post(update_module))
        .route("/api/modules/{id}/delete", post(delete_module))
}
