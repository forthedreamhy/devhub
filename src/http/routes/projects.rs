//! Project and module routes (`/api/projects*`, `/api/modules*`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, ErrorCode, OptionalExtension};
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::http::{client_ip, json_error, json_ok, parse_body_map, require_user};
use crate::module_tree::{self, ImportMode, ModuleTreeError, MAX_TREE_DEPTH, PATH_SEP};
use crate::{db, security, AppState};

fn can_manage_modules(user: &AuthUser) -> bool {
    ["admin", "project_manager", "dev_manager", "product", "test"]
        .iter()
        .any(|role| user.has_role(role))
}

fn map_module_err(err: ModuleTreeError) -> Response {
    match err {
        ModuleTreeError::BadRequest(msg) => json_error(StatusCode::BAD_REQUEST, msg),
        ModuleTreeError::NotFound(msg) => json_error(StatusCode::NOT_FOUND, msg),
        ModuleTreeError::Conflict(msg) => json_error(StatusCode::CONFLICT, msg),
        ModuleTreeError::Internal(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

fn parse_optional_parent_id(
    val: Option<&Value>,
) -> Result<Option<i64>, (StatusCode, &'static str)> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|&id| id > 0)
            .map(Some)
            .ok_or((StatusCode::BAD_REQUEST, "上级模块参数无效")),
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&id| id > 0)
            .map(Some)
            .ok_or((StatusCode::BAD_REQUEST, "上级模块参数无效")),
        Some(_) => Err((StatusCode::BAD_REQUEST, "上级模块参数无效")),
    }
}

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
    if !can_manage_modules(&user) {
        return json_error(StatusCode::FORBIDDEN, "当前账号无模块维护权限");
    }
    let Ok(project_id) = project_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };
    let body = parse_body_map(&raw_body);
    let raw_name = body_str(body.get("name"));
    let description = body_str(body.get("description")).trim().to_string();
    let segment = match module_tree::validate_segment(&raw_name, None) {
        Ok(s) => s,
        Err(err) => return map_module_err(err),
    };
    if description.chars().count() > 200 {
        return json_error(StatusCode::BAD_REQUEST, "模块说明不得超过200字");
    }
    let parent_id = match parse_optional_parent_id(body.get("parent_id")) {
        Ok(p) => p,
        Err((status, msg)) => return json_error(status, msg),
    };

    let res = state
        .run_db(move |conn| -> Result<i64, ModuleTreeError> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| ModuleTreeError::Internal("事务开启失败".to_string()))?;

            let res: Result<i64, ModuleTreeError> = (|| {
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM projects WHERE id=?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
                if exists.is_none() {
                    return Err(ModuleTreeError::NotFound("项目不存在".to_string()));
                }

                let full_name = if let Some(pid) = parent_id {
                    let parent_name: Option<String> = conn
                        .query_row(
                            "SELECT name FROM modules WHERE id=?1 AND project_id=?2",
                            params![pid, project_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
                    let Some(pname) = parent_name else {
                        return Err(ModuleTreeError::BadRequest("上级模块不属于该项目".to_string()));
                    };
                    let pdepth = module_tree::module_depth(conn, project_id, pid)?;
                    if pdepth + 1 >= MAX_TREE_DEPTH {
                        return Err(ModuleTreeError::BadRequest(format!(
                            "模块层级最多支持 {MAX_TREE_DEPTH} 级"
                        )));
                    }
                    let composed = format!("{pname}{PATH_SEP}{segment}");
                    if composed.chars().count() > 100 {
                        return Err(ModuleTreeError::BadRequest(
                            "完整模块路径不得超过100字".to_string(),
                        ));
                    }
                    composed
                } else {
                    segment
                };

                let next_order: i64 = match parent_id {
                    Some(pid) => conn
                        .query_row(
                            "SELECT COALESCE(MAX(sort_order), 0) + 1 FROM modules WHERE project_id=?1 AND parent_id=?2",
                            params![project_id, pid],
                            |r| r.get(0),
                        )
                        .unwrap_or(1),
                    None => conn
                        .query_row(
                            "SELECT COALESCE(MAX(sort_order), 0) + 1 FROM modules WHERE project_id=?1 AND parent_id IS NULL",
                            params![project_id],
                            |r| r.get(0),
                        )
                        .unwrap_or(1),
                };

                conn.execute(
                    "INSERT INTO modules(project_id,name,description,parent_id,sort_order) VALUES(?1,?2,?3,?4,?5)",
                    params![project_id, full_name, description, parent_id, next_order],
                )
                .map_err(|err| {
                    if is_constraint_err(&err) {
                        ModuleTreeError::Conflict("同一项目中模块名称不能重复".to_string())
                    } else {
                        ModuleTreeError::BadRequest("模块参数无效".to_string())
                    }
                })?;
                Ok(conn.last_insert_rowid())
            })();

            match res {
                Ok(module_id) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(ModuleTreeError::Internal("保存失败".to_string()));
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
        Ok(Err(err)) => map_module_err(err),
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
    if !can_manage_modules(&user) {
        return json_error(StatusCode::FORBIDDEN, "当前账号无模块维护权限");
    }
    let Ok(module_id) = module_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };
    let body = parse_body_map(&raw_body);
    let raw_name = body_str(body.get("name"));
    let description = body_str(body.get("description")).trim().to_string();
    let new_parent = if body.contains_key("parent_id") {
        match parse_optional_parent_id(body.get("parent_id")) {
            Ok(p) => Some(p),
            Err((status, msg)) => return json_error(status, msg),
        }
    } else {
        None
    };

    let res = state
        .run_db(move |conn| -> Result<(), ModuleTreeError> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| ModuleTreeError::Internal("事务开启失败".to_string()))?;

            match module_tree::update_module_node(
                conn,
                module_id,
                &raw_name,
                &description,
                new_parent,
            ) {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(ModuleTreeError::Internal("保存失败".to_string()));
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
        Ok(Err(err)) => map_module_err(err),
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
    if !can_manage_modules(&user) {
        return json_error(StatusCode::FORBIDDEN, "当前账号无模块维护权限");
    }
    let Ok(module_id) = module_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };

    let res = state
        .run_db(move |conn| -> Result<usize, ModuleTreeError> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| ModuleTreeError::Internal("事务开启失败".to_string()))?;

            let res: Result<usize, ModuleTreeError> = (|| {
                let project_id: Option<i64> = conn
                    .query_row(
                        "SELECT project_id FROM modules WHERE id=?1",
                        params![module_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
                let Some(project_id) = project_id else {
                    return Err(ModuleTreeError::NotFound("模块不存在".to_string()));
                };
                let subtree = module_tree::collect_subtree_ids(conn, project_id, module_id)
                    .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
                let count = subtree.len();
                for id in subtree.into_iter().rev() {
                    conn.execute("DELETE FROM modules WHERE id=?1", params![id])
                        .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
                }
                Ok(count)
            })();

            match res {
                Ok(deleted) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(ModuleTreeError::Internal("保存失败".to_string()));
                    }
                    Ok(deleted)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(deleted)) => json_ok(&json!({ "ok": true, "id": module_id, "deleted": deleted })),
        Ok(Err(err)) => map_module_err(err),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn import_modules_yaml(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(project_id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !can_manage_modules(&user) {
        return json_error(StatusCode::FORBIDDEN, "当前账号无模块维护权限");
    }
    let Ok(project_id) = project_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };
    let body = parse_body_map(&raw_body);
    let yaml_text = body_str(body.get("yaml"));
    let mode = match body.get("mode").and_then(Value::as_str).unwrap_or("merge") {
        "merge" => ImportMode::Merge,
        "replace" => ImportMode::Replace,
        _ => return json_error(StatusCode::BAD_REQUEST, "导入模式只能选择 merge 或 replace"),
    };
    let ip = client_ip(&extensions);

    let res = state
        .run_db(
            move |conn| -> Result<module_tree::ImportSummary, ModuleTreeError> {
                conn.execute_batch("BEGIN IMMEDIATE")
                    .map_err(|_| ModuleTreeError::Internal("事务开启失败".to_string()))?;
                match module_tree::import_yaml_tree(conn, project_id, &yaml_text, mode) {
                    Ok(summary) => {
                        if conn.execute_batch("COMMIT").is_err() {
                            let _ = conn.execute_batch("ROLLBACK");
                            return Err(ModuleTreeError::Internal("导入模块失败".to_string()));
                        }
                        Ok(summary)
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
        Ok(Ok(summary)) => {
            security::audit_log(
                "module_yaml_import",
                &user.username,
                &format!("project:{project_id}"),
                &ip,
                true,
                &format!(
                    "created={} updated={} deleted={}",
                    summary.created, summary.updated, summary.deleted
                ),
            );
            json_ok(&json!({
                "ok": true,
                "created": summary.created,
                "updated": summary.updated,
                "deleted": summary.deleted,
                "total": summary.total,
            }))
        }
        Ok(Err(err)) => map_module_err(err),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn export_modules_yaml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id_str): Path<String>,
) -> Response {
    if let Err(resp) = require_user(&state, &headers, false) {
        return resp;
    }
    let Ok(project_id) = project_id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "模块参数无效");
    };

    let res = state
        .run_db(move |conn| -> Result<(String, String), ModuleTreeError> {
            let project_name: Option<String> = conn
                .query_row(
                    "SELECT name FROM projects WHERE id=?1",
                    params![project_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            let Some(project_name) = project_name else {
                return Err(ModuleTreeError::NotFound("项目不存在".to_string()));
            };
            let nodes = module_tree::fetch_project_modules_sorted(conn, project_id)
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            let yaml = module_tree::export_yaml(&project_name, &nodes);
            Ok((project_name, yaml))
        })
        .await;

    match res {
        Ok(Ok((project_name, yaml))) => json_ok(&json!({
            "ok": true,
            "project_name": project_name,
            "yaml": yaml,
        })),
        Ok(Err(err)) => map_module_err(err),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/projects", post(create_project))
        .route("/api/projects/{id}", post(update_project))
        .route("/api/projects/{id}/delete", post(delete_project))
        .route("/api/projects/{id}/modules", post(create_module))
        .route(
            "/api/projects/{id}/modules/import",
            post(import_modules_yaml),
        )
        .route(
            "/api/projects/{id}/modules/export",
            get(export_modules_yaml),
        )
        .route("/api/modules/{id}", post(update_module))
        .route("/api/modules/{id}/delete", post(delete_module))
}
