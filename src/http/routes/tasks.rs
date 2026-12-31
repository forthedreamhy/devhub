//! Task, progress update, acceptance, deleted backup, and overview routes
//! (`/api/tasks*`, `/api/deleted-tasks`, `/api/data`).

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::auth::unix_now;
use crate::http::{client_ip, json_error, json_ok, parse_body_map, require_user};
use crate::{
    db, defects, reporting, roles, security, task_validation, weekly, work_items, AppState,
};

#[derive(Debug, Clone)]
struct TaskRow {
    id: i64,
    title: String,
    description: String,
    status: String,
    start_date: String,
    end_date: String,
    progress: i64,
    created_at: String,
    project_id: Option<i64>,
    module_id: Option<i64>,
    accepted_at: Option<String>,
    accepted_by: Option<i64>,
}

fn fetch_task(conn: &Connection, tid: i64) -> rusqlite::Result<Option<TaskRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, title, COALESCE(description, ''), status, start_date, end_date, progress, \
                created_at, project_id, module_id, accepted_at, accepted_by \
         FROM tasks WHERE id=?1",
    )?;
    stmt.query_row(params![tid], |r| {
        Ok(TaskRow {
            id: r.get(0)?,
            title: r.get(1)?,
            description: r.get(2)?,
            status: r.get(3)?,
            start_date: r.get(4)?,
            end_date: r.get(5)?,
            progress: r.get(6)?,
            created_at: r.get(7)?,
            project_id: r.get(8)?,
            module_id: r.get(9)?,
            accepted_at: r.get(10)?,
            accepted_by: r.get(11)?,
        })
    })
    .optional()
}

fn parse_int(val: &Value) -> Result<i64, String> {
    match val {
        Value::Bool(_) => Err("参数无效".to_string()),
        Value::Number(n) => n.as_i64().ok_or_else(|| "参数无效".to_string()),
        Value::String(s) => s.trim().parse::<i64>().map_err(|_| "参数无效".to_string()),
        _ => Err("参数无效".to_string()),
    }
}

fn parse_optional_int(val: Option<&Value>) -> Result<Option<i64>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::Number(n)) if n.as_i64() == Some(0) => Ok(None),
        Some(v) => parse_int(v).map(Some),
    }
}

fn task_members(
    conn: &Connection,
    body: &Map<String, Value>,
    task_id: Option<i64>,
) -> Result<Vec<(i64, &'static str)>, String> {
    let existing: Vec<(i64, String)> = if let Some(tid) = task_id {
        let mut stmt = conn
            .prepare_cached("SELECT user_id, role FROM assignments WHERE task_id=?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![tid], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    } else {
        Vec::new()
    };

    let mut result: Vec<(i64, &'static str)> = Vec::new();
    let mut all_ids: BTreeSet<i64> = BTreeSet::new();

    for (key, role) in [("developers", "开发人"), ("reviewers", "验收人")] {
        let ids: BTreeSet<i64> = if let Some(raw) = body.get(key) {
            let Some(arr) = raw.as_array() else {
                return Err("任务人员需使用多选列表".to_string());
            };
            let mut set = BTreeSet::new();
            for item in arr {
                if item.is_boolean() {
                    return Err("任务人员需使用多选列表".to_string());
                }
                let uid = parse_int(item).map_err(|_| "任务人员需使用多选列表".to_string())?;
                set.insert(uid);
            }
            set
        } else {
            existing
                .iter()
                .filter(|(_, r)| r == role)
                .map(|(uid, _)| *uid)
                .collect()
        };

        for uid in ids {
            all_ids.insert(uid);
            result.push((uid, role));
        }
    }

    if all_ids.is_empty() {
        return Err("请至少指定一位成员".to_string());
    }
    for uid in all_ids {
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM users WHERE id=?1 AND deleted_at IS NULL",
                params![uid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_none() {
            return Err("任务成员不存在或已删除".to_string());
        }
    }

    Ok(result)
}

async fn create_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以新建任务");
    }
    let body = parse_body_map(&raw_body);
    if body.contains_key("assignees") || body.contains_key("roles") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "请按开发人和验收人分组指定任务人员",
        );
    }

    let (title, description) =
        match task_validation::validate_values(body.get("title"), body.get("description")) {
            Ok(v) => v,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        };

    let (Some(start), Some(end)) = (
        body.get("start_date")
            .and_then(Value::as_str)
            .map(str::to_string),
        body.get("end_date")
            .and_then(Value::as_str)
            .map(str::to_string),
    ) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "请填写有效的任务信息并至少指定一位成员",
        );
    };
    if end < start {
        return json_error(
            StatusCode::BAD_REQUEST,
            "请填写有效的任务信息并至少指定一位成员",
        );
    }

    let db_res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let members = task_members(conn, &body, None).map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        "请填写有效的任务信息并至少指定一位成员",
                    )
                })?;

                let project_id = body
                    .get("project_id")
                    .ok_or((
                        StatusCode::BAD_REQUEST,
                        "请填写有效的任务信息并至少指定一位成员",
                    ))
                    .and_then(|v| {
                        parse_int(v).map_err(|_| {
                            (
                                StatusCode::BAD_REQUEST,
                                "请填写有效的任务信息并至少指定一位成员",
                            )
                        })
                    })?;

                let project_name: Option<String> = conn
                    .query_row(
                        "SELECT name FROM projects WHERE id=?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "请填写有效的任务信息并至少指定一位成员",
                        )
                    })?;
                let Some(project_name) = project_name else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "请选择实际项目，请先新建项目或修改默认项目名称",
                    ));
                };
                if project_name == "默认项目" {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "请选择实际项目，请先新建项目或修改默认项目名称",
                    ));
                }

                let module_id = parse_optional_int(body.get("module_id")).map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        "请填写有效的任务信息并至少指定一位成员",
                    )
                })?;
                let Some(module_id) = module_id else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "请选择项目下的模块；没有模块时请先在项目管理中添加",
                    ));
                };
                let module_valid: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM modules WHERE id=?1 AND project_id=?2",
                        params![module_id, project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "请填写有效的任务信息并至少指定一位成员",
                        )
                    })?;
                if module_valid.is_none() {
                    return Err((StatusCode::BAD_REQUEST, "模块不属于所选项目"));
                }

                let mut status = match body.get("status") {
                    None | Some(Value::Null) => "待开始".to_string(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => return Err((StatusCode::BAD_REQUEST, "任务状态无效")),
                };
                if !matches!(status.as_str(), "待开始" | "进行中" | "已完成") {
                    return Err((StatusCode::BAD_REQUEST, "任务状态无效"));
                }

                let raw_progress = match body.get("progress") {
                    None | Some(Value::Null) => 0,
                    Some(v) => parse_int(v).map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "请填写有效的任务信息并至少指定一位成员",
                        )
                    })?,
                };
                let progress = raw_progress.clamp(0, 100);
                if progress == 100 {
                    status = "已完成".to_string();
                }

                conn.execute(
                    "INSERT INTO tasks(title,description,status,start_date,end_date,progress,created_at,project_id,module_id) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        title,
                        description,
                        status,
                        start,
                        end,
                        progress,
                        db::local_now_iso(),
                        project_id,
                        module_id
                    ],
                )
                .map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        "请填写有效的任务信息并至少指定一位成员",
                    )
                })?;
                let task_id = conn.last_insert_rowid();

                let mut stmt = conn
                    .prepare_cached("INSERT INTO assignments(task_id,user_id,role) VALUES(?1,?2,?3)")
                    .map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "请填写有效的任务信息并至少指定一位成员",
                        )
                    })?;
                for (uid, role) in members {
                    stmt.execute(params![task_id, uid, role]).map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "请填写有效的任务信息并至少指定一位成员",
                        )
                    })?;
                }
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "保存任务失败"));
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

    match db_res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn update_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "任务参数无效");
    };
    let is_admin = user.has_role("admin");
    let actor_id = user.id;
    let body = parse_body_map(&raw_body);

    let db_res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            let Ok(Some(task)) = fetch_task(conn, tid) else {
                return Err((StatusCode::NOT_FOUND, "任务不存在"));
            };
            if !is_admin {
                return Err((StatusCode::FORBIDDEN, "只有管理员可以修改任务"));
            }
            if body.contains_key("assignees") || body.contains_key("roles") {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "请按开发人和验收人分组指定任务人员",
                ));
            }

            let title_val = if body.contains_key("title") {
                body.get("title").cloned()
            } else {
                Some(Value::String(task.title.clone()))
            };
            let desc_val = if body.contains_key("description") {
                body.get("description").cloned()
            } else {
                Some(Value::String(task.description.clone()))
            };

            let (title, description) =
                task_validation::validate_values(title_val.as_ref(), desc_val.as_ref())
                    .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;

            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let start = match body.get("start_date") {
                    None => task.start_date.clone(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => return Err((StatusCode::BAD_REQUEST, "任务更新失败")),
                };
                let end = match body.get("end_date") {
                    None => task.end_date.clone(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => return Err((StatusCode::BAD_REQUEST, "任务更新失败")),
                };
                let pct = match body.get("progress") {
                    None => task.progress,
                    Some(v) => parse_int(v)
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?
                        .clamp(0, 100),
                };
                let project_id = match body.get("project_id") {
                    None => task
                        .project_id
                        .ok_or((StatusCode::BAD_REQUEST, "项目不存在"))?,
                    Some(v) => {
                        parse_int(v).map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?
                    }
                };
                let project_exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM projects WHERE id=?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                if project_exists.is_none() {
                    return Err((StatusCode::BAD_REQUEST, "项目不存在"));
                }

                let default_module = if Some(project_id) == task.project_id {
                    task.module_id
                } else {
                    None
                };
                let module_id = if body.contains_key("module_id") {
                    parse_optional_int(body.get("module_id"))
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?
                } else {
                    default_module
                };
                if let Some(mid) = module_id {
                    let valid: Option<i64> = conn
                        .query_row(
                            "SELECT 1 FROM modules WHERE id=?1 AND project_id=?2",
                            params![mid, project_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                    if valid.is_none() {
                        return Err((StatusCode::BAD_REQUEST, "模块不属于所选项目"));
                    }
                }

                if end < start {
                    return Err((StatusCode::BAD_REQUEST, "结束日期不能早于开始日期"));
                }

                let mut status = match body.get("status") {
                    None => task.status.clone(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => return Err((StatusCode::BAD_REQUEST, "任务状态无效")),
                };
                if !matches!(status.as_str(), "待开始" | "进行中" | "已完成") {
                    return Err((StatusCode::BAD_REQUEST, "任务状态无效"));
                }
                if pct == 100 {
                    status = "已完成".to_string();
                }

                conn.execute(
                    "UPDATE tasks SET title=?1, description=?2, start_date=?3, end_date=?4, progress=?5, \
                     status=?6, project_id=?7, module_id=?8, \
                     accepted_at=CASE WHEN ?9='已完成' THEN accepted_at ELSE NULL END, \
                     accepted_by=CASE WHEN ?10='已完成' THEN accepted_by ELSE NULL END \
                     WHERE id=?11",
                    params![
                        title,
                        description,
                        start,
                        end,
                        pct,
                        status,
                        project_id,
                        module_id,
                        status,
                        status,
                        tid
                    ],
                )
                .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;

                let progress_updated = body
                    .get("progress_updated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if pct != task.progress || progress_updated {
                    conn.execute(
                        "INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
                        params![
                            tid,
                            actor_id,
                            pct,
                            "管理员调整进度",
                            db::local_today_iso(),
                            db::local_now_iso()
                        ],
                    )
                    .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                }

                if body.contains_key("developers") || body.contains_key("reviewers") {
                    let members = task_members(conn, &body, Some(tid))
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                    conn.execute("DELETE FROM assignments WHERE task_id=?1", params![tid])
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                    let mut stmt = conn
                        .prepare_cached("INSERT INTO assignments VALUES(?1,?2,?3)")
                        .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                    for (uid, role) in members {
                        stmt.execute(params![tid, uid, role])
                            .map_err(|_| (StatusCode::BAD_REQUEST, "任务更新失败"))?;
                    }
                }
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::BAD_REQUEST, "任务更新失败"));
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

    match db_res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn delete_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "任务参数无效");
    };
    let ip = client_ip(&extensions);
    let is_admin = user.has_role("admin");
    let actor_id = user.id;
    let actor_name = user.name.clone();
    let actor_username = user.username.clone();

    let db_res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            if fetch_task(conn, tid).ok().flatten().is_none() {
                return Err((StatusCode::NOT_FOUND, "任务不存在"));
            }
            if !is_admin {
                return Err((StatusCode::FORBIDDEN, "只有管理员可以删除任务"));
            }
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "事务开启失败"))?;

            let deleted_at = db::local_now_iso();
            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let archived = db::archive_task(
                    conn,
                    tid,
                    actor_id,
                    &actor_name,
                    &actor_username,
                    &deleted_at,
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "备份任务失败"))?;
                if !archived {
                    return Err((StatusCode::NOT_FOUND, "任务不存在"));
                }
                conn.execute("DELETE FROM tasks WHERE id=?1", params![tid])
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "删除任务失败"))?;
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "删除任务失败"));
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

    match db_res {
        Ok(Ok(())) => {
            security::audit_log(
                "task_delete",
                &user.username,
                &format!("task:{tid}"),
                &ip,
                true,
                "archived_and_deleted",
            );
            json_ok(&json!({ "ok": true }))
        }
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn accept_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "任务参数无效");
    };
    let actor_id = user.id;

    let db_res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            if fetch_task(conn, tid).ok().flatten().is_none() {
                return Err((StatusCode::NOT_FOUND, "任务不存在"));
            }
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::BAD_REQUEST, "验收失败，请重试"))?;

            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let current: Option<(String, Option<String>)> = conn
                    .query_row(
                        "SELECT status, accepted_at FROM tasks WHERE id=?1",
                        params![tid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "验收失败，请重试"))?;
                let Some((status, accepted_at)) = current else {
                    return Err((StatusCode::NOT_FOUND, "任务不存在"));
                };
                if status != "已完成" {
                    return Err((StatusCode::BAD_REQUEST, "任务完成后才能验收"));
                }
                let is_reviewer: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM assignments WHERE task_id=?1 AND user_id=?2 AND role='验收人'",
                        params![tid, actor_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "验收失败，请重试"))?;
                if is_reviewer.is_none() {
                    return Err((StatusCode::FORBIDDEN, "只有该任务的验收人员可以验收"));
                }
                if accepted_at.is_some() {
                    return Err((StatusCode::CONFLICT, "任务已验收"));
                }
                conn.execute(
                    "UPDATE tasks SET accepted_at=?1, accepted_by=?2 WHERE id=?3",
                    params![db::local_now_iso(), actor_id, tid],
                )
                .map_err(|_| (StatusCode::BAD_REQUEST, "验收失败，请重试"))?;
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::BAD_REQUEST, "验收失败，请重试"));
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

    match db_res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn submit_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    raw_body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_str.parse::<i64>() else {
        return json_error(StatusCode::BAD_REQUEST, "任务参数无效");
    };
    let body = parse_body_map(&raw_body);
    let admin = user.has_role("admin");
    let actor_id = user.id;

    let db_res = state
        .run_db(move |conn| -> Result<(), (StatusCode, &'static str)> {
            let Ok(Some(task)) = fetch_task(conn, tid) else {
                return Err((StatusCode::NOT_FOUND, "任务不存在"));
            };

            let Some(raw_pct) = body.get("percent") else {
                return Err((StatusCode::BAD_REQUEST, "进度或日期无效"));
            };
            let Ok(pct) = parse_int(raw_pct).map(|v| v.clamp(0, 100)) else {
                return Err((StatusCode::BAD_REQUEST, "进度或日期无效"));
            };

            let today = db::local_today_iso();
            let mut day = match body.get("update_date") {
                None | Some(Value::Null) => today.clone(),
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
            };
            let report_id = match parse_optional_int(body.get("report_request_id")) {
                Ok(v) => v,
                Err(_) => return Err((StatusCode::BAD_REQUEST, "进度或日期无效")),
            };
            let note = match body.get("note") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.trim().to_string(),
                Some(other) => other.to_string().trim().to_string(),
            };
            if note.chars().count() > 200 {
                return Err((StatusCode::BAD_REQUEST, "进度说明不能超过200字"));
            }

            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;

            let now = unix_now();
            let res: Result<(), (StatusCode, &'static str)> = (|| {
                let assigned: bool = conn
                    .query_row(
                        "SELECT 1 FROM assignments WHERE task_id=?1 AND user_id=?2",
                        params![tid, actor_id],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?
                    .is_some();

                if !admin && !assigned {
                    return Err((StatusCode::FORBIDDEN, "只有任务成员可以提交进度"));
                }

                let pending: Vec<i64> = if assigned {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT i.request_id FROM report_items i JOIN report_requests r ON r.id=i.request_id \
                             WHERE i.task_id=?1 AND i.user_id=?2 AND i.submitted_at IS NULL AND r.starts_at<=?3",
                        )
                        .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                    let rows = stmt
                        .query_map(params![tid, actor_id, now], |r| r.get::<_, i64>(0))
                        .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                    rows
                } else {
                    Vec::new()
                };

                if let Some(rid) = report_id {
                    let req_starts: Option<i64> = conn
                        .query_row(
                            "SELECT r.starts_at FROM report_requests r JOIN report_items i ON i.request_id=r.id \
                             WHERE r.id=?1 AND i.task_id=?2 AND i.user_id=?3",
                            params![rid, tid, actor_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                    let Some(starts_at) = req_starts else {
                        return Err((StatusCode::FORBIDDEN, "你不在本轮该任务的汇报名单中"));
                    };
                    if !assigned {
                        return Err((StatusCode::FORBIDDEN, "你不在本轮该任务的汇报名单中"));
                    }
                    if now < starts_at {
                        return Err((StatusCode::BAD_REQUEST, "尚未到本轮汇报开始时间"));
                    }
                    if note.is_empty() {
                        return Err((StatusCode::BAD_REQUEST, "请填写本次进度汇报说明"));
                    }
                    day = today.clone();
                } else if !pending.is_empty() {
                    if note.is_empty() {
                        return Err((StatusCode::BAD_REQUEST, "请填写本次进度汇报说明"));
                    }
                    day = today.clone();
                } else if !admin {
                    let upper = task.end_date.as_str().min(today.as_str());
                    if !(task.start_date.as_str() <= day.as_str() && day.as_str() <= upper) {
                        return Err((StatusCode::BAD_REQUEST, "当前不在任务进度填写时间范围内"));
                    }
                }

                conn.execute(
                    "INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
                    params![tid, actor_id, pct, note, day, db::local_now_iso()],
                )
                .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                let update_id = conn.last_insert_rowid();

                let status = if pct == 100 {
                    "已完成"
                } else if pct > 0 || task.status == "已完成" {
                    "进行中"
                } else {
                    task.status.as_str()
                };

                conn.execute(
                    "UPDATE tasks SET progress=?1, status=?2, \
                     accepted_at=CASE WHEN ?3='已完成' THEN accepted_at ELSE NULL END, \
                     accepted_by=CASE WHEN ?4='已完成' THEN accepted_by ELSE NULL END \
                     WHERE id=?5",
                    params![pct, status, status, status, tid],
                )
                .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;

                let submit_ts = unix_now();
                if let Some(rid) = report_id {
                    conn.execute(
                        "UPDATE report_items SET submitted_update_id=?1, submitted_at=?2 \
                         WHERE request_id=?3 AND task_id=?4 AND user_id=?5",
                        params![update_id, submit_ts, rid, tid, actor_id],
                    )
                    .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                }
                for rid in pending {
                    conn.execute(
                        "UPDATE report_items SET submitted_update_id=?1, submitted_at=?2 \
                         WHERE request_id=?3 AND task_id=?4 AND user_id=?5",
                        params![update_id, submit_ts, rid, tid, actor_id],
                    )
                    .map_err(|_| (StatusCode::BAD_REQUEST, "进度或日期无效"))?;
                }
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((StatusCode::BAD_REQUEST, "进度或日期无效"));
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

    match db_res {
        Ok(Ok(())) => json_ok(&json!({ "ok": true })),
        Ok(Err((status, msg))) => json_error(status, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn deleted_tasks(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以查看已删任务");
    }
    let rows = state
        .run_db(|conn| -> rusqlite::Result<Vec<Value>> {
            let mut stmt = conn.prepare_cached(
                "SELECT archive_id, task_id, title, COALESCE(description, ''), status, start_date, end_date, \
                        progress, created_at, project_id, module_id, accepted_at, accepted_by, \
                        project_name, module_name, deleted_by, deleted_by_name, deleted_by_username, deleted_at \
                 FROM deleted_tasks ORDER BY deleted_at DESC, archive_id DESC",
            )?;
            let out = stmt
                .query_map([], |r| {
                    Ok(json!({
                        "archive_id": r.get::<_, i64>(0)?,
                        "task_id": r.get::<_, i64>(1)?,
                        "title": r.get::<_, String>(2)?,
                        "description": r.get::<_, String>(3)?,
                        "status": r.get::<_, String>(4)?,
                        "start_date": r.get::<_, String>(5)?,
                        "end_date": r.get::<_, String>(6)?,
                        "progress": r.get::<_, i64>(7)?,
                        "created_at": r.get::<_, String>(8)?,
                        "project_id": r.get::<_, Option<i64>>(9)?,
                        "module_id": r.get::<_, Option<i64>>(10)?,
                        "accepted_at": r.get::<_, Option<String>>(11)?,
                        "accepted_by": r.get::<_, Option<i64>>(12)?,
                        "project_name": r.get::<_, Option<String>>(13)?,
                        "module_name": r.get::<_, Option<String>>(14)?,
                        "deleted_by": r.get::<_, i64>(15)?,
                        "deleted_by_name": r.get::<_, String>(16)?,
                        "deleted_by_username": r.get::<_, String>(17)?,
                        "deleted_at": r.get::<_, String>(18)?,
                    }))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .await;

    match rows {
        Ok(Ok(list)) => json_ok(&json!({ "deleted_tasks": list })),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询已删任务失败"),
    }
}

async fn get_data(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let admin = user.has_role("admin");
    let task_scope = match query.get("task_scope").map(String::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            if admin {
                "all".to_string()
            } else {
                "mine".to_string()
            }
        }
    };

    if task_scope != "mine" && task_scope != "all" {
        return json_error(StatusCode::BAD_REQUEST, "任务范围无效");
    }
    if task_scope == "all" && !admin && !user.has_role("dev") {
        return json_error(StatusCode::FORBIDDEN, "当前角色只能查看自己的任务");
    }

    let payload = state
        .run_db(move |conn| -> rusqlite::Result<Value> {
            let raw_users: Vec<(i64, String, String, String)> = if admin {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, username, name, role FROM users WHERE deleted_at IS NULL ORDER BY id",
                )?;
                let out = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, username, name, role FROM users WHERE deleted_at IS NULL AND (id=?1 OR id IN (\
                        SELECT a.user_id FROM assignments a JOIN assignments own ON own.task_id=a.task_id WHERE own.user_id=?2\
                     )) ORDER BY id",
                )?;
                let out = stmt
                    .query_map(params![user.id, user.id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            };

            let mut all_roles = if raw_users.is_empty() {
                HashMap::new()
            } else {
                roles::roles_map(conn)?
            };
            let mut users = Vec::with_capacity(raw_users.len());
            for (id, username, name, role) in raw_users {
                let user_roles = all_roles.remove(&id).unwrap_or_default();
                let menus = roles::menu_permissions(&user_roles);
                users.push(json!({
                    "id": id,
                    "username": username,
                    "name": name,
                    "role": role,
                    "roles": user_roles,
                    "menus": menus,
                }));
            }

            let task_rows: Vec<TaskRow> = if task_scope == "mine" {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, title, COALESCE(description, ''), status, start_date, end_date, progress, \
                            created_at, project_id, module_id, accepted_at, accepted_by \
                     FROM tasks WHERE EXISTS(SELECT 1 FROM assignments WHERE task_id=tasks.id AND user_id=?1) \
                     ORDER BY id DESC",
                )?;
                let out = stmt
                    .query_map(params![user.id], |r| {
                        Ok(TaskRow {
                            id: r.get(0)?,
                            title: r.get(1)?,
                            description: r.get(2)?,
                            status: r.get(3)?,
                            start_date: r.get(4)?,
                            end_date: r.get(5)?,
                            progress: r.get(6)?,
                            created_at: r.get(7)?,
                            project_id: r.get(8)?,
                            module_id: r.get(9)?,
                            accepted_at: r.get(10)?,
                            accepted_by: r.get(11)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, title, COALESCE(description, ''), status, start_date, end_date, progress, \
                            created_at, project_id, module_id, accepted_at, accepted_by \
                     FROM tasks ORDER BY id DESC",
                )?;
                let out = stmt
                    .query_map([], |r| {
                        Ok(TaskRow {
                            id: r.get(0)?,
                            title: r.get(1)?,
                            description: r.get(2)?,
                            status: r.get(3)?,
                            start_date: r.get(4)?,
                            end_date: r.get(5)?,
                            progress: r.get(6)?,
                            created_at: r.get(7)?,
                            project_id: r.get(8)?,
                            module_id: r.get(9)?,
                            accepted_at: r.get(10)?,
                            accepted_by: r.get(11)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            };

            let projects: Vec<Value> = if admin || task_scope == "all" {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, name, description, created_at FROM projects ORDER BY id DESC",
                )?;
                let out = stmt
                    .query_map([], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "description": r.get::<_, String>(2)?,
                            "created_at": r.get::<_, String>(3)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, name, description, created_at FROM projects \
                     WHERE EXISTS(SELECT 1 FROM tasks t JOIN assignments a ON a.task_id=t.id \
                     WHERE t.project_id=projects.id AND a.user_id=?1) ORDER BY id DESC",
                )?;
                let out = stmt
                    .query_map(params![user.id], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "description": r.get::<_, String>(2)?,
                            "created_at": r.get::<_, String>(3)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            };

            let project_ids: HashSet<i64> = projects
                .iter()
                .filter_map(|p| p.get("id").and_then(Value::as_i64))
                .collect();

            let modules: Vec<Value> = {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, project_id, name, description FROM modules ORDER BY id",
                )?;
                let out = stmt
                    .query_map([], |r| {
                        let pid: i64 = r.get(1)?;
                        Ok((
                            pid,
                            json!({
                                "id": r.get::<_, i64>(0)?,
                                "project_id": pid,
                                "name": r.get::<_, String>(2)?,
                                "description": r.get::<_, String>(3)?,
                            }),
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .filter(|(pid, _)| project_ids.contains(pid))
                    .map(|(_, v)| v)
                    .collect();
                out
            };

            let managed_projects: Vec<Value> = {
                let mut stmt = conn.prepare_cached(
                    "SELECT p.id, p.name, p.description, p.created_at, \
                            (SELECT COUNT(*) FROM modules m WHERE m.project_id=p.id) AS module_count, \
                            (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id) AS task_count, \
                            COALESCE((SELECT AVG(t.progress) FROM tasks t WHERE t.project_id=p.id), 0) AS average_progress \
                     FROM projects p ORDER BY p.id DESC",
                )?;
                let out = stmt
                    .query_map([], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "description": r.get::<_, String>(2)?,
                            "created_at": r.get::<_, String>(3)?,
                            "module_count": r.get::<_, i64>(4)?,
                            "task_count": r.get::<_, i64>(5)?,
                            "average_progress": r.get::<_, f64>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                out
            };

            let mut assignees_by_task: HashMap<i64, Vec<Value>> = HashMap::new();
            let mut updates_by_task: HashMap<i64, Vec<Value>> = HashMap::new();
            let mut latest_by_task: HashMap<i64, (String, i64, String)> = HashMap::new();
            let mut user_names: HashMap<i64, String> = HashMap::new();
            let mut reminders_by_task: HashMap<i64, Vec<Value>> = HashMap::new();

            if !task_rows.is_empty() {
                {
                    let mut stmt = conn.prepare_cached(
                        "SELECT a.task_id, u.id, u.name, u.username, a.role \
                         FROM assignments a JOIN users u ON u.id=a.user_id",
                    )?;
                    let mut rows = stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        let tid: i64 = r.get(0)?;
                        assignees_by_task.entry(tid).or_default().push(json!({
                            "id": r.get::<_, i64>(1)?,
                            "name": r.get::<_, String>(2)?,
                            "username": r.get::<_, String>(3)?,
                            "role": r.get::<_, String>(4)?,
                        }));
                    }
                }

                {
                    let mut stmt = conn.prepare_cached("SELECT id, name FROM users")?;
                    let mut rows = stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        user_names.insert(r.get::<_, i64>(0)?, r.get::<_, String>(1)?);
                    }
                }

                {
                    let mut stmt = conn.prepare_cached(
                        "SELECT x.task_id, x.id, x.percent, x.note, x.update_date, x.created_at, u.name \
                         FROM updates x JOIN users u ON u.id=x.user_id \
                         ORDER BY x.task_id, x.update_date DESC, x.id DESC",
                    )?;
                    let mut rows = stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        let tid: i64 = r.get(0)?;
                        let uid_row: i64 = r.get(1)?;
                        let percent: i64 = r.get(2)?;
                        let note: String = r.get(3)?;
                        let update_date: String = r.get(4)?;
                        let created_at: String = r.get(5)?;
                        let name: String = r.get(6)?;

                        let is_newer = match latest_by_task.get(&tid) {
                            None => true,
                            Some((prev_ts, prev_id, _)) => {
                                (created_at.as_str(), uid_row) > (prev_ts.as_str(), *prev_id)
                            }
                        };
                        if is_newer {
                            latest_by_task.insert(tid, (created_at.clone(), uid_row, note.clone()));
                        }

                        updates_by_task.entry(tid).or_default().push(json!({
                            "id": uid_row,
                            "percent": percent,
                            "note": note,
                            "update_date": update_date,
                            "created_at": created_at,
                            "name": name,
                        }));
                    }
                }

                let maintained_map: HashMap<i64, Option<String>> = task_rows
                    .iter()
                    .map(|t| {
                        let ts = latest_by_task.get(&t.id).map(|(c, _, _)| c.clone());
                        (t.id, ts)
                    })
                    .collect();
                reminders_by_task = reporting::task_reminders_batch(conn, &user, &maintained_map)?;
            }

            let mut tasks = Vec::with_capacity(task_rows.len());
            for t in task_rows {
                let assignees = assignees_by_task.remove(&t.id).unwrap_or_default();
                let accepted_by_name = t.accepted_by.and_then(|uid| user_names.get(&uid).cloned());
                let updates = updates_by_task.remove(&t.id).unwrap_or_default();
                let latest = latest_by_task.remove(&t.id);
                let progress_updated_at = latest.as_ref().map(|(ts, _, _)| ts.clone());
                let progress_note = latest.map(|(_, _, note)| note).unwrap_or_default();
                let reminders = reminders_by_task.remove(&t.id).unwrap_or_default();

                tasks.push(json!({
                    "id": t.id,
                    "title": t.title,
                    "description": t.description,
                    "status": t.status,
                    "start_date": t.start_date,
                    "end_date": t.end_date,
                    "progress": t.progress,
                    "created_at": t.created_at,
                    "project_id": t.project_id,
                    "module_id": t.module_id,
                    "accepted_at": t.accepted_at,
                    "accepted_by": t.accepted_by,
                    "assignees": assignees,
                    "accepted_by_name": accepted_by_name,
                    "updates": updates,
                    "progress_updated_at": progress_updated_at,
                    "progress_note": progress_note,
                    "report_reminders": reminders,
                }));
            }

            let (notifications, report_requests) = reporting::data(conn, &user)?;
            let (weekly_notifications, weekly_requests) = weekly::data(conn, &user)?;
            let todos = work_items::data(conn, &user)?;
            let bug_data = defects::data(conn, &user)?;

            let mut map = Map::new();
            map.insert("user".into(), json!(user));
            map.insert("users".into(), Value::Array(users));
            map.insert("tasks".into(), Value::Array(tasks));
            map.insert("projects".into(), Value::Array(projects));
            map.insert("modules".into(), Value::Array(modules));
            map.insert("managed_projects".into(), Value::Array(managed_projects));
            map.insert("task_scope".into(), json!(task_scope));
            map.insert("todos".into(), Value::Array(todos));
            map.insert("notifications".into(), Value::Array(notifications));
            map.insert("report_requests".into(), Value::Array(report_requests));
            map.insert(
                "weekly_notifications".into(),
                Value::Array(weekly_notifications),
            );
            map.insert("weekly_requests".into(), Value::Array(weekly_requests));
            for (k, v) in bug_data {
                map.insert(k, v);
            }
            Ok(Value::Object(map))
        })
        .await;

    match payload {
        Ok(Ok(v)) => json_ok(&v),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据查询失败"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/data", get(get_data))
        .route("/api/deleted-tasks", get(deleted_tasks))
        .route("/api/tasks", post(create_task))
        .route("/api/tasks/{id}", post(update_task))
        .route("/api/tasks/{id}/delete", post(delete_task))
        .route("/api/tasks/{id}/accept", post(accept_task))
        .route("/api/tasks/{id}/updates", post(submit_update))
}
