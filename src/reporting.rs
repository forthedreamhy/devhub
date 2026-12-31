//! Progress report publication, in-app notifications, and overdue reminders
//! (port of `reporting.py`).

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, FixedOffset, Local, NaiveDateTime, TimeZone};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::auth::{unix_now, AuthUser};

pub fn init_schema(db: &Connection) -> rusqlite::Result<()> {
    let statements = [
        "CREATE TABLE IF NOT EXISTS report_requests(\
            id INTEGER PRIMARY KEY, title TEXT NOT NULL, scope TEXT NOT NULL CHECK(scope IN ('all','project')),\
            project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL, scope_name TEXT NOT NULL,\
            starts_at INTEGER NOT NULL, due_at INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',\
            created_by INTEGER NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS report_notifications(\
            request_id INTEGER NOT NULL REFERENCES report_requests(id) ON DELETE CASCADE,\
            user_id INTEGER NOT NULL REFERENCES users(id), read_at INTEGER,\
            PRIMARY KEY(request_id,user_id))",
        "CREATE TABLE IF NOT EXISTS report_items(\
            request_id INTEGER NOT NULL REFERENCES report_requests(id) ON DELETE CASCADE,\
            task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,\
            user_id INTEGER NOT NULL REFERENCES users(id),\
            submitted_update_id INTEGER REFERENCES updates(id) ON DELETE SET NULL, submitted_at INTEGER,\
            PRIMARY KEY(request_id,task_id,user_id))",
        "CREATE INDEX IF NOT EXISTS report_notification_user ON report_notifications(user_id,request_id)",
        "CREATE INDEX IF NOT EXISTS report_items_user ON report_items(user_id,request_id)",
    ];
    for statement in statements {
        db.execute(statement, [])?;
    }
    Ok(())
}

/// Parse ISO 8601 timestamp; naive timestamps default to `+08:00` (port of `reporting.py::parse_time`).
pub fn parse_time_str(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请填写有效的汇报时间".to_string());
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.timestamp());
    }
    // Support space separator with offset (e.g., "2026-10-26 08:00:00+08:00")
    let normalized = trimmed.replacen(' ', "T", 1);
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Ok(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S%.f%:z") {
        return Ok(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M%:z") {
        return Ok(dt.timestamp());
    }

    let offset = FixedOffset::east_opt(8 * 3600).expect("+08:00 offset");
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&normalized, fmt) {
            if let Some(dt) = offset.from_local_datetime(&naive).single() {
                return Ok(dt.timestamp());
            }
        }
    }
    Err("请填写有效的汇报时间".to_string())
}

pub fn parse_time(value: Option<&Value>) -> Result<i64, String> {
    let Some(raw) = value.and_then(Value::as_str) else {
        return Err("请填写有效的汇报时间".to_string());
    };
    parse_time_str(raw)
}

fn parse_optional_id(val: Option<&Value>) -> Result<Option<i64>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(_)) => Err("项目参数无效".to_string()),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| "项目参数无效".to_string()),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                s.trim()
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| "项目参数无效".to_string())
            }
        }
        Some(_) => Err("项目参数无效".to_string()),
    }
}

fn val_to_str(val: Option<&Value>, default: &str) -> String {
    match val {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

pub fn publish(db: &Connection, body: &Map<String, Value>, actor_id: i64) -> Result<Value, String> {
    let now = unix_now();
    let starts_at = parse_time(body.get("starts_at"))?;
    let due_at = parse_time(body.get("due_at"))?;
    let title = val_to_str(body.get("title"), "任务进度汇报")
        .trim()
        .to_string();
    if title.is_empty() || title.chars().count() > 100 || due_at <= starts_at || due_at <= now {
        return Err("请填写标题，截止时间须晚于开始时间和当前时间".to_string());
    }

    let project_id = parse_optional_id(body.get("project_id"))?;
    let (scope, scope_name) = if let Some(pid) = project_id {
        let name: Option<String> = db
            .query_row("SELECT name FROM projects WHERE id=?1", params![pid], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(name) = name else {
            return Err("项目不存在".to_string());
        };
        ("project", name)
    } else {
        ("all", "所有项目".to_string())
    };

    let note = val_to_str(body.get("note"), "").trim().to_string();
    db.execute(
        "INSERT INTO report_requests(title,scope,project_id,scope_name,starts_at,due_at,note,created_by,created_at) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            title, scope, project_id, scope_name, starts_at, due_at, note, actor_id, now
        ],
    )
    .map_err(|e| e.to_string())?;
    let request_id = db.last_insert_rowid();

    let pairs: Vec<(i64, i64)> = {
        let mut stmt = db
            .prepare(
                "SELECT DISTINCT a.task_id, a.user_id FROM assignments a \
                 JOIN tasks t ON t.id=a.task_id \
                 JOIN users u ON u.id=a.user_id \
                 WHERE u.deleted_at IS NULL AND (?1 IS NULL OR t.project_id=?2)",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![project_id, project_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };

    let recipients: BTreeSet<i64> = if scope == "all" {
        let mut stmt = db
            .prepare("SELECT id FROM users WHERE deleted_at IS NULL")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    } else {
        pairs.iter().map(|(_, uid)| *uid).collect()
    };

    {
        let mut stmt = db
            .prepare("INSERT INTO report_notifications(request_id,user_id) VALUES(?1,?2)")
            .map_err(|e| e.to_string())?;
        for uid in &recipients {
            stmt.execute(params![request_id, uid])
                .map_err(|e| e.to_string())?;
        }
    }
    {
        let mut stmt = db
            .prepare("INSERT INTO report_items(request_id,task_id,user_id) VALUES(?1,?2,?3)")
            .map_err(|e| e.to_string())?;
        for (task_id, uid) in &pairs {
            stmt.execute(params![request_id, task_id, uid])
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(json!({
        "ok": true,
        "id": request_id,
        "recipient_count": recipients.len(),
        "required_count": pairs.len(),
    }))
}

#[derive(Debug, Clone)]
struct RequestRow {
    id: i64,
    title: String,
    scope: String,
    project_id: Option<i64>,
    scope_name: String,
    starts_at: i64,
    due_at: i64,
    note: String,
    created_by: i64,
    created_at: i64,
    read_at: Option<i64>,
}

fn active_items(
    db: &Connection,
    request_id: i64,
    user_id: Option<i64>,
) -> rusqlite::Result<Vec<Value>> {
    let mut stmt = db.prepare(
        "SELECT i.request_id, i.task_id, i.user_id, i.submitted_update_id, i.submitted_at, \
                t.title AS task_title, t.progress, u.name AS user_name, \
                up.percent AS submitted_percent, up.note AS submitted_note \
         FROM report_items i \
         JOIN tasks t ON t.id=i.task_id JOIN users u ON u.id=i.user_id \
         LEFT JOIN updates up ON up.id=i.submitted_update_id \
         WHERE i.request_id=?1 AND (?2 IS NULL OR i.user_id=?3) AND u.deleted_at IS NULL \
         AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id) \
         ORDER BY u.id, t.id",
    )?;
    let rows = stmt
        .query_map(params![request_id, user_id, user_id], |r| {
            Ok(json!({
                "request_id": r.get::<_, i64>(0)?,
                "task_id": r.get::<_, i64>(1)?,
                "user_id": r.get::<_, i64>(2)?,
                "submitted_update_id": r.get::<_, Option<i64>>(3)?,
                "submitted_at": r.get::<_, Option<i64>>(4)?,
                "task_title": r.get::<_, String>(5)?,
                "progress": r.get::<_, i64>(6)?,
                "user_name": r.get::<_, String>(7)?,
                "submitted_percent": r.get::<_, Option<i64>>(8)?,
                "submitted_note": r.get::<_, Option<String>>(9)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn summarize_request(
    req: &RequestRow,
    items: &[Value],
    now: i64,
    include_read_at: bool,
) -> Map<String, Value> {
    let status = if now < req.starts_at {
        "未开始"
    } else if now > req.due_at {
        "已截止"
    } else {
        "汇报中"
    };
    let required_count = items.len();
    let submitted_count = items
        .iter()
        .filter(|i| !i.get("submitted_at").unwrap_or(&Value::Null).is_null())
        .count();
    let pending_count = required_count - submitted_count;
    let overdue_count = if now > req.due_at { pending_count } else { 0 };
    let late_count = items
        .iter()
        .filter(|i| {
            i.get("submitted_at")
                .and_then(Value::as_i64)
                .is_some_and(|ts| ts > req.due_at)
        })
        .count();

    let mut map = Map::new();
    map.insert("id".to_string(), json!(req.id));
    map.insert("title".to_string(), json!(req.title));
    map.insert("scope".to_string(), json!(req.scope));
    map.insert("project_id".to_string(), json!(req.project_id));
    map.insert("scope_name".to_string(), json!(req.scope_name));
    map.insert("starts_at".to_string(), json!(req.starts_at));
    map.insert("due_at".to_string(), json!(req.due_at));
    map.insert("note".to_string(), json!(req.note));
    map.insert("created_by".to_string(), json!(req.created_by));
    map.insert("created_at".to_string(), json!(req.created_at));
    if include_read_at {
        map.insert("read_at".to_string(), json!(req.read_at));
    }
    map.insert("status".to_string(), json!(status));
    map.insert("required_count".to_string(), json!(required_count));
    map.insert("submitted_count".to_string(), json!(submitted_count));
    map.insert("pending_count".to_string(), json!(pending_count));
    map.insert("overdue_count".to_string(), json!(overdue_count));
    map.insert("late_count".to_string(), json!(late_count));
    map
}

fn active_items_by_request(
    db: &Connection,
    user_id: Option<i64>,
) -> rusqlite::Result<HashMap<i64, Vec<Value>>> {
    let mut stmt = db.prepare_cached(
        "SELECT i.request_id, i.task_id, i.user_id, i.submitted_update_id, i.submitted_at, \
                t.title AS task_title, t.progress, u.name AS user_name, \
                up.percent AS submitted_percent, up.note AS submitted_note \
         FROM report_items i \
         JOIN tasks t ON t.id=i.task_id JOIN users u ON u.id=i.user_id \
         LEFT JOIN updates up ON up.id=i.submitted_update_id \
         WHERE (?1 IS NULL OR i.user_id=?2) AND u.deleted_at IS NULL \
         AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id) \
         ORDER BY i.request_id, u.id, t.id",
    )?;
    let mut grouped: HashMap<i64, Vec<Value>> = HashMap::new();
    let mut rows = stmt.query(params![user_id, user_id])?;
    while let Some(r) = rows.next()? {
        let req_id: i64 = r.get(0)?;
        let item = json!({
            "request_id": req_id,
            "task_id": r.get::<_, i64>(1)?,
            "user_id": r.get::<_, i64>(2)?,
            "submitted_update_id": r.get::<_, Option<i64>>(3)?,
            "submitted_at": r.get::<_, Option<i64>>(4)?,
            "task_title": r.get::<_, String>(5)?,
            "progress": r.get::<_, i64>(6)?,
            "user_name": r.get::<_, String>(7)?,
            "submitted_percent": r.get::<_, Option<i64>>(8)?,
            "submitted_note": r.get::<_, Option<String>>(9)?,
        });
        grouped.entry(req_id).or_default().push(item);
    }
    Ok(grouped)
}

pub fn data(db: &Connection, user: &AuthUser) -> rusqlite::Result<(Vec<Value>, Vec<Value>)> {
    let now = unix_now();

    let notif_rows: Vec<RequestRow> = {
        let mut stmt = db.prepare_cached(
            "SELECT r.id, r.title, r.scope, r.project_id, r.scope_name, r.starts_at, r.due_at, \
                    r.note, r.created_by, r.created_at, n.read_at \
             FROM report_notifications n JOIN report_requests r ON r.id=n.request_id \
             WHERE n.user_id=?1 ORDER BY r.id DESC",
        )?;
        let rows = stmt
            .query_map(params![user.id], |r| {
                Ok(RequestRow {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    scope: r.get(2)?,
                    project_id: r.get(3)?,
                    scope_name: r.get(4)?,
                    starts_at: r.get(5)?,
                    due_at: r.get(6)?,
                    note: r.get(7)?,
                    created_by: r.get(8)?,
                    created_at: r.get(9)?,
                    read_at: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut my_items = if notif_rows.is_empty() {
        HashMap::new()
    } else {
        active_items_by_request(db, Some(user.id))?
    };

    let mut notifications = Vec::with_capacity(notif_rows.len());
    for row in &notif_rows {
        let items = my_items.remove(&row.id).unwrap_or_default();
        let mut entry = summarize_request(row, &items, now, true);
        entry.insert("items".to_string(), Value::Array(items));
        notifications.push(Value::Object(entry));
    }

    let mut requests = Vec::new();
    if user.can_view("project-management") {
        let req_rows: Vec<RequestRow> = {
            let mut stmt = db.prepare_cached(
                "SELECT id, title, scope, project_id, scope_name, starts_at, due_at, \
                        note, created_by, created_at \
                 FROM report_requests ORDER BY id DESC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(RequestRow {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        scope: r.get(2)?,
                        project_id: r.get(3)?,
                        scope_name: r.get(4)?,
                        starts_at: r.get(5)?,
                        due_at: r.get(6)?,
                        note: r.get(7)?,
                        created_by: r.get(8)?,
                        created_at: r.get(9)?,
                        read_at: None,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };

        if !req_rows.is_empty() {
            let all_items = active_items_by_request(db, None)?;
            let recipient_counts: HashMap<i64, i64> = {
                let mut stmt = db.prepare_cached(
                    "SELECT n.request_id, COUNT(*) \
                     FROM report_notifications n JOIN users u ON u.id=n.user_id \
                     WHERE u.deleted_at IS NULL GROUP BY n.request_id",
                )?;
                let mut counts = HashMap::new();
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    counts.insert(r.get::<_, i64>(0)?, r.get::<_, i64>(1)?);
                }
                counts
            };

            requests.reserve(req_rows.len());
            for row in &req_rows {
                let items = all_items.get(&row.id).map(Vec::as_slice).unwrap_or(&[]);
                let mut entry = summarize_request(row, items, now, false);
                let recipient_count = recipient_counts.get(&row.id).copied().unwrap_or(0);
                entry.insert("recipient_count".to_string(), json!(recipient_count));
                requests.push(Value::Object(entry));
            }
        }
    }

    Ok((notifications, requests))
}

pub fn detail(db: &Connection, request_id: i64) -> rusqlite::Result<Option<Value>> {
    let row: Option<RequestRow> = db
        .query_row(
            "SELECT id, title, scope, project_id, scope_name, starts_at, due_at, \
                    note, created_by, created_at \
             FROM report_requests WHERE id=?1",
            params![request_id],
            |r| {
                Ok(RequestRow {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    scope: r.get(2)?,
                    project_id: r.get(3)?,
                    scope_name: r.get(4)?,
                    starts_at: r.get(5)?,
                    due_at: r.get(6)?,
                    note: r.get(7)?,
                    created_by: r.get(8)?,
                    created_at: r.get(9)?,
                    read_at: None,
                })
            },
        )
        .optional()?;

    let Some(req) = row else {
        return Ok(None);
    };
    let items = active_items(db, request_id, None)?;
    let mut entry = summarize_request(&req, &items, unix_now(), false);
    entry.insert("items".to_string(), Value::Array(items));

    let recipients: Vec<Value> = {
        let mut stmt = db.prepare(
            "SELECT u.id, u.name, n.read_at FROM report_notifications n \
             JOIN users u ON u.id=n.user_id \
             WHERE n.request_id=?1 AND u.deleted_at IS NULL ORDER BY u.id",
        )?;
        let rows = stmt
            .query_map(params![request_id], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "read_at": r.get::<_, Option<i64>>(2)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    entry.insert("recipients".to_string(), Value::Array(recipients));
    Ok(Some(Value::Object(entry)))
}

fn parse_maintained_timestamp(maintained_at: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(maintained_at) {
        return Some(dt.timestamp());
    }
    let normalized = maintained_at.replacen(' ', "T", 1);
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&normalized, fmt) {
            if let Some(dt) = Local.from_local_datetime(&naive).earliest() {
                return Some(dt.timestamp());
            }
        }
    }
    None
}

pub fn task_reminders(
    db: &Connection,
    task_id: i64,
    user: &AuthUser,
    maintained_at: Option<&str>,
) -> rusqlite::Result<Vec<Value>> {
    let now = unix_now();
    let maintained = maintained_at.and_then(parse_maintained_timestamp);
    let is_admin = i64::from(user.has_role("admin"));

    let mut stmt = db.prepare(
        "SELECT DISTINCT r.id, r.title, r.created_at, r.starts_at, r.due_at, u.name, i.user_id \
         FROM report_items i JOIN report_requests r ON r.id=i.request_id \
         JOIN users u ON u.id=i.user_id \
         WHERE i.task_id=?1 AND i.submitted_at IS NULL AND u.deleted_at IS NULL \
         AND (?2=1 OR i.user_id=?3) \
         AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id) \
         ORDER BY r.id DESC, u.id",
    )?;

    let rows: Vec<(i64, String, i64, i64, i64, String)> = stmt
        .query_map(params![task_id, is_admin, user.id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut order: Vec<i64> = Vec::new();
    let mut grouped: HashMap<i64, (String, i64, i64, i64, Vec<String>)> = HashMap::new();
    for (rid, title, created_at, starts_at, due_at, name) in rows {
        let entry = grouped.entry(rid).or_insert_with(|| {
            order.push(rid);
            (title, created_at, starts_at, due_at, Vec::new())
        });
        entry.4.push(name);
    }

    Ok(order
        .into_iter()
        .filter_map(|rid| {
            grouped
                .remove(&rid)
                .map(|(title, published_at, starts_at, due_at, pending_names)| {
                    json!({
                        "request_id": rid,
                        "title": title,
                        "published_at": published_at,
                        "starts_at": starts_at,
                        "due_at": due_at,
                        "overdue": now > due_at,
                        "maintenance_stale": maintained.is_none_or(|m| m < published_at),
                        "pending_names": pending_names,
                    })
                })
        })
        .collect())
}

/// Batch-load pending report reminders for all tasks in a single SQL query.
pub fn task_reminders_batch(
    db: &Connection,
    user: &AuthUser,
    maintained_map: &HashMap<i64, Option<String>>,
) -> rusqlite::Result<HashMap<i64, Vec<Value>>> {
    let now = unix_now();
    let is_admin = i64::from(user.has_role("admin"));

    let mut stmt = db.prepare_cached(
        "SELECT DISTINCT i.task_id, r.id, r.title, r.created_at, r.starts_at, r.due_at, u.name, i.user_id \
         FROM report_items i JOIN report_requests r ON r.id=i.request_id \
         JOIN users u ON u.id=i.user_id \
         WHERE i.submitted_at IS NULL AND u.deleted_at IS NULL \
         AND (?1=1 OR i.user_id=?2) \
         AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id) \
         ORDER BY i.task_id, r.id DESC, u.id",
    )?;

    #[allow(clippy::type_complexity)]
    let mut by_task: HashMap<
        i64,
        (Vec<i64>, HashMap<i64, (String, i64, i64, i64, Vec<String>)>),
    > = HashMap::new();

    let mut rows = stmt.query(params![is_admin, user.id])?;
    while let Some(r) = rows.next()? {
        let tid: i64 = r.get(0)?;
        let rid: i64 = r.get(1)?;
        let title: String = r.get(2)?;
        let created_at: i64 = r.get(3)?;
        let starts_at: i64 = r.get(4)?;
        let due_at: i64 = r.get(5)?;
        let name: String = r.get(6)?;

        let (order, grouped) = by_task.entry(tid).or_default();
        let entry = grouped.entry(rid).or_insert_with(|| {
            order.push(rid);
            (title, created_at, starts_at, due_at, Vec::new())
        });
        entry.4.push(name);
    }

    let mut out = HashMap::with_capacity(by_task.len());
    for (tid, (order, mut grouped)) in by_task {
        let maintained = maintained_map
            .get(&tid)
            .and_then(|o| o.as_deref())
            .and_then(parse_maintained_timestamp);
        let list: Vec<Value> = order
            .into_iter()
            .filter_map(|rid| {
                grouped.remove(&rid).map(
                    |(title, published_at, starts_at, due_at, pending_names)| {
                        json!({
                            "request_id": rid,
                            "title": title,
                            "published_at": published_at,
                            "starts_at": starts_at,
                            "due_at": due_at,
                            "overdue": now > due_at,
                            "maintenance_stale": maintained.is_none_or(|m| m < published_at),
                            "pending_names": pending_names,
                        })
                    },
                )
            })
            .collect();
        out.insert(tid, list);
    }
    Ok(out)
}
