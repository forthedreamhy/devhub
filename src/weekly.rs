//! Weekly report request dispatch, submissions, and completion metrics
//! (port of `weekly.py`).

use std::collections::HashSet;

use chrono::NaiveDate;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::auth::{unix_now, AuthUser};
use crate::reporting::parse_time;

pub fn init_schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS weekly_requests(\
            id INTEGER PRIMARY KEY,title TEXT NOT NULL,week_start TEXT NOT NULL,week_end TEXT NOT NULL,\
            due_at INTEGER NOT NULL,note TEXT NOT NULL DEFAULT '',\
            created_by INTEGER NOT NULL REFERENCES users(id),created_at INTEGER NOT NULL)",
        [],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS weekly_entries(\
            request_id INTEGER NOT NULL REFERENCES weekly_requests(id) ON DELETE CASCADE,\
            user_id INTEGER NOT NULL REFERENCES users(id),completed_work TEXT NOT NULL DEFAULT '',\
            next_plan TEXT NOT NULL DEFAULT '',issues TEXT NOT NULL DEFAULT '',read_at INTEGER,\
            submitted_at INTEGER,updated_at INTEGER,PRIMARY KEY(request_id,user_id))",
        [],
    )?;
    db.execute(
        "CREATE INDEX IF NOT EXISTS weekly_entries_user ON weekly_entries(user_id,request_id)",
        [],
    )?;

    let mut stmt = db.prepare("PRAGMA table_info(weekly_entries)")?;
    let cols: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<HashSet<_>, _>>()?;
    if !cols.contains("content") {
        db.execute(
            "ALTER TABLE weekly_entries ADD COLUMN content TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        db.execute(
            "UPDATE weekly_entries SET content=completed_work \
             || CASE WHEN next_plan<>'' THEN char(10)||char(10)||'下周计划：'||char(10)||next_plan ELSE '' END \
             || CASE WHEN issues<>'' THEN char(10)||char(10)||'问题与风险：'||char(10)||issues ELSE '' END",
            [],
        )?;
    }
    Ok(())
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
    let title = val_to_str(body.get("title"), "研发周报").trim().to_string();
    let start_str = body
        .get("week_start")
        .and_then(Value::as_str)
        .ok_or_else(|| "请填写有效的周报起止日期".to_string())?;
    let end_str = body
        .get("week_end")
        .and_then(Value::as_str)
        .ok_or_else(|| "请填写有效的周报起止日期".to_string())?;
    let start = NaiveDate::parse_from_str(start_str, "%Y-%m-%d")
        .map_err(|_| "请填写有效的周报起止日期".to_string())?;
    let end = NaiveDate::parse_from_str(end_str, "%Y-%m-%d")
        .map_err(|_| "请填写有效的周报起止日期".to_string())?;

    let due_at = parse_time(body.get("due_at"))?;
    if title.is_empty() || title.chars().count() > 100 || end < start || due_at <= now {
        return Err("请填写标题、正确的周报周期和未来的截止时间".to_string());
    }

    let recipients: Vec<i64> = {
        let mut stmt = db
            .prepare(
                "SELECT id FROM users WHERE deleted_at IS NULL \
                 AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='dev')",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    if recipients.is_empty() {
        return Err("当前没有可下发的研发角色账号".to_string());
    }

    let note = val_to_str(body.get("note"), "").trim().to_string();
    db.execute(
        "INSERT INTO weekly_requests(title,week_start,week_end,due_at,note,created_by,created_at) \
         VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            title,
            start.format("%Y-%m-%d").to_string(),
            end.format("%Y-%m-%d").to_string(),
            due_at,
            note,
            actor_id,
            now
        ],
    )
    .map_err(|e| e.to_string())?;
    let request_id = db.last_insert_rowid();

    {
        let mut stmt = db
            .prepare("INSERT INTO weekly_entries(request_id,user_id) VALUES(?1,?2)")
            .map_err(|e| e.to_string())?;
        for uid in &recipients {
            stmt.execute(params![request_id, uid])
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(json!({
        "ok": true,
        "id": request_id,
        "recipient_count": recipients.len(),
    }))
}

#[derive(Debug, Clone)]
pub struct WeeklyEntry {
    pub request_id: i64,
    pub user_id: i64,
    pub completed_work: String,
    pub next_plan: String,
    pub issues: String,
    pub read_at: Option<i64>,
    pub submitted_at: Option<i64>,
    pub updated_at: Option<i64>,
    pub content: String,
    pub name: String,
    pub username: String,
}

#[derive(Debug, Clone)]
pub struct WeeklyReportDetail {
    pub id: i64,
    pub title: String,
    pub week_start: String,
    pub week_end: String,
    pub due_at: i64,
    pub note: String,
    pub created_by: i64,
    pub created_at: i64,
    pub entries: Vec<WeeklyEntry>,
}

pub fn items_typed(db: &Connection, request_id: i64) -> rusqlite::Result<Vec<WeeklyEntry>> {
    let mut stmt = db.prepare(
        "SELECT e.request_id, e.user_id, e.completed_work, e.next_plan, e.issues, \
                e.read_at, e.submitted_at, e.updated_at, e.content, u.name, u.username \
         FROM weekly_entries e JOIN users u ON u.id=e.user_id \
         WHERE e.request_id=?1 AND u.deleted_at IS NULL ORDER BY u.id",
    )?;
    let rows = stmt
        .query_map(params![request_id], |r| {
            Ok(WeeklyEntry {
                request_id: r.get(0)?,
                user_id: r.get(1)?,
                completed_work: r.get(2)?,
                next_plan: r.get(3)?,
                issues: r.get(4)?,
                read_at: r.get(5)?,
                submitted_at: r.get(6)?,
                updated_at: r.get(7)?,
                content: r.get(8)?,
                name: r.get(9)?,
                username: r.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn detail_typed(
    db: &Connection,
    request_id: i64,
) -> rusqlite::Result<Option<WeeklyReportDetail>> {
    #[allow(clippy::type_complexity)]
    let row: Option<(i64, String, String, String, i64, String, i64, i64)> = db
        .query_row(
            "SELECT id, title, week_start, week_end, due_at, note, created_by, created_at \
             FROM weekly_requests WHERE id=?1",
            params![request_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((id, title, week_start, week_end, due_at, note, created_by, created_at)) = row else {
        return Ok(None);
    };
    let entries = items_typed(db, request_id)?;
    Ok(Some(WeeklyReportDetail {
        id,
        title,
        week_start,
        week_end,
        due_at,
        note,
        created_by,
        created_at,
        entries,
    }))
}

fn entry_to_json(e: &WeeklyEntry) -> Value {
    json!({
        "request_id": e.request_id,
        "user_id": e.user_id,
        "completed_work": e.completed_work,
        "next_plan": e.next_plan,
        "issues": e.issues,
        "read_at": e.read_at,
        "submitted_at": e.submitted_at,
        "updated_at": e.updated_at,
        "content": e.content,
        "name": e.name,
        "username": e.username,
    })
}

pub fn detail(db: &Connection, request_id: i64) -> rusqlite::Result<Option<Value>> {
    Ok(detail_typed(db, request_id)?.map(|r| {
        json!({
            "id": r.id,
            "title": r.title,
            "week_start": r.week_start,
            "week_end": r.week_end,
            "due_at": r.due_at,
            "note": r.note,
            "created_by": r.created_by,
            "created_at": r.created_at,
            "entries": r.entries.iter().map(entry_to_json).collect::<Vec<_>>(),
        })
    }))
}

pub fn data(db: &Connection, user: &AuthUser) -> rusqlite::Result<(Vec<Value>, Vec<Value>)> {
    let notifications: Vec<Value> = {
        let mut stmt = db.prepare(
            "SELECT r.id, r.title, r.week_start, r.week_end, r.due_at, r.note, r.created_by, r.created_at, \
                    e.read_at, e.submitted_at, e.updated_at, e.content, e.completed_work \
             FROM weekly_entries e JOIN weekly_requests r ON r.id=e.request_id \
             WHERE e.user_id=?1 ORDER BY r.id DESC",
        )?;
        let rows = stmt
            .query_map(params![user.id], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "title": r.get::<_, String>(1)?,
                    "week_start": r.get::<_, String>(2)?,
                    "week_end": r.get::<_, String>(3)?,
                    "due_at": r.get::<_, i64>(4)?,
                    "note": r.get::<_, String>(5)?,
                    "created_by": r.get::<_, i64>(6)?,
                    "created_at": r.get::<_, i64>(7)?,
                    "read_at": r.get::<_, Option<i64>>(8)?,
                    "submitted_at": r.get::<_, Option<i64>>(9)?,
                    "updated_at": r.get::<_, Option<i64>>(10)?,
                    "content": r.get::<_, String>(11)?,
                    "completed_work": r.get::<_, String>(12)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut requests = Vec::new();
    let now = unix_now();
    if user.can_view("weekly-management") {
        #[allow(clippy::type_complexity)]
        let req_rows: Vec<(i64, String, String, String, i64, String, i64, i64)> = {
            let mut stmt = db.prepare_cached(
                "SELECT id, title, week_start, week_end, due_at, note, created_by, created_at \
                 FROM weekly_requests ORDER BY id DESC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };

        let counts: std::collections::HashMap<i64, (usize, usize)> = if req_rows.is_empty() {
            std::collections::HashMap::new()
        } else {
            let mut stmt = db.prepare_cached(
                "SELECT e.request_id, COUNT(*), \
                        SUM(CASE WHEN e.submitted_at IS NOT NULL THEN 1 ELSE 0 END) \
                 FROM weekly_entries e JOIN users u ON u.id=e.user_id \
                 WHERE u.deleted_at IS NULL GROUP BY e.request_id",
            )?;
            let mut map = std::collections::HashMap::new();
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let req_id: i64 = r.get(0)?;
                let req_cnt: i64 = r.get(1)?;
                let sub_cnt: i64 = r.get::<_, Option<i64>>(2)?.unwrap_or(0);
                map.insert(req_id, (req_cnt as usize, sub_cnt as usize));
            }
            map
        };

        requests.reserve(req_rows.len());
        for (id, title, week_start, week_end, due_at, note, created_by, created_at) in req_rows {
            let (required_count, submitted_count) = counts.get(&id).copied().unwrap_or((0, 0));
            let pending_count = required_count.saturating_sub(submitted_count);
            let overdue_count = if now > due_at { pending_count } else { 0 };
            requests.push(json!({
                "id": id,
                "title": title,
                "week_start": week_start,
                "week_end": week_end,
                "due_at": due_at,
                "note": note,
                "created_by": created_by,
                "created_at": created_at,
                "required_count": required_count,
                "submitted_count": submitted_count,
                "pending_count": pending_count,
                "overdue_count": overdue_count,
            }));
        }
    }

    Ok((notifications, requests))
}

pub fn submit(
    db: &Connection,
    request_id: i64,
    user_id: i64,
    body: &Map<String, Value>,
) -> Result<Option<Value>, String> {
    let exists: Option<i64> = db
        .query_row(
            "SELECT 1 FROM weekly_entries WHERE request_id=?1 AND user_id=?2",
            params![request_id, user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if exists.is_none() {
        return Ok(None);
    }

    let raw_content = body.get("content").or_else(|| body.get("completed_work"));
    let content = val_to_str(raw_content, "").trim().to_string();
    if content.is_empty() || content.chars().count() > 20000 {
        return Err("请填写周报内容，不超过20000字".to_string());
    }

    let now = unix_now();
    db.execute(
        "UPDATE weekly_entries SET completed_work=?1, content=?2, \
         read_at=COALESCE(read_at,?3), submitted_at=COALESCE(submitted_at,?4), updated_at=?5 \
         WHERE request_id=?6 AND user_id=?7",
        params![content, content, now, now, now, request_id, user_id],
    )
    .map_err(|e| e.to_string())?;

    Ok(Some(json!({ "ok": true })))
}
