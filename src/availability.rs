//! Developer availability overlap calculation across active/overdue tasks and optional defects
//! (port of `availability.py`).

use chrono::NaiveDate;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::db;

pub fn data(
    conn: &Connection,
    start: &str,
    end: &str,
    include_bugs: bool,
    only_idle: bool,
) -> Result<Value, String> {
    let first = NaiveDate::parse_from_str(start, "%Y-%m-%d")
        .map_err(|_| "请填写有效的起止日期，结束日期不得早于开始日期".to_string())?;
    let last = NaiveDate::parse_from_str(end, "%Y-%m-%d")
        .map_err(|_| "请填写有效的起止日期，结束日期不得早于开始日期".to_string())?;
    if last < first {
        return Err("结束日期不能早于开始日期".to_string());
    }

    let today = db::local_today_iso();
    let devs: Vec<(i64, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, username FROM users WHERE deleted_at IS NULL \
                 AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='dev') \
                 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };

    let mut tasks_by_dev: std::collections::HashMap<i64, Vec<Value>> =
        std::collections::HashMap::new();
    if !devs.is_empty() {
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT a.user_id, t.id, t.title, t.start_date, t.end_date, t.progress, p.name AS project_name \
                 FROM tasks t JOIN assignments a ON a.task_id=t.id JOIN projects p ON p.id=t.project_id \
                 WHERE a.role='开发人' AND t.status<>'已完成' AND t.progress<100 \
                 AND t.start_date<=?1 AND (t.end_date>=?2 OR (t.end_date<?3 AND ?4>=?5)) \
                 ORDER BY a.user_id, t.start_date, t.id",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![end, start, &today, end, &today])
            .map_err(|e| e.to_string())?;
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let uid: i64 = r.get(0).map_err(|e| e.to_string())?;
            let item = json!({
                "id": r.get::<_, i64>(1).map_err(|e| e.to_string())?,
                "title": r.get::<_, String>(2).map_err(|e| e.to_string())?,
                "start_date": r.get::<_, String>(3).map_err(|e| e.to_string())?,
                "end_date": r.get::<_, String>(4).map_err(|e| e.to_string())?,
                "progress": r.get::<_, i64>(5).map_err(|e| e.to_string())?,
                "project_name": r.get::<_, String>(6).map_err(|e| e.to_string())?,
            });
            tasks_by_dev.entry(uid).or_default().push(item);
        }
    }

    let mut bugs_by_dev: std::collections::HashMap<i64, Vec<Value>> =
        std::collections::HashMap::new();
    if include_bugs && !devs.is_empty() {
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT a.user_id, b.id, b.title, b.status, b.created_at, b.due_date, p.name AS project_name \
                 FROM bugs b JOIN bug_assignees a ON a.bug_id=b.id JOIN projects p ON p.id=b.project_id \
                 WHERE a.role='developer' AND b.status IN ('待处理','处理中') \
                 AND substr(b.created_at,1,10)<=?1 \
                 AND (b.due_date IS NULL OR b.due_date>=?2 OR (b.due_date<?3 AND ?4>=?5)) \
                 ORDER BY a.user_id, b.id",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![end, start, &today, end, &today])
            .map_err(|e| e.to_string())?;
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let uid: i64 = r.get(0).map_err(|e| e.to_string())?;
            let item = json!({
                "id": r.get::<_, i64>(1).map_err(|e| e.to_string())?,
                "title": r.get::<_, String>(2).map_err(|e| e.to_string())?,
                "status": r.get::<_, String>(3).map_err(|e| e.to_string())?,
                "created_at": r.get::<_, String>(4).map_err(|e| e.to_string())?,
                "due_date": r.get::<_, Option<String>>(5).map_err(|e| e.to_string())?,
                "project_name": r.get::<_, String>(6).map_err(|e| e.to_string())?,
            });
            bugs_by_dev.entry(uid).or_default().push(item);
        }
    }

    let mut all_rows: Vec<(bool, Value)> = Vec::with_capacity(devs.len());
    for (uid, name, username) in devs {
        let tasks = tasks_by_dev.remove(&uid).unwrap_or_default();
        let bugs = bugs_by_dev.remove(&uid).unwrap_or_default();

        let unplanned_bug_count = bugs
            .iter()
            .filter(|b| {
                b.get("due_date")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            })
            .count();
        let idle = tasks.is_empty() && bugs.is_empty();
        all_rows.push((
            idle,
            json!({
                "id": uid,
                "name": name,
                "username": username,
                "tasks": tasks,
                "bugs": bugs,
                "task_count": tasks.len(),
                "bug_count": bugs.len(),
                "unplanned_bug_count": unplanned_bug_count,
                "idle": idle,
            }),
        ));
    }

    let total_count = all_rows.len();
    let idle_count = all_rows.iter().filter(|(idle, _)| *idle).count();
    let developers: Vec<Value> = all_rows
        .into_iter()
        .filter(|(idle, _)| *idle || !only_idle)
        .map(|(_, row)| row)
        .collect();

    Ok(json!({
        "developers": developers,
        "total_count": total_count,
        "idle_count": idle_count,
        "busy_count": total_count - idle_count,
        "start": start,
        "end": end,
        "include_bugs": include_bugs,
    }))
}
