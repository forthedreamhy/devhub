//! Unified permission-scoped to-do aggregation across tasks, reports, weekly reports, and bugs
//! (port of `work_items.py`).

use chrono::{FixedOffset, NaiveDate, NaiveTime, TimeZone};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

use crate::auth::{unix_now, AuthUser};

/// Convert an ISO date `YYYY-MM-DD` to end-of-day `23:59:59+08:00` Unix timestamp.
pub fn date_deadline(value: Option<&str>) -> Option<i64> {
    let raw = value?;
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()?;
    let time = NaiveTime::from_hms_opt(23, 59, 59)?;
    let naive = date.and_time(time);
    let offset = FixedOffset::east_opt(8 * 3600)?;
    offset
        .from_local_datetime(&naive)
        .single()
        .map(|dt| dt.timestamp())
}

pub fn data(db: &Connection, user: &AuthUser) -> rusqlite::Result<Vec<Value>> {
    let admin = i64::from(user.has_role("admin"));
    let uid = user.id;
    let now = unix_now();
    let mut items: Vec<(bool, i64, String, Map<String, Value>)> = Vec::new();

    // 1. Development tasks
    {
        let mut stmt = db.prepare_cached(
            "SELECT t.id, t.title, t.progress, t.status, t.end_date, p.name AS project_name, \
                    a.user_id, u.name AS user_name, GROUP_CONCAT(DISTINCT a.role) AS assignment_roles \
             FROM assignments a JOIN tasks t ON t.id=a.task_id \
             JOIN users u ON u.id=a.user_id LEFT JOIN projects p ON p.id=t.project_id \
             WHERE u.deleted_at IS NULL AND (?1=1 OR a.user_id=?2) \
             GROUP BY t.id, a.user_id ORDER BY t.id DESC",
        )?;
        let mut rows = stmt.query(params![admin, uid])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let title: String = r.get(1)?;
            let progress: i64 = r.get(2)?;
            let status: String = r.get(3)?;
            let end_date: String = r.get(4)?;
            let project_name: Option<String> = r.get(5)?;
            let user_id: i64 = r.get(6)?;
            let user_name: String = r.get(7)?;
            let assignment_roles: Option<String> = r.get(8)?;

            let key = format!("task:{id}:{user_id}");
            let due_at = date_deadline(Some(&end_date));
            let done = status == "已完成" || progress == 100;
            let mut m = Map::new();
            m.insert("id".into(), json!(id));
            m.insert("title".into(), json!(title));
            m.insert("progress".into(), json!(progress));
            m.insert("end_date".into(), json!(end_date));
            m.insert("project_name".into(), json!(project_name));
            m.insert("user_id".into(), json!(user_id));
            m.insert("user_name".into(), json!(user_name));
            m.insert("assignment_roles".into(), json!(assignment_roles));
            m.insert("key".into(), json!(key));
            m.insert("kind".into(), json!("dev_task"));
            m.insert("task_id".into(), json!(id));
            m.insert("due_at".into(), json!(due_at));
            m.insert("done".into(), json!(done));
            finalize_item(&mut m, done, false, 0, due_at, now);
            items.push((done, due_at.unwrap_or(i64::MAX), key, m));
        }
    }

    // 2. Weekly report tasks
    {
        let mut stmt = db.prepare_cached(
            "SELECT r.id AS request_id, r.title, r.week_start, r.week_end, r.due_at, \
                    e.user_id, u.name AS user_name, e.submitted_at \
             FROM weekly_entries e JOIN weekly_requests r ON r.id=e.request_id \
             JOIN users u ON u.id=e.user_id \
             WHERE u.deleted_at IS NULL AND (?1=1 OR e.user_id=?2)",
        )?;
        let mut rows = stmt.query(params![admin, uid])?;
        while let Some(r) = rows.next()? {
            let request_id: i64 = r.get(0)?;
            let title: String = r.get(1)?;
            let week_start: String = r.get(2)?;
            let week_end: String = r.get(3)?;
            let due_at: i64 = r.get(4)?;
            let user_id: i64 = r.get(5)?;
            let user_name: String = r.get(6)?;
            let submitted_at: Option<i64> = r.get(7)?;

            let key = format!("weekly:{request_id}:{user_id}");
            let done = submitted_at.is_some();
            let mut m = Map::new();
            m.insert("request_id".into(), json!(request_id));
            m.insert("title".into(), json!(title));
            m.insert("week_start".into(), json!(week_start));
            m.insert("week_end".into(), json!(week_end));
            m.insert("due_at".into(), json!(due_at));
            m.insert("user_id".into(), json!(user_id));
            m.insert("user_name".into(), json!(user_name));
            m.insert("submitted_at".into(), json!(submitted_at));
            m.insert("key".into(), json!(key));
            m.insert("kind".into(), json!("weekly"));
            m.insert("done".into(), json!(done));
            finalize_item(&mut m, done, false, 0, Some(due_at), now);
            items.push((done, due_at, key, m));
        }
    }

    // 3. Progress report notifications
    {
        let mut stmt = db.prepare_cached(
            "SELECT r.id AS request_id, r.title, r.scope_name AS project_name, r.starts_at, r.due_at, \
                    i.task_id, t.title AS task_title, i.user_id, u.name AS user_name, i.submitted_at \
             FROM report_items i JOIN report_requests r ON r.id=i.request_id \
             JOIN users u ON u.id=i.user_id JOIN tasks t ON t.id=i.task_id \
             WHERE u.deleted_at IS NULL AND (?1=1 OR i.user_id=?2) \
             AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id)",
        )?;
        let mut rows = stmt.query(params![admin, uid])?;
        while let Some(r) = rows.next()? {
            let request_id: i64 = r.get(0)?;
            let title: String = r.get(1)?;
            let project_name: String = r.get(2)?;
            let starts_at: i64 = r.get(3)?;
            let due_at: i64 = r.get(4)?;
            let task_id: i64 = r.get(5)?;
            let task_title: String = r.get(6)?;
            let user_id: i64 = r.get(7)?;
            let user_name: String = r.get(8)?;
            let submitted_at: Option<i64> = r.get(9)?;

            let key = format!("report:{request_id}:{task_id}:{user_id}");
            let done = submitted_at.is_some();
            let mut m = Map::new();
            m.insert("request_id".into(), json!(request_id));
            m.insert("title".into(), json!(title));
            m.insert("project_name".into(), json!(project_name));
            m.insert("starts_at".into(), json!(starts_at));
            m.insert("due_at".into(), json!(due_at));
            m.insert("task_id".into(), json!(task_id));
            m.insert("task_title".into(), json!(task_title));
            m.insert("user_id".into(), json!(user_id));
            m.insert("user_name".into(), json!(user_name));
            m.insert("submitted_at".into(), json!(submitted_at));
            m.insert("key".into(), json!(key));
            m.insert("kind".into(), json!("progress_report"));
            m.insert("done".into(), json!(done));
            finalize_item(&mut m, done, false, starts_at, Some(due_at), now);
            items.push((done, due_at, key, m));
        }
    }

    // 4. Bug work items
    {
        let mut stmt = db.prepare_cached(
            "SELECT b.id AS bug_id, b.title, b.status AS bug_status, b.due_date, p.name AS project_name, \
                    a.user_id, GROUP_CONCAT(DISTINCT a.role) AS assignment_roles, u.name AS user_name \
             FROM bugs b JOIN bug_assignees a ON a.bug_id=b.id \
             JOIN users u ON u.id=a.user_id JOIN projects p ON p.id=b.project_id \
             WHERE u.deleted_at IS NULL AND (?1=1 OR a.user_id=?2) \
             AND (a.role='tester' OR EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) \
             GROUP BY b.id, a.user_id",
        )?;
        let mut rows = stmt.query(params![admin, uid])?;
        while let Some(r) = rows.next()? {
            let bug_id: i64 = r.get(0)?;
            let title: String = r.get(1)?;
            let bug_status: String = r.get(2)?;
            let due_date: Option<String> = r.get(3)?;
            let project_name: String = r.get(4)?;
            let user_id: i64 = r.get(5)?;
            let assignment_roles: String = r.get(6)?;
            let user_name: String = r.get(7)?;

            let roles: Vec<&str> = assignment_roles.split(',').collect();
            let done = matches!(bug_status.as_str(), "已关闭" | "已驳回")
                || (roles == ["developer"] && bug_status == "待验证");
            let waiting = roles == ["tester"] && matches!(bug_status.as_str(), "待处理" | "处理中");
            let due_at = date_deadline(due_date.as_deref());
            let key = format!("bug:{bug_id}:{user_id}");

            let mut m = Map::new();
            m.insert("bug_id".into(), json!(bug_id));
            m.insert("title".into(), json!(title));
            m.insert("bug_status".into(), json!(bug_status));
            m.insert("due_date".into(), json!(due_date));
            m.insert("project_name".into(), json!(project_name));
            m.insert("user_id".into(), json!(user_id));
            m.insert("assignment_roles".into(), json!(assignment_roles));
            m.insert("user_name".into(), json!(user_name));
            m.insert("key".into(), json!(key));
            m.insert("kind".into(), json!("bug"));
            m.insert("due_at".into(), json!(due_at));
            m.insert("done".into(), json!(done));
            m.insert("waiting".into(), json!(waiting));
            finalize_item(&mut m, done, waiting, 0, due_at, now);
            items.push((done, due_at.unwrap_or(i64::MAX), key, m));
        }
    }

    items.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    Ok(items
        .into_iter()
        .map(|(_, _, _, m)| Value::Object(m))
        .collect())
}

fn finalize_item(
    m: &mut Map<String, Value>,
    done: bool,
    waiting: bool,
    starts_at: i64,
    due_at: Option<i64>,
    now: i64,
) {
    let overdue = !done && due_at.is_some_and(|d| now > d);
    let status = if done {
        "已完成"
    } else if waiting {
        "等待修复"
    } else if starts_at > now {
        "未开始"
    } else if overdue {
        "已逾期"
    } else {
        "待处理"
    };
    m.insert("overdue".into(), json!(overdue));
    m.insert("status".into(), json!(status));
}
