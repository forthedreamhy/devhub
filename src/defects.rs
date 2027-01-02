//! Defect management, workflow permissions, event history, and image magic-byte validation
//! (port of `defects.py`).

use std::collections::{BTreeSet, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::NaiveDate;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::auth::AuthUser;
use crate::{db, roles};

pub const STATUSES: [&str; 5] = ["待处理", "处理中", "待验证", "已关闭", "已驳回"];
pub const SEVERITIES: [&str; 3] = ["严重", "一般", "轻微"];

#[derive(Debug)]
pub enum DefectError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Internal(String),
}

pub fn init_schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS bugs(\
            id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,\
            module_id INTEGER REFERENCES modules(id) ON DELETE SET NULL,title TEXT NOT NULL,description TEXT NOT NULL,\
            severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT '待处理',resolution TEXT NOT NULL DEFAULT '',due_date TEXT,\
            created_by INTEGER NOT NULL REFERENCES users(id),created_at TEXT NOT NULL,updated_at TEXT NOT NULL)",
        [],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS bug_assignees(\
            bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id),\
            role TEXT NOT NULL CHECK(role IN ('developer','tester')),PRIMARY KEY(bug_id,user_id,role))",
        [],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS bug_events(\
            id INTEGER PRIMARY KEY,bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,\
            user_id INTEGER NOT NULL REFERENCES users(id),action TEXT NOT NULL,note TEXT NOT NULL,created_at TEXT NOT NULL)",
        [],
    )?;
    db.execute(
        "CREATE INDEX IF NOT EXISTS bugs_project ON bugs(project_id)",
        [],
    )?;
    db.execute(
        "CREATE INDEX IF NOT EXISTS bug_assignee_user ON bug_assignees(user_id,bug_id)",
        [],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS bug_images(id INTEGER PRIMARY KEY,bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,\
            name TEXT NOT NULL,mime TEXT NOT NULL,data BLOB NOT NULL)",
        [],
    )?;
    db.execute("UPDATE bugs SET severity='严重' WHERE severity='阻塞'", [])?;
    db.execute(
        "DELETE FROM bug_assignees WHERE role='tester' AND user_id!=(SELECT created_by FROM bugs WHERE id=bug_id)",
        [],
    )?;
    db.execute(
        "INSERT OR IGNORE INTO bug_assignees SELECT id,created_by,'tester' FROM bugs",
        [],
    )?;
    Ok(())
}

#[derive(Debug, Clone)]
struct BugRow {
    id: i64,
    project_id: i64,
    module_id: Option<i64>,
    title: String,
    description: String,
    severity: String,
    status: String,
    resolution: String,
    due_date: Option<String>,
    created_by: i64,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone)]
struct MemberRow {
    id: i64,
    name: String,
    account_role: String,
    role: String,
    assignment_role: String,
}

#[derive(Debug, Clone, Copy)]
struct BugPermissions {
    can_edit: bool,
    can_process: bool,
    can_close: bool,
    can_develop: bool,
    can_delete: bool,
}

fn members_typed(conn: &Connection, bug_id: i64) -> rusqlite::Result<Vec<MemberRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT u.id, u.name, u.role AS account_role, \
                CASE WHEN a.role='developer' THEN '研发人员' ELSE '测试人员' END AS role, \
                a.role AS assignment_role \
         FROM bug_assignees a JOIN users u ON u.id=a.user_id \
         WHERE a.bug_id=?1 AND u.deleted_at IS NULL \
         AND (a.role='tester' OR EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) \
         ORDER BY u.id",
    )?;
    let rows = stmt
        .query_map(params![bug_id], |r| {
            Ok(MemberRow {
                id: r.get(0)?,
                name: r.get(1)?,
                account_role: r.get(2)?,
                role: r.get(3)?,
                assignment_role: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn permissions(bug: &BugRow, people: &[MemberRow], user: &AuthUser) -> BugPermissions {
    let admin = user.has_role("admin");
    let developer = people
        .iter()
        .any(|p| p.id == user.id && p.assignment_role == "developer");
    let full = admin || bug.created_by == user.id;
    let verifier = full || user.has_role("product") || user.has_role("test");
    let can_process = full
        || (developer && !matches!(bug.status.as_str(), "已关闭" | "已驳回"))
        || (verifier && bug.status == "待验证");
    BugPermissions {
        can_edit: full,
        can_process,
        can_close: verifier,
        can_develop: developer,
        can_delete: admin,
    }
}

fn serialize_bug_with(
    bug: &BugRow,
    people: &[MemberRow],
    image_count: i64,
    user: &AuthUser,
) -> Map<String, Value> {
    let rights = permissions(bug, people, user);

    let assignees: Vec<Value> = people
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "account_role": p.account_role,
                "role": p.role,
                "assignment_role": p.assignment_role,
            })
        })
        .collect();

    let mut m = Map::new();
    m.insert("id".into(), json!(bug.id));
    m.insert("project_id".into(), json!(bug.project_id));
    m.insert("module_id".into(), json!(bug.module_id));
    m.insert("title".into(), json!(bug.title));
    m.insert("description".into(), json!(bug.description));
    m.insert("severity".into(), json!(bug.severity));
    m.insert("status".into(), json!(bug.status));
    m.insert("resolution".into(), json!(bug.resolution));
    m.insert("due_date".into(), json!(bug.due_date));
    m.insert("created_by".into(), json!(bug.created_by));
    m.insert("created_at".into(), json!(bug.created_at));
    m.insert("updated_at".into(), json!(bug.updated_at));
    m.insert("assignees".into(), Value::Array(assignees));
    m.insert("can_edit".into(), json!(rights.can_edit));
    m.insert("can_process".into(), json!(rights.can_process));
    m.insert("can_close".into(), json!(rights.can_close));
    m.insert("can_develop".into(), json!(rights.can_develop));
    m.insert("can_delete".into(), json!(rights.can_delete));
    m.insert("image_count".into(), json!(image_count));
    m
}

fn serialize_bug(
    conn: &Connection,
    bug: &BugRow,
    user: &AuthUser,
) -> rusqlite::Result<Map<String, Value>> {
    let people = members_typed(conn, bug.id)?;
    let mut stmt = conn.prepare_cached("SELECT COUNT(*) FROM bug_images WHERE bug_id=?1")?;
    let image_count: i64 = stmt.query_row(params![bug.id], |r| r.get(0))?;
    Ok(serialize_bug_with(bug, &people, image_count, user))
}

fn fetch_bug_row(conn: &Connection, bug_id: i64) -> rusqlite::Result<Option<BugRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, project_id, module_id, title, description, severity, status, resolution, \
                due_date, created_by, created_at, updated_at \
         FROM bugs WHERE id=?1",
    )?;
    stmt.query_row(params![bug_id], |r| {
        Ok(BugRow {
            id: r.get(0)?,
            project_id: r.get(1)?,
            module_id: r.get(2)?,
            title: r.get(3)?,
            description: r.get(4)?,
            severity: r.get(5)?,
            status: r.get(6)?,
            resolution: r.get(7)?,
            due_date: r.get(8)?,
            created_by: r.get(9)?,
            created_at: r.get(10)?,
            updated_at: r.get(11)?,
        })
    })
    .optional()
}

pub fn data(conn: &Connection, user: &AuthUser) -> rusqlite::Result<Map<String, Value>> {
    let bug_rows: Vec<BugRow> = {
        let mut stmt = conn.prepare_cached(
            "SELECT id, project_id, module_id, title, description, severity, status, resolution, \
                    due_date, created_by, created_at, updated_at \
             FROM bugs ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(BugRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    module_id: r.get(2)?,
                    title: r.get(3)?,
                    description: r.get(4)?,
                    severity: r.get(5)?,
                    status: r.get(6)?,
                    resolution: r.get(7)?,
                    due_date: r.get(8)?,
                    created_by: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut members_by_bug: std::collections::HashMap<i64, Vec<MemberRow>> =
        std::collections::HashMap::new();
    let mut image_counts: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
    if !bug_rows.is_empty() {
        {
            let mut stmt = conn.prepare_cached(
                "SELECT a.bug_id, u.id, u.name, u.role AS account_role, \
                        CASE WHEN a.role='developer' THEN '研发人员' ELSE '测试人员' END AS role, \
                        a.role AS assignment_role \
                 FROM bug_assignees a JOIN users u ON u.id=a.user_id \
                 WHERE u.deleted_at IS NULL \
                 AND (a.role='tester' OR EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) \
                 ORDER BY a.bug_id, u.id",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let bug_id: i64 = r.get(0)?;
                members_by_bug.entry(bug_id).or_default().push(MemberRow {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    account_role: r.get(3)?,
                    role: r.get(4)?,
                    assignment_role: r.get(5)?,
                });
            }
        }
        {
            let mut stmt =
                conn.prepare_cached("SELECT bug_id, COUNT(*) FROM bug_images GROUP BY bug_id")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                image_counts.insert(r.get::<_, i64>(0)?, r.get::<_, i64>(1)?);
            }
        }
    }

    let mut bugs = Vec::with_capacity(bug_rows.len());
    for row in &bug_rows {
        let people = members_by_bug
            .get(&row.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let img_cnt = image_counts.get(&row.id).copied().unwrap_or(0);
        bugs.push(Value::Object(serialize_bug_with(
            row, people, img_cnt, user,
        )));
    }

    let bug_projects: Vec<Value> = {
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, description, created_at FROM projects ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "description": r.get::<_, String>(2)?,
                    "created_at": r.get::<_, String>(3)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let bug_modules: Vec<Value> = {
        let mut stmt = conn
            .prepare_cached("SELECT id, project_id, name, description FROM modules ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "project_id": r.get::<_, i64>(1)?,
                    "name": r.get::<_, String>(2)?,
                    "description": r.get::<_, String>(3)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let raw_users: Vec<(i64, String, String)> = {
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, role FROM users WHERE deleted_at IS NULL \
             AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role IN ('dev','test')) \
             ORDER BY id",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut all_roles = if raw_users.is_empty() {
        std::collections::HashMap::new()
    } else {
        roles::roles_map(conn)?
    };
    let mut bug_users = Vec::with_capacity(raw_users.len());
    for (id, name, role) in raw_users {
        let user_roles = all_roles.remove(&id).unwrap_or_default();
        let menus = roles::menu_permissions(&user_roles);
        bug_users.push(json!({
            "id": id,
            "name": name,
            "role": role,
            "roles": user_roles,
            "menus": menus,
        }));
    }

    let mut out = Map::new();
    out.insert("bugs".into(), Value::Array(bugs));
    out.insert("bug_projects".into(), Value::Array(bug_projects));
    out.insert("bug_modules".into(), Value::Array(bug_modules));
    out.insert("bug_users".into(), Value::Array(bug_users));
    Ok(out)
}

fn parse_int_val(val: &Value) -> Result<i64, DefectError> {
    match val {
        Value::Bool(_) => Err(DefectError::BadRequest("缺陷参数无效".to_string())),
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| DefectError::BadRequest("缺陷参数无效".to_string())),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| DefectError::BadRequest("缺陷参数无效".to_string())),
        _ => Err(DefectError::BadRequest("缺陷参数无效".to_string())),
    }
}

fn parse_optional_int_val(val: Option<&Value>) -> Result<Option<i64>, DefectError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::Number(n)) if n.as_i64() == Some(0) => Ok(None),
        Some(other) => parse_int_val(other).map(Some),
    }
}

fn val_to_str(val: Option<&Value>, default: &str) -> String {
    match val {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn assigned(
    conn: &Connection,
    body: &Map<String, Value>,
    bug_id: Option<i64>,
    creator_id: Option<i64>,
) -> Result<Vec<(i64, &'static str)>, DefectError> {
    let current = match bug_id {
        Some(bid) => members_typed(conn, bid).map_err(|e| DefectError::Internal(e.to_string()))?,
        None => Vec::new(),
    };

    let dev_ids: Vec<i64> = if let Some(raw) = body.get("developers") {
        let Some(arr) = raw.as_array() else {
            return Err(DefectError::BadRequest(
                "请至少指定一名研发人员".to_string(),
            ));
        };
        if arr.is_empty() {
            return Err(DefectError::BadRequest(
                "请至少指定一名研发人员".to_string(),
            ));
        }
        let mut set = BTreeSet::new();
        for item in arr {
            if item.is_boolean() {
                return Err(DefectError::BadRequest("人员参数无效".to_string()));
            }
            let uid = parse_int_val(item)
                .map_err(|_| DefectError::BadRequest("人员参数无效".to_string()))?;
            set.insert(uid);
        }
        set.into_iter().collect()
    } else {
        let existing: Vec<i64> = current
            .iter()
            .filter(|p| p.assignment_role == "developer")
            .map(|p| p.id)
            .collect();
        if existing.is_empty() {
            return Err(DefectError::BadRequest(
                "请至少指定一名研发人员".to_string(),
            ));
        }
        existing
    };

    let mut result = Vec::with_capacity(dev_ids.len() + 1);
    for uid in dev_ids {
        let valid: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM users WHERE id=?1 AND deleted_at IS NULL \
                 AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='dev')",
                params![uid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| DefectError::Internal(e.to_string()))?;
        if valid.is_none() {
            return Err(DefectError::BadRequest("请选择有效的研发账号".to_string()));
        }
        result.push((uid, "developer"));
    }

    let creator = match creator_id {
        Some(cid) => cid,
        None => {
            let bid = bug_id.ok_or_else(|| DefectError::BadRequest("缺陷参数无效".to_string()))?;
            conn.query_row(
                "SELECT created_by FROM bugs WHERE id=?1",
                params![bid],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| DefectError::Internal(e.to_string()))?
        }
    };
    result.push((creator, "tester"));
    Ok(result)
}

#[allow(clippy::type_complexity)]
fn fields(
    conn: &Connection,
    body: &Map<String, Value>,
    old: Option<&BugRow>,
) -> Result<(i64, Option<i64>, String, String, String, Option<String>), DefectError> {
    let title = if body.contains_key("title") {
        val_to_str(body.get("title"), "").trim().to_string()
    } else if let Some(o) = old {
        o.title.trim().to_string()
    } else {
        String::new()
    };
    let description = if body.contains_key("description") {
        val_to_str(body.get("description"), "").trim().to_string()
    } else if let Some(o) = old {
        o.description.trim().to_string()
    } else {
        String::new()
    };
    let severity = if body.contains_key("severity") {
        body.get("severity")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    } else if let Some(o) = old {
        o.severity.clone()
    } else {
        "一般".to_string()
    };

    if title.is_empty()
        || ((old.is_none() || body.contains_key("title")) && title.chars().count() > 100)
    {
        return Err(DefectError::BadRequest(
            "缺陷标题必填且不能超过100字".to_string(),
        ));
    }
    if (old.is_none() || body.contains_key("description")) && description.chars().count() > 2000 {
        return Err(DefectError::BadRequest(
            "缺陷说明不能超过2000字".to_string(),
        ));
    }
    if !SEVERITIES.contains(&severity.as_str()) {
        return Err(DefectError::BadRequest(
            "程度只能选择严重、一般或轻微".to_string(),
        ));
    }

    let project_id = if let Some(v) = body.get("project_id") {
        parse_int_val(v)?
    } else if let Some(o) = old {
        o.project_id
    } else {
        return Err(DefectError::BadRequest("请选择实际项目".to_string()));
    };

    let project_name: Option<String> = conn
        .query_row(
            "SELECT name FROM projects WHERE id=?1",
            params![project_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DefectError::Internal(e.to_string()))?;
    let Some(project_name) = project_name else {
        return Err(DefectError::BadRequest("请选择实际项目".to_string()));
    };
    if old.is_none() && project_name == "默认项目" {
        return Err(DefectError::BadRequest("请选择实际项目".to_string()));
    }

    let module_id = if body.contains_key("module_id") {
        parse_optional_int_val(body.get("module_id"))?
    } else if let Some(o) = old {
        if project_id != o.project_id {
            None
        } else {
            o.module_id
        }
    } else {
        None
    };

    if let Some(mid) = module_id {
        let valid: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM modules WHERE id=?1 AND project_id=?2",
                params![mid, project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| DefectError::Internal(e.to_string()))?;
        if valid.is_none() {
            return Err(DefectError::BadRequest("模块不属于所选项目".to_string()));
        }
    }

    let due = if body.contains_key("due_date") {
        match body.get("due_date") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => {
                NaiveDate::parse_from_str(s, "%Y-%m-%d")
                    .map_err(|_| DefectError::BadRequest("缺陷参数无效".to_string()))?;
                Some(s.clone())
            }
            Some(_) => return Err(DefectError::BadRequest("缺陷参数无效".to_string())),
        }
    } else {
        old.and_then(|o| o.due_date.clone())
    };

    Ok((project_id, module_id, title, description, severity, due))
}

fn save_images(conn: &Connection, bug_id: i64, raw: &Value) -> Result<(), DefectError> {
    let Some(images) = raw.as_array() else {
        return Err(DefectError::BadRequest(
            "每个缺陷最多添加5张图片".to_string(),
        ));
    };
    if images.len() > 5 {
        return Err(DefectError::BadRequest(
            "每个缺陷最多添加5张图片".to_string(),
        ));
    }

    let mut keep: HashSet<i64> = HashSet::new();
    let mut uploads: Vec<(i64, String, String, Vec<u8>)> = Vec::new();

    for image in images {
        let Some(obj) = image.as_object() else {
            return Err(DefectError::BadRequest("图片参数无效".to_string()));
        };
        if let Some(id_val) = obj.get("id") {
            let Some(image_id) = id_val.as_i64() else {
                return Err(DefectError::BadRequest("图片不属于该缺陷".to_string()));
            };
            if keep.contains(&image_id) {
                return Err(DefectError::BadRequest("图片不属于该缺陷".to_string()));
            }
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM bug_images WHERE id=?1 AND bug_id=?2",
                    params![image_id, bug_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| DefectError::Internal(e.to_string()))?;
            if exists.is_none() {
                return Err(DefectError::BadRequest("图片不属于该缺陷".to_string()));
            }
            keep.insert(image_id);
            continue;
        }

        let data_url = obj.get("data_url").and_then(Value::as_str).unwrap_or("");
        if data_url.len() > 7 * 1024 * 1024 {
            return Err(DefectError::BadRequest("单张图片不能超过5MB".to_string()));
        }
        let Some((header, encoded)) = data_url.split_once(',') else {
            return Err(DefectError::BadRequest(
                "仅支持有效的PNG、JPEG、GIF或WebP图片".to_string(),
            ));
        };
        let mime = header
            .strip_prefix("data:")
            .and_then(|s| s.strip_suffix(";base64"))
            .unwrap_or("");
        if header != format!("data:{mime};base64")
            || !matches!(
                mime,
                "image/png" | "image/jpeg" | "image/gif" | "image/webp"
            )
        {
            return Err(DefectError::BadRequest(
                "仅支持有效的PNG、JPEG、GIF或WebP图片".to_string(),
            ));
        }
        let data = STANDARD.decode(encoded.as_bytes()).map_err(|_| {
            DefectError::BadRequest("仅支持有效的PNG、JPEG、GIF或WebP图片".to_string())
        })?;
        let valid_magic = match mime {
            "image/png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
            "image/jpeg" => data.starts_with(&[0xff, 0xd8, 0xff]),
            "image/gif" => data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a"),
            "image/webp" => data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP",
            _ => false,
        };
        if !valid_magic {
            return Err(DefectError::BadRequest(
                "仅支持有效的PNG、JPEG、GIF或WebP图片".to_string(),
            ));
        }
        if data.len() > 5 * 1024 * 1024 {
            return Err(DefectError::BadRequest("单张图片不能超过5MB".to_string()));
        }
        let raw_name = val_to_str(obj.get("name"), "图片");
        let name: String = raw_name.chars().take(200).collect();
        uploads.push((bug_id, name, mime.to_string(), data));
    }

    let existing_ids: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT id FROM bug_images WHERE bug_id=?1")
            .map_err(|e| DefectError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![bug_id], |r| r.get::<_, i64>(0))
            .map_err(|e| DefectError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DefectError::Internal(e.to_string()))?;
        rows
    };

    for img_id in existing_ids {
        if !keep.contains(&img_id) {
            conn.execute("DELETE FROM bug_images WHERE id=?1", params![img_id])
                .map_err(|e| DefectError::Internal(e.to_string()))?;
        }
    }

    let mut stmt = conn
        .prepare("INSERT INTO bug_images(bug_id,name,mime,data) VALUES(?1,?2,?3,?4)")
        .map_err(|e| DefectError::Internal(e.to_string()))?;
    for (bid, name, mime, data) in uploads {
        stmt.execute(params![bid, name, mime, data])
            .map_err(|e| DefectError::Internal(e.to_string()))?;
    }
    Ok(())
}

pub fn save(
    conn: &Connection,
    body: &Map<String, Value>,
    user: &AuthUser,
    bug_id: Option<i64>,
) -> Result<Value, DefectError> {
    let now = db::local_now_iso();
    let (saved_id, action, note) = match bug_id {
        None => {
            let (project, module, title, description, severity, due) = fields(conn, body, None)?;
            let people = assigned(conn, body, None, Some(user.id))?;
            conn.execute(
                "INSERT INTO bugs(project_id,module_id,title,description,severity,due_date,created_by,created_at,updated_at) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![project, module, title, description, severity, due, user.id, now, now],
            )
            .map_err(|e| DefectError::Internal(e.to_string()))?;
            let new_id = conn.last_insert_rowid();
            let mut stmt = conn
                .prepare("INSERT INTO bug_assignees VALUES(?1,?2,?3)")
                .map_err(|e| DefectError::Internal(e.to_string()))?;
            for (uid, role) in people {
                stmt.execute(params![new_id, uid, role])
                    .map_err(|e| DefectError::Internal(e.to_string()))?;
            }
            (new_id, "新建缺陷".to_string(), "等待研发处理".to_string())
        }
        Some(bid) => {
            let old = fetch_bug_row(conn, bid)
                .map_err(|e| DefectError::Internal(e.to_string()))?
                .ok_or_else(|| DefectError::NotFound("缺陷不存在".to_string()))?;
            let people =
                members_typed(conn, bid).map_err(|e| DefectError::Internal(e.to_string()))?;
            let rights = permissions(&old, &people, user);
            if !rights.can_process {
                return Err(DefectError::Forbidden(
                    "只有新建人、相关研发、需求或测试人员可以更新该缺陷".to_string(),
                ));
            }
            let edit_only_keys = [
                "title",
                "description",
                "project_id",
                "module_id",
                "severity",
                "developers",
                "testers",
                "due_date",
                "images",
            ];
            if !rights.can_edit && edit_only_keys.iter().any(|k| body.contains_key(*k)) {
                return Err(DefectError::Forbidden(
                    "当前账号仅能更新处理状态与说明".to_string(),
                ));
            }

            let status = if body.contains_key("status") {
                body.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            } else {
                old.status.clone()
            };
            let transitioning_outcome =
                status != old.status && matches!(status.as_str(), "待验证" | "已关闭" | "已驳回");
            let mut note = if body.contains_key("resolution") {
                val_to_str(body.get("resolution"), "").trim().to_string()
            } else if transitioning_outcome {
                String::new()
            } else {
                old.resolution.trim().to_string()
            };

            if !STATUSES.contains(&status.as_str()) {
                return Err(DefectError::BadRequest("处理状态无效".to_string()));
            }
            if body.contains_key("resolution") && note.chars().count() > 1000 {
                return Err(DefectError::BadRequest(
                    "修复或验证说明不能超过1000字".to_string(),
                ));
            }

            let mut allowed: Vec<&str> = Vec::new();
            if rights.can_develop {
                allowed.extend(["处理中", "待验证"]);
            }
            if rights.can_close {
                allowed.extend(["已关闭", "已驳回"]);
            }
            if !rights.can_edit && !allowed.contains(&status.as_str()) {
                return Err(DefectError::Forbidden(
                    "当前账号不能执行该处理操作".to_string(),
                ));
            }

            if status != old.status && matches!(status.as_str(), "已关闭" | "已驳回") {
                if !rights.can_close {
                    return Err(DefectError::Forbidden(
                        "仅管理员、新建人、需求或测试人员可以验收缺陷".to_string(),
                    ));
                }
                if !user.has_role("admin") && old.status != "待验证" {
                    return Err(DefectError::BadRequest(
                        "缺陷提交待验证后才能验收".to_string(),
                    ));
                }
            }

            if transitioning_outcome && note.is_empty() {
                match status.as_str() {
                    "已驳回" => {
                        return Err(DefectError::BadRequest("请填写驳回原因说明".to_string()));
                    }
                    "待验证" => note = "已修复，提交待验证".to_string(),
                    "已关闭" => note = "验收通过".to_string(),
                    _ => {}
                }
            }

            let (project, module, title, description, severity, due) =
                fields(conn, body, Some(&old))?;
            conn.execute(
                "UPDATE bugs SET project_id=?1, module_id=?2, title=?3, description=?4, \
                 severity=?5, due_date=?6, status=?7, resolution=?8, updated_at=?9 WHERE id=?10",
                params![
                    project,
                    module,
                    title,
                    description,
                    severity,
                    due,
                    status,
                    note,
                    now,
                    bid
                ],
            )
            .map_err(|e| DefectError::Internal(e.to_string()))?;

            if body.contains_key("developers") {
                let new_people = assigned(conn, body, Some(bid), None)?;
                conn.execute("DELETE FROM bug_assignees WHERE bug_id=?1", params![bid])
                    .map_err(|e| DefectError::Internal(e.to_string()))?;
                let mut stmt = conn
                    .prepare("INSERT INTO bug_assignees VALUES(?1,?2,?3)")
                    .map_err(|e| DefectError::Internal(e.to_string()))?;
                for (uid, role) in new_people {
                    stmt.execute(params![bid, uid, role])
                        .map_err(|e| DefectError::Internal(e.to_string()))?;
                }
            }

            let action = if status != old.status {
                format!("{} → {}", old.status, status)
            } else {
                "更新缺陷".to_string()
            };
            let event_note = if note.is_empty() && status != old.status && status == "处理中" {
                "开始处理".to_string()
            } else {
                note
            };
            (bid, action, event_note)
        }
    };

    if let Some(images_val) = body.get("images") {
        save_images(conn, saved_id, images_val)?;
    }

    conn.execute(
        "INSERT INTO bug_events(bug_id,user_id,action,note,created_at) VALUES(?1,?2,?3,?4,?5)",
        params![saved_id, user.id, action, note, now],
    )
    .map_err(|e| DefectError::Internal(e.to_string()))?;

    Ok(json!({ "ok": true, "id": saved_id }))
}

pub fn detail(conn: &Connection, bug_id: i64, user: &AuthUser) -> rusqlite::Result<Option<Value>> {
    let Some(row) = fetch_bug_row(conn, bug_id)? else {
        return Ok(None);
    };
    let mut bug = serialize_bug(conn, &row, user)?;

    let images: Vec<Value> = {
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, mime, data FROM bug_images WHERE bug_id=?1 ORDER BY id",
        )?;
        let rows = stmt
            .query_map(params![bug_id], |r| {
                let id: i64 = r.get(0)?;
                let name: String = r.get(1)?;
                let mime: String = r.get(2)?;
                let data: Vec<u8> = r.get(3)?;
                Ok(json!({
                    "id": id,
                    "name": name,
                    "data_url": format!("data:{mime};base64,{}", STANDARD.encode(data)),
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let events: Vec<Value> = {
        let mut stmt = conn.prepare_cached(
            "SELECT e.action, e.note, e.created_at, u.name \
             FROM bug_events e JOIN users u ON u.id=e.user_id \
             WHERE e.bug_id=?1 ORDER BY e.id DESC",
        )?;
        let rows = stmt
            .query_map(params![bug_id], |r| {
                Ok(json!({
                    "action": r.get::<_, String>(0)?,
                    "note": r.get::<_, String>(1)?,
                    "created_at": r.get::<_, String>(2)?,
                    "name": r.get::<_, String>(3)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    bug.insert("images".into(), Value::Array(images));
    bug.insert("events".into(), Value::Array(events));
    Ok(Some(Value::Object(bug)))
}
