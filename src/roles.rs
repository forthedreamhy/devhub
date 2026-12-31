//! Six-role multi-selection model, menu permissions, and SQLite trigger migration
//! (port of `account_roles.py`).

use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{Map, Value};

pub const ORDER: [&str; 6] = [
    "admin",
    "project_manager",
    "dev_manager",
    "dev",
    "product",
    "test",
];

pub const COMMON_MENUS: [&str; 10] = [
    "todos",
    "overview",
    "projects",
    "tasks",
    "bugs",
    "updates",
    "notifications",
    "project-management",
    "availability",
    "weekly-management",
];

pub const ROLE_LABELS: [(&str, &str); 6] = [
    ("admin", "管理员"),
    ("project_manager", "项目经理"),
    ("dev_manager", "研发经理"),
    ("dev", "研发"),
    ("product", "需求"),
    ("test", "测试"),
];

pub fn role_labels_json() -> Value {
    let mut map = Map::new();
    for (k, v) in ROLE_LABELS {
        map.insert(k.to_string(), Value::String(v.to_string()));
    }
    Value::Object(map)
}

pub fn init_schema(db: &Connection) -> rusqlite::Result<()> {
    let schema: Option<String> = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='user_roles'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    let needs_upgrade = schema
        .as_deref()
        .is_some_and(|sql| !sql.contains("project_manager"));

    if needs_upgrade {
        db.execute("DROP TRIGGER IF EXISTS user_roles_insert", [])?;
        db.execute("DROP TRIGGER IF EXISTS user_roles_primary_update", [])?;
        db.execute("ALTER TABLE user_roles RENAME TO user_roles_legacy", [])?;
    }

    db.execute(
        "CREATE TABLE IF NOT EXISTS user_roles(\
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\
            role TEXT NOT NULL CHECK(role IN ('admin','project_manager','dev_manager','dev','product','test')),\
            PRIMARY KEY(user_id,role))",
        [],
    )?;

    if needs_upgrade {
        db.execute("INSERT INTO user_roles SELECT * FROM user_roles_legacy", [])?;
        db.execute("DROP TABLE user_roles_legacy", [])?;
    }

    db.execute(
        "INSERT INTO user_roles(user_id,role) SELECT id,role FROM users \
         WHERE NOT EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id)",
        [],
    )?;

    db.execute(
        "CREATE TRIGGER IF NOT EXISTS user_roles_insert AFTER INSERT ON users BEGIN \
         INSERT INTO user_roles(user_id,role) VALUES(NEW.id,NEW.role); END",
        [],
    )?;

    db.execute(
        "CREATE TRIGGER IF NOT EXISTS user_roles_primary_update AFTER UPDATE OF role ON users \
         WHEN OLD.role<>NEW.role BEGIN DELETE FROM user_roles WHERE user_id=NEW.id; \
         INSERT INTO user_roles(user_id,role) VALUES(NEW.id,NEW.role); END",
        [],
    )?;

    Ok(())
}

pub fn roles(db: &Connection, uid: i64) -> rusqlite::Result<Vec<String>> {
    let mut stmt = db.prepare_cached("SELECT role FROM user_roles WHERE user_id=?1")?;
    let selected: HashSet<String> = stmt
        .query_map(params![uid], |row| row.get::<_, String>(0))?
        .collect::<Result<HashSet<_>, _>>()?;
    Ok(ORDER
        .iter()
        .filter(|r| selected.contains(**r))
        .map(|r| (*r).to_string())
        .collect())
}

/// Batch-load roles for all users in a single SQL query to eliminate N+1 lookups.
pub fn roles_map(db: &Connection) -> rusqlite::Result<std::collections::HashMap<i64, Vec<String>>> {
    let mut stmt = db.prepare_cached("SELECT user_id, role FROM user_roles")?;
    let mut raw: std::collections::HashMap<i64, HashSet<String>> = std::collections::HashMap::new();
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let uid: i64 = r.get(0)?;
        let role: String = r.get(1)?;
        raw.entry(uid).or_default().insert(role);
    }
    Ok(raw
        .into_iter()
        .map(|(uid, selected)| {
            let ordered = ORDER
                .iter()
                .filter(|r| selected.contains(**r))
                .map(|r| (*r).to_string())
                .collect();
            (uid, ordered)
        })
        .collect())
}

pub fn has(user_roles: &[String], role: &str) -> bool {
    user_roles.iter().any(|r| r == role)
}

pub fn menu_permissions(user_roles: &[String]) -> Vec<String> {
    if !ORDER.iter().any(|r| has(user_roles, r)) {
        return Vec::new();
    }
    let mut menus: Vec<String> = COMMON_MENUS.iter().map(|m| (*m).to_string()).collect();
    if has(user_roles, "admin") {
        menus.push("users".to_string());
    }
    menus
}

pub fn can_view(user_roles: &[String], menu: &str) -> bool {
    menu_permissions(user_roles).iter().any(|m| m == menu)
}

pub fn parse(body: &Map<String, Value>, current: Option<&[String]>) -> Result<Vec<String>, String> {
    let values: Vec<String> = if let Some(raw_roles) = body.get("roles") {
        let arr = raw_roles.as_array().ok_or_else(|| {
            "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string()
        })?;
        if arr.is_empty() || arr.len() > ORDER.len() {
            return Err(
                "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string(),
            );
        }
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string()
            })?;
            if !ORDER.contains(&s) {
                return Err(
                    "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试"
                        .to_string(),
                );
            }
            parsed.push(s.to_string());
        }
        parsed
    } else if let Some(raw_role) = body.get("role") {
        let s = raw_role.as_str().ok_or_else(|| {
            "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string()
        })?;
        if !ORDER.contains(&s) {
            return Err(
                "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string(),
            );
        }
        vec![s.to_string()]
    } else if let Some(curr) = current {
        if curr.is_empty() {
            return Err(
                "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string(),
            );
        }
        curr.to_vec()
    } else {
        return Err(
            "请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试".to_string(),
        );
    };

    if body.contains_key("roles") && body.contains_key("role") {
        let single_role = body.get("role").and_then(Value::as_str);
        if single_role.is_none_or(|r| !values.iter().any(|v| v == r)) {
            return Err("角色参数不一致".to_string());
        }
    }

    Ok(ORDER
        .iter()
        .filter(|r| values.iter().any(|v| v == *r))
        .map(|r| (*r).to_string())
        .collect())
}

pub fn save(db: &Connection, uid: i64, values: &[String]) -> rusqlite::Result<()> {
    db.execute("DELETE FROM user_roles WHERE user_id=?1", params![uid])?;
    let mut stmt = db.prepare("INSERT INTO user_roles(user_id,role) VALUES(?1,?2)")?;
    for role in values {
        stmt.execute(params![uid, role])?;
    }
    Ok(())
}
