//! SQLite WAL connection pool, schema initialization, performance indexes,
//! and idempotent legacy migrations (port of `server.py` database layer).

use std::collections::HashSet;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Local;
use rusqlite::{params, Connection, OptionalExtension};

use crate::auth::{password_hash, unix_now};
use crate::config::{username_regex, AppConfig};
use crate::{crypto, defects, password_policy, reporting, roles, weekly};

const MAX_IDLE_CONNS: usize = 16;

/// Open a SQLite connection tuned for WAL concurrency, foreign keys, 16 MiB page cache, and 64 MiB mmap.
pub fn connect(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "cache_size", -16000)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    let _ = conn.pragma_update(None, "mmap_size", 67_108_864i64);
    let _ = conn.pragma_update(None, "wal_autocheckpoint", 1000);
    Ok(conn)
}

/// Purge expired sessions/challenges, refresh query planner stats, and passively checkpoint WAL.
pub fn run_maintenance(conn: &Connection) -> rusqlite::Result<(usize, usize)> {
    let now = unix_now();
    let purged_tokens = conn.execute(
        "DELETE FROM auth_tokens WHERE expires_at <= ?1",
        params![now],
    )?;
    let purged_challenges = conn.execute(
        "DELETE FROM credential_challenges WHERE expires_at <= ?1",
        params![now],
    )?;
    let _ = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);");
    Ok((purged_tokens, purged_challenges))
}

/// Flush and truncate the WAL journal cleanly during graceful shutdown.
pub fn checkpoint_truncate(conn: &Connection) {
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
}

/// Lightweight, zero-overhead RAII SQLite connection pool reusing open handles & prepared statements.
#[derive(Debug)]
pub struct SqlitePool {
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
}

impl SqlitePool {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            idle: Mutex::new(Vec::with_capacity(MAX_IDLE_CONNS)),
        }
    }

    pub fn get(&self) -> rusqlite::Result<PooledConnection<'_>> {
        let reused = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let conn = match reused {
            Some(c) => c,
            None => connect(&self.path)?,
        };
        Ok(PooledConnection {
            pool: self,
            conn: Some(conn),
        })
    }
}

/// RAII handle returning a SQLite connection to [`SqlitePool`] on drop.
pub struct PooledConnection<'a> {
    pool: &'a SqlitePool,
    conn: Option<Connection>,
}

impl Deref for PooledConnection<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("pooled connection present")
    }
}

impl DerefMut for PooledConnection<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("pooled connection present")
    }
}

impl Drop for PooledConnection<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Ensure no uncommitted transaction leaks into a future borrower.
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            let mut idle = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            if idle.len() < MAX_IDLE_CONNS {
                idle.push(conn);
            }
        }
    }
}

/// Format local wall-clock timestamp with seconds precision (`YYYY-MM-DDTHH:MM:SS`),
/// matching Python `datetime.datetime.now().isoformat(timespec='seconds')`.
pub fn local_now_iso() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Format local calendar date (`YYYY-MM-DD`), matching Python `datetime.date.today().isoformat()`.
pub fn local_today_iso() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

fn table_columns(db: &Connection, table: &str) -> rusqlite::Result<HashSet<String>> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = db.prepare(&sql)?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<HashSet<_>, _>>()?;
    Ok(cols)
}

#[cfg(unix)]
fn tighten_db_permissions(path: &Path) {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{}", path.display(), suffix))
        };
        if candidate.exists() {
            let _ = fs::set_permissions(&candidate, Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn tighten_db_permissions(_path: &Path) {}

/// Initialize the SQLite schema, WAL mode, performance indexes, and idempotent legacy upgrades.
pub fn init_db(path: &Path, config: &AppConfig) -> Result<(), String> {
    let db = connect(path).map_err(|e| format!("Failed to open SQLite database: {e}"))?;
    let _ = db.pragma_update(None, "journal_mode", "WAL");
    init_db_conn(&db, config)?;
    tighten_db_permissions(path);
    Ok(())
}

/// Run idempotent schema initialization and migrations on an open connection.
pub fn init_db_conn(db: &Connection, config: &AppConfig) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);\
         CREATE TABLE IF NOT EXISTS modules(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', UNIQUE(project_id,name));\
         CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL);\
         CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT '待开始', start_date TEXT NOT NULL, end_date TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, accepted_at TEXT, accepted_by INTEGER REFERENCES users(id));\
         CREATE TABLE IF NOT EXISTS deleted_tasks(archive_id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, title TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL, start_date TEXT NOT NULL, end_date TEXT NOT NULL, progress INTEGER NOT NULL, created_at TEXT NOT NULL, project_id INTEGER, module_id INTEGER, accepted_at TEXT, accepted_by INTEGER, project_name TEXT, module_name TEXT, deleted_by INTEGER NOT NULL, deleted_by_name TEXT NOT NULL, deleted_by_username TEXT NOT NULL, deleted_at TEXT NOT NULL);\
         CREATE TABLE IF NOT EXISTS assignments(task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), role TEXT NOT NULL CHECK(role IN ('开发人','验收人')), PRIMARY KEY(task_id,user_id,role));\
         CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), percent INTEGER NOT NULL, note TEXT NOT NULL, update_date TEXT NOT NULL, created_at TEXT NOT NULL);\
         CREATE TABLE IF NOT EXISTS auth_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);\
         CREATE INDEX IF NOT EXISTS auth_tokens_user_id ON auth_tokens(user_id);\
         CREATE INDEX IF NOT EXISTS auth_tokens_expiry ON auth_tokens(expires_at);",
    )
    .map_err(|e| format!("Core schema creation failed: {e}"))?;

    let task_cols = table_columns(db, "tasks").map_err(|e| e.to_string())?;
    if !task_cols.contains("project_id") {
        db.execute(
            "ALTER TABLE tasks ADD COLUMN project_id INTEGER REFERENCES projects(id)",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    if !task_cols.contains("module_id") {
        db.execute(
            "ALTER TABLE tasks ADD COLUMN module_id INTEGER REFERENCES modules(id) ON DELETE SET NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    if !task_cols.contains("accepted_at") {
        db.execute("ALTER TABLE tasks ADD COLUMN accepted_at TEXT", [])
            .map_err(|e| e.to_string())?;
    }
    if !task_cols.contains("accepted_by") {
        db.execute(
            "ALTER TABLE tasks ADD COLUMN accepted_by INTEGER REFERENCES users(id)",
            [],
        )
        .map_err(|e| e.to_string())?;
    }

    let module_cols = table_columns(db, "modules").map_err(|e| e.to_string())?;
    if !module_cols.contains("parent_id") {
        db.execute(
            "ALTER TABLE modules ADD COLUMN parent_id INTEGER REFERENCES modules(id) ON DELETE SET NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    if !module_cols.contains("sort_order") {
        db.execute(
            "ALTER TABLE modules ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    db.execute(
        "CREATE INDEX IF NOT EXISTS modules_project_parent ON modules(project_id, parent_id, sort_order, id)",
        [],
    )
    .map_err(|e| e.to_string())?;

    let user_cols = table_columns(db, "users").map_err(|e| e.to_string())?;
    if !user_cols.contains("deleted_at") {
        db.execute("ALTER TABLE users ADD COLUMN deleted_at TEXT", [])
            .map_err(|e| e.to_string())?;
    }

    db.execute(
        "UPDATE users SET role=CASE WHEN EXISTS(\
            SELECT 1 FROM assignments WHERE user_id=users.id AND role IN ('测试','验收人')\
        ) THEN 'test' ELSE 'dev' END WHERE role='member'",
        [],
    )
    .map_err(|e| e.to_string())?;

    if !user_cols.contains("must_change_password") {
        db.execute(
            "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|e| e.to_string())?;
    }

    roles::init_schema(db).map_err(|e| format!("user_roles migration failed: {e}"))?;

    let user_count: i64 = db
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if user_count == 0 {
        let username = config.bootstrap_admin.username.as_str();
        let name = config.bootstrap_admin.name.as_str();
        if !username_regex().is_match(username) {
            return Err("bootstrap_admin.username 无效".to_string());
        }
        if name.trim().is_empty() || name.chars().count() > 50 {
            return Err("bootstrap_admin.name 无效".to_string());
        }
        let initial_password = match std::env::var("DEVHUB_BOOTSTRAP_PASSWORD") {
            Ok(pw) if !pw.is_empty() => {
                password_policy::validate(&pw)
                    .map_err(|msg| format!("DEVHUB_BOOTSTRAP_PASSWORD invalid: {msg}"))?;
                pw
            }
            _ => username.to_string(),
        };
        db.execute(
            "INSERT INTO users(username,name,role,password_hash,must_change_password) VALUES(?1,?2,'admin',?3,1)",
            params![username, name, password_hash(&initial_password)],
        )
        .map_err(|e| e.to_string())?;
    }

    let has_orphan_task: Option<i64> = db
        .query_row(
            "SELECT 1 FROM tasks WHERE project_id IS NULL LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if has_orphan_task.is_some() {
        let existing_project: Option<i64> = db
            .query_row("SELECT id FROM projects ORDER BY id LIMIT 1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        let project_id = match existing_project {
            Some(id) => id,
            None => {
                db.execute(
                    "INSERT INTO projects(name,description,created_at) VALUES(?1,?2,?3)",
                    params!["默认项目", "", local_now_iso()],
                )
                .map_err(|e| e.to_string())?;
                db.last_insert_rowid()
            }
        };
        db.execute(
            "UPDATE tasks SET project_id=?1 WHERE project_id IS NULL",
            params![project_id],
        )
        .map_err(|e| e.to_string())?;
    }

    let mut pk_stmt = db
        .prepare("PRAGMA table_info(assignments)")
        .map_err(|e| e.to_string())?;
    let pk_count: usize = pk_stmt
        .query_map([], |row| row.get::<_, i64>(5))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .filter(|&pk| pk != 0)
        .count();
    drop(pk_stmt);

    if pk_count != 3 {
        db.execute(
            "CREATE TABLE assignments_v2(\
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,\
                user_id INTEGER NOT NULL REFERENCES users(id),\
                role TEXT NOT NULL CHECK(role IN ('开发人','验收人')),\
                PRIMARY KEY(task_id,user_id,role))",
            [],
        )
        .map_err(|e| e.to_string())?;
        db.execute(
            "INSERT INTO assignments_v2(task_id,user_id,role) \
             SELECT DISTINCT task_id,user_id,CASE WHEN role IN ('测试','验收','验收人') THEN '验收人' ELSE '开发人' END FROM assignments",
            [],
        )
        .map_err(|e| e.to_string())?;
        db.execute("DROP TABLE assignments", [])
            .map_err(|e| e.to_string())?;
        db.execute("ALTER TABLE assignments_v2 RENAME TO assignments", [])
            .map_err(|e| e.to_string())?;
    }

    db.execute(
        "DELETE FROM auth_tokens WHERE expires_at <= ?1",
        params![unix_now()],
    )
    .map_err(|e| e.to_string())?;

    reporting::init_schema(db).map_err(|e| format!("reporting schema failed: {e}"))?;
    weekly::init_schema(db).map_err(|e| format!("weekly schema failed: {e}"))?;
    crypto::init_schema(db).map_err(|e| format!("crypto schema failed: {e}"))?;
    defects::init_schema(db).map_err(|e| format!("defects schema failed: {e}"))?;

    // Composite performance indexes for hot foreign keys and ORDER BY paths.
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS tasks_project_id ON tasks(project_id);\
         CREATE INDEX IF NOT EXISTS tasks_module_id ON tasks(module_id);\
         CREATE INDEX IF NOT EXISTS assignments_user_task ON assignments(user_id, task_id);\
         CREATE INDEX IF NOT EXISTS updates_task_order ON updates(task_id, update_date DESC, id DESC);\
         CREATE INDEX IF NOT EXISTS updates_task_latest ON updates(task_id, created_at DESC, id DESC);\
         CREATE INDEX IF NOT EXISTS report_items_task_user ON report_items(task_id, user_id, submitted_at);\
         CREATE INDEX IF NOT EXISTS bug_images_bug_id ON bug_images(bug_id, id);\
         CREATE INDEX IF NOT EXISTS bug_events_bug_id ON bug_events(bug_id, id DESC);",
    )
    .map_err(|e| format!("Performance index creation failed: {e}"))?;

    Ok(())
}

/// Snapshot a task row into `deleted_tasks` before deletion (port of `server.py::archive_task`).
pub fn archive_task(
    db: &Connection,
    task_id: i64,
    actor_id: i64,
    actor_name: &str,
    actor_username: &str,
    deleted_at: &str,
) -> rusqlite::Result<bool> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
    )> = db
        .query_row(
            "SELECT t.id, t.title, COALESCE(t.description, ''), t.status, t.start_date, t.end_date, \
                    t.progress, t.created_at, t.project_id, t.module_id, t.accepted_at, t.accepted_by, \
                    p.name AS project_name, m.name AS module_name \
             FROM tasks t LEFT JOIN projects p ON p.id=t.project_id \
             LEFT JOIN modules m ON m.id=t.module_id WHERE t.id=?1",
            params![task_id],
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
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            },
        )
        .optional()?;

    let Some((
        id,
        title,
        description,
        status,
        start_date,
        end_date,
        progress,
        created_at,
        project_id,
        module_id,
        accepted_at,
        accepted_by,
        project_name,
        module_name,
    )) = row
    else {
        return Ok(false);
    };

    db.execute(
        "INSERT INTO deleted_tasks(\
            task_id,title,description,status,start_date,end_date,progress,created_at,project_id,module_id,\
            accepted_at,accepted_by,project_name,module_name,deleted_by,deleted_by_name,deleted_by_username,deleted_at\
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        params![
            id,
            title,
            description,
            status,
            start_date,
            end_date,
            progress,
            created_at,
            project_id,
            module_id,
            accepted_at,
            accepted_by,
            project_name,
            module_name,
            actor_id,
            actor_name,
            actor_username,
            deleted_at,
        ],
    )?;
    Ok(true)
}
