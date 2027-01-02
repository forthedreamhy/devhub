//! Comprehensive black-box compatibility tests covering Phases 2–5:
//! account roles, menu permissions, projects/modules/tasks, task validation,
//! reporting, weekly reports, pure-Rust .xlsx export, defects & images,
//! developer availability, legacy migrations, and Python-DB cross-compatibility.

use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use chrono::{Duration, Utc};
use devhub::config::AppConfig;
use devhub::crypto::ChallengeResponse;
use devhub::{
    auth, build_router, crypto, db, defects, reporting, roles, task_validation, weekly,
    weekly_export, AppState,
};
use http_body_util::BodyExt;
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rusqlite::params;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use zip::ZipArchive;

fn shared_key() -> Arc<RsaPrivateKey> {
    static KEY: OnceLock<Arc<RsaPrivateKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(RsaPrivateKey::new(&mut OsRng, 2048).expect("test RSA key")))
        .clone()
}

struct TestApp {
    _dir: TempDir,
    state: AppState,
    admin_token: String,
    project_id: i64,
    module_id: i64,
    dev1_id: i64,
    dev2_id: i64,
    tester_id: i64,
}

impl TestApp {
    async fn seeded() -> Self {
        let dir = TempDir::new().expect("temp dir");
        let db_path = dir.path().join("project.db");
        let mut config = AppConfig::default();
        config.login_encryption.private_key_file = dir.path().join("login.pem");
        db::init_db(&db_path, &config).expect("init_db");

        // Clear forced password change on bootstrap admin and seed core users/project/module.
        {
            let conn = db::connect(&db_path).expect("connect");
            let admin_pw = auth::password_hash("AdminPass123!");
            let member_pw = auth::password_hash("Member123!");
            conn.execute(
                "UPDATE users SET password_hash=?1, must_change_password=0 WHERE id=1",
                params![admin_pw],
            )
            .unwrap();
            for (uname, name, role) in [
                ("zhangsan", "张三", "dev"),
                ("lisi", "李四", "dev"),
                ("wangwu", "王五", "dev"),
                ("zhaoliu", "赵六", "test"),
            ] {
                conn.execute(
                    "INSERT INTO users(username,name,role,password_hash,must_change_password) VALUES(?1,?2,?3,?4,0)",
                    params![uname, name, role, member_pw],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO projects(name,description,created_at) VALUES('测试项目','初始项目',?1)",
                params![db::local_now_iso()],
            )
            .unwrap();
            let project_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO modules(project_id,name,description) VALUES(?1,'核心模块','')",
                params![project_id],
            )
            .unwrap();
        }

        let static_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let state = AppState::with_key(config, db_path, static_root, shared_key());
        let mut app = Self {
            _dir: dir,
            state,
            admin_token: String::new(),
            project_id: 1,
            module_id: 1,
            dev1_id: 2,
            dev2_id: 3,
            tester_id: 5,
        };
        app.admin_token = app.login_ok("admin", "AdminPass123!").await;
        app
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let router = build_router(self.state.clone());
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = router.oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    async fn get(&self, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
        let (status, _, bytes) = self.send(Method::GET, uri, token, None).await;
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn post(&self, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
        let (status, _, bytes) = self.send(Method::POST, uri, token, Some(body)).await;
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn encrypt(&self, payload: Value) -> Value {
        let (status, ch_val) = self.get("/api/auth/public-key", None).await;
        assert_eq!(status, StatusCode::OK);
        let ch: ChallengeResponse = serde_json::from_value(ch_val).unwrap();
        crypto::encrypt_for_test(&ch, &payload).unwrap()
    }

    async fn login(&self, username: &str, password: &str) -> (StatusCode, Value) {
        let env = self
            .encrypt(json!({ "username": username, "password": password }))
            .await;
        self.post("/api/login", None, env).await
    }

    async fn login_ok(&self, username: &str, password: &str) -> String {
        let (status, res) = self.login(username, password).await;
        assert_eq!(status, StatusCode::OK, "login failed for {username}: {res}");
        res["token"].as_str().unwrap().to_string()
    }

    async fn create_user(&self, username: &str, name: &str, roles_val: Value) -> (i64, String) {
        let enc_pw = self.encrypt(json!({ "password": "Secret123!" })).await;
        let (status, res) = self
            .post(
                "/api/users",
                Some(&self.admin_token),
                json!({
                    "username": username,
                    "name": name,
                    "roles": roles_val,
                    "encrypted_password": enc_pw
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "create_user failed: {res}");
        let id = res["id"].as_i64().unwrap();
        let token = self.login_ok(username, "Secret123!").await;
        (id, token)
    }

    async fn create_task_for(&self, dev_id: i64, project_id: i64, module_id: i64) -> i64 {
        let today = db::local_today_iso();
        let (status, res) = self
            .post(
                "/api/tasks",
                Some(&self.admin_token),
                json!({
                    "title": "研发任务_A1",
                    "description": "任务说明",
                    "project_id": project_id,
                    "module_id": module_id,
                    "start_date": today,
                    "end_date": today,
                    "developers": [dev_id],
                    "reviewers": []
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "create_task failed: {res}");
        let (_, data) = self.get("/api/data", Some(&self.admin_token)).await;
        data["tasks"][0]["id"].as_i64().unwrap()
    }
}

#[tokio::test]
async fn account_roles_multi_select_immediate_permissions_and_four_role_upgrade() {
    let app = TestApp::seeded().await;
    let (uid, client) = app
        .create_user("hybrid", "多角色人员", json!(["test", "dev", "dev"]))
        .await;

    let (_, me) = app.get("/api/me", Some(&client)).await;
    assert_eq!(me["user"]["roles"], json!(["dev", "test"]));
    assert_eq!(
        app.get("/api/data?task_scope=all", Some(&client)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/users", Some(&client)).await.0,
        StatusCode::FORBIDDEN
    );

    // Grant admin role -> takes effect immediately on existing token
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "roles": ["admin", "dev", "test"] })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(app.get("/api/users", Some(&client)).await.0, StatusCode::OK);
    // Cannot remove own admin role
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&client),
            json!({ "roles": ["dev", "test"] })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Admin removes admin/dev roles -> immediate effect
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "roles": ["product", "test"] })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/users", Some(&client)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.get("/api/data?task_scope=all", Some(&client)).await.0,
        StatusCode::FORBIDDEN
    );

    // Editing name without roles retains existing roles
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "name": "仅修改姓名" })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/me", Some(&client)).await.1["user"]["roles"],
        json!(["product", "test"])
    );

    // Plaintext password rejected; encrypted reset revokes target user's sessions
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "password": "Updated123!" })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let enc_pw = app.encrypt(json!({ "password": "Updated123!" })).await;
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "encrypted_password": enc_pw })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/data", Some(&client)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let renewed = app.login_ok("hybrid", "Updated123!").await;

    // Invalid role payloads rejected atomically
    for bad in [
        json!([]),
        json!(null),
        json!("dev"),
        json!(["unknown"]),
        json!([true]),
    ] {
        assert_eq!(
            app.post(
                &format!("/api/users/{uid}"),
                Some(&app.admin_token),
                json!({ "roles": bad, "name": "不能保存" })
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }

    // Legacy 4-role user_roles table upgrades losslessly
    {
        let conn = app.state.connect().unwrap();
        conn.execute("DROP TRIGGER user_roles_insert", []).unwrap();
        conn.execute("DROP TRIGGER user_roles_primary_update", [])
            .unwrap();
        conn.execute("ALTER TABLE user_roles RENAME TO old_roles", [])
            .unwrap();
        conn.execute(
            "CREATE TABLE user_roles(user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,\
             role TEXT CHECK(role IN ('admin','dev','product','test')),PRIMARY KEY(user_id,role))",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO user_roles SELECT * FROM old_roles", [])
            .unwrap();
        conn.execute("DROP TABLE old_roles", []).unwrap();
    }
    db::init_db(&app.state.db_path, &app.state.config).unwrap();
    db::init_db(&app.state.db_path, &app.state.config).unwrap();
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}"),
            Some(&app.admin_token),
            json!({ "roles": ["project_manager", "dev_manager", "dev", "test"] })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/me", Some(&renewed)).await.1["user"]["roles"],
        json!(["project_manager", "dev_manager", "dev", "test"])
    );

    // Delete account revokes sessions and reserves username (409 on reuse)
    assert_eq!(
        app.post(
            &format!("/api/users/{uid}/delete"),
            Some(&app.admin_token),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/data", Some(&renewed)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let enc_pw2 = app.encrypt(json!({ "password": "Secret123!" })).await;
    assert_eq!(
        app.post(
            "/api/users",
            Some(&app.admin_token),
            json!({ "username": "hybrid", "name": "重名", "roles": ["dev"], "encrypted_password": enc_pw2 })
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn menu_access_all_six_roles_and_shared_read_permissions() {
    let app = TestApp::seeded().await;
    let _tid = app
        .create_task_for(app.dev1_id, app.project_id, app.module_id)
        .await;
    let now = auth::unix_now();
    let due_iso = (Utc::now() + Duration::hours(1)).to_rfc3339();
    let start_iso = (Utc::now() - Duration::minutes(1)).to_rfc3339();

    let (st, report) = app
        .post(
            "/api/report-requests",
            Some(&app.admin_token),
            json!({
                "title": "全员汇报",
                "project_id": app.project_id,
                "starts_at": start_iso,
                "due_at": due_iso
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let report_id = report["id"].as_i64().unwrap();

    let (st, weekly_req) = app
        .post(
            "/api/weekly-requests",
            Some(&app.admin_token),
            json!({
                "title": "周报",
                "week_start": "2026-10-19",
                "week_end": "2026-10-25",
                "due_at": due_iso
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let weekly_id = weekly_req["id"].as_i64().unwrap();
    let _ = now;

    for role in &roles::ORDER[1..] {
        let (_, token) = app
            .create_user(&format!("menu_{role}"), "菜单测试", json!([role]))
            .await;
        let (_, me) = app.get("/api/me", Some(&token)).await;
        assert_eq!(me["user"]["menus"], json!(roles::COMMON_MENUS));

        for path in [
            "/api/todos".to_string(),
            "/api/bugs".to_string(),
            "/api/notifications".to_string(),
            format!("/api/weekly-requests/{weekly_id}"),
            format!("/api/report-requests/{report_id}"),
            "/api/developer-availability?start=2030-01-01&end=2030-01-02".to_string(),
        ] {
            assert_eq!(
                app.get(&path, Some(&token)).await.0,
                StatusCode::OK,
                "role={role}, path={path}"
            );
        }

        assert_eq!(
            app.get("/api/users", Some(&token)).await.0,
            StatusCode::FORBIDDEN
        );
        for write_path in [
            "/api/projects",
            "/api/tasks",
            "/api/weekly-requests",
            "/api/report-requests",
            "/api/weekly-requests/export",
        ] {
            assert_eq!(
                app.post(write_path, Some(&token), json!({})).await.0,
                StatusCode::FORBIDDEN,
                "role={role}, write_path={write_path}"
            );
        }
    }
}

#[tokio::test]
async fn projects_modules_tasks_validation_acceptance_and_archive() {
    let app = TestApp::seeded().await;
    let dev1 = app.login_ok("zhangsan", "Member123!").await;
    let dev2 = app.login_ok("lisi", "Member123!").await;
    let tester = app.login_ok("zhaoliu", "Member123!").await;

    // Project CRUD + duplicate conflict
    let (st, proj) = app
        .post(
            "/api/projects",
            Some(&app.admin_token),
            json!({ "name": "核心平台", "description": "描述" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let pid = proj["id"].as_i64().unwrap();
    assert_eq!(
        app.post(
            "/api/projects",
            Some(&app.admin_token),
            json!({ "name": "核心平台" })
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Module CRUD + duplicate conflict
    let (st, mod_res) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&app.admin_token),
            json!({ "name": "鉴权模块", "description": "OAuth" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mid = mod_res["id"].as_i64().unwrap();
    assert_eq!(
        app.post(
            &format!("/api/projects/{pid}/modules"),
            Some(&app.admin_token),
            json!({ "name": "鉴权模块" })
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Task validation allowlist (including Chinese, ASCII, punctuation; rejecting spaces/emoji/default project)
    assert!(task_validation::validate("〇㐀繁體中文-A_9", "说明-_.,@*+#&，。、\\/[]【】").is_ok());
    for bad in ["包含 空格", "末尾\n", "名称.1", "emoji😀"] {
        assert!(task_validation::validate(bad, "").is_err());
    }

    let today = db::local_today_iso();
    // Missing module rejected
    assert_eq!(
        app.post(
            "/api/tasks",
            Some(&app.admin_token),
            json!({
                "title": "任务-A_1",
                "project_id": pid,
                "start_date": today,
                "end_date": today,
                "developers": [app.dev1_id],
                "reviewers": [app.tester_id]
            })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Create valid task with developer + reviewer
    assert_eq!(
        app.post(
            "/api/tasks",
            Some(&app.admin_token),
            json!({
                "title": "任务-A_1",
                "description": "中文Abc09-_.,@*+#&，。、\\/[]【】",
                "project_id": pid,
                "module_id": mid,
                "start_date": today,
                "end_date": today,
                "developers": [app.dev1_id],
                "reviewers": [app.tester_id]
            })
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, data) = app.get("/api/data", Some(&app.admin_token)).await;
    let tid = data["tasks"][0]["id"].as_i64().unwrap();

    // Unassigned dev2 can read task_scope=all, but cannot update (403)
    assert_eq!(
        app.get("/api/data?task_scope=all", Some(&dev2)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev2),
            json!({ "percent": 50, "note": "越权更新" })
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.get("/api/data?task_scope=all", Some(&tester)).await.0,
        StatusCode::FORBIDDEN
    );

    // Progress note > 200 chars rejected
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev1),
            json!({ "percent": 40, "note": "字".repeat(201) })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Developer marks 100% -> reviewer accepts -> double accept 409 -> reopen clears acceptance
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev1),
            json!({ "percent": 100, "note": "已完成开发" })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(&format!("/api/tasks/{tid}/accept"), Some(&dev1), json!({}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/accept"),
            Some(&tester),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/accept"),
            Some(&tester),
            json!({})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Reopening clears accepted_at
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev1),
            json!({ "percent": 80, "note": "回退返工" })
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, data_after) = app.get("/api/data", Some(&app.admin_token)).await;
    assert_eq!(data_after["tasks"][0]["status"], "进行中");
    assert!(data_after["tasks"][0]["accepted_at"].is_null());

    // Delete module retains task with module_id=null
    assert_eq!(
        app.post(
            &format!("/api/modules/{mid}/delete"),
            Some(&app.admin_token),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, data_mod_del) = app.get("/api/data", Some(&app.admin_token)).await;
    assert!(data_mod_del["tasks"][0]["module_id"].is_null());

    // Delete task archives to /api/deleted-tasks
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/delete"),
            Some(&app.admin_token),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (st, archived) = app.get("/api/deleted-tasks", Some(&app.admin_token)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(archived["deleted_tasks"].as_array().unwrap().len(), 1);
    assert_eq!(archived["deleted_tasks"][0]["task_id"], tid);
}

#[tokio::test]
async fn reporting_weekly_todos_and_ooxml_xlsx_export() {
    let app = TestApp::seeded().await;
    let dev1 = app.login_ok("zhangsan", "Member123!").await;
    let dev2 = app.login_ok("lisi", "Member123!").await;
    let dev3 = app.login_ok("wangwu", "Member123!").await;
    let tester = app.login_ok("zhaoliu", "Member123!").await;

    // Create project + module + task assigned to dev1 (both dev & reviewer) and dev2
    let (_, proj) = app
        .post(
            "/api/projects",
            Some(&app.admin_token),
            json!({ "name": "汇报项目" }),
        )
        .await;
    let pid = proj["id"].as_i64().unwrap();
    let (_, mod_res) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&app.admin_token),
            json!({ "name": "汇报模块" }),
        )
        .await;
    let mid = mod_res["id"].as_i64().unwrap();
    let tid = app.create_task_for(app.dev1_id, pid, mid).await;
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}"),
            Some(&app.admin_token),
            json!({ "developers": [app.dev1_id, app.dev2_id], "reviewers": [app.dev1_id] })
        )
        .await
        .0,
        StatusCode::OK
    );

    // Timezone equivalence check: +08:00 vs Z
    assert_eq!(
        reporting::parse_time_str("2026-10-26T08:00:00+08:00").unwrap(),
        reporting::parse_time_str("2026-10-26T00:00:00Z").unwrap()
    );
    assert_eq!(
        reporting::parse_time_str("2026-10-26T08:00").unwrap(),
        reporting::parse_time_str("2026-10-26T00:00:00Z").unwrap()
    );

    // Publish project-scoped report: dev1 counted once despite dual role
    let start_iso = (Utc::now() - Duration::minutes(1)).to_rfc3339();
    let due_iso = (Utc::now() + Duration::hours(1)).to_rfc3339();
    let (st, pub_res) = app
        .post(
            "/api/report-requests",
            Some(&app.admin_token),
            json!({
                "title": "本轮进度汇报",
                "project_id": pid,
                "starts_at": start_iso,
                "due_at": due_iso,
                "note": "说明阻塞"
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub_res["recipient_count"], 2);
    assert_eq!(pub_res["required_count"], 2);
    let report_id = pub_res["id"].as_i64().unwrap();

    // Admin progress update does NOT complete dev1's personal report item
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&app.admin_token),
            json!({ "percent": 15, "note": "管理员调整" })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/notifications", Some(&dev1)).await.1["notifications"][0]["pending_count"],
        1
    );

    // dev1 submits update with empty note -> rejected because active report pending
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev1),
            json!({ "percent": 30, "note": "" })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // dev1 submits with note -> completes dev1's report while dev2 still pending
    assert_eq!(
        app.post(
            &format!("/api/tasks/{tid}/updates"),
            Some(&dev1),
            json!({ "percent": 30, "note": "已完成联调" })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/notifications", Some(&dev1)).await.1["notifications"][0]["pending_count"],
        0
    );
    assert_eq!(
        app.get("/api/notifications", Some(&dev2)).await.1["notifications"][0]["pending_count"],
        1
    );
    assert_eq!(
        app.post(
            &format!("/api/report-requests/{report_id}/read"),
            Some(&dev1),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );

    // Weekly reports: 2 weeks, duplicate display names, formula-like & long lossless text
    let (st, w1) = app
        .post(
            "/api/weekly-requests",
            Some(&app.admin_token),
            json!({
                "title": "第一周周报",
                "week_start": "2026-10-19",
                "week_end": "2026-10-25",
                "due_at": due_iso
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(w1["recipient_count"], 3);
    let w1_id = w1["id"].as_i64().unwrap();

    let (st, w2) = app
        .post(
            "/api/weekly-requests",
            Some(&app.admin_token),
            json!({
                "title": "第二周周报",
                "week_start": "2026-10-26",
                "week_end": "2026-11-01",
                "due_at": due_iso
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let w2_id = w2["id"].as_i64().unwrap();

    // Non-dev cannot submit weekly report (403); dev1 sees unified todos
    assert_eq!(
        app.post(
            &format!("/api/weekly-requests/{w1_id}/submit"),
            Some(&tester),
            json!({ "content": "越权" })
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, dev1_todos) = app.get("/api/todos", Some(&dev1)).await;
    let kinds: std::collections::HashSet<&str> = dev1_todos["todos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains("dev_task"));
    assert!(kinds.contains("weekly"));
    assert!(kinds.contains("progress_report"));

    // Incomplete weekly export blocked with 400
    assert_eq!(
        app.post(
            "/api/weekly-requests/export",
            Some(&app.admin_token),
            json!({ "request_ids": [w1_id] })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Submit long formula-looking content with XML special chars, emoji, and _x0041_
    let long_text = format!(
        "=HYPERLINK(\"bad\")\n{}",
        "中文 < & > 😀 _x0041_\n".repeat(400)
    );
    let trimmed_long = long_text.trim().to_string();
    assert_eq!(
        app.post(
            &format!("/api/weekly-requests/{w1_id}/submit"),
            Some(&dev1),
            json!({ "content": trimmed_long })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(
            &format!("/api/weekly-requests/{w1_id}/submit"),
            Some(&dev2),
            json!({ "content": "完成核心接口开发。\n2. 补充回归测试。" })
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(
            &format!("/api/weekly-requests/{w1_id}/submit"),
            Some(&dev3),
            json!({ "content": "完成排期与文档。" })
        )
        .await
        .0,
        StatusCode::OK
    );
    for tok in [&dev1, &dev2, &dev3] {
        assert_eq!(
            app.post(
                &format!("/api/weekly-requests/{w2_id}/submit"),
                Some(tok),
                json!({ "content": "第二周完成验收" })
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    // Rename dev1 & dev2 to same display name and remove one assignment per week to test union & "未下发"
    {
        let conn = app.state.connect().unwrap();
        conn.execute("UPDATE users SET name='同名' WHERE id IN (2,3)", [])
            .unwrap();
        conn.execute(
            "DELETE FROM weekly_entries WHERE request_id=?1 AND user_id=4",
            params![w1_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM weekly_entries WHERE request_id=?1 AND user_id=2",
            params![w2_id],
        )
        .unwrap();
    }

    // Export in reverse order with duplicate ID -> sorted ascending & deduplicated
    let (status, headers, xlsx_bytes) = app
        .send(
            Method::POST,
            "/api/weekly-requests/export",
            Some(&app.admin_token),
            Some(json!({ "request_ids": [w2_id, w1_id, w1_id] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("spreadsheetml.sheet"));
    assert!(headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("filename*=UTF-8''"));

    // Parse ZIP + XML and verify every cell, lossless chunk reassembly, no formulas, and Print_Titles
    let mut zip = ZipArchive::new(Cursor::new(xlsx_bytes)).expect("valid xlsx zip");
    let mut workbook_xml = String::new();
    zip.by_name("xl/workbook.xml")
        .unwrap()
        .read_to_string(&mut workbook_xml)
        .unwrap();
    assert!(workbook_xml.contains("_xlnm.Print_Titles"));
    assert!(workbook_xml.contains("_xlnm.Print_Area"));

    let mut sheet_xml = String::new();
    zip.by_name("xl/worksheets/sheet1.xml")
        .unwrap()
        .read_to_string(&mut sheet_xml)
        .unwrap();
    assert!(sheet_xml.contains(r#"topLeftCell="B2""#));
    assert!(!sheet_xml.contains("<f>"));

    // Extract rows of inlineStr text cells with quick-xml
    let mut reader = Reader::from_str(&sheet_xml);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut in_t = false;
    let mut cur_text = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"row" => {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"ht" {
                            let ht: f64 =
                                std::str::from_utf8(&attr.value).unwrap().parse().unwrap();
                            assert!(ht <= 409.5, "row height exceeded 409: {ht}");
                        }
                    }
                    cur_row = Vec::new();
                }
                b"t" => {
                    in_t = true;
                    cur_text.clear();
                }
                _ => {}
            },
            Ok(Event::Text(e)) if in_t => {
                let raw = std::str::from_utf8(e.as_ref()).unwrap();
                cur_text.push_str(raw);
            }
            Ok(Event::GeneralRef(e)) if in_t => {
                let entity = std::str::from_utf8(e.as_ref()).unwrap();
                let decoded = match entity {
                    "lt" => "<",
                    "gt" => ">",
                    "amp" => "&",
                    "quot" => "\"",
                    "apos" => "'",
                    other => panic!("unexpected XML entity: &{other};"),
                };
                cur_text.push_str(decoded);
            }
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"t" => {
                    in_t = false;
                    cur_row.push(cur_text.clone());
                }
                b"row" => rows.push(cur_row.clone()),
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => panic!("invalid sheet1.xml: {e}"),
            _ => {}
        }
    }

    assert_eq!(
        rows[0],
        vec!["日期", "同名（zhangsan）", "同名（lisi）", "王五"]
    );
    // All continuation rows of week 1 combined losslessly match trimmed_long!
    let week1_rows: Vec<&Vec<String>> = rows[1..]
        .iter()
        .filter(|r| r[0] == "2026-10-19\n至 2026-10-25")
        .collect();
    assert!(
        week1_rows.len() > 1,
        "expected continuation rows for long text"
    );
    let combined_dev1: String = week1_rows.iter().map(|r| r[1].as_str()).collect();
    assert_eq!(
        combined_dev1.replace("_x005F_x0041_", "_x0041_"),
        trimmed_long
    );
    assert_eq!(week1_rows[0][3], "未下发");

    let week2_rows: Vec<&Vec<String>> = rows[1..]
        .iter()
        .filter(|r| r[0] == "2026-10-26\n至 2026-11-01")
        .collect();
    assert_eq!(week2_rows.len(), 1);
    assert_eq!(week2_rows[0][1], "未下发");

    // Stress test lossless chunks() on 20,000 chars
    for sample in [
        "一".repeat(20_000),
        "a".repeat(20_000),
        "\n".repeat(100),
        "😀".repeat(20_000),
    ] {
        let pieces = weekly_export::chunks(&sample, 40, 18);
        let joined: String = pieces.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(joined, sample);
        assert!(pieces.iter().all(|(_, n)| *n <= 18));
    }

    // Legacy weekly_entries without content column migrates idempotently
    {
        let conn = app.state.connect().unwrap();
        conn.execute("ALTER TABLE weekly_entries DROP COLUMN content", [])
            .unwrap();
        conn.execute(
            "UPDATE weekly_entries SET completed_work='完成项', next_plan='下周项', issues='风险项' \
             WHERE request_id=?1 AND user_id=2",
            params![w1_id],
        )
        .unwrap();
        weekly::init_schema(&conn).unwrap();
        let migrated: String = conn
            .query_row(
                "SELECT content FROM weekly_entries WHERE request_id=?1 AND user_id=2",
                params![w1_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(migrated.contains("完成项"));
        assert!(migrated.contains("下周项"));
        assert!(migrated.contains("风险项"));
        weekly::init_schema(&conn).unwrap();
    }
}

#[tokio::test]
async fn defects_lifecycle_images_and_developer_availability() {
    let app = TestApp::seeded().await;
    let dev1 = app.login_ok("zhangsan", "Member123!").await;
    let dev2 = app.login_ok("lisi", "Member123!").await;
    let tester = app.login_ok("zhaoliu", "Member123!").await;

    let (_, proj) = app
        .post(
            "/api/projects",
            Some(&app.admin_token),
            json!({ "name": "缺陷项目" }),
        )
        .await;
    let pid = proj["id"].as_i64().unwrap();
    let (_, mod_res) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&app.admin_token),
            json!({ "name": "登录模块" }),
        )
        .await;
    let mid = mod_res["id"].as_i64().unwrap();

    // Valid 1x1 PNG
    let png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=";
    let (st, created) = app
        .post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "module_id": mid,
                "title": "登录异常",
                "description": "复现步骤",
                "severity": "严重",
                "developers": [app.dev1_id],
                "images": [{ "name": "截图.png", "data_url": png }]
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "create bug failed: {created}");
    let bug_id = created["id"].as_i64().unwrap();

    let (_, detail) = app.get(&format!("/api/bugs/{bug_id}"), Some(&tester)).await;
    assert_eq!(detail["images"][0]["data_url"], png);
    let img_id = detail["images"][0]["id"].as_i64().unwrap();

    // Atomic image validation rejects SVG / invalid PNG magic / >5 images without losing existing image
    for bad in [
        json!({ "images": [{ "data_url": "data:image/svg+xml;base64,PHN2Zy8+" }] }),
        json!({ "images": [{ "data_url": "data:image/png;base64,YmFk" }] }),
        json!({ "images": vec![json!({ "data_url": png }); 6] }),
        json!({ "severity": "阻塞" }),
    ] {
        assert_eq!(
            app.post(&format!("/api/bugs/{bug_id}"), Some(&app.admin_token), bad)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        app.get(&format!("/api/bugs/{bug_id}"), Some(&app.admin_token))
            .await
            .1["images"][0]["id"],
        img_id
    );

    // Developer cannot edit title or close; can move to 处理中 -> 待验证
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug_id}"),
            Some(&dev1),
            json!({ "title": "越权改标题" })
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug_id}"),
            Some(&dev1),
            json!({ "status": "已关闭", "resolution": "越权" })
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Availability: dev1 is busy with unplanned bug; dev2 & dev3 idle
    let (st, avail_no_bugs) = app
        .get(
            "/api/developer-availability?start=2030-03-15&end=2030-03-16&include_bugs=0",
            Some(&app.admin_token),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(avail_no_bugs["idle_count"], 3);

    let (st, avail_with_bugs) = app
        .get(
            "/api/developer-availability?start=2030-03-15&end=2030-03-16&include_bugs=1",
            Some(&app.admin_token),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(avail_with_bugs["idle_count"], 2);
    assert_eq!(avail_with_bugs["busy_count"], 1);

    // Move bug to 待验证 -> dev1 becomes idle and dev1's bug todo is done
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug_id}"),
            Some(&dev1),
            json!({ "status": "待验证", "resolution": "已修复" })
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, avail_after) = app
        .get(
            "/api/developer-availability?start=2030-03-15&end=2030-03-16&include_bugs=1",
            Some(&app.admin_token),
        )
        .await;
    assert_eq!(avail_after["idle_count"], 3);

    // Tester closes bug -> 3 events recorded
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug_id}"),
            Some(&tester),
            json!({ "status": "已关闭", "resolution": "验证通过" })
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, closed) = app.get(&format!("/api/bugs/{bug_id}"), Some(&dev2)).await;
    assert_eq!(closed["status"], "已关闭");
    assert_eq!(closed["events"].as_array().unwrap().len(), 3);

    // Legacy severity '阻塞' migrates to '严重'
    {
        let conn = app.state.connect().unwrap();
        conn.execute(
            "UPDATE bugs SET severity='阻塞' WHERE id=?1",
            params![bug_id],
        )
        .unwrap();
        defects::init_schema(&conn).unwrap();
    }
    assert_eq!(
        app.get(&format!("/api/bugs/{bug_id}"), Some(&app.admin_token))
            .await
            .1["severity"],
        "严重"
    );

    // Overdue unfinished task blocks future range
    let tid = app.create_task_for(app.dev2_id, pid, mid).await;
    {
        let conn = app.state.connect().unwrap();
        conn.execute(
            "UPDATE tasks SET start_date='2000-01-01', end_date='2000-01-02' WHERE id=?1",
            params![tid],
        )
        .unwrap();
    }
    let (_, overdue_avail) = app
        .get(
            "/api/developer-availability?start=2030-01-01&end=2030-01-07&include_bugs=1",
            Some(&app.admin_token),
        )
        .await;
    assert_eq!(overdue_avail["busy_count"], 1);
    assert_eq!(overdue_avail["idle_count"], 2);
}

#[tokio::test]
async fn python_created_sqlite_db_opens_losslessly_in_rust() {
    let dir = TempDir::new().expect("temp dir");
    let py_db_path = dir.path().join("python_origin.db");

    // Pre-computed reference vectors generated by Python 3.12 hashlib.scrypt:
    // - modern: hashlib.scrypt(b"admin123", salt=00..ff, n=16384, r=8, p=5)
    // - legacy: hashlib.scrypt(b"123456", salt=00..ff, n=16384, r=8, p=1)
    let py_modern_hash = "scrypt$16384$8$5$00112233445566778899aabbccddeeff$90835910a879afc5f05634e073052b4dd298083b93e7196162bd1ace04fc5650d9642ec07611bfa6a80f20b8f7a5d989ce1c1c7c4be4679a01ccc19d74e2d89a";
    let py_legacy_hash = "00112233445566778899aabbccddeeff:420c5c75bf7dc6971b80e3f7599bcbd7b97f6f42f1d943d308085c746c34435d6ee1e8c47ac2c8b9607bc9b4b7d1cbe4217e8b4cc89c5d03050a06521d18d14f";

    // Seed a database matching the exact schema created by legacy Python server.py
    {
        let conn = db::connect(&py_db_path).expect("create python-compatible db");
        conn.execute_batch(
            "CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);\
             CREATE TABLE modules(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', UNIQUE(project_id,name));\
             CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL, deleted_at TEXT, must_change_password INTEGER NOT NULL DEFAULT 0);\
             CREATE TABLE tasks(id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT '待开始', start_date TEXT NOT NULL, end_date TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, accepted_at TEXT, accepted_by INTEGER REFERENCES users(id), project_id INTEGER REFERENCES projects(id), module_id INTEGER REFERENCES modules(id) ON DELETE SET NULL);\
             CREATE TABLE assignments(task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), role TEXT NOT NULL CHECK(role IN ('开发人','验收人')), PRIMARY KEY(task_id,user_id,role));\
             CREATE TABLE updates(id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), percent INTEGER NOT NULL, note TEXT NOT NULL, update_date TEXT NOT NULL, created_at TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO users(id,username,name,role,password_hash,must_change_password) VALUES(1,'admin','管理员','admin',?1,0),(2,'zhangsan','张三','dev',?2,0)",
            params![py_modern_hash, py_legacy_hash],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO projects(id,name,description,created_at) VALUES(1,'Python旧库项目','旧库迁移','2026-01-01T00:00:00')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO modules(id,project_id,name,description) VALUES(1,1,'旧模块','')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tasks(id,title,description,status,start_date,end_date,progress,created_at,project_id,module_id) VALUES(1,'旧库任务','说明','进行中','2026-01-01','2026-12-31',50,'2026-01-01T00:00:00',1,1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO assignments(task_id,user_id,role) VALUES(1,2,'开发人')",
            [],
        )
        .unwrap();
    }

    // Open the exact Python-origin project.db with Rust init_db + full API login & queries
    let cfg = AppConfig::default();
    db::init_db(&py_db_path, &cfg).expect("Rust init_db on Python DB");
    db::init_db(&py_db_path, &cfg).expect("Idempotent second init_db");

    let state = AppState::with_key(
        cfg,
        py_db_path.clone(),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        shared_key(),
    );
    let router = build_router(state.clone());

    // Log in with Python modern scrypt hash (admin / admin123)
    let pk_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/public-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pk_bytes = pk_resp.into_body().collect().await.unwrap().to_bytes();
    let challenge: ChallengeResponse = serde_json::from_slice(&pk_bytes).unwrap();
    let env = crypto::encrypt_for_test(
        &challenge,
        &json!({ "username": "admin", "password": "admin123" }),
    )
    .unwrap();

    let login_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/login")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_bytes = login_resp.into_body().collect().await.unwrap().to_bytes();
    let login_json: Value = serde_json::from_slice(&login_bytes).unwrap();
    let token = login_json["token"].as_str().unwrap();

    // Log in with Python legacy p=1 scrypt hash (zhangsan / 123456) and verify automatic upgrade
    let pk_resp2 = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/public-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pk_bytes2 = pk_resp2.into_body().collect().await.unwrap().to_bytes();
    let challenge2: ChallengeResponse = serde_json::from_slice(&pk_bytes2).unwrap();
    let env2 = crypto::encrypt_for_test(
        &challenge2,
        &json!({ "username": "zhangsan", "password": "123456" }),
    )
    .unwrap();
    let login_resp2 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/login")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&env2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp2.status(), StatusCode::OK);
    let upgraded_hash: String = db::connect(&py_db_path)
        .unwrap()
        .query_row("SELECT password_hash FROM users WHERE id=2", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(upgraded_hash.starts_with("scrypt$16384$8$5$"));

    // Query /api/data against Python-origin records
    let data_resp = router
        .oneshot(
            Request::builder()
                .uri("/api/data")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(data_resp.status(), StatusCode::OK);
    let data_bytes = data_resp.into_body().collect().await.unwrap().to_bytes();
    let data_json: Value = serde_json::from_slice(&data_bytes).unwrap();
    assert_eq!(data_json["users"].as_array().unwrap().len(), 2);
    assert_eq!(data_json["tasks"][0]["title"], "旧库任务");
    assert_eq!(data_json["projects"][0]["name"], "Python旧库项目");
}

#[test]
fn legacy_schema_upgrade_preserves_records_idempotently() {
    let dir = TempDir::new().expect("temp dir");
    let legacy_db = dir.path().join("legacy.db");

    {
        let conn = db::connect(&legacy_db).unwrap();
        let hash = auth::password_hash("Legacy123!");
        conn.execute_batch(
            "CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL,password_hash TEXT NOT NULL);\
             CREATE TABLE tasks(id INTEGER PRIMARY KEY,title TEXT NOT NULL,description TEXT DEFAULT '',status TEXT NOT NULL DEFAULT '进行中',start_date TEXT NOT NULL,end_date TEXT NOT NULL,progress INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);\
             CREATE TABLE assignments(task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,user_id INTEGER REFERENCES users(id),role TEXT NOT NULL,PRIMARY KEY(task_id,user_id));\
             CREATE TABLE updates(id INTEGER PRIMARY KEY,task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,user_id INTEGER REFERENCES users(id),percent INTEGER NOT NULL,note TEXT NOT NULL,update_date TEXT NOT NULL,created_at TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO users(id,username,name,role,password_hash) VALUES(1,'admin','管理员','admin',?1),(2,'dev_old','旧研发','member',?1),(3,'qa_old','旧测试','member',?1)",
            params![hash],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tasks(id,title,description,status,start_date,end_date,progress,created_at) VALUES(1,'旧任务','','进行中','2026-01-01','2026-01-10',20,'2026-01-01T00:00:00')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO assignments(task_id,user_id,role) VALUES(1,2,'后端'),(1,3,'测试')",
            [],
        )
        .unwrap();
    }

    let cfg = AppConfig::default();
    db::init_db(&legacy_db, &cfg).expect("first legacy upgrade");
    db::init_db(&legacy_db, &cfg).expect("idempotent second upgrade");

    let conn = db::connect(&legacy_db).unwrap();
    let dev_role: String = conn
        .query_row("SELECT role FROM users WHERE id=2", [], |r| r.get(0))
        .unwrap();
    let qa_role: String = conn
        .query_row("SELECT role FROM users WHERE id=3", [], |r| r.get(0))
        .unwrap();
    assert_eq!(dev_role, "dev");
    assert_eq!(qa_role, "test");

    let proj_name: String = conn
        .query_row(
            "SELECT p.name FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(proj_name, "默认项目");

    let assign_roles: Vec<(i64, String)> = {
        let mut stmt = conn
            .prepare("SELECT user_id, role FROM assignments WHERE task_id=1 ORDER BY user_id")
            .unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    };
    assert_eq!(
        assign_roles,
        vec![(2, "开发人".to_string()), (3, "验收人".to_string())]
    );
}

#[tokio::test]
async fn defects_relaxed_rules_and_xlsx_export() {
    let app = TestApp::seeded().await;
    let dev1 = app.login_ok("zhangsan", "Member123!").await;
    let tester = app.login_ok("zhaoliu", "Member123!").await;

    let (_, proj) = app
        .post(
            "/api/projects",
            Some(&app.admin_token),
            json!({ "name": "极速提单项目" }),
        )
        .await;
    let pid = proj["id"].as_i64().unwrap();

    // 1. Creating a bug with empty/omitted description & 100-char title succeeds; 101-char title / 2001-char description rejected
    let title_100 = "标".repeat(100);
    let (st, created_quick) = app
        .post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "title": title_100,
                "developers": [app.dev1_id]
            }),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "quick bug without description failed: {created_quick}"
    );
    let bug1_id = created_quick["id"].as_i64().unwrap();
    let (_, bug1_detail) = app
        .get(&format!("/api/bugs/{bug1_id}"), Some(&tester))
        .await;
    assert_eq!(bug1_detail["description"], "");

    // Over-length title (101) and description (2001) return 400
    assert_eq!(
        app.post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "title": "超".repeat(101),
                "developers": [app.dev1_id]
            }),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "title": "合法标题",
                "description": "说".repeat(2001),
                "developers": [app.dev1_id]
            }),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // 2. Long description (2000 chars, formula-like prefix, _x000D_ literal, >18 lines) succeeds
    let mut long_desc = String::from("=HYPERLINK(\"http://evil\") _x000D_\n");
    for i in 1..=25 {
        long_desc.push_str(&format!("复现步骤第{i}行：点击按钮查看页面表现\n"));
    }
    assert!(long_desc.chars().count() <= 2000);
    let (st, created_long) = app
        .post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "title": "=SUM(A1:A2) 导出安全测试",
                "description": long_desc,
                "severity": "严重",
                "developers": [app.dev1_id]
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "long bug create failed: {created_long}");
    let bug2_id = created_long["id"].as_i64().unwrap();

    // 3. Transition 待处理 -> 待验证 without resolution auto-fills default note
    let (st, _) = app
        .post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&dev1),
            json!({ "status": "待验证" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, after_fix) = app
        .get(&format!("/api/bugs/{bug1_id}"), Some(&tester))
        .await;
    assert_eq!(after_fix["status"], "待验证");
    assert_eq!(after_fix["resolution"], "已修复，提交待验证");

    // 4. Rejecting WITHOUT fresh resolution fails even though old.resolution is non-empty!
    let (st, rej_err) = app
        .post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&tester),
            json!({ "status": "已驳回" }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(rej_err["error"].as_str().unwrap().contains("驳回"));

    // Rejecting WITH explicit reason succeeds
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&tester),
            json!({ "status": "已驳回", "resolution": "边界场景仍复现" }),
        )
        .await
        .0,
        StatusCode::OK
    );

    // Creator reopens rejected bug back to 待处理 before developer re-fixes
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&tester),
            json!({ "status": "待处理", "resolution": "重新打开处理" }),
        )
        .await
        .0,
        StatusCode::OK
    );

    // Resolution > 1000 chars rejected
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&dev1),
            json!({ "status": "待验证", "resolution": "修".repeat(1001) }),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Re-fix & verify pass WITHOUT resolution auto-fills "验收通过"
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&dev1),
            json!({ "status": "待验证", "resolution": "" }),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.post(
            &format!("/api/bugs/{bug1_id}"),
            Some(&tester),
            json!({ "status": "已关闭", "resolution": "" }),
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, after_pass) = app
        .get(&format!("/api/bugs/{bug1_id}"), Some(&tester))
        .await;
    assert_eq!(after_pass["status"], "已关闭");
    assert_eq!(after_pass["resolution"], "验收通过");

    // 5. Pure-Rust defect .xlsx export: unauthenticated -> 401, empty -> 400, valid -> 200 valid OOXML
    let (unauth_st, _, _) = app
        .send(Method::POST, "/api/bugs/export", None, Some(json!({})))
        .await;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

    let (empty_st, empty_json) = app
        .post("/api/bugs/export", Some(&tester), json!({ "bug_ids": [] }))
        .await;
    assert_eq!(empty_st, StatusCode::BAD_REQUEST);
    assert!(empty_json["error"].as_str().unwrap().contains("没有可导出"));

    let (exp_st, exp_headers, exp_bytes) = app
        .send(
            Method::POST,
            "/api/bugs/export",
            Some(&tester),
            Some(json!({ "bug_ids": [bug1_id, bug2_id] })),
        )
        .await;
    assert_eq!(exp_st, StatusCode::OK);
    assert_eq!(
        exp_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    );
    assert_eq!(
        exp_headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let mut archive = ZipArchive::new(Cursor::new(exp_bytes)).expect("valid xlsx zip");
    let mut wb_xml = String::new();
    archive
        .by_name("xl/workbook.xml")
        .unwrap()
        .read_to_string(&mut wb_xml)
        .unwrap();
    assert!(wb_xml.contains("缺陷列表"));
    assert!(wb_xml.contains("_xlnm.Print_Area"));

    let mut sheet_xml = String::new();
    archive
        .by_name("xl/worksheets/sheet1.xml")
        .unwrap()
        .read_to_string(&mut sheet_xml)
        .unwrap();
    assert!(sheet_xml.contains("t=\"inlineStr\""));
    assert!(sheet_xml.contains("_x005F_x000D_"));
    assert!(sheet_xml.contains("=SUM(A1:A2) 导出安全测试"));
    assert!(sheet_xml.contains("验收通过"));
    assert!(sheet_xml.contains("（续）"));

    // Verify every row height <= 409pt and no formula <f> element is emitted
    let mut reader = Reader::from_str(&sheet_xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                assert_ne!(name, "f", "must never emit formula element");
                if name == "row" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"ht" {
                            let ht: f64 =
                                std::str::from_utf8(&attr.value).unwrap().parse().unwrap();
                            assert!(ht <= 409.0, "row height exceeded 409pt: {ht}");
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => panic!("invalid sheet1.xml: {e}"),
            _ => {}
        }
    }

    // Filter-based export: status="open" excludes closed bug1 and keeps open bug2
    let (open_st, _, open_bytes) = app
        .send(
            Method::POST,
            "/api/bugs/export",
            Some(&dev1),
            Some(json!({ "status": "open", "mine": true })),
        )
        .await;
    assert_eq!(open_st, StatusCode::OK);
    let mut open_zip = ZipArchive::new(Cursor::new(open_bytes)).unwrap();
    let mut open_sheet = String::new();
    open_zip
        .by_name("xl/worksheets/sheet1.xml")
        .unwrap()
        .read_to_string(&mut open_sheet)
        .unwrap();
    assert!(open_sheet.contains(&format!("BUG-{bug2_id:04}")));
    assert!(!open_sheet.contains(&format!("BUG-{bug1_id:04}")));
}

#[tokio::test]
async fn hierarchical_modules_yaml_import_export_and_subtree_ops() {
    let app = TestApp::seeded().await;
    let admin = app.admin_token.clone();
    let dev_id = app.dev1_id;
    let dev = app.login_ok("zhangsan", "Member123!").await;
    let tester = app.login_ok("zhaoliu", "Member123!").await;
    let (_, product) = app
        .create_user("mod_prod1", "需求一", json!(["product"]))
        .await;

    // Unit-level parser checks (nested maps, '-' lists, 0-indent lists, inline flow arrays, comments, error cases)
    let parsed = devhub::module_tree::parse_yaml_tree(
        "\u{feff}# 顶层注释\n订单中心: 订单主流程\n  - 订单列表: [待支付, 待发货]\n  - 售后退款\n基础设置:\n- 参数配置 # 0缩进列表\n- \"日志: 审计\"\n",
    )
    .expect("valid yaml tree");
    assert_eq!(parsed.len(), 8);
    assert_eq!(parsed[0].full_path, "订单中心");
    assert_eq!(parsed[0].description, "订单主流程");
    assert_eq!(parsed[2].full_path, "订单中心 / 订单列表 / 待支付");
    assert_eq!(parsed[2].depth, 2);
    assert_eq!(parsed[6].full_path, "基础设置 / 参数配置");
    assert_eq!(parsed[7].full_path, "基础设置 / 日志: 审计");

    // Reject slash, duplicate path, depth > 6, empty input
    assert!(devhub::module_tree::parse_yaml_tree("   # only comment\n").is_err());
    assert!(devhub::module_tree::parse_yaml_tree("A/B:\n  - 子模块").is_err());
    assert!(devhub::module_tree::parse_yaml_tree("订单:\n  - 列表\n  - 列表").is_err());
    assert!(devhub::module_tree::parse_yaml_tree(
        "L1:\n  L2:\n    L3:\n      L4:\n        L5:\n          L6:\n            - L7"
    )
    .is_err());

    let (_, proj_res) = app
        .post(
            "/api/projects",
            Some(&admin),
            json!({ "name": "核心交易系统", "description": "独立维护模块树" }),
        )
        .await;
    let pid = proj_res["id"].as_i64().unwrap();

    // 1. Plain dev cannot mutate modules (403), while tester/product/admin can
    assert_eq!(
        app.post(
            &format!("/api/projects/{pid}/modules"),
            Some(&dev),
            json!({ "name": "越权模块", "description": "" }),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(
            &format!("/api/projects/{pid}/modules/import"),
            Some(&dev),
            json!({ "yaml": "越权:\n  - 子项", "mode": "merge" }),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // 2. Tester manually builds a 3-level tree, including identical leaf name ("列表") under two distinct parents
    let (st, root_a) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&tester),
            json!({ "name": "订单中心", "description": "订单域" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let root_a_id = root_a["id"].as_i64().unwrap();

    let (st, child_a) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&tester),
            json!({ "name": "列表", "parent_id": root_a_id, "description": "订单列表" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let child_a_id = child_a["id"].as_i64().unwrap();

    let (st, grand_a) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&product),
            json!({ "name": "导出", "parent_id": child_a_id, "description": "Excel导出" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let grand_a_id = grand_a["id"].as_i64().unwrap();

    let (_, root_b) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&tester),
            json!({ "name": "基础设置", "description": "" }),
        )
        .await;
    let root_b_id = root_b["id"].as_i64().unwrap();

    // Same leaf name "列表" under different parent succeeds!
    let (st, child_b) = app
        .post(
            &format!("/api/projects/{pid}/modules"),
            Some(&tester),
            json!({ "name": "列表", "parent_id": root_b_id, "description": "基础列表" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let child_b_id = child_b["id"].as_i64().unwrap();

    // Duplicate sibling under same parent -> 409
    assert_eq!(
        app.post(
            &format!("/api/projects/{pid}/modules"),
            Some(&tester),
            json!({ "name": "列表", "parent_id": root_a_id, "description": "" }),
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Verify /api/data returns DFS pre-order with parent_id, label, depth
    let (_, data) = app.get("/api/data", Some(&admin)).await;
    let mods: Vec<&serde_json::Value> = data["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["project_id"] == pid)
        .collect();
    let paths: Vec<&str> = mods.iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(
        paths,
        vec![
            "订单中心",
            "订单中心 / 列表",
            "订单中心 / 列表 / 导出",
            "基础设置",
            "基础设置 / 列表",
        ]
    );
    assert_eq!(mods[2]["label"], "导出");
    assert_eq!(mods[2]["depth"], 2);
    assert_eq!(mods[2]["parent_id"], child_a_id);

    // Attach a bug to grandchild module to verify ID preservation across rename & YAML merge
    let (st, bug_res) = app
        .post(
            "/api/bugs",
            Some(&tester),
            json!({
                "project_id": pid,
                "module_id": grand_a_id,
                "title": "导出偶发超时",
                "severity": "严重",
                "developers": [dev_id],
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let bug_id = bug_res["id"].as_i64().unwrap();

    // 3. Rename parent module -> cascades full_path to child and grandchild atomically
    assert_eq!(
        app.post(
            &format!("/api/modules/{root_a_id}"),
            Some(&tester),
            json!({ "name": "交易订单", "description": "新订单域" }),
        )
        .await
        .0,
        StatusCode::OK
    );
    // Moving parent under its own grandchild -> 400 cycle error
    assert_eq!(
        app.post(
            &format!("/api/modules/{root_a_id}"),
            Some(&tester),
            json!({ "name": "交易订单", "description": "新订单域", "parent_id": grand_a_id }),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let (_, after_rename) = app.get("/api/data", Some(&admin)).await;
    let renamed_grand = after_rename["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == grand_a_id)
        .unwrap();
    assert_eq!(renamed_grand["name"], "交易订单 / 列表 / 导出");

    // 4. Export YAML (allowed even for plain dev!) & verify round-trip re-import in merge mode is idempotent
    let (exp_st, exp_json) = app
        .get(&format!("/api/projects/{pid}/modules/export"), Some(&dev))
        .await;
    assert_eq!(exp_st, StatusCode::OK);
    assert_eq!(exp_json["project_name"], "核心交易系统");
    let exported_yaml = exp_json["yaml"].as_str().unwrap().to_string();
    assert!(exported_yaml.contains("交易订单"));
    assert!(exported_yaml.contains("导出"));

    let (rt_st, rt_json) = app
        .post(
            &format!("/api/projects/{pid}/modules/import"),
            Some(&tester),
            json!({ "yaml": exported_yaml, "mode": "merge" }),
        )
        .await;
    assert_eq!(rt_st, StatusCode::OK);
    assert_eq!(rt_json["created"], 0);
    assert_eq!(rt_json["deleted"], 0);

    // 5. Merge import adds new branch while keeping grand_a_id & bug link intact
    let merge_yaml =
        "交易订单:\n  列表:\n    - 导出: 升级导出说明\n    - 筛选\n用户中心:\n  - 登录认证\n";
    let (m_st, m_json) = app
        .post(
            &format!("/api/projects/{pid}/modules/import"),
            Some(&tester),
            json!({ "yaml": merge_yaml, "mode": "merge" }),
        )
        .await;
    assert_eq!(m_st, StatusCode::OK);
    assert_eq!(m_json["created"], 3); // 筛选, 用户中心, 登录认证
    assert_eq!(m_json["deleted"], 0);
    let (_, bug_after_merge) = app.get(&format!("/api/bugs/{bug_id}"), Some(&tester)).await;
    assert_eq!(bug_after_merge["module_id"], grand_a_id);

    // 6. Replace import removes omitted branches (基础设置 + 基础设置 / 列表 + 交易订单 / 列表 / 导出),
    // while keeping the bug alive with module_id = null
    let replace_yaml = "交易订单:\n  - 结算单\n";
    let (r_st, r_json) = app
        .post(
            &format!("/api/projects/{pid}/modules/import"),
            Some(&product),
            json!({ "yaml": replace_yaml, "mode": "replace" }),
        )
        .await;
    assert_eq!(r_st, StatusCode::OK);
    assert_eq!(r_json["total"], 2);
    assert!(r_json["deleted"].as_u64().unwrap() >= 5);
    let (_, bug_after_replace) = app.get(&format!("/api/bugs/{bug_id}"), Some(&tester)).await;
    assert!(bug_after_replace["module_id"].is_null());
    assert_eq!(bug_after_replace["title"], "导出偶发超时");

    // 7. Subtree delete removes parent and child atomically (child_b_id already removed, delete root_a_id)
    let (d_st, d_json) = app
        .post(
            &format!("/api/modules/{root_a_id}/delete"),
            Some(&tester),
            json!({}),
        )
        .await;
    assert_eq!(d_st, StatusCode::OK);
    assert_eq!(d_json["deleted"], 2);
    let _ = child_b_id;
}
