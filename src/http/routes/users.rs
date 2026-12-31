//! Account management routes (`/api/users`, `/api/users/{id}`, `/api/users/{id}/delete`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, ErrorCode, OptionalExtension};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::config::username_regex;
use crate::http::{bearer_token, client_ip, json_error, json_ok, parse_body_map, require_user};
use crate::{auth, crypto, db, password_policy, roles, security, AppState};

fn is_truthy_plaintext_password(body: &Map<String, Value>) -> bool {
    match body.get("password") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

fn value_to_string(v: Option<&Value>, default: &str) -> String {
    match v {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

async fn list_users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !user.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理账号");
    }

    let res = state
        .run_db(|conn| -> rusqlite::Result<Vec<Value>> {
            let mut stmt = conn.prepare_cached(
                "SELECT id, username, name, role FROM users WHERE deleted_at IS NULL ORDER BY id",
            )?;
            let raw_users = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<(i64, String, String, String)>, _>>()?;
            let mut all_roles = if raw_users.is_empty() {
                std::collections::HashMap::new()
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
            Ok(users)
        })
        .await;

    match res {
        Ok(Ok(users)) => json_ok(&json!({
            "users": users,
            "roles": roles::role_labels_json(),
        })),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "查询账号失败"),
    }
}

async fn manage_user(
    state: AppState,
    headers: HeaderMap,
    extensions: Extensions,
    raw_body: Bytes,
    target_id_str: Option<String>,
    deleting: bool,
) -> Response {
    let actor = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !actor.has_role("admin") {
        return json_error(StatusCode::FORBIDDEN, "只有管理员可以管理账号");
    }
    let ip = client_ip(&extensions);

    let body = parse_body_map(&raw_body);
    if is_truthy_plaintext_password(&body) {
        return json_error(StatusCode::BAD_REQUEST, "账号密码必须使用加密报文提交");
    }

    let mut decrypted_password = Zeroizing::new(String::new());
    if let Some(encrypted) = body.get("encrypted_password").cloned() {
        let _permit = match state.security.crypto_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
        };
        let pool = Arc::clone(&state.pool);
        let key = Arc::clone(&state.login_key);
        let decrypt_res = tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(|_| "数据库连接失败".to_string())?;
            crypto::decrypt_envelope(&conn, &key, &encrypted)
        })
        .await;
        match decrypt_res {
            Ok(Ok(creds)) => {
                decrypted_password = Zeroizing::new(
                    creds
                        .get("password")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                );
            }
            Ok(Err(msg)) if msg == "数据库连接失败" => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
            }
            Ok(Err(msg)) => return json_error(StatusCode::BAD_REQUEST, msg),
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "解密失败"),
        }
    }

    let creating = target_id_str.is_none() && !deleting;
    let parsed_target_id: Option<i64> = match target_id_str {
        None => None,
        Some(s) => match s.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "账号参数无效"),
        },
    };
    let password_reset = !creating && !deleting && !decrypted_password.is_empty();

    // Pre-compute scrypt password hash off the async executor when creating or resetting password.
    let precomputed_hash: Option<String> =
        if !deleting && (creating || !decrypted_password.is_empty()) {
            if let Err(msg) = password_policy::validate(&decrypted_password) {
                return json_error(StatusCode::BAD_REQUEST, msg);
            }
            let _permit = match state.security.crypto_semaphore.acquire().await {
                Ok(p) => p,
                Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
            };
            let pw_clone = decrypted_password.clone();
            match tokio::task::spawn_blocking(move || auth::password_hash(&pw_clone)).await {
                Ok(h) => Some(h),
                Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "密码处理失败"),
            }
        } else {
            None
        };
    drop(decrypted_password);

    let actor_id = actor.id;
    let keep_token = bearer_token(&headers);
    let db_res = state
        .run_db(move |conn| -> Result<(i64, String), (StatusCode, String)> {
            conn.execute_batch("BEGIN IMMEDIATE").map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "事务开启失败".to_string(),
                )
            })?;

            let tx_result: Result<(i64, String), (StatusCode, String)> = (|| {
                // Re-check actor still exists and holds admin role inside transaction.
                let current_exists: Option<i64> = conn
                    .query_row(
                        "SELECT id FROM users WHERE id=?1 AND deleted_at IS NULL",
                        params![actor_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "数据库错误".to_string()))?;
                let current_roles = match current_exists {
                    Some(uid) => roles::roles(conn, uid).map_err(|_| {
                        (StatusCode::INTERNAL_SERVER_ERROR, "数据库错误".to_string())
                    })?,
                    None => Vec::new(),
                };
                if !roles::has(&current_roles, "admin") {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "只有管理员可以管理账号".to_string(),
                    ));
                }

                let target: Option<(i64, String, String, Vec<String>)> =
                    if let Some(tid) = parsed_target_id {
                        let row: Option<(i64, String, String)> = conn
                            .query_row(
                                "SELECT id, username, name FROM users WHERE id=?1 AND deleted_at IS NULL",
                                params![tid],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )
                            .optional()
                            .map_err(|_| {
                                (StatusCode::INTERNAL_SERVER_ERROR, "数据库错误".to_string())
                            })?;
                        match row {
                            Some((id, uname, name)) => {
                                let t_roles = roles::roles(conn, id).map_err(|_| {
                                    (StatusCode::INTERNAL_SERVER_ERROR, "数据库错误".to_string())
                                })?;
                                Some((id, uname, name, t_roles))
                            }
                            None => {
                                return Err((StatusCode::NOT_FOUND, "账号不存在".to_string()))
                            }
                        }
                    } else {
                        None
                    };

                if deleting {
                    let (tid, uname, _, t_roles) = target.expect("target checked above");
                    if tid == actor_id {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "不能删除当前登录账号".to_string(),
                        ));
                    }
                    if roles::has(&t_roles, "admin") {
                        let admin_count: i64 = conn
                            .query_row(
                                "SELECT COUNT(*) FROM users WHERE deleted_at IS NULL \
                                 AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='admin')",
                                [],
                                |r| r.get(0),
                            )
                            .map_err(|_| {
                                (StatusCode::INTERNAL_SERVER_ERROR, "数据库错误".to_string())
                            })?;
                        if admin_count <= 1 {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "至少需要保留一个管理员账号".to_string(),
                            ));
                        }
                    }
                    conn.execute(
                        "UPDATE users SET deleted_at=?1 WHERE id=?2",
                        params![db::local_now_iso(), tid],
                    )
                    .map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "删除账号失败".to_string(),
                        )
                    })?;
                    conn.execute("DELETE FROM assignments WHERE user_id=?1", params![tid])
                        .map_err(|_| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "删除任务分工失败".to_string(),
                            )
                        })?;
                    conn.execute("DELETE FROM bug_assignees WHERE user_id=?1", params![tid])
                        .map_err(|_| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "删除缺陷分工失败".to_string(),
                            )
                        })?;
                    let _ = auth::revoke_sessions(conn, tid, None);
                    return Ok((tid, uname));
                }

                let default_username = target.as_ref().map(|t| t.1.as_str()).unwrap_or("");
                let default_name = target.as_ref().map(|t| t.2.as_str()).unwrap_or("");
                let username = value_to_string(body.get("username"), default_username)
                    .trim()
                    .to_string();
                let name = value_to_string(body.get("name"), default_name)
                    .trim()
                    .to_string();
                let selected_roles = roles::parse(&body, target.as_ref().map(|t| t.3.as_slice()))
                    .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
                let primary_role = selected_roles[0].clone();

                if !username_regex().is_match(&username) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "账号需为3–40位字母、数字或下划线".to_string(),
                    ));
                }
                if name.is_empty()
                    || name.chars().count() > 50
                    || !roles::ORDER.contains(&primary_role.as_str())
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "请填写姓名并选择有效角色".to_string(),
                    ));
                }
                if !creating
                    && parsed_target_id == Some(actor_id)
                    && !roles::has(&selected_roles, "admin")
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "不能取消当前登录账号的管理员角色".to_string(),
                    ));
                }

                let saved_id = if creating {
                    let pw_hash = precomputed_hash
                        .as_deref()
                        .ok_or_else(|| (StatusCode::BAD_REQUEST, "请填写有效密码".to_string()))?;
                    conn.execute(
                        "INSERT INTO users(username,name,role,password_hash) VALUES(?1,?2,?3,?4)",
                        params![username, name, primary_role, pw_hash],
                    )
                    .map_err(map_user_sql_err)?;
                    conn.last_insert_rowid()
                } else {
                    let tid = parsed_target_id.expect("edit target id");
                    conn.execute(
                        "UPDATE users SET username=?1, name=?2, role=?3 WHERE id=?4",
                        params![username, name, primary_role, tid],
                    )
                    .map_err(map_user_sql_err)?;
                    if let Some(pw_hash) = precomputed_hash.as_deref() {
                        conn.execute(
                            "UPDATE users SET password_hash=?1 WHERE id=?2",
                            params![pw_hash, tid],
                        )
                        .map_err(map_user_sql_err)?;
                    }
                    tid
                };

                roles::save(conn, saved_id, &selected_roles).map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "保存角色失败".to_string(),
                    )
                })?;

                if password_reset {
                    let keep = if saved_id == actor_id {
                        keep_token.as_deref()
                    } else {
                        None
                    };
                    let _ = auth::revoke_sessions(conn, saved_id, keep);
                }
                Ok((saved_id, username))
            })();

            match tx_result {
                Ok(res) => {
                    if conn.execute_batch("COMMIT").is_err() {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "提交失败".to_string(),
                        ));
                    }
                    Ok(res)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    let (target_id, target_username) = match db_res {
        Ok(Ok(res)) => res,
        Ok(Err((status, msg))) => return json_error(status, msg),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    };

    if deleting || password_reset {
        state.security.clear_login_failures(&target_username);
    }

    let event = if deleting {
        "user_delete"
    } else if creating {
        "user_create"
    } else {
        "user_update"
    };
    let detail = if password_reset {
        "password_reset"
    } else {
        "ok"
    };
    security::audit_log(event, &actor.username, &target_username, &ip, true, detail);

    json_ok(&json!({ "ok": true, "id": target_id }))
}

fn map_user_sql_err(err: rusqlite::Error) -> (StatusCode, String) {
    if let rusqlite::Error::SqliteFailure(sqlite_err, _) = &err {
        if sqlite_err.code == ErrorCode::ConstraintViolation {
            return (
                StatusCode::CONFLICT,
                "账号已被使用（包括已删除账号），请更换账号".to_string(),
            );
        }
    }
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "保存账号失败".to_string(),
    )
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    manage_user(state, headers, extensions, body, None, false).await
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    manage_user(state, headers, extensions, body, Some(id), false).await
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    manage_user(state, headers, extensions, body, Some(id), true).await
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{id}", post(update_user))
        .route("/api/users/{id}/delete", post(delete_user))
}
