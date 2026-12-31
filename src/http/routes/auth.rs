//! Authentication routes (`/api/auth/public-key`, `/api/auth/refresh`, `/api/login`,
//! `/api/logout`, `/api/me`, `/api/account/change-password`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::auth::{self, AuthUser};
use crate::http::{
    bearer_token, client_ip, current_user, json_error, json_ok, json_rate_limited,
    parse_body_value, require_user, AUTH_BODY_BYTES,
};
use crate::{crypto, password_policy, roles, security, AppState};

async fn public_key(State(state): State<AppState>, extensions: Extensions) -> Response {
    let ip = client_ip(&extensions);
    if let Err(retry_after) = state.security.check_public_key_rate(&ip) {
        security::audit_log(
            "public_key_rate_limited",
            "-",
            "-",
            &ip,
            false,
            &format!("retry_after={retry_after}"),
        );
        return json_rate_limited(retry_after, "请求过于频繁，请稍后再试");
    }

    let spki_b64 = Arc::clone(&state.login_public_key_b64);
    let ttl = state.config.login_encryption.challenge_ttl_seconds;
    let max_active = state.security.config.max_active_challenges;
    match state
        .run_db(move |db| crypto::create_challenge_with_spki(db, &spki_b64, ttl, max_active))
        .await
    {
        Ok(Ok(challenge)) => json_ok(&challenge),
        Ok(Err(msg)) if msg == crypto::CHALLENGE_LIMIT_ERR => {
            security::audit_log("challenge_cap_reached", "-", "-", &ip, false, "table_full");
            json_rate_limited(10, msg)
        }
        Ok(Err(msg)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let had_token = bearer_token(&headers).is_some();
    match current_user(&state, &headers) {
        Ok(Some(user)) => json_ok(&json!({ "user": user })),
        Ok(None) => {
            if had_token {
                json_error(StatusCode::UNAUTHORIZED, "登录已过期，请重新登录")
            } else {
                json_ok(&json!({ "user": Value::Null }))
            }
        }
        Err(resp) => resp,
    }
}

async fn refresh_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    let user = match require_user(&state, &headers, false) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Some(token) = bearer_token(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "请先登录");
    };
    let ip = client_ip(&extensions);
    let ttl = state.config.auth.token_ttl_seconds;
    match state
        .run_db(move |db| auth::refresh_session(db, &token, ttl))
        .await
    {
        Ok(Ok(Some(expires_at))) => {
            security::audit_log(
                "token_refresh",
                &user.username,
                &user.username,
                &ip,
                true,
                "ok",
            );
            json_ok(&json!({
                "ok": true,
                "expires_in": ttl,
                "expires_at": expires_at,
                "user": user,
            }))
        }
        Ok(Ok(None)) => json_error(StatusCode::UNAUTHORIZED, "登录已过期，请重新登录"),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "刷新会话失败"),
    }
}

async fn login(State(state): State<AppState>, extensions: Extensions, body: Bytes) -> Response {
    let ip = client_ip(&extensions);
    if let Err(retry_after) = state.security.check_login_ip_rate(&ip) {
        security::audit_log(
            "login_rate_limited",
            "-",
            "-",
            &ip,
            false,
            &format!("retry_after={retry_after}"),
        );
        return json_rate_limited(retry_after, "登录请求过于频繁，请稍后再试");
    }

    let raw_body = parse_body_value(&body);
    let credentials = {
        let _permit = match state.security.crypto_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
        };
        let pool = Arc::clone(&state.pool);
        let key = Arc::clone(&state.login_key);
        let res = tokio::task::spawn_blocking(move || {
            let db = pool.get().map_err(|_| "数据库连接失败".to_string())?;
            crypto::decrypt_envelope(&db, &key, &raw_body)
        })
        .await;
        match res {
            Ok(Ok(creds)) => creds,
            Ok(Err(msg)) if msg == "数据库连接失败" => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
            }
            Ok(Err(msg)) => {
                security::audit_log("login", "-", "-", &ip, false, "invalid_envelope");
                return json_error(StatusCode::BAD_REQUEST, msg);
            }
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "凭据解密失败"),
        }
    };

    let (Some(raw_username), Some(password)) = (
        credentials.get("username").and_then(Value::as_str),
        credentials.get("password").and_then(Value::as_str),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "登录凭据无效");
    };
    let username = raw_username.trim().to_string();
    let password = Zeroizing::new(password.to_string());

    if let Err(retry_after) = state.security.check_user_lockout(&username) {
        security::audit_log(
            "login_locked",
            &username,
            &username,
            &ip,
            false,
            &format!("retry_after={retry_after}"),
        );
        return json_rate_limited(retry_after, "连续登录失败次数过多，请稍后再试");
    }

    let lookup_username = username.clone();
    #[allow(clippy::type_complexity)]
    let user_row: Option<(i64, String, String, String, String, i64)> = match state
        .run_db(move |db| {
            db.query_row(
                "SELECT id, username, name, role, password_hash, must_change_password \
                 FROM users WHERE username = ?1 AND deleted_at IS NULL",
                params![&lookup_username],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
        })
        .await
    {
        Ok(Ok(row)) => row,
        _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "登录查询失败"),
    };

    let Some((uid, uname, name, role, saved_hash, must_change)) = user_row else {
        // Run dummy scrypt to prevent username enumeration via response timing.
        let _permit = state.security.crypto_semaphore.acquire().await.ok();
        let pw = password.clone();
        let _ = tokio::task::spawn_blocking(move || auth::dummy_scrypt_verify(&pw)).await;
        state.security.record_login_failure(&username);
        security::audit_log(
            "login",
            &username,
            &username,
            &ip,
            false,
            "invalid_credentials",
        );
        return json_error(StatusCode::UNAUTHORIZED, "账号或密码不正确");
    };

    let password_ok = {
        let _permit = match state.security.crypto_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
        };
        let pw = password.clone();
        let hash = saved_hash.clone();
        match tokio::task::spawn_blocking(move || auth::password_matches(&pw, &hash)).await {
            Ok(ok) => ok,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "密码校验失败"),
        }
    };

    if !password_ok {
        state.security.record_login_failure(&username);
        security::audit_log(
            "login",
            &username,
            &username,
            &ip,
            false,
            "invalid_credentials",
        );
        return json_error(StatusCode::UNAUTHORIZED, "账号或密码不正确");
    }

    // Pre-compute upgraded scrypt hash off the async runtime if the account uses a legacy hash.
    let upgraded_hash: Option<String> = if !saved_hash.starts_with("scrypt$") {
        let _permit = match state.security.crypto_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
        };
        let pw = password.clone();
        match tokio::task::spawn_blocking(move || auth::password_hash(&pw)).await {
            Ok(h) => Some(h),
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "密码升级失败"),
        }
    } else {
        None
    };

    let token = auth::generate_token();
    let token_digest = auth::token_hash(&token);
    let now = auth::unix_now();
    let ttl = state.config.auth.token_ttl_seconds;
    let max_sessions = state.security.config.max_sessions_per_user;
    let uname_for_log = uname.clone();

    let session_res = state
        .run_db(move |db| -> Result<AuthUser, (StatusCode, &'static str)> {
            db.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "登录失败"))?;

            let tx = (|| -> Result<AuthUser, (StatusCode, &'static str)> {
                let current_hash: Option<String> = db
                    .query_row(
                        "SELECT password_hash FROM users WHERE id = ?1 AND deleted_at IS NULL",
                        params![uid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "登录失败"))?;

                if current_hash.as_deref() != Some(saved_hash.as_str()) {
                    return Err((StatusCode::UNAUTHORIZED, "账号已更新，请重新登录"));
                }

                if let Some(upgraded) = upgraded_hash.as_deref() {
                    db.execute(
                        "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                        params![upgraded, uid],
                    )
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "密码升级失败"))?;
                }

                db.execute(
                    "DELETE FROM auth_tokens WHERE expires_at <= ?1",
                    params![now],
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "创建会话失败"))?;
                db.execute(
                    "INSERT INTO auth_tokens VALUES(?1, ?2, ?3, ?4)",
                    params![token_digest, uid, now, now + ttl],
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "创建会话失败"))?;

                if max_sessions > 0 {
                    db.execute(
                        "DELETE FROM auth_tokens \
                         WHERE user_id = ?1 AND token_hash NOT IN (\
                             SELECT token_hash FROM auth_tokens \
                             WHERE user_id = ?1 \
                             ORDER BY created_at DESC, rowid DESC \
                             LIMIT ?2\
                         )",
                        params![uid, max_sessions],
                    )
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "清理旧会话失败"))?;
                }

                let login_roles = roles::roles(db, uid)
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "角色查询失败"))?;
                let menus = roles::menu_permissions(&login_roles);
                Ok(AuthUser {
                    id: uid,
                    username: uname,
                    name,
                    role,
                    roles: login_roles,
                    menus,
                    must_change_password: must_change != 0,
                })
            })();

            match tx {
                Ok(u) => {
                    if db.execute_batch("COMMIT").is_err() {
                        let _ = db.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "创建会话失败"));
                    }
                    Ok(u)
                }
                Err(err) => {
                    let _ = db.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    let user = match session_res {
        Ok(Ok(u)) => u,
        Ok(Err((status, msg))) => return json_error(status, msg),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    };

    state.security.clear_login_failures(&username);
    security::audit_log(
        "login",
        &uname_for_log,
        &uname_for_log,
        &ip,
        true,
        if must_change != 0 {
            "must_change_password"
        } else {
            "ok"
        },
    );

    json_ok(&json!({
        "user": user,
        "must_change_password": must_change != 0,
        "token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "expires_at": now + ttl,
    }))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    let ip = client_ip(&extensions);
    if let Some(token) = bearer_token(&headers) {
        let digest = auth::token_hash(&token);
        let _ = state
            .run_db(move |db| {
                let _ = db.execute(
                    "DELETE FROM auth_tokens WHERE token_hash = ?1",
                    params![digest],
                );
            })
            .await;
        security::audit_log("logout", "-", "-", &ip, true, "ok");
    }
    json_ok(&json!({ "ok": true }))
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, true) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let ip = client_ip(&extensions);

    let raw_body = parse_body_value(&body);
    let credentials = {
        let _permit = match state.security.crypto_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
        };
        let pool = Arc::clone(&state.pool);
        let key = Arc::clone(&state.login_key);
        let res = tokio::task::spawn_blocking(move || {
            let db = pool.get().map_err(|_| "数据库连接失败".to_string())?;
            crypto::decrypt_envelope(&db, &key, &raw_body)
        })
        .await;
        match res {
            Ok(Ok(creds)) => creds,
            Ok(Err(msg)) if msg == "数据库连接失败" => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
            }
            Ok(Err(msg)) => return json_error(StatusCode::BAD_REQUEST, msg),
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "凭据解密失败"),
        }
    };

    let current = credentials.get("current_password").and_then(Value::as_str);
    let Some(current) = current.filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "请填写当前密码");
    };
    let Some(new_password) = credentials.get("new_password").and_then(Value::as_str) else {
        return json_error(StatusCode::BAD_REQUEST, "密码长度需为8–64位");
    };
    if let Err(msg) = password_policy::validate(new_password) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }
    let confirmation = credentials.get("confirm_password").and_then(Value::as_str);
    if confirmation != Some(new_password) {
        return json_error(StatusCode::BAD_REQUEST, "两次输入的新密码不一致");
    }
    if bool::from(current.as_bytes().ct_eq(new_password.as_bytes())) {
        return json_error(StatusCode::BAD_REQUEST, "新密码不能与当前密码相同");
    }
    if user.must_change_password && new_password == user.username {
        return json_error(StatusCode::BAD_REQUEST, "新密码不能与账号相同");
    }

    let current_owned = Zeroizing::new(current.to_string());
    let new_owned = Zeroizing::new(new_password.to_string());
    let uid = user.id;

    let _permit = match state.security.crypto_semaphore.acquire().await {
        Ok(p) => p,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "服务繁忙"),
    };

    let res = state
        .run_db(move |db| -> Result<(), (StatusCode, &'static str)> {
            // Read current password hash outside the write lock to avoid holding BEGIN IMMEDIATE during scrypt.
            let saved_hash: Option<String> = db
                .query_row(
                    "SELECT password_hash FROM users WHERE id = ?1 AND deleted_at IS NULL",
                    params![uid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "查询用户失败"))?;
            let Some(saved_hash) = saved_hash else {
                return Err((StatusCode::BAD_REQUEST, "当前密码不正确"));
            };
            if !auth::password_matches(&current_owned, &saved_hash) {
                return Err((StatusCode::BAD_REQUEST, "当前密码不正确"));
            }
            let next_hash = auth::password_hash(&new_owned);

            db.execute_batch("BEGIN IMMEDIATE")
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "数据库事务开启失败"))?;

            let tx: Result<(), (StatusCode, &'static str)> = (|| {
                let latest_hash: Option<String> = db
                    .query_row(
                        "SELECT password_hash FROM users WHERE id = ?1 AND deleted_at IS NULL",
                        params![uid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "查询用户失败"))?;
                if latest_hash.as_deref() != Some(saved_hash.as_str()) {
                    return Err((StatusCode::BAD_REQUEST, "当前密码不正确"));
                }
                db.execute(
                    "UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE id = ?2",
                    params![next_hash, uid],
                )
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "更新密码失败"))?;
                db.execute("DELETE FROM auth_tokens WHERE user_id = ?1", params![uid])
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "清理会话失败"))?;
                Ok(())
            })();

            match tx {
                Ok(()) => {
                    if db.execute_batch("COMMIT").is_err() {
                        let _ = db.execute_batch("ROLLBACK");
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "保存密码失败"));
                    }
                    Ok(())
                }
                Err(err) => {
                    let _ = db.execute_batch("ROLLBACK");
                    Err(err)
                }
            }
        })
        .await;

    match res {
        Ok(Ok(())) => {
            state.security.clear_login_failures(&user.username);
            security::audit_log(
                "password_change",
                &user.username,
                &user.username,
                &ip,
                true,
                "ok",
            );
            json_ok(&json!({ "ok": true, "reauthenticate": true }))
        }
        Ok(Err((status, msg))) => {
            security::audit_log(
                "password_change",
                &user.username,
                &user.username,
                &ip,
                false,
                msg,
            );
            json_error(status, msg)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败"),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/public-key", get(public_key))
        .route("/api/auth/refresh", post(refresh_session))
        .route("/api/me", get(me))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/account/change-password", post(change_password))
        .layer(DefaultBodyLimit::max(AUTH_BODY_BYTES))
}
