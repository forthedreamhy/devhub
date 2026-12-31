//! Authentication routes (`/api/auth/public-key`, `/api/login`, `/api/logout`,
//! `/api/me`, `/api/account/change-password`).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::auth::{self, AuthUser};
use crate::http::{
    bearer_token, current_user, json_error, json_ok, parse_body_value, require_user,
};
use crate::{crypto, password_policy, roles, AppState};

async fn public_key(State(state): State<AppState>) -> Response {
    let Ok(db) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    match crypto::create_challenge(
        &db,
        &state.login_key,
        state.config.login_encryption.challenge_ttl_seconds,
    ) {
        Ok(challenge) => json_ok(&challenge),
        Err(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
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

async fn login(State(state): State<AppState>, body: Bytes) -> Response {
    let raw_body = parse_body_value(&body);
    let credentials = {
        let Ok(db) = state.connect() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
        };
        match crypto::decrypt_envelope(&db, &state.login_key, &raw_body) {
            Ok(creds) => creds,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        }
    };

    let (Some(raw_username), Some(password)) = (
        credentials.get("username").and_then(Value::as_str),
        credentials.get("password").and_then(Value::as_str),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "登录凭据无效");
    };
    let username = raw_username.trim().to_string();
    let password = password.to_string();

    let user_row: Option<(i64, String, String, String, String, i64)> = {
        let Ok(db) = state.connect() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
        };
        match db
            .query_row(
                "SELECT id, username, name, role, password_hash, must_change_password \
                 FROM users WHERE username = ?1 AND deleted_at IS NULL",
                params![&username],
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
        {
            Ok(row) => row,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "登录查询失败"),
        }
    };

    let Some((uid, uname, name, role, saved_hash, must_change)) = user_row else {
        return json_error(StatusCode::UNAUTHORIZED, "账号或密码不正确");
    };

    if !auth::password_matches(&password, &saved_hash) {
        return json_error(StatusCode::UNAUTHORIZED, "账号或密码不正确");
    }

    let token = auth::generate_token();
    let now = auth::unix_now();
    let ttl = state.config.auth.token_ttl_seconds;

    let Ok(db) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };

    let current_hash: Option<String> = match db
        .query_row(
            "SELECT password_hash FROM users WHERE id = ?1 AND deleted_at IS NULL",
            params![uid],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(h) => h,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "登录失败"),
    };

    if current_hash.as_deref() != Some(saved_hash.as_str()) {
        return json_error(StatusCode::UNAUTHORIZED, "账号已更新，请重新登录");
    }

    if !saved_hash.starts_with("scrypt$") {
        let upgraded = auth::password_hash(&password);
        if db
            .execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                params![upgraded, uid],
            )
            .is_err()
        {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "密码升级失败");
        }
    }

    if db
        .execute(
            "DELETE FROM auth_tokens WHERE expires_at <= ?1",
            params![now],
        )
        .is_err()
        || db
            .execute(
                "INSERT INTO auth_tokens VALUES(?1, ?2, ?3, ?4)",
                params![auth::token_hash(&token), uid, now, now + ttl],
            )
            .is_err()
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "创建会话失败");
    }

    let login_roles = match roles::roles(&db, uid) {
        Ok(r) => r,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "角色查询失败"),
    };
    let menus = roles::menu_permissions(&login_roles);
    let user = AuthUser {
        id: uid,
        username: uname,
        name,
        role,
        roles: login_roles,
        menus,
        must_change_password: must_change != 0,
    };

    json_ok(&json!({
        "user": user,
        "must_change_password": must_change != 0,
        "token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "expires_at": now + ttl,
    }))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = bearer_token(&headers) {
        if let Ok(db) = state.connect() {
            let _ = db.execute(
                "DELETE FROM auth_tokens WHERE token_hash = ?1",
                params![auth::token_hash(&token)],
            );
        }
    }
    json_ok(&json!({ "ok": true }))
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let user = match require_user(&state, &headers, true) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let raw_body = parse_body_value(&body);
    let credentials = {
        let Ok(db) = state.connect() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
        };
        match crypto::decrypt_envelope(&db, &state.login_key, &raw_body) {
            Ok(creds) => creds,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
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

    let Ok(db) = state.connect() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库连接失败");
    };
    if db.execute_batch("BEGIN IMMEDIATE").is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "数据库事务开启失败");
    }

    let result: Result<(), (StatusCode, &'static str)> = (|| {
        let row: Option<String> = db
            .query_row(
                "SELECT password_hash FROM users WHERE id = ?1 AND deleted_at IS NULL",
                params![user.id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "查询用户失败"))?;
        let Some(saved_hash) = row else {
            return Err((StatusCode::BAD_REQUEST, "当前密码不正确"));
        };
        if !auth::password_matches(current, &saved_hash) {
            return Err((StatusCode::BAD_REQUEST, "当前密码不正确"));
        }
        if user.must_change_password && new_password == user.username {
            return Err((StatusCode::BAD_REQUEST, "新密码不能与账号相同"));
        }
        let next_hash = auth::password_hash(new_password);
        db.execute(
            "UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE id = ?2",
            params![next_hash, user.id],
        )
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "更新密码失败"))?;
        db.execute(
            "DELETE FROM auth_tokens WHERE user_id = ?1",
            params![user.id],
        )
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "清理会话失败"))?;
        Ok(())
    })();

    match result {
        Ok(()) => {
            if db.execute_batch("COMMIT").is_err() {
                let _ = db.execute_batch("ROLLBACK");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "保存密码失败");
            }
            json_ok(&json!({ "ok": true, "reauthenticate": true }))
        }
        Err((status, msg)) => {
            let _ = db.execute_batch("ROLLBACK");
            json_error(status, msg)
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/public-key", get(public_key))
        .route("/api/me", get(me))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/account/change-password", post(change_password))
}
