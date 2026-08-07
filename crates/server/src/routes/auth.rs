use std::sync::LazyLock;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::{Extension, Json};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::AuthUser;
use crate::AppState;

const COOKIE_NAME: &str = "session";
const SESSION_TTL_DAYS: i64 = 7;

static DUMMY_HASH: LazyLock<String> =
    LazyLock::new(|| crypto::hash_password("timing-equalizer").unwrap());

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub username: String,
}

fn cookie_secure() -> bool {
    std::env::var("SESSION_COOKIE_SECURE")
        .map(|value| value != "false")
        .unwrap_or(true)
}

fn session_cookie(token: String) -> Cookie<'static> {
    Cookie::build((COOKIE_NAME, token))
        .http_only(true)
        .same_site(SameSite::Lax)
        .path("/")
        .secure(cookie_secure())
        .build()
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(request): Json<LoginRequest>,
) -> AppResult<(CookieJar, Json<SessionResponse>)> {
    let record =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, password_hash FROM users WHERE email = $1")
            .bind(&request.username)
            .fetch_optional(&state.pool)
            .await?;

    let user_id = match record {
        Some((id, password_hash)) if crypto::verify_password(&password_hash, &request.password) => {
            id
        }
        Some(_) => return Err(AppError::Unauthorized("invalid credentials".to_string())),
        None => {
            crypto::verify_password(&DUMMY_HASH, &request.password);
            return Err(AppError::Unauthorized("invalid credentials".to_string()));
        }
    };

    let token = crypto::generate_session_token();
    let token_hash = crypto::sha256_bytes(&token);
    let expires_at = Utc::now() + Duration::days(SESSION_TTL_DAYS);

    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&token_hash)
        .bind(user_id)
        .bind(expires_at)
        .execute(&state.pool)
        .await?;

    Ok((
        jar.add(session_cookie(token)),
        Json(SessionResponse {
            username: request.username,
        }),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<(CookieJar, StatusCode)> {
    if let Some(cookie) = jar.get(COOKIE_NAME) {
        let token_hash = crypto::sha256_bytes(cookie.value());
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&state.pool)
            .await?;
    }

    Ok((
        jar.remove(Cookie::from(COOKIE_NAME)),
        StatusCode::NO_CONTENT,
    ))
}

pub async fn me(Extension(user): Extension<AuthUser>) -> Json<SessionResponse> {
    Json(SessionResponse {
        username: user.username,
    })
}

pub async fn require_session(
    State(state): State<AppState>,
    jar: CookieJar,
    mut request: Request,
    next: Next,
) -> AppResult<Response> {
    let token = jar
        .get(COOKIE_NAME)
        .map(|cookie| cookie.value().to_string())
        .ok_or_else(|| AppError::Unauthorized("missing session".to_string()))?;

    let token_hash = crypto::sha256_bytes(&token);

    let user = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT u.id, u.email FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(token_hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::Unauthorized("invalid session".to_string()))?;

    request.extensions_mut().insert(AuthUser {
        id: user.0,
        username: user.1,
    });

    Ok(next.run(request).await)
}
