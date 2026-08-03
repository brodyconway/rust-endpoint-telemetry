use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use uuid::Uuid;

use protocol::enrollment::{EnrollRequest, EnrollResponse};

use crate::crypto::token_hash;
use crate::error::{AppError, AppResult};
use crate::models::AgentRow;
use crate::AppState;

pub async fn enroll(
    State(state): State<AppState>,
    Json(request): Json<EnrollRequest>,
) -> AppResult<(StatusCode, Json<EnrollResponse>)> {
    let public_key_bytes = STANDARD
        .decode(&request.public_key)
        .map_err(|_| AppError::BadRequest("public_key must be base64 of a 32-byte ed25519 key".to_string()))?;
    if public_key_bytes.len() != 32 {
        return Err(AppError::BadRequest(
            "public_key must be base64 of a 32-byte ed25519 key".to_string(),
        ));
    }

    let agent_id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;

    sqlx::query(
        "INSERT INTO agents (id, hostname, public_key, os, kernel_version) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(agent_id)
    .bind(&request.hostname)
    .bind(&request.public_key)
    .bind(&request.os)
    .bind(&request.kernel_version)
    .execute(&mut *tx)
    .await?;

    let consumed = sqlx::query_scalar::<_, i32>(
        "UPDATE enrollment_tokens SET used_by_agent = $1, used_at = now() \
         WHERE token_hash = $2 AND used_by_agent IS NULL RETURNING 1",
    )
    .bind(agent_id)
    .bind(token_hash(&request.enrollment_token))
    .fetch_optional(&mut *tx)
    .await?;

    if consumed.is_none() {
        return Err(AppError::Unauthorized(
            "invalid or already-used enrollment token".to_string(),
        ));
    }

    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(EnrollResponse { agent_id })))
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub agent_id: Uuid,
}

pub async fn heartbeat(
    State(state): State<AppState>,
    Json(request): Json<HeartbeatRequest>,
) -> AppResult<Json<AgentRow>> {
    let agent = sqlx::query_as::<_, AgentRow>(
        "UPDATE agents SET last_seen_at = now() WHERE id = $1 \
         RETURNING id, hostname, boot_id, public_key, os, kernel_version, enrolled_at, last_seen_at",
    )
    .bind(request.agent_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(agent))
}

pub async fn list(State(state): State<AppState>) -> AppResult<Json<Vec<AgentRow>>> {
    let agents = sqlx::query_as::<_, AgentRow>(
        "SELECT id, hostname, boot_id, public_key, os, kernel_version, enrolled_at, last_seen_at \
         FROM agents ORDER BY enrolled_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(agents))
}
