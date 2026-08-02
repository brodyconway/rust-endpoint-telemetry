use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::AgentRow;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct EnrollRequest {
    pub hostname: String,
    pub boot_id: Uuid,
    pub public_key: Option<String>,
}

pub async fn enroll(
    State(state): State<AppState>,
    Json(request): Json<EnrollRequest>,
) -> AppResult<(StatusCode, Json<AgentRow>)> {
    let agent = sqlx::query_as::<_, AgentRow>(
        "INSERT INTO agents (id, hostname, boot_id, public_key) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, hostname, boot_id, public_key, enrolled_at, last_seen_at",
    )
    .bind(Uuid::new_v4())
    .bind(&request.hostname)
    .bind(request.boot_id)
    .bind(&request.public_key)
    .fetch_one(&state.pool)
    .await?;

    Ok((StatusCode::CREATED, Json(agent)))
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
         RETURNING id, hostname, boot_id, public_key, enrolled_at, last_seen_at",
    )
    .bind(request.agent_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(agent))
}

pub async fn list(State(state): State<AppState>) -> AppResult<Json<Vec<AgentRow>>> {
    let agents = sqlx::query_as::<_, AgentRow>(
        "SELECT id, hostname, boot_id, public_key, enrolled_at, last_seen_at \
         FROM agents ORDER BY enrolled_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(agents))
}
