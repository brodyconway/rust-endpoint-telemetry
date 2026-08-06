use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{AlertRow, EventRow};
use crate::pagination::{decode_cursor, encode_cursor};
use crate::AppState;

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

const ALERT_JOIN: &str = "FROM alerts a \
     JOIN rules r ON r.id = a.rule_id \
     JOIN events e ON e.event_id = a.event_id";

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub agent_id: Option<Uuid>,
    pub rule_id: Option<Uuid>,
    pub severity: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub alerts: Vec<AlertRow>,
    pub next_cursor: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<ListResponse>> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT a.seq, a.id, a.rule_id, r.name AS rule_name, a.severity, r.mitre_techniques, \
         a.event_id, a.agent_id, e.event_type, e.executable, e.observed_at, a.created_at {ALERT_JOIN} WHERE TRUE"
    ));

    if let Some(agent_id) = query.agent_id {
        builder.push(" AND a.agent_id = ").push_bind(agent_id);
    }
    if let Some(rule_id) = query.rule_id {
        builder.push(" AND a.rule_id = ").push_bind(rule_id);
    }
    if let Some(severity) = &query.severity {
        builder.push(" AND a.severity = ").push_bind(severity);
    }
    if let Some(cursor) = &query.cursor {
        let cursor_seq = decode_cursor(cursor)?;
        builder.push(" AND a.seq < ").push_bind(cursor_seq);
    }

    builder.push(" ORDER BY a.seq DESC LIMIT ").push_bind(limit);

    let alerts: Vec<AlertRow> = builder
        .build_query_as::<AlertRow>()
        .fetch_all(&state.pool)
        .await?;

    let next_cursor = if alerts.len() as i64 == limit {
        alerts.last().map(|alert| encode_cursor(alert.seq))
    } else {
        None
    };

    Ok(Json(ListResponse {
        alerts,
        next_cursor,
    }))
}

#[derive(Debug, sqlx::FromRow)]
struct AlertDetailRow {
    id: Uuid,
    rule_id: Uuid,
    rule_name: String,
    rule_description: Option<String>,
    severity: String,
    mitre_techniques: Vec<String>,
    agent_id: Uuid,
    event_id: Uuid,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct AlertDetail {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub rule_description: Option<String>,
    pub severity: String,
    pub mitre_techniques: Vec<String>,
    pub agent_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub event: EventRow,
}

pub async fn get_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<AlertDetail>> {
    let alert = sqlx::query_as::<_, AlertDetailRow>(&format!(
        "SELECT a.id, a.rule_id, r.name AS rule_name, r.description AS rule_description, \
         a.severity, r.mitre_techniques, a.agent_id, a.event_id, a.created_at {ALERT_JOIN} WHERE a.id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let event = sqlx::query_as::<_, EventRow>(
        "SELECT id, event_id, agent_id, batch_id, sequence_number, schema_version, observed_at, \
         hostname, boot_id, pid, ppid, uid, process_start_time, executable, event_type, payload, \
         received_at FROM events WHERE event_id = $1",
    )
    .bind(alert.event_id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(AlertDetail {
        id: alert.id,
        rule_id: alert.rule_id,
        rule_name: alert.rule_name,
        rule_description: alert.rule_description,
        severity: alert.severity,
        mitre_techniques: alert.mitre_techniques,
        agent_id: alert.agent_id,
        created_at: alert.created_at,
        event,
    }))
}
