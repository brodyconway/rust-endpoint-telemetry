use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use detection::ConditionNode;

use crate::error::{AppError, AppResult};
use crate::models::RuleRow;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct RuleInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    pub conditions: ConditionNode,
    pub severity: String,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct RuleView {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub event_type: Option<String>,
    pub conditions: Value,
    pub severity: String,
    pub mitre_techniques: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl From<RuleRow> for RuleView {
    fn from(row: RuleRow) -> Self {
        RuleView {
            id: row.id,
            name: row.name,
            description: row.description,
            event_type: row.event_type,
            conditions: row.definition.0,
            severity: row.severity,
            mitre_techniques: row.mitre_techniques,
            enabled: row.enabled,
            created_at: row.created_at,
        }
    }
}

fn parse_input(body: Value) -> AppResult<RuleInput> {
    serde_json::from_value(body)
        .map_err(|error| AppError::BadRequest(format!("invalid rule: {error}")))
}

const SELECT_RULE: &str = "SELECT id, name, description, event_type, severity, definition, \
     mitre_techniques, enabled, created_at FROM rules";

pub async fn create(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> AppResult<(StatusCode, Json<RuleView>)> {
    let input = parse_input(body)?;
    let conditions = serde_json::to_value(&input.conditions).unwrap_or(Value::Null);

    let row = sqlx::query_as::<_, RuleRow>(
        "INSERT INTO rules (name, description, event_type, severity, definition, \
         mitre_techniques, enabled) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING id, name, description, event_type, severity, definition, \
         mitre_techniques, enabled, created_at",
    )
    .bind(&input.name)
    .bind(&input.description)
    .bind(&input.event_type)
    .bind(&input.severity)
    .bind(sqlx::types::Json(conditions))
    .bind(&input.mitre_techniques)
    .bind(input.enabled)
    .fetch_one(&state.pool)
    .await?;

    Ok((StatusCode::CREATED, Json(row.into())))
}

pub async fn list(State(state): State<AppState>) -> AppResult<Json<Vec<RuleView>>> {
    let rows = sqlx::query_as::<_, RuleRow>(&format!("{SELECT_RULE} ORDER BY created_at DESC"))
        .fetch_all(&state.pool)
        .await?;

    Ok(Json(rows.into_iter().map(RuleView::from).collect()))
}

pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<Value>,
) -> AppResult<Json<RuleView>> {
    let input = parse_input(body)?;
    let conditions = serde_json::to_value(&input.conditions).unwrap_or(Value::Null);

    let row = sqlx::query_as::<_, RuleRow>(
        "UPDATE rules SET name = $2, description = $3, event_type = $4, severity = $5, \
         definition = $6, mitre_techniques = $7, enabled = $8 WHERE id = $1 \
         RETURNING id, name, description, event_type, severity, definition, \
         mitre_techniques, enabled, created_at",
    )
    .bind(id)
    .bind(&input.name)
    .bind(&input.description)
    .bind(&input.event_type)
    .bind(&input.severity)
    .bind(sqlx::types::Json(conditions))
    .bind(&input.mitre_techniques)
    .bind(input.enabled)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(row.into()))
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<Uuid>) -> AppResult<StatusCode> {
    let deleted = sqlx::query("DELETE FROM rules WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?
        .rows_affected();

    if deleted == 0 {
        return Err(AppError::NotFound);
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn load_enabled<'e, E>(executor: E) -> AppResult<Vec<detection::Rule>>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows = sqlx::query_as::<_, RuleRow>(&format!("{SELECT_RULE} WHERE enabled"))
        .fetch_all(executor)
        .await?;

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        let id = row.id;
        match row.into_rule() {
            Ok(rule) => rules.push(rule),
            Err(error) => tracing::warn!(%error, %id, "skipping malformed rule definition"),
        }
    }

    Ok(rules)
}
