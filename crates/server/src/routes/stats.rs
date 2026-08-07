use std::collections::HashMap;

use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::error::AppResult;
use crate::models::AlertRow;
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct VolumeBucket {
    pub bucket_start: i64,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub agents_total: i64,
    pub agents_online: i64,
    pub events_total: i64,
    pub alerts_total: i64,
    pub alerts_by_severity: HashMap<String, i64>,
    pub event_volume: Vec<VolumeBucket>,
    pub recent_alerts: Vec<AlertRow>,
}

pub async fn overview(State(state): State<AppState>) -> AppResult<Json<OverviewResponse>> {
    let agents_total: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&state.pool)
        .await?;

    let agents_online: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agents WHERE last_seen_at > now() - interval '5 minutes'",
    )
    .fetch_one(&state.pool)
    .await?;

    let events_total: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&state.pool)
        .await?;

    let alerts_total: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&state.pool)
        .await?;

    let severity_rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT severity, count(*) FROM alerts GROUP BY severity")
            .fetch_all(&state.pool)
            .await?;
    let alerts_by_severity = severity_rows.into_iter().collect();

    let event_volume: Vec<VolumeBucket> = sqlx::query_as::<_, (i64, i64)>(
        "SELECT (EXTRACT(EPOCH FROM date_trunc('hour', received_at)) * 1000)::BIGINT, count(*) \
         FROM events WHERE received_at > now() - interval '24 hours' \
         GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(|(bucket_start, count)| VolumeBucket {
        bucket_start,
        count,
    })
    .collect();

    let recent_alerts = sqlx::query_as::<_, AlertRow>(
        "SELECT a.seq, a.id, a.rule_id, r.name AS rule_name, a.severity, r.mitre_techniques, \
         a.event_id, a.agent_id, e.event_type, e.executable, e.observed_at, a.created_at \
         FROM alerts a JOIN rules r ON r.id = a.rule_id JOIN events e ON e.event_id = a.event_id \
         ORDER BY a.seq DESC LIMIT 5",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(OverviewResponse {
        agents_total,
        agents_online,
        events_total,
        alerts_total,
        alerts_by_severity,
        event_volume,
        recent_alerts,
    }))
}
