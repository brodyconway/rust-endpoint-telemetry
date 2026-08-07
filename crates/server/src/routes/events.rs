use std::collections::HashMap;
use std::io::Read;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use protocol::transport::{AGENT_ID_HEADER, BATCH_ID_HEADER, SIGNATURE_HEADER};
use protocol::{EventPayload, TelemetryEvent};

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::{AlertEvent, EventRow};
use crate::pagination::{decode_cursor, encode_cursor};
use crate::routes::rules;
use crate::AppState;

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

fn event_type(payload: &EventPayload) -> &'static str {
    match payload {
        EventPayload::ProcessExec { .. } => "process_exec",
        EventPayload::ProcessExit { .. } => "process_exit",
        EventPayload::FileOpen { .. } => "file_open",
        EventPayload::NetworkConnect { .. } => "network_connect",
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> AppResult<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::BadRequest(format!("missing or invalid header: {name}")))
}

fn header_uuid(headers: &HeaderMap, name: &str) -> AppResult<Uuid> {
    Uuid::parse_str(header_str(headers, name)?)
        .map_err(|_| AppError::BadRequest(format!("invalid uuid header: {name}")))
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub batch_id: Uuid,
    pub received: usize,
    pub stored: u64,
    pub alerts: u64,
}

pub async fn ingest_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<IngestResponse>> {
    let agent_id = header_uuid(&headers, AGENT_ID_HEADER)?;
    let batch_id = header_uuid(&headers, BATCH_ID_HEADER)?;
    let signature = header_str(&headers, SIGNATURE_HEADER)?;

    let public_key: Option<String> =
        sqlx::query_scalar::<_, Option<String>>("SELECT public_key FROM agents WHERE id = $1")
            .bind(agent_id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    let public_key =
        public_key.ok_or_else(|| AppError::Unauthorized("unknown agent".to_string()))?;

    if !crypto::verify(&public_key, signature, &body) {
        return Err(AppError::Unauthorized(
            "signature verification failed".to_string(),
        ));
    }

    let decoder = zstd::stream::read::Decoder::new(body.as_ref())
        .map_err(|_| AppError::BadRequest("invalid batch encoding".to_string()))?;
    let mut raw = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_BYTES)
        .read_to_end(&mut raw)
        .map_err(|_| AppError::BadRequest("invalid batch encoding".to_string()))?;
    let events: Vec<TelemetryEvent> = serde_json::from_slice(&raw)
        .map_err(|_| AppError::BadRequest("invalid batch payload".to_string()))?;

    if events.is_empty() {
        return Err(AppError::BadRequest("empty batch".to_string()));
    }
    if events.iter().any(|event| event.agent_id != agent_id) {
        return Err(AppError::BadRequest(
            "event agent_id does not match header".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await?;

    let batch_inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO event_batches (batch_id, agent_id, event_count) VALUES ($1, $2, $3) \
         ON CONFLICT (batch_id) DO NOTHING RETURNING id",
    )
    .bind(batch_id)
    .bind(agent_id)
    .bind(events.len() as i32)
    .fetch_optional(&mut *tx)
    .await?;

    if batch_inserted.is_none() {
        tx.commit().await?;
        return Ok(Json(IngestResponse {
            batch_id,
            received: events.len(),
            stored: 0,
            alerts: 0,
        }));
    }

    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
        "INSERT INTO events (event_id, agent_id, batch_id, sequence_number, schema_version, \
         observed_at, hostname, boot_id, pid, ppid, uid, process_start_time, executable, \
         event_type, payload) ",
    );

    builder.push_values(events.iter(), |mut row, event| {
        let payload = serde_json::to_value(&event.payload).unwrap_or(serde_json::Value::Null);
        row.push_bind(event.event_id)
            .push_bind(event.agent_id)
            .push_bind(batch_id)
            .push_bind(event.sequence_number as i64)
            .push_bind(event.schema_version as i32)
            .push_bind(event.observed_at as i64)
            .push_bind(&event.hostname)
            .push_bind(event.boot_id)
            .push_bind(event.pid as i64)
            .push_bind(event.ppid as i64)
            .push_bind(event.uid as i64)
            .push_bind(event.process_start_time as i64)
            .push_bind(&event.executable)
            .push_bind(event_type(&event.payload))
            .push_bind(sqlx::types::Json(payload));
    });

    builder.push(" ON CONFLICT (event_id) DO NOTHING");

    let stored = builder.build().execute(&mut *tx).await?.rows_affected();

    let alerts = evaluate_and_store_alerts(&mut tx, &events).await?;

    tx.commit().await?;

    let alert_count = alerts.len() as u64;
    for alert in alerts {
        let _ = state.alert_tx.send(alert);
    }

    Ok(Json(IngestResponse {
        batch_id,
        received: events.len(),
        stored,
        alerts: alert_count,
    }))
}

struct RuleMatch<'a> {
    rule_id: Uuid,
    event: &'a TelemetryEvent,
    severity: &'a str,
    rule_name: &'a str,
    mitre_techniques: &'a [String],
}

async fn evaluate_and_store_alerts(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    events: &[TelemetryEvent],
) -> AppResult<Vec<AlertEvent>> {
    let rules = rules::load_enabled(&mut **tx).await?;
    if rules.is_empty() {
        return Ok(Vec::new());
    }

    let mut matches: Vec<RuleMatch> = Vec::new();
    for event in events {
        for rule in &rules {
            if let Some(rule_id) = rule.id {
                if detection::evaluate(rule, event) {
                    matches.push(RuleMatch {
                        rule_id,
                        event,
                        severity: &rule.severity,
                        rule_name: &rule.name,
                        mitre_techniques: &rule.mitre_techniques,
                    });
                }
            }
        }
    }

    if matches.is_empty() {
        return Ok(Vec::new());
    }

    let by_key: HashMap<(Uuid, Uuid), &RuleMatch> = matches
        .iter()
        .map(|m| ((m.rule_id, m.event.event_id), m))
        .collect();

    let mut builder: QueryBuilder<Postgres> =
        QueryBuilder::new("INSERT INTO alerts (rule_id, event_id, agent_id, severity) ");

    builder.push_values(matches.iter(), |mut row, m| {
        row.push_bind(m.rule_id)
            .push_bind(m.event.event_id)
            .push_bind(m.event.agent_id)
            .push_bind(m.severity);
    });

    builder.push(
        " ON CONFLICT (rule_id, event_id) DO NOTHING RETURNING id, rule_id, event_id, created_at",
    );

    let inserted: Vec<(Uuid, Uuid, Uuid, DateTime<Utc>)> =
        builder.build_query_as().fetch_all(&mut **tx).await?;

    let alerts = inserted
        .into_iter()
        .filter_map(|(id, rule_id, event_id, created_at)| {
            let m = by_key.get(&(rule_id, event_id))?;
            Some(AlertEvent {
                id,
                rule_id,
                rule_name: m.rule_name.to_string(),
                severity: m.severity.to_string(),
                mitre_techniques: m.mitre_techniques.to_vec(),
                event_id,
                agent_id: m.event.agent_id,
                event_type: event_type(&m.event.payload).to_string(),
                executable: m.event.executable.clone(),
                observed_at: m.event.observed_at as i64,
                created_at,
            })
        })
        .collect();

    Ok(alerts)
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub agent_id: Option<Uuid>,
    pub event_type: Option<String>,
    pub pid: Option<i64>,
    pub executable: Option<String>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub events: Vec<EventRow>,
    pub next_cursor: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<ListResponse>> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, event_id, agent_id, batch_id, sequence_number, schema_version, observed_at, \
         hostname, boot_id, pid, ppid, uid, process_start_time, executable, event_type, payload, \
         received_at FROM events WHERE TRUE",
    );

    if let Some(agent_id) = query.agent_id {
        builder.push(" AND agent_id = ").push_bind(agent_id);
    }
    if let Some(event_type) = &query.event_type {
        builder.push(" AND event_type = ").push_bind(event_type);
    }
    if let Some(pid) = query.pid {
        builder.push(" AND pid = ").push_bind(pid);
    }
    if let Some(executable) = &query.executable {
        builder.push(" AND executable = ").push_bind(executable);
    }
    if let Some(start_time) = query.start_time {
        builder.push(" AND observed_at >= ").push_bind(start_time);
    }
    if let Some(end_time) = query.end_time {
        builder.push(" AND observed_at <= ").push_bind(end_time);
    }
    if let Some(cursor) = &query.cursor {
        let cursor_id = decode_cursor(cursor)?;
        builder.push(" AND id < ").push_bind(cursor_id);
    }

    builder.push(" ORDER BY id DESC LIMIT ").push_bind(limit);

    let events: Vec<EventRow> = builder
        .build_query_as::<EventRow>()
        .fetch_all(&state.pool)
        .await?;

    let next_cursor = if events.len() as i64 == limit {
        events.last().map(|event| encode_cursor(event.id))
    } else {
        None
    };

    Ok(Json(ListResponse {
        events,
        next_cursor,
    }))
}

pub async fn get_one(
    State(state): State<AppState>,
    Path(event_id): Path<Uuid>,
) -> AppResult<Json<EventRow>> {
    let event = sqlx::query_as::<_, EventRow>(
        "SELECT id, event_id, agent_id, batch_id, sequence_number, schema_version, observed_at, \
         hostname, boot_id, pid, ppid, uid, process_start_time, executable, event_type, payload, \
         received_at FROM events WHERE event_id = $1",
    )
    .bind(event_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(event))
}
