use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use protocol::{EventPayload, TelemetryEvent};

use crate::error::{AppError, AppResult};
use crate::models::EventRow;
use crate::pagination::{decode_cursor, encode_cursor};
use crate::AppState;

const BATCH_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

fn event_type(payload: &EventPayload) -> &'static str {
    match payload {
        EventPayload::ProcessExec { .. } => "process_exec",
        EventPayload::ProcessExit { .. } => "process_exit",
        EventPayload::FileOpen { .. } => "file_open",
        EventPayload::NetworkConnect { .. } => "network_connect",
    }
}

fn derive_batch_id(events: &[TelemetryEvent]) -> Uuid {
    let mut ids: Vec<Uuid> = events.iter().map(|event| event.event_id).collect();
    ids.sort();
    let mut bytes = Vec::with_capacity(ids.len() * 16);
    for id in ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    Uuid::new_v5(&BATCH_NAMESPACE, &bytes)
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub batch_id: Uuid,
    pub received: usize,
    pub stored: u64,
}

pub async fn ingest_batch(
    State(state): State<AppState>,
    Json(events): Json<Vec<TelemetryEvent>>,
) -> AppResult<Json<IngestResponse>> {
    if events.is_empty() {
        return Err(AppError::BadRequest("empty batch".to_string()));
    }

    let agent_id = events[0].agent_id;
    if events.iter().any(|event| event.agent_id != agent_id) {
        return Err(AppError::BadRequest(
            "all events in a batch must share one agent_id".to_string(),
        ));
    }

    let batch_id = derive_batch_id(&events);
    let first = &events[0];

    let mut tx = state.pool.begin().await?;

    sqlx::query(
        "INSERT INTO agents (id, hostname, boot_id) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO UPDATE SET last_seen_at = now(), hostname = EXCLUDED.hostname, boot_id = EXCLUDED.boot_id",
    )
    .bind(agent_id)
    .bind(&first.hostname)
    .bind(first.boot_id)
    .execute(&mut *tx)
    .await?;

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

    tx.commit().await?;

    Ok(Json(IngestResponse {
        batch_id,
        received: events.len(),
        stored,
    }))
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
