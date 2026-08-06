use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use sqlx::{FromRow, PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use protocol::process_instance_id;

use crate::error::{AppError, AppResult};
use crate::AppState;

const WINDOW_MS: i64 = 5 * 60 * 1000;
const DEFAULT_LIMIT: i64 = 500;
const MAX_LIMIT: i64 = 1000;

#[derive(Debug, FromRow)]
struct AlertTriggerRow {
    id: Uuid,
    rule_id: Uuid,
    rule_name: String,
    severity: String,
    agent_id: Uuid,
    created_at: DateTime<Utc>,
    event_id: Uuid,
    boot_id: Uuid,
    pid: i64,
    ppid: i64,
    process_start_time: i64,
    observed_at: i64,
    executable: String,
}

#[derive(Debug, Clone, FromRow)]
struct ProcessRefRow {
    pid: i64,
    ppid: i64,
    process_start_time: i64,
    executable: String,
}

#[derive(Debug, FromRow)]
struct InvestigationEventRow {
    event_id: Uuid,
    pid: i64,
    ppid: i64,
    process_start_time: i64,
    executable: String,
    event_type: String,
    observed_at: i64,
    sequence_number: i64,
    payload: SqlxJson<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct AlertSummary {
    id: Uuid,
    rule_id: Uuid,
    rule_name: String,
    severity: String,
    agent_id: Uuid,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct TimelineEvent {
    event_id: Uuid,
    role: &'static str,
    process_instance_id: String,
    pid: i64,
    ppid: i64,
    process_start_time: i64,
    executable: String,
    event_type: String,
    observed_at: i64,
    sequence_number: i64,
    payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct TimelineResponse {
    alert: AlertSummary,
    trigger_process_instance_id: String,
    events: Vec<TimelineEvent>,
}

#[derive(Debug, Serialize)]
pub struct ProcessNode {
    process_instance_id: String,
    pid: i64,
    ppid: i64,
    executable: String,
    process_start_time: i64,
    event_count: i64,
    is_trigger: bool,
    children: Vec<ProcessNode>,
}

#[derive(Debug, Serialize)]
pub struct ProcessTreeResponse {
    alert: AlertSummary,
    root: ProcessNode,
}

#[derive(Debug, Deserialize)]
pub struct TimelineQuery {
    limit: Option<i64>,
}

fn instance_id(agent_id: Uuid, boot_id: Uuid, pid: i64, start: i64) -> String {
    process_instance_id(agent_id, boot_id, pid as u32, start as u64).to_hex()
}

async fn load_alert_trigger(pool: &PgPool, alert_id: Uuid) -> AppResult<AlertTriggerRow> {
    sqlx::query_as::<_, AlertTriggerRow>(
        "SELECT a.id, a.rule_id, r.name AS rule_name, a.severity, a.agent_id, a.created_at, \
         e.event_id, e.boot_id, e.pid, e.ppid, e.process_start_time, e.observed_at, e.executable \
         FROM alerts a \
         JOIN rules r ON r.id = a.rule_id \
         JOIN events e ON e.event_id = a.event_id \
         WHERE a.id = $1",
    )
    .bind(alert_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)
}

async fn resolve_ancestor(
    pool: &PgPool,
    agent_id: Uuid,
    boot_id: Uuid,
    pid: i64,
    upper_bound: i64,
) -> AppResult<Option<ProcessRefRow>> {
    Ok(sqlx::query_as::<_, ProcessRefRow>(
        "SELECT pid, ppid, process_start_time, executable FROM events \
         WHERE agent_id = $1 AND boot_id = $2 AND pid = $3 AND process_start_time <= $4 \
         ORDER BY (event_type = 'process_exec') DESC, process_start_time DESC \
         LIMIT 1",
    )
    .bind(agent_id)
    .bind(boot_id)
    .bind(pid)
    .bind(upper_bound)
    .fetch_optional(pool)
    .await?)
}

async fn resolve_children(
    pool: &PgPool,
    agent_id: Uuid,
    boot_id: Uuid,
    parent_pid: i64,
    lower_bound: i64,
) -> AppResult<Vec<ProcessRefRow>> {
    Ok(sqlx::query_as::<_, ProcessRefRow>(
        "SELECT DISTINCT ON (pid, process_start_time) pid, ppid, process_start_time, executable \
         FROM events \
         WHERE agent_id = $1 AND boot_id = $2 AND ppid = $3 AND process_start_time >= $4 \
         ORDER BY pid, process_start_time, (event_type = 'process_exec') DESC",
    )
    .bind(agent_id)
    .bind(boot_id)
    .bind(parent_pid)
    .bind(lower_bound)
    .fetch_all(pool)
    .await?)
}

async fn fetch_instance_events(
    pool: &PgPool,
    agent_id: Uuid,
    boot_id: Uuid,
    instances: &[(i64, i64)],
) -> AppResult<Vec<InvestigationEventRow>> {
    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT event_id, pid, ppid, process_start_time, executable, event_type, observed_at, \
         sequence_number, payload FROM events WHERE agent_id = ",
    );
    builder.push_bind(agent_id);
    builder.push(" AND boot_id = ").push_bind(boot_id);
    builder.push(" AND (pid, process_start_time) IN (");
    for (i, (pid, start)) in instances.iter().enumerate() {
        if i > 0 {
            builder.push(", ");
        }
        builder
            .push("(")
            .push_bind(*pid)
            .push(", ")
            .push_bind(*start)
            .push(")");
    }
    builder.push(")");

    Ok(builder
        .build_query_as::<InvestigationEventRow>()
        .fetch_all(pool)
        .await?)
}

async fn fetch_surrounding_events(
    pool: &PgPool,
    agent_id: Uuid,
    center: i64,
    limit: i64,
) -> AppResult<Vec<InvestigationEventRow>> {
    Ok(sqlx::query_as::<_, InvestigationEventRow>(
        "SELECT event_id, pid, ppid, process_start_time, executable, event_type, observed_at, \
         sequence_number, payload FROM events \
         WHERE agent_id = $1 AND abs(observed_at - $2) <= $3 \
         ORDER BY observed_at, sequence_number LIMIT $4",
    )
    .bind(agent_id)
    .bind(center)
    .bind(WINDOW_MS)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

struct Lineage {
    trigger: (i64, i64),
    parent: Option<ProcessRefRow>,
    grandparent: Option<ProcessRefRow>,
    children: Vec<ProcessRefRow>,
}

async fn resolve_lineage(pool: &PgPool, trigger: &AlertTriggerRow) -> AppResult<Lineage> {
    let parent = resolve_ancestor(
        pool,
        trigger.agent_id,
        trigger.boot_id,
        trigger.ppid,
        trigger.process_start_time,
    )
    .await?;

    let grandparent = match &parent {
        Some(parent) => {
            resolve_ancestor(
                pool,
                trigger.agent_id,
                trigger.boot_id,
                parent.ppid,
                parent.process_start_time,
            )
            .await?
        }
        None => None,
    };

    let children = resolve_children(
        pool,
        trigger.agent_id,
        trigger.boot_id,
        trigger.pid,
        trigger.process_start_time,
    )
    .await?;

    Ok(Lineage {
        trigger: (trigger.pid, trigger.process_start_time),
        parent,
        grandparent,
        children,
    })
}

fn alert_summary(trigger: &AlertTriggerRow) -> AlertSummary {
    AlertSummary {
        id: trigger.id,
        rule_id: trigger.rule_id,
        rule_name: trigger.rule_name.clone(),
        severity: trigger.severity.clone(),
        agent_id: trigger.agent_id,
        created_at: trigger.created_at,
    }
}

pub async fn timeline(
    State(state): State<AppState>,
    Path(alert_id): Path<Uuid>,
    Query(query): Query<TimelineQuery>,
) -> AppResult<Json<TimelineResponse>> {
    let trigger = load_alert_trigger(&state.pool, alert_id).await?;
    let lineage = resolve_lineage(&state.pool, &trigger).await?;
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let mut instances: Vec<(i64, i64)> = vec![lineage.trigger];
    if let Some(parent) = &lineage.parent {
        instances.push((parent.pid, parent.process_start_time));
    }
    if let Some(grandparent) = &lineage.grandparent {
        instances.push((grandparent.pid, grandparent.process_start_time));
    }
    for child in &lineage.children {
        instances.push((child.pid, child.process_start_time));
    }
    instances.sort_unstable();
    instances.dedup();

    let mut role_by_instance: HashMap<(i64, i64), &'static str> = HashMap::new();
    if let Some(grandparent) = &lineage.grandparent {
        role_by_instance.insert(
            (grandparent.pid, grandparent.process_start_time),
            "grandparent",
        );
    }
    if let Some(parent) = &lineage.parent {
        role_by_instance.insert((parent.pid, parent.process_start_time), "parent");
    }
    for child in &lineage.children {
        role_by_instance.insert((child.pid, child.process_start_time), "child");
    }

    let instance_events =
        fetch_instance_events(&state.pool, trigger.agent_id, trigger.boot_id, &instances).await?;
    let surrounding =
        fetch_surrounding_events(&state.pool, trigger.agent_id, trigger.observed_at, limit).await?;

    let mut by_event: HashMap<Uuid, (InvestigationEventRow, &'static str)> = HashMap::new();
    for row in surrounding {
        by_event.entry(row.event_id).or_insert((row, "surrounding"));
    }
    for row in instance_events {
        let role = classify(&row, &lineage, trigger.event_id, &role_by_instance);
        by_event.insert(row.event_id, (row, role));
    }

    let mut events: Vec<TimelineEvent> = by_event
        .into_values()
        .map(|(row, role)| TimelineEvent {
            process_instance_id: instance_id(
                trigger.agent_id,
                trigger.boot_id,
                row.pid,
                row.process_start_time,
            ),
            event_id: row.event_id,
            role,
            pid: row.pid,
            ppid: row.ppid,
            process_start_time: row.process_start_time,
            executable: row.executable,
            event_type: row.event_type,
            observed_at: row.observed_at,
            sequence_number: row.sequence_number,
            payload: row.payload.0,
        })
        .collect();

    events.sort_by(|a, b| {
        a.observed_at
            .cmp(&b.observed_at)
            .then(a.sequence_number.cmp(&b.sequence_number))
    });

    Ok(Json(TimelineResponse {
        alert: alert_summary(&trigger),
        trigger_process_instance_id: instance_id(
            trigger.agent_id,
            trigger.boot_id,
            trigger.pid,
            trigger.process_start_time,
        ),
        events,
    }))
}

fn classify(
    row: &InvestigationEventRow,
    lineage: &Lineage,
    trigger_event_id: Uuid,
    role_by_instance: &HashMap<(i64, i64), &'static str>,
) -> &'static str {
    if row.event_id == trigger_event_id {
        return "trigger";
    }
    let instance = (row.pid, row.process_start_time);
    if instance == lineage.trigger {
        return match row.event_type.as_str() {
            "network_connect" => "network_connect",
            "file_open" => "file_open",
            _ => "trigger",
        };
    }
    role_by_instance
        .get(&instance)
        .copied()
        .unwrap_or("surrounding")
}

pub async fn process_tree(
    State(state): State<AppState>,
    Path(alert_id): Path<Uuid>,
) -> AppResult<Json<ProcessTreeResponse>> {
    let trigger = load_alert_trigger(&state.pool, alert_id).await?;
    let lineage = resolve_lineage(&state.pool, &trigger).await?;

    let mut instances: Vec<(i64, i64)> = vec![lineage.trigger];
    if let Some(parent) = &lineage.parent {
        instances.push((parent.pid, parent.process_start_time));
    }
    if let Some(grandparent) = &lineage.grandparent {
        instances.push((grandparent.pid, grandparent.process_start_time));
    }
    for child in &lineage.children {
        instances.push((child.pid, child.process_start_time));
    }
    instances.sort_unstable();
    instances.dedup();

    let events =
        fetch_instance_events(&state.pool, trigger.agent_id, trigger.boot_id, &instances).await?;
    let mut counts: HashMap<(i64, i64), i64> = HashMap::new();
    for row in &events {
        *counts.entry((row.pid, row.process_start_time)).or_insert(0) += 1;
    }

    let node = |pid: i64, ppid: i64, start: i64, executable: String, children: Vec<ProcessNode>| {
        ProcessNode {
            process_instance_id: instance_id(trigger.agent_id, trigger.boot_id, pid, start),
            pid,
            ppid,
            executable,
            process_start_time: start,
            event_count: counts.get(&(pid, start)).copied().unwrap_or(0),
            is_trigger: (pid, start) == lineage.trigger,
            children,
        }
    };

    let child_nodes: Vec<ProcessNode> = lineage
        .children
        .iter()
        .map(|c| {
            node(
                c.pid,
                c.ppid,
                c.process_start_time,
                c.executable.clone(),
                Vec::new(),
            )
        })
        .collect();

    let trigger_node = node(
        trigger.pid,
        trigger.ppid,
        trigger.process_start_time,
        trigger.executable.clone(),
        child_nodes,
    );

    let root = match (&lineage.grandparent, &lineage.parent) {
        (Some(grandparent), Some(parent)) => {
            let parent_node = node(
                parent.pid,
                parent.ppid,
                parent.process_start_time,
                parent.executable.clone(),
                vec![trigger_node],
            );
            node(
                grandparent.pid,
                grandparent.ppid,
                grandparent.process_start_time,
                grandparent.executable.clone(),
                vec![parent_node],
            )
        }
        (None, Some(parent)) => node(
            parent.pid,
            parent.ppid,
            parent.process_start_time,
            parent.executable.clone(),
            vec![trigger_node],
        ),
        _ => trigger_node,
    };

    Ok(Json(ProcessTreeResponse {
        alert: alert_summary(&trigger),
        root,
    }))
}
