use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::Json;
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, FromRow, Serialize)]
pub struct EventRow {
    #[serde(skip_serializing)]
    pub id: i64,
    pub event_id: Uuid,
    pub agent_id: Uuid,
    pub batch_id: Uuid,
    pub sequence_number: i64,
    pub schema_version: i32,
    pub observed_at: i64,
    pub hostname: String,
    pub boot_id: Uuid,
    pub pid: i64,
    pub ppid: i64,
    pub uid: i64,
    pub process_start_time: i64,
    pub executable: String,
    pub event_type: String,
    pub payload: Json<serde_json::Value>,
    pub received_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
pub struct RuleRow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub event_type: Option<String>,
    pub severity: String,
    pub definition: Json<serde_json::Value>,
    pub mitre_techniques: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl RuleRow {
    pub fn into_rule(self) -> Result<detection::Rule, serde_json::Error> {
        Ok(detection::Rule {
            id: Some(self.id),
            name: self.name,
            event_type: self.event_type,
            conditions: serde_json::from_value(self.definition.0)?,
            severity: self.severity,
            mitre_techniques: self.mitre_techniques,
            enabled: self.enabled,
        })
    }
}

#[derive(Debug, FromRow, Serialize)]
pub struct AlertRow {
    #[serde(skip_serializing)]
    pub seq: i64,
    pub id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub severity: String,
    pub mitre_techniques: Vec<String>,
    pub event_id: Uuid,
    pub agent_id: Uuid,
    pub event_type: String,
    pub executable: String,
    pub observed_at: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertEvent {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub severity: String,
    pub mitre_techniques: Vec<String>,
    pub event_id: Uuid,
    pub agent_id: Uuid,
    pub event_type: String,
    pub executable: String,
    pub observed_at: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub username: String,
}

#[derive(Debug, FromRow, Serialize)]
pub struct AgentRow {
    pub id: Uuid,
    pub hostname: String,
    pub boot_id: Option<Uuid>,
    pub public_key: Option<String>,
    pub os: Option<String>,
    pub kernel_version: Option<String>,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}
