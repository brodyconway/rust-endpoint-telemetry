use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::StreamExt;
use protocol::{EventPayload, TelemetryEvent, SCHEMA_VERSION};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::{login_client, spawn_server, ADMIN_PASSWORD, ADMIN_USERNAME};

async fn enroll_agent(pool: &PgPool, agent_id: Uuid, key: &SigningKey) {
    let public_key = STANDARD.encode(key.verifying_key().to_bytes());
    sqlx::query(
        "INSERT INTO agents (id, hostname, public_key, os, kernel_version) \
         VALUES ($1, 'synthetic-host', $2, 'linux', '6.1.0')",
    )
    .bind(agent_id)
    .bind(public_key)
    .execute(pool)
    .await
    .unwrap();
}

fn matching_event(agent_id: Uuid) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::new_v4(),
        agent_id,
        sequence_number: 1,
        observed_at: 1_700_000_000_000,
        hostname: "synthetic-host".to_string(),
        boot_id: Uuid::new_v4(),
        pid: 4242,
        ppid: 1,
        uid: 1000,
        process_start_time: 1_699_999_000_000,
        executable: "/usr/bin/curl".to_string(),
        payload: EventPayload::ProcessExec {
            executable: "/usr/bin/curl".to_string(),
            command_line: vec!["/usr/bin/curl".to_string(), "example.com".to_string()],
        },
    }
}

async fn post_matching_batch(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    key: &SigningKey,
    agent_id: Uuid,
) {
    let events = vec![matching_event(agent_id)];
    let json_body = serde_json::to_vec(&events).unwrap();
    let body = zstd::encode_all(json_body.as_slice(), 0).unwrap();
    let signature = STANDARD.encode(key.sign(&body).to_bytes());

    let response = client
        .post(format!("http://{addr}/v1/events/batch"))
        .header("x-agent-id", agent_id.to_string())
        .header("x-batch-id", Uuid::new_v4().to_string())
        .header("x-signature", signature)
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success(), "ingest should succeed");
}

async fn create_curl_rule(client: &reqwest::Client, addr: std::net::SocketAddr) {
    let response = client
        .post(format!("http://{addr}/v1/rules"))
        .json(&json!({
            "name": "curl execution",
            "event_type": "process_exec",
            "conditions": { "all": [ { "field": "executable", "operator": "equals", "value": "/usr/bin/curl" } ] },
            "severity": "high",
            "mitre_techniques": ["T1059"],
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        201,
        "rule creation should succeed"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn login_rejects_wrong_password(pool: PgPool) {
    std::env::set_var("SESSION_COOKIE_SECURE", "false");
    server::seed_admin(&pool, ADMIN_USERNAME, ADMIN_PASSWORD)
        .await
        .unwrap();
    let addr = spawn_server(pool.clone()).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("http://{addr}/v1/auth/login"))
        .json(&json!({ "username": ADMIN_USERNAME, "password": "wrong" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
}

#[sqlx::test(migrations = "../../migrations")]
async fn protected_route_requires_session(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;

    let anonymous = reqwest::Client::new();
    let response = anonymous
        .get(format!("http://{addr}/v1/alerts"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        401,
        "no cookie must be rejected"
    );

    let client = login_client(&pool, addr).await;
    let response = client
        .get(format!("http://{addr}/v1/alerts"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "session cookie must be accepted"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn overview_reports_counts(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;
    let client = login_client(&pool, addr).await;

    let key = SigningKey::generate(&mut OsRng);
    let agent_id = Uuid::new_v4();
    enroll_agent(&pool, agent_id, &key).await;
    create_curl_rule(&client, addr).await;
    post_matching_batch(&client, addr, &key, agent_id).await;

    let body: Value = client
        .get(format!("http://{addr}/v1/stats/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["agents_total"].as_i64().unwrap(), 1);
    assert_eq!(body["agents_online"].as_i64().unwrap(), 1);
    assert_eq!(body["events_total"].as_i64().unwrap(), 1);
    assert_eq!(body["alerts_total"].as_i64().unwrap(), 1);
    assert_eq!(body["alerts_by_severity"]["high"].as_i64().unwrap(), 1);
    assert_eq!(body["recent_alerts"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn matching_event_streams_alert_live(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;
    let client = login_client(&pool, addr).await;

    let key = SigningKey::generate(&mut OsRng);
    let agent_id = Uuid::new_v4();
    enroll_agent(&pool, agent_id, &key).await;
    create_curl_rule(&client, addr).await;

    let stream_response = client
        .get(format!("http://{addr}/v1/stream/alerts"))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_response.status().as_u16(), 200);
    let mut stream = stream_response.bytes_stream();

    post_matching_batch(&client, addr, &key, agent_id).await;

    let alert = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buffer = String::new();
        while let Some(chunk) = stream.next().await {
            buffer.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            for line in buffer.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    if let Ok(value) = serde_json::from_str::<Value>(data.trim()) {
                        return value;
                    }
                }
            }
        }
        panic!("stream closed without delivering an alert");
    })
    .await
    .expect("alert should arrive within the timeout");

    assert_eq!(alert["rule_name"].as_str().unwrap(), "curl execution");
    assert_eq!(alert["severity"].as_str().unwrap(), "high");
    assert_eq!(alert["executable"].as_str().unwrap(), "/usr/bin/curl");
    assert_eq!(alert["event_type"].as_str().unwrap(), "process_exec");

    let persisted: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(persisted, 1);

    let alert_id = alert["id"].as_str().unwrap();
    let db_id: Uuid = sqlx::query_scalar("SELECT id FROM alerts LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(alert_id, db_id.to_string());
}
