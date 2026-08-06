use std::net::SocketAddr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use protocol::{EventPayload, TelemetryEvent, SCHEMA_VERSION};
use rand::rngs::OsRng;
use sqlx::PgPool;
use uuid::Uuid;

const TOTAL_EVENTS: usize = 10_000;
const BATCH_SIZE: usize = 100;

fn synthetic_events(agent_id: Uuid, boot_id: Uuid) -> Vec<TelemetryEvent> {
    (0..TOTAL_EVENTS as u64)
        .map(|sequence_number| TelemetryEvent {
            schema_version: SCHEMA_VERSION,
            event_id: Uuid::new_v4(),
            agent_id,
            sequence_number,
            observed_at: 1_700_000_000_000 + sequence_number,
            hostname: "synthetic-host".to_string(),
            boot_id,
            pid: (sequence_number % 40_000) as u32 + 2,
            ppid: 1,
            uid: 1000,
            process_start_time: 1_699_999_000_000,
            executable: "/usr/bin/curl".to_string(),
            payload: match sequence_number % 4 {
                0 => EventPayload::ProcessExec {
                    executable: "/usr/bin/curl".to_string(),
                    command_line: vec!["/usr/bin/curl".to_string(), "example.com".to_string()],
                },
                1 => EventPayload::ProcessExit { exit_code: 0 },
                2 => EventPayload::FileOpen {
                    path: "/etc/passwd".to_string(),
                    flags: 0,
                },
                _ => EventPayload::NetworkConnect {
                    destination_ip: "203.0.113.7".parse().unwrap(),
                    destination_port: 443,
                    protocol: protocol::L4Protocol::Tcp,
                },
            },
        })
        .collect()
}

async fn spawn_server(pool: PgPool) -> SocketAddr {
    let app = server::app(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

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

fn sign_batch(key: &SigningKey, events: &[TelemetryEvent]) -> (Uuid, Vec<u8>, String) {
    let json = serde_json::to_vec(events).unwrap();
    let body = zstd::encode_all(json.as_slice(), 0).unwrap();
    let signature = key.sign(&body);
    (Uuid::new_v4(), body, STANDARD.encode(signature.to_bytes()))
}

async fn post_batch(
    client: &reqwest::Client,
    url: &str,
    agent_id: Uuid,
    batch_id: Uuid,
    signature: &str,
    body: Vec<u8>,
) -> reqwest::Response {
    client
        .post(url)
        .header("x-agent-id", agent_id.to_string())
        .header("x-batch-id", batch_id.to_string())
        .header("x-signature", signature)
        .body(body)
        .send()
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn signed_batches_store_once_and_dedup_on_replay(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let mut batches = Vec::new();
    for chunk in events.chunks(BATCH_SIZE) {
        let (batch_id, body, signature) = sign_batch(&key, chunk);
        let response =
            post_batch(&client, &url, agent_id, batch_id, &signature, body.clone()).await;
        assert!(response.status().is_success());
        batches.push((batch_id, body, signature));
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count as usize, TOTAL_EVENTS);

    for (batch_id, body, signature) in &batches {
        let response =
            post_batch(&client, &url, agent_id, *batch_id, signature, body.clone()).await;
        assert!(response.status().is_success());
    }

    let count_after: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        count_after as usize, TOTAL_EVENTS,
        "replay must not duplicate"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn tampered_body_is_rejected(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let (batch_id, mut body, signature) = sign_batch(&key, &events[..BATCH_SIZE]);
    body[10] ^= 0xff;

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let response = post_batch(&client, &url, agent_id, batch_id, &signature, body).await;
    assert_eq!(response.status().as_u16(), 401);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn restarted_agent_reusing_sequence_numbers_is_not_wedged(pool: PgPool) {
    const K: usize = 20;

    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let run1_events = &synthetic_events(agent_id, Uuid::new_v4())[..K];
    let (batch_id_1, body_1, signature_1) = sign_batch(&key, run1_events);
    let response_1 = post_batch(&client, &url, agent_id, batch_id_1, &signature_1, body_1).await;
    assert_eq!(
        response_1.status().as_u16(),
        200,
        "first run must be accepted"
    );

    let count_after_run1: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count_after_run1 as usize, K);

    let run2_events = &synthetic_events(agent_id, Uuid::new_v4())[..K];
    let (batch_id_2, body_2, signature_2) = sign_batch(&key, run2_events);
    assert_ne!(batch_id_1, batch_id_2, "restart produces a new batch id");

    let response_2 = post_batch(&client, &url, agent_id, batch_id_2, &signature_2, body_2).await;
    assert_eq!(
        response_2.status().as_u16(),
        200,
        "restart reusing sequence numbers must not wedge ingestion"
    );

    let count_after_run2: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        count_after_run2 as usize,
        2 * K,
        "both runs' events must be stored"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_agent_is_rejected(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let (batch_id, body, signature) = sign_batch(&key, &events[..BATCH_SIZE]);

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let response = post_batch(&client, &url, agent_id, batch_id, &signature, body).await;
    assert_eq!(response.status().as_u16(), 401);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
