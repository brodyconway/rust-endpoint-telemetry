use std::net::SocketAddr;

use protocol::{EventPayload, TelemetryEvent, SCHEMA_VERSION};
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

async fn post_batches(client: &reqwest::Client, url: &str, events: &[TelemetryEvent]) {
    for chunk in events.chunks(BATCH_SIZE) {
        let response = client.post(url).json(chunk).send().await.unwrap();
        assert!(
            response.status().is_success(),
            "batch post failed: {}",
            response.status()
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn synthetic_agent_ten_thousand_events_stored_exactly_once(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let boot_id = Uuid::new_v4();
    let events = synthetic_events(agent_id, boot_id);

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    post_batches(&client, &url, &events).await;

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count as usize, TOTAL_EVENTS, "every event stored once");

    post_batches(&client, &url, &events).await;

    let count_after_replay: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        count_after_replay as usize, TOTAL_EVENTS,
        "redelivery must not duplicate events"
    );

    let distinct_sequences: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT sequence_number) FROM events WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        distinct_sequences as usize, TOTAL_EVENTS,
        "no sequence gaps or collisions"
    );
}
