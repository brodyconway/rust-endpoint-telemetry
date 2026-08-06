use std::net::SocketAddr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use rand::rngs::OsRng;
use sqlx::PgPool;
use uuid::Uuid;

const RULE_TMP_EXEC: &str = "00000000-0000-0000-0000-0000000000a1";
const RULE_SHADOW: &str = "00000000-0000-0000-0000-0000000000a2";
const RULE_AUTHORIZED_KEYS: &str = "00000000-0000-0000-0000-0000000000a3";
const RULE_CRON: &str = "00000000-0000-0000-0000-0000000000a4";
const RULE_SHELL_CONNECT: &str = "00000000-0000-0000-0000-0000000000a5";

struct Fixture {
    event: TelemetryEvent,
    expected_rule: Option<&'static str>,
}

fn base_event(
    agent_id: Uuid,
    boot_id: Uuid,
    seq: u64,
    executable: &str,
    payload: EventPayload,
) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::new_v4(),
        agent_id,
        sequence_number: seq,
        observed_at: 1_700_000_000_000 + seq,
        hostname: "fixture-host".to_string(),
        boot_id,
        pid: 1000 + seq as u32,
        ppid: 1,
        uid: 0,
        process_start_time: 1_699_999_000_000,
        executable: executable.to_string(),
        payload,
    }
}

fn fixtures(agent_id: Uuid, boot_id: Uuid) -> Vec<Fixture> {
    let mut seq = 0u64;
    let mut next = |executable: &str, payload: EventPayload, expected: Option<&'static str>| {
        seq += 1;
        Fixture {
            event: base_event(agent_id, boot_id, seq, executable, payload),
            expected_rule: expected,
        }
    };

    vec![
        next(
            "/tmp/evil",
            EventPayload::ProcessExec {
                executable: "/tmp/evil".to_string(),
                command_line: vec!["/tmp/evil".to_string()],
            },
            Some(RULE_TMP_EXEC),
        ),
        next(
            "/usr/bin/cat",
            EventPayload::FileOpen {
                path: "/etc/shadow".to_string(),
                flags: 0,
            },
            Some(RULE_SHADOW),
        ),
        next(
            "/usr/bin/vim",
            EventPayload::FileOpen {
                path: "/root/.ssh/authorized_keys".to_string(),
                flags: 0,
            },
            Some(RULE_AUTHORIZED_KEYS),
        ),
        next(
            "/usr/bin/tee",
            EventPayload::FileOpen {
                path: "/etc/cron.d/backdoor".to_string(),
                flags: 0,
            },
            Some(RULE_CRON),
        ),
        next(
            "/bin/bash",
            EventPayload::NetworkConnect {
                destination_ip: "203.0.113.9".parse().unwrap(),
                destination_port: 4444,
                protocol: L4Protocol::Tcp,
            },
            Some(RULE_SHELL_CONNECT),
        ),
        next(
            "/usr/bin/ls",
            EventPayload::ProcessExec {
                executable: "/usr/bin/ls".to_string(),
                command_line: vec!["ls".to_string()],
            },
            None,
        ),
        next(
            "/usr/bin/cat",
            EventPayload::FileOpen {
                path: "/etc/passwd".to_string(),
                flags: 0,
            },
            None,
        ),
        next(
            "/usr/bin/curl",
            EventPayload::NetworkConnect {
                destination_ip: "203.0.113.9".parse().unwrap(),
                destination_port: 443,
                protocol: L4Protocol::Tcp,
            },
            None,
        ),
        next(
            "/usr/bin/ls",
            EventPayload::ProcessExit { exit_code: 0 },
            None,
        ),
    ]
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
         VALUES ($1, 'fixture-host', $2, 'linux', '6.1.0')",
    )
    .bind(agent_id)
    .bind(public_key)
    .execute(pool)
    .await
    .unwrap();
}

fn sign_batch(key: &SigningKey, events: &[TelemetryEvent]) -> (Vec<u8>, String) {
    let json = serde_json::to_vec(events).unwrap();
    let body = zstd::encode_all(json.as_slice(), 0).unwrap();
    let signature = key.sign(&body);
    (body, STANDARD.encode(signature.to_bytes()))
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

async fn alert_rule_for_event(pool: &PgPool, event_id: Uuid) -> Option<Uuid> {
    sqlx::query_scalar::<_, Uuid>("SELECT rule_id FROM alerts WHERE event_id = $1")
        .bind(event_id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn malicious_fixtures_alert_and_benign_do_not(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let fixtures = fixtures(agent_id, Uuid::new_v4());
    let events: Vec<TelemetryEvent> = fixtures
        .iter()
        .map(|fixture| fixture.event.clone())
        .collect();

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let (body, signature) = sign_batch(&key, &events);
    let response = post_batch(&client, &url, agent_id, Uuid::new_v4(), &signature, body).await;
    assert_eq!(response.status().as_u16(), 200);

    let expected_alerts = fixtures
        .iter()
        .filter(|f| f.expected_rule.is_some())
        .count();
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        total as usize, expected_alerts,
        "one alert per malicious fixture"
    );

    for fixture in &fixtures {
        let actual = alert_rule_for_event(&pool, fixture.event.event_id).await;
        match fixture.expected_rule {
            Some(expected) => {
                let expected = Uuid::parse_str(expected).unwrap();
                assert_eq!(
                    actual,
                    Some(expected),
                    "event {} must trigger exactly rule {expected}",
                    fixture.event.event_id
                );
            }
            None => assert_eq!(
                actual, None,
                "benign event {} must not alert",
                fixture.event.event_id
            ),
        }
    }

    let (body, signature) = sign_batch(&key, &events);
    let replay = post_batch(&client, &url, agent_id, Uuid::new_v4(), &signature, body).await;
    assert_eq!(replay.status().as_u16(), 200);

    let total_after: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        total_after as usize, expected_alerts,
        "replay must not duplicate alerts"
    );
}
