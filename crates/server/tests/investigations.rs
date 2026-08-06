use std::net::SocketAddr;

use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const BASE: i64 = 1_700_000_000_000;

struct EventSpec {
    event_id: Uuid,
    pid: i64,
    ppid: i64,
    process_start_time: i64,
    observed_at: i64,
    executable: &'static str,
    event_type: &'static str,
    payload: Value,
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

async fn insert_agent(pool: &PgPool, agent_id: Uuid) {
    sqlx::query(
        "INSERT INTO agents (id, hostname, os, kernel_version) \
         VALUES ($1, 'fixture-host', 'linux', '6.1.0')",
    )
    .bind(agent_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_batch(pool: &PgPool, batch_id: Uuid, agent_id: Uuid, count: i32) {
    sqlx::query("INSERT INTO event_batches (batch_id, agent_id, event_count) VALUES ($1, $2, $3)")
        .bind(batch_id)
        .bind(agent_id)
        .bind(count)
        .execute(pool)
        .await
        .unwrap();
}

async fn insert_event(
    pool: &PgPool,
    agent_id: Uuid,
    boot_id: Uuid,
    batch_id: Uuid,
    seq: i64,
    spec: &EventSpec,
) {
    sqlx::query(
        "INSERT INTO events (event_id, agent_id, batch_id, sequence_number, schema_version, \
         observed_at, hostname, boot_id, pid, ppid, uid, process_start_time, executable, \
         event_type, payload) \
         VALUES ($1, $2, $3, $4, 1, $5, 'fixture-host', $6, $7, $8, 0, $9, $10, $11, $12)",
    )
    .bind(spec.event_id)
    .bind(agent_id)
    .bind(batch_id)
    .bind(seq)
    .bind(spec.observed_at)
    .bind(boot_id)
    .bind(spec.pid)
    .bind(spec.ppid)
    .bind(spec.process_start_time)
    .bind(spec.executable)
    .bind(spec.event_type)
    .bind(sqlx::types::Json(spec.payload.clone()))
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_alert(pool: &PgPool, agent_id: Uuid, event_id: Uuid) -> Uuid {
    let rule_id: Uuid = sqlx::query_scalar(
        "INSERT INTO rules (name, severity, definition) \
         VALUES ('fixture-rule', 'high', '{}'::jsonb) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();

    sqlx::query_scalar(
        "INSERT INTO alerts (rule_id, event_id, agent_id, severity) \
         VALUES ($1, $2, $3, 'high') RETURNING id",
    )
    .bind(rule_id)
    .bind(event_id)
    .bind(agent_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn exec_payload(exe: &str) -> Value {
    json!({ "kind": "process_exec", "executable": exe, "command_line": [exe] })
}

fn fixture_events() -> Vec<EventSpec> {
    vec![
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1000,
            ppid: 1,
            process_start_time: BASE + 100_000,
            observed_at: BASE + 100_000,
            executable: "/usr/sbin/sshd",
            event_type: "process_exec",
            payload: exec_payload("/usr/sbin/sshd"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1100,
            ppid: 999,
            process_start_time: BASE + 1_000,
            observed_at: BASE + 1_000,
            executable: "/bin/bash",
            event_type: "process_exec",
            payload: exec_payload("/bin/bash"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1100,
            ppid: 1000,
            process_start_time: BASE + 200_000,
            observed_at: BASE + 200_000,
            executable: "/bin/bash",
            event_type: "process_exec",
            payload: exec_payload("/bin/bash"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1200,
            ppid: 1100,
            process_start_time: BASE + 300_000,
            observed_at: BASE + 300_000,
            executable: "/tmp/suspicious-script",
            event_type: "process_exec",
            payload: exec_payload("/tmp/suspicious-script"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1200,
            ppid: 1100,
            process_start_time: BASE + 300_000,
            observed_at: BASE + 350_000,
            executable: "/tmp/suspicious-script",
            event_type: "file_open",
            payload: json!({ "kind": "file_open", "path": "/etc/passwd", "flags": 0 }),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1300,
            ppid: 1200,
            process_start_time: BASE + 360_000,
            observed_at: BASE + 360_000,
            executable: "/usr/bin/curl",
            event_type: "process_exec",
            payload: exec_payload("/usr/bin/curl"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1400,
            ppid: 1,
            process_start_time: BASE + 380_000,
            observed_at: BASE + 380_000,
            executable: "/usr/bin/ls",
            event_type: "process_exec",
            payload: exec_payload("/usr/bin/ls"),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1200,
            ppid: 1100,
            process_start_time: BASE + 300_000,
            observed_at: BASE + 400_000,
            executable: "/tmp/suspicious-script",
            event_type: "network_connect",
            payload: json!({
                "kind": "network_connect",
                "destination_ip": "203.0.113.9",
                "destination_port": 4444,
                "protocol": "tcp"
            }),
        },
        EventSpec {
            event_id: Uuid::new_v4(),
            pid: 1500,
            ppid: 1,
            process_start_time: BASE + 800_000,
            observed_at: BASE + 800_000,
            executable: "/usr/bin/far",
            event_type: "process_exec",
            payload: exec_payload("/usr/bin/far"),
        },
    ]
}

async fn seed(pool: &PgPool) -> (Uuid, Uuid, Vec<EventSpec>) {
    let agent_id = Uuid::new_v4();
    let boot_id = Uuid::new_v4();
    let batch_id = Uuid::new_v4();
    insert_agent(pool, agent_id).await;

    let events = fixture_events();
    insert_batch(pool, batch_id, agent_id, events.len() as i32).await;
    for (i, spec) in events.iter().enumerate() {
        insert_event(pool, agent_id, boot_id, batch_id, i as i64, spec).await;
    }

    let trigger_event_id = events[7].event_id;
    let alert_id = insert_alert(pool, agent_id, trigger_event_id).await;
    (alert_id, boot_id, events)
}

#[sqlx::test(migrations = "../../migrations")]
async fn timeline_links_lineage_files_network_and_surrounding(pool: PgPool) {
    let (alert_id, boot_id, events) = seed(&pool).await;
    let agent_id: Uuid = sqlx::query_scalar("SELECT agent_id FROM alerts WHERE id = $1")
        .bind(alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let addr = spawn_server(pool.clone()).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/investigations/{alert_id}/timeline");
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body: Value = response.json().await.unwrap();

    let expected_trigger_instance =
        protocol::process_instance_id(agent_id, boot_id, 1200, (BASE + 300_000) as u64).to_hex();
    assert_eq!(
        body["trigger_process_instance_id"].as_str().unwrap(),
        expected_trigger_instance
    );

    let timeline = body["events"].as_array().unwrap();
    let roles: Vec<&str> = timeline
        .iter()
        .map(|e| e["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        roles,
        vec![
            "grandparent",
            "parent",
            "trigger",
            "file_open",
            "child",
            "surrounding",
            "trigger",
        ]
    );

    let trigger_event_id = events[7].event_id;
    let last = timeline.last().unwrap();
    assert_eq!(last["role"].as_str().unwrap(), "trigger");
    assert_eq!(
        last["event_id"].as_str().unwrap(),
        trigger_event_id.to_string()
    );

    let parent = timeline.iter().find(|e| e["role"] == "parent").unwrap();
    assert_eq!(parent["executable"].as_str().unwrap(), "/bin/bash");
    assert_eq!(
        parent["process_start_time"].as_i64().unwrap(),
        BASE + 200_000
    );

    let grandparent = timeline
        .iter()
        .find(|e| e["role"] == "grandparent")
        .unwrap();
    assert_eq!(
        grandparent["executable"].as_str().unwrap(),
        "/usr/sbin/sshd"
    );

    assert!(timeline.iter().all(|e| e["executable"] != "/usr/bin/far"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn process_tree_nests_ancestors_and_children(pool: PgPool) {
    let (alert_id, _boot_id, _events) = seed(&pool).await;

    let addr = spawn_server(pool.clone()).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/investigations/{alert_id}/process-tree");
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body: Value = response.json().await.unwrap();

    let root = &body["root"];
    assert_eq!(root["executable"].as_str().unwrap(), "/usr/sbin/sshd");
    assert!(!root["is_trigger"].as_bool().unwrap());

    let bash = &root["children"][0];
    assert_eq!(bash["executable"].as_str().unwrap(), "/bin/bash");
    assert_eq!(bash["process_start_time"].as_i64().unwrap(), BASE + 200_000);
    assert!(!bash["is_trigger"].as_bool().unwrap());

    let script = &bash["children"][0];
    assert_eq!(
        script["executable"].as_str().unwrap(),
        "/tmp/suspicious-script"
    );
    assert!(script["is_trigger"].as_bool().unwrap());
    assert_eq!(script["event_count"].as_i64().unwrap(), 3);

    let curl = &script["children"][0];
    assert_eq!(curl["executable"].as_str().unwrap(), "/usr/bin/curl");
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_alert_returns_404(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;
    let client = reqwest::Client::new();
    let missing = Uuid::new_v4();

    let timeline = client
        .get(format!(
            "http://{addr}/v1/investigations/{missing}/timeline"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(timeline.status().as_u16(), 404);

    let tree = client
        .get(format!(
            "http://{addr}/v1/investigations/{missing}/process-tree"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(tree.status().as_u16(), 404);
}
