use uuid::Uuid;

use crate::{process_instance_id, EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};

fn sample_event(payload: EventPayload) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111),
        agent_id: Uuid::from_u128(0x2222_2222_2222_2222_2222_2222_2222_2222),
        sequence_number: 42,
        observed_at: 1_700_000_000_000_000_000,
        hostname: "endpoint-01".to_string(),
        boot_id: Uuid::from_u128(0x3333_3333_3333_3333_3333_3333_3333_3333),
        pid: 4321,
        ppid: 1,
        uid: 1000,
        process_start_time: 987_654,
        executable: "/usr/bin/curl".to_string(),
        payload,
    }
}

fn assert_round_trips(event: &TelemetryEvent) {
    let json = serde_json::to_string(event).expect("serialize");
    let decoded: TelemetryEvent = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(*event, decoded, "round-trip changed the value\njson: {json}");
}

#[test]
fn process_exec_round_trips() {
    assert_round_trips(&sample_event(EventPayload::ProcessExec {
        executable: "/usr/bin/curl".to_string(),
        command_line: vec![
            "curl".to_string(),
            "-sS".to_string(),
            "https://example.com".to_string(),
        ],
    }));
}

#[test]
fn process_exit_round_trips() {
    assert_round_trips(&sample_event(EventPayload::ProcessExit { exit_code: -1 }));
}

#[test]
fn file_open_round_trips() {
    assert_round_trips(&sample_event(EventPayload::FileOpen {
        path: "/etc/passwd".to_string(),
        flags: 0,
    }));
}

#[test]
fn network_connect_round_trips() {
    assert_round_trips(&sample_event(EventPayload::NetworkConnect {
        destination_ip: "2606:4700:4700::1111".parse().unwrap(),
        destination_port: 443,
        protocol: L4Protocol::Tcp,
    }));
}

#[test]
fn process_instance_id_is_deterministic() {
    let agent = Uuid::from_u128(1);
    let boot = Uuid::from_u128(2);
    assert_eq!(
        process_instance_id(agent, boot, 100, 5000),
        process_instance_id(agent, boot, 100, 5000),
    );
}

#[test]
fn reused_pid_with_different_start_time_is_a_different_instance() {
    let agent = Uuid::from_u128(1);
    let boot = Uuid::from_u128(2);
    assert_ne!(
        process_instance_id(agent, boot, 100, 5000),
        process_instance_id(agent, boot, 100, 6000),
    );
}

#[test]
fn distinct_pids_produce_distinct_instances() {
    let agent = Uuid::from_u128(1);
    let boot = Uuid::from_u128(2);
    assert_ne!(
        process_instance_id(agent, boot, 100, 5000),
        process_instance_id(agent, boot, 101, 5000),
    );
}

#[test]
fn different_boot_ids_produce_distinct_instances() {
    let agent = Uuid::from_u128(1);
    assert_ne!(
        process_instance_id(agent, Uuid::from_u128(2), 100, 5000),
        process_instance_id(agent, Uuid::from_u128(3), 100, 5000),
    );
}

#[test]
fn different_agents_produce_distinct_instances() {
    let boot = Uuid::from_u128(2);
    assert_ne!(
        process_instance_id(Uuid::from_u128(1), boot, 100, 5000),
        process_instance_id(Uuid::from_u128(9), boot, 100, 5000),
    );
}

#[test]
fn event_method_matches_free_function() {
    let event = sample_event(EventPayload::ProcessExit { exit_code: 0 });
    assert_eq!(
        event.process_instance_id(),
        process_instance_id(event.agent_id, event.boot_id, event.pid, event.process_start_time),
    );
}
