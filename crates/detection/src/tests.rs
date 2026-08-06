use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use serde_json::json;
use uuid::Uuid;

use crate::rule::Rule;
use crate::{evaluate, event_type};

fn event(executable: &str, payload: EventPayload) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::new_v4(),
        agent_id: Uuid::new_v4(),
        sequence_number: 1,
        observed_at: 1_700_000_000_000,
        hostname: "host-1".to_string(),
        boot_id: Uuid::new_v4(),
        pid: 4242,
        ppid: 1,
        uid: 1000,
        process_start_time: 1_699_999_000_000,
        executable: executable.to_string(),
        payload,
    }
}

fn process_exec(executable: &str, command_line: &[&str]) -> TelemetryEvent {
    event(
        executable,
        EventPayload::ProcessExec {
            executable: executable.to_string(),
            command_line: command_line.iter().map(|arg| arg.to_string()).collect(),
        },
    )
}

fn file_open(path: &str, flags: i32) -> TelemetryEvent {
    event(
        "/usr/bin/cat",
        EventPayload::FileOpen {
            path: path.to_string(),
            flags,
        },
    )
}

fn network_connect(executable: &str, port: u16) -> TelemetryEvent {
    event(
        executable,
        EventPayload::NetworkConnect {
            destination_ip: "203.0.113.7".parse().unwrap(),
            destination_port: port,
            protocol: L4Protocol::Tcp,
        },
    )
}

fn rule(json_value: serde_json::Value) -> Rule {
    serde_json::from_value(json_value).unwrap()
}

#[test]
fn equals_matches_string_field() {
    let rule = rule(json!({
        "name": "shadow",
        "event_type": "file_open",
        "conditions": { "field": "path", "operator": "equals", "value": "/etc/shadow" },
        "severity": "high"
    }));
    assert!(evaluate(&rule, &file_open("/etc/shadow", 0)));
    assert!(!evaluate(&rule, &file_open("/etc/passwd", 0)));
}

#[test]
fn not_equals_matches_when_different() {
    let rule = rule(json!({
        "name": "not-passwd",
        "conditions": { "field": "path", "operator": "not_equals", "value": "/etc/passwd" },
        "severity": "low"
    }));
    assert!(evaluate(&rule, &file_open("/etc/shadow", 0)));
    assert!(!evaluate(&rule, &file_open("/etc/passwd", 0)));
}

#[test]
fn contains_matches_substring_and_array_elements() {
    let string_rule = rule(json!({
        "name": "authorized-keys",
        "conditions": { "field": "path", "operator": "contains", "value": "authorized_keys" },
        "severity": "high"
    }));
    assert!(evaluate(
        &string_rule,
        &file_open("/home/x/.ssh/authorized_keys", 0)
    ));
    assert!(!evaluate(
        &string_rule,
        &file_open("/home/x/.ssh/known_hosts", 0)
    ));

    let array_rule = rule(json!({
        "name": "cmdline",
        "conditions": { "field": "command_line", "operator": "contains", "value": "--privileged" },
        "severity": "medium"
    }));
    assert!(evaluate(
        &array_rule,
        &process_exec("/usr/bin/docker", &["docker", "run", "--privileged"])
    ));
    assert!(!evaluate(
        &array_rule,
        &process_exec("/usr/bin/docker", &["docker", "ps"])
    ));
}

#[test]
fn starts_with_matches_prefix() {
    let rule = rule(json!({
        "name": "tmp-exec",
        "conditions": { "field": "executable", "operator": "starts_with", "value": "/tmp/" },
        "severity": "high"
    }));
    assert!(evaluate(
        &rule,
        &process_exec("/tmp/payload", &["/tmp/payload"])
    ));
    assert!(!evaluate(&rule, &process_exec("/usr/bin/ls", &["ls"])));
}

#[test]
fn in_matches_membership() {
    let rule = rule(json!({
        "name": "shell",
        "conditions": { "field": "executable", "operator": "in", "value": ["/bin/bash", "/bin/sh"] },
        "severity": "high"
    }));
    assert!(evaluate(&rule, &network_connect("/bin/bash", 443)));
    assert!(!evaluate(&rule, &network_connect("/usr/bin/curl", 443)));
}

#[test]
fn numeric_comparisons() {
    let greater = rule(json!({
        "name": "high-port",
        "conditions": { "field": "destination_port", "operator": "greater_than", "value": 1024 },
        "severity": "low"
    }));
    assert!(evaluate(&greater, &network_connect("/usr/bin/curl", 8080)));
    assert!(!evaluate(&greater, &network_connect("/usr/bin/curl", 443)));

    let less = rule(json!({
        "name": "low-port",
        "conditions": { "field": "destination_port", "operator": "less_than", "value": 1024 },
        "severity": "low"
    }));
    assert!(evaluate(&less, &network_connect("/usr/bin/curl", 443)));
    assert!(!evaluate(&less, &network_connect("/usr/bin/curl", 8080)));
}

#[test]
fn type_mismatch_is_false_not_error() {
    let rule = rule(json!({
        "name": "bad-compare",
        "conditions": { "field": "path", "operator": "greater_than", "value": 10 },
        "severity": "low"
    }));
    assert!(!evaluate(&rule, &file_open("/etc/shadow", 0)));
}

#[test]
fn absent_field_does_not_match() {
    let rule = rule(json!({
        "name": "missing",
        "conditions": { "field": "destination_port", "operator": "equals", "value": 443 },
        "severity": "low"
    }));
    assert!(!evaluate(&rule, &file_open("/etc/shadow", 0)));
}

#[test]
fn event_type_gate_filters_non_matching_events() {
    let rule = rule(json!({
        "name": "gated",
        "event_type": "network_connect",
        "conditions": { "field": "destination_port", "operator": "equals", "value": 443 },
        "severity": "low"
    }));
    assert!(evaluate(&rule, &network_connect("/usr/bin/curl", 443)));
    assert!(!evaluate(&rule, &file_open("/etc/shadow", 0)));
}

#[test]
fn all_requires_every_child() {
    let rule = rule(json!({
        "name": "all",
        "conditions": { "all": [
            { "field": "event_type", "operator": "equals", "value": "network_connect" },
            { "field": "executable", "operator": "in", "value": ["/bin/bash"] }
        ]},
        "severity": "high"
    }));
    assert!(evaluate(&rule, &network_connect("/bin/bash", 443)));
    assert!(!evaluate(&rule, &network_connect("/usr/bin/curl", 443)));
}

#[test]
fn any_requires_one_child() {
    let rule = rule(json!({
        "name": "any",
        "event_type": "process_exec",
        "conditions": { "any": [
            { "field": "executable", "operator": "starts_with", "value": "/tmp/" },
            { "field": "executable", "operator": "starts_with", "value": "/dev/shm/" }
        ]},
        "severity": "high"
    }));
    assert!(evaluate(&rule, &process_exec("/tmp/x", &["/tmp/x"])));
    assert!(evaluate(
        &rule,
        &process_exec("/dev/shm/y", &["/dev/shm/y"])
    ));
    assert!(!evaluate(&rule, &process_exec("/usr/bin/ls", &["ls"])));
}

#[test]
fn nested_groups_evaluate() {
    let rule = rule(json!({
        "name": "nested",
        "conditions": { "all": [
            { "field": "event_type", "operator": "equals", "value": "file_open" },
            { "any": [
                { "field": "path", "operator": "equals", "value": "/etc/shadow" },
                { "field": "path", "operator": "contains", "value": "authorized_keys" }
            ]}
        ]},
        "severity": "high"
    }));
    assert!(evaluate(&rule, &file_open("/etc/shadow", 0)));
    assert!(evaluate(&rule, &file_open("/root/.ssh/authorized_keys", 0)));
    assert!(!evaluate(&rule, &file_open("/etc/passwd", 0)));
}

#[test]
fn event_type_helper_matches_payload() {
    assert_eq!(
        event_type(&file_open("/etc/shadow", 0).payload),
        "file_open"
    );
}

#[test]
fn rule_round_trips_through_json() {
    let original = rule(json!({
        "name": "round-trip",
        "event_type": "process_exec",
        "conditions": { "any": [
            { "field": "executable", "operator": "starts_with", "value": "/tmp/" }
        ]},
        "severity": "high",
        "mitre_techniques": ["T1059.004"],
        "enabled": true
    }));
    let serialized = serde_json::to_value(&original).unwrap();
    let restored: Rule = serde_json::from_value(serialized).unwrap();
    assert_eq!(original, restored);
}
