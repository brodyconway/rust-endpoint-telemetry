use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use detection::{evaluate, Rule};
use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use uuid::Uuid;

const RULE_JSON: [&str; 5] = [
    r#"{"name":"Execution from temporary directory","event_type":"process_exec","severity":"high","mitre_techniques":["T1059.004"],"conditions":{"any":[{"field":"executable","operator":"starts_with","value":"/tmp/"},{"field":"executable","operator":"starts_with","value":"/dev/shm/"}]}}"#,
    r#"{"name":"Access to /etc/shadow","event_type":"file_open","severity":"high","mitre_techniques":["T1003.008"],"conditions":{"all":[{"field":"path","operator":"equals","value":"/etc/shadow"}]}}"#,
    r#"{"name":"SSH authorized_keys modification","event_type":"file_open","severity":"high","mitre_techniques":["T1098.004"],"conditions":{"all":[{"field":"path","operator":"contains","value":"authorized_keys"}]}}"#,
    r#"{"name":"Cron persistence directory activity","event_type":"file_open","severity":"medium","mitre_techniques":["T1053.003"],"conditions":{"any":[{"field":"path","operator":"starts_with","value":"/etc/cron.d/"},{"field":"path","operator":"starts_with","value":"/var/spool/cron/"},{"field":"path","operator":"starts_with","value":"/etc/crontab"}]}}"#,
    r#"{"name":"Shell process outbound connection","event_type":"network_connect","severity":"high","mitre_techniques":["T1059.004"],"conditions":{"all":[{"field":"executable","operator":"in","value":["/bin/sh","/bin/bash","/bin/dash","/bin/zsh","/usr/bin/bash","/usr/bin/sh","/usr/bin/zsh"]}]}}"#,
];

const EXECUTABLES: [&str; 6] = [
    "/usr/bin/bash",
    "/usr/bin/curl",
    "/usr/sbin/sshd",
    "/usr/bin/python3",
    "/usr/bin/ssh",
    "/usr/lib/systemd/systemd",
];

fn rules() -> Vec<Rule> {
    RULE_JSON
        .iter()
        .map(|json| serde_json::from_str(json).expect("rule json"))
        .collect()
}

fn sample_events(count: usize) -> Vec<TelemetryEvent> {
    let agent_id = Uuid::new_v4();
    let boot_id = Uuid::new_v4();
    (0..count)
        .map(|i| {
            let executable = EXECUTABLES[i % EXECUTABLES.len()].to_string();
            let payload = match i % 4 {
                0 => EventPayload::ProcessExec {
                    executable: executable.clone(),
                    command_line: vec![executable.clone(), "--flag".to_string()],
                },
                1 => EventPayload::ProcessExit { exit_code: 0 },
                2 => EventPayload::FileOpen {
                    path: "/etc/passwd".to_string(),
                    flags: 0,
                },
                _ => EventPayload::NetworkConnect {
                    destination_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, (i % 255) as u8)),
                    destination_port: 443,
                    protocol: L4Protocol::Tcp,
                },
            };
            let executable = if i % 4 == 3 {
                "/usr/bin/bash".to_string()
            } else {
                executable
            };
            TelemetryEvent {
                schema_version: SCHEMA_VERSION,
                event_id: Uuid::new_v4(),
                agent_id,
                sequence_number: i as u64,
                observed_at: 1_700_000_000_000 + i as u64,
                hostname: "bench-host".to_string(),
                boot_id,
                pid: 1000 + i as u32,
                ppid: 1,
                uid: 0,
                process_start_time: 1_700_000_000_000,
                executable,
                payload,
            }
        })
        .collect()
}

fn main() {
    let rules = rules();
    let events = sample_events(10_000);

    for _ in 0..3 {
        for event in &events {
            for rule in &rules {
                black_box(evaluate(rule, event));
            }
        }
    }

    let iterations = 20;
    let mut per_event_ns: Vec<f64> = Vec::with_capacity(iterations);
    let mut matches: u64 = 0;
    for _ in 0..iterations {
        let start = Instant::now();
        for event in &events {
            for rule in &rules {
                if black_box(evaluate(rule, event)) {
                    matches += 1;
                }
            }
        }
        let elapsed = start.elapsed();
        per_event_ns.push(elapsed.as_nanos() as f64 / events.len() as f64);
    }

    per_event_ns.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = per_event_ns[per_event_ns.len() / 2];
    let events_per_sec = 1_000_000_000.0 / median;

    println!("rules_per_event {}", rules.len());
    println!("events_sampled {}", events.len());
    println!("matches_per_iteration {}", matches / iterations as u64);
    println!("detection_latency_ns_per_event {:.1}", median);
    println!("detection_events_per_sec {:.0}", events_per_sec);
}
