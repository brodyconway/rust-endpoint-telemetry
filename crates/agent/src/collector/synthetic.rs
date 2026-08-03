use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

const EXECUTABLES: [&str; 6] = [
    "/usr/bin/bash",
    "/usr/bin/curl",
    "/usr/sbin/sshd",
    "/usr/bin/python3",
    "/usr/bin/ssh",
    "/usr/lib/systemd/systemd",
];

pub struct SyntheticCollector {
    max_events: Option<u64>,
    agent_id: Uuid,
}

impl SyntheticCollector {
    pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self {
        Self { max_events, agent_id }
    }

    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        let agent_id = self.agent_id;
        let boot_id = Uuid::new_v4();
        let hostname = hostname();
        let mut rng = SmallRng::from_entropy();

        let mut sequence_number: u64 = 0;
        loop {
            if let Some(max) = self.max_events {
                if sequence_number >= max {
                    break;
                }
            }
            let event = generate_event(
                &mut rng,
                agent_id,
                boot_id,
                &hostname,
                sequence_number,
            );
            if tx.send(event).await.is_err() {
                break;
            }
            sequence_number += 1;
        }
    }
}

fn generate_event(
    rng: &mut SmallRng,
    agent_id: Uuid,
    boot_id: Uuid,
    hostname: &str,
    sequence_number: u64,
) -> TelemetryEvent {
    let pid = rng.gen_range(2..100_000);
    let ppid = rng.gen_range(1..pid.max(2));
    let executable = EXECUTABLES[rng.gen_range(0..EXECUTABLES.len())].to_string();
    let payload = generate_payload(rng, &executable);

    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::new_v4(),
        agent_id,
        sequence_number,
        observed_at: unix_millis(),
        hostname: hostname.to_string(),
        boot_id,
        pid,
        ppid,
        uid: rng.gen_range(0..2000),
        process_start_time: unix_millis().saturating_sub(rng.gen_range(0..86_400_000)),
        executable,
        payload,
    }
}

fn generate_payload(rng: &mut SmallRng, executable: &str) -> EventPayload {
    match rng.gen_range(0..4) {
        0 => EventPayload::ProcessExec {
            executable: executable.to_string(),
            command_line: vec![executable.to_string(), "--flag".to_string()],
        },
        1 => EventPayload::ProcessExit {
            exit_code: rng.gen_range(0..2),
        },
        2 => EventPayload::FileOpen {
            path: "/etc/passwd".to_string(),
            flags: rng.gen_range(0..0o777),
        },
        _ => EventPayload::NetworkConnect {
            destination_ip: IpAddr::V4(Ipv4Addr::new(
                rng.gen(),
                rng.gen(),
                rng.gen(),
                rng.gen(),
            )),
            destination_port: rng.gen_range(1..=65535),
            protocol: if rng.gen_bool(0.5) {
                L4Protocol::Tcp
            } else {
                L4Protocol::Udp
            },
        },
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "synthetic-host".to_string())
}
