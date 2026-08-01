use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L4Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventPayload {
    ProcessExec {
        executable: String,
        command_line: Vec<String>,
    },
    ProcessExit {
        exit_code: i32,
    },
    FileOpen {
        path: String,
        flags: i32,
    },
    NetworkConnect {
        destination_ip: IpAddr,
        destination_port: u16,
        protocol: L4Protocol,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub schema_version: u32,
    pub event_id: Uuid,
    pub agent_id: Uuid,
    pub sequence_number: u64,
    pub observed_at: u64,
    pub hostname: String,
    pub boot_id: Uuid,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub process_start_time: u64,
    pub executable: String,
    pub payload: EventPayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessInstanceId(u128);

impl ProcessInstanceId {
    pub fn as_u128(self) -> u128 {
        self.0
    }

    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }
}

impl std::fmt::Display for ProcessInstanceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl TelemetryEvent {
    pub fn process_instance_id(&self) -> ProcessInstanceId {
        process_instance_id(
            self.agent_id,
            self.boot_id,
            self.pid,
            self.process_start_time,
        )
    }
}

pub fn process_instance_id(
    agent_id: Uuid,
    boot_id: Uuid,
    pid: u32,
    process_start_time: u64,
) -> ProcessInstanceId {
    let mut bytes = Vec::with_capacity(16 + 16 + 4 + 8);
    bytes.extend_from_slice(agent_id.as_bytes());
    bytes.extend_from_slice(boot_id.as_bytes());
    bytes.extend_from_slice(&pid.to_le_bytes());
    bytes.extend_from_slice(&process_start_time.to_le_bytes());

    ProcessInstanceId(fnv1a_128(&bytes))
}

fn fnv1a_128(data: &[u8]) -> u128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u128;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
