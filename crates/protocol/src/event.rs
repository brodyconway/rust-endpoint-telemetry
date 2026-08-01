use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::process_id::{process_instance_id, ProcessInstanceId};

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
