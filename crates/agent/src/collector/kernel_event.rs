use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use endpoint_ebpf_common::{KernelEvent, KernelEventType};
use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use uuid::Uuid;

pub fn c_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn parse_stat_ppid_starttime(stat: &str) -> Option<(u32, u64)> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let ppid = fields.nth(1)?.parse().ok()?;
    let starttime = fields.nth(17)?.parse().ok()?;
    Some((ppid, starttime))
}

pub fn parse_sockaddr(bytes: &[u8]) -> Option<(IpAddr, u16)> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    match family {
        2 => {
            if bytes.len() < 8 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some((IpAddr::V4(ip), port))
        }
        10 => {
            if bytes.len() < 24 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enrichment {
    pub executable: String,
    pub command_line: Vec<String>,
    pub ppid: u32,
    pub process_start_time: u64,
}

pub fn payload_for(event: &KernelEvent, enrichment: &Enrichment) -> EventPayload {
    match event.event_type() {
        Some(KernelEventType::Exec) | None => EventPayload::ProcessExec {
            executable: enrichment.executable.clone(),
            command_line: enrichment.command_line.clone(),
        },
        Some(KernelEventType::Exit) => EventPayload::ProcessExit {
            exit_code: event.exit_code,
        },
        Some(KernelEventType::Open) => EventPayload::FileOpen {
            path: c_string(&event.path_or_address),
            flags: event.flags as i32,
        },
        Some(KernelEventType::Connect) => match parse_sockaddr(&event.path_or_address) {
            Some((destination_ip, destination_port)) => EventPayload::NetworkConnect {
                destination_ip,
                destination_port,
                protocol: L4Protocol::Tcp,
            },
            None => EventPayload::NetworkConnect {
                destination_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                destination_port: 0,
                protocol: L4Protocol::Tcp,
            },
        },
    }
}

pub fn build_telemetry_event(
    event: &KernelEvent,
    enrichment: &Enrichment,
    agent_id: Uuid,
    boot_id: Uuid,
    hostname: &str,
    sequence_number: u64,
    observed_at: u64,
) -> TelemetryEvent {
    let executable = if enrichment.executable.is_empty() {
        c_string(&event.comm)
    } else {
        enrichment.executable.clone()
    };

    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::new_v4(),
        agent_id,
        sequence_number,
        observed_at,
        hostname: hostname.to_string(),
        boot_id,
        pid: event.pid,
        ppid: enrichment.ppid,
        uid: event.uid,
        process_start_time: enrichment.process_start_time,
        executable,
        payload: payload_for(event, enrichment),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_string_stops_at_nul() {
        let mut buf = [0u8; 8];
        buf[..3].copy_from_slice(b"etc");
        assert_eq!(c_string(&buf), "etc");
    }

    #[test]
    fn cmdline_splits_on_nul_and_drops_trailing() {
        let bytes = b"/usr/bin/curl\0https://example.com\0";
        assert_eq!(
            parse_cmdline(bytes),
            vec!["/usr/bin/curl".to_string(), "https://example.com".to_string()],
        );
    }

    #[test]
    fn cmdline_empty_is_empty_vec() {
        assert!(parse_cmdline(b"").is_empty());
    }

    #[test]
    fn stat_handles_comm_with_spaces_and_parens() {
        let stat = "4321 (weird )( name) S 4000 4321 4321 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
        let (ppid, starttime) = parse_stat_ppid_starttime(stat).expect("parse");
        assert_eq!(ppid, 4000);
        assert_eq!(starttime, 987654);
    }

    #[test]
    fn sockaddr_ipv4_parses_ip_and_port() {
        let mut bytes = vec![0u8; 16];
        bytes[0..2].copy_from_slice(&2u16.to_ne_bytes());
        bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&[93, 184, 216, 34]);
        let (ip, port) = parse_sockaddr(&bytes).expect("parse");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(port, 443);
    }

    #[test]
    fn sockaddr_rejects_unknown_family() {
        let bytes = vec![99u8, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_sockaddr(&bytes).is_none());
    }

    fn exec_event() -> KernelEvent {
        let mut event = KernelEvent::zeroed();
        event.event_type = KernelEventType::Exec as u32;
        event.pid = 1000;
        event.uid = 501;
        event.comm[..4].copy_from_slice(b"curl");
        event
    }

    #[test]
    fn exec_uses_enriched_executable_and_cmdline() {
        let enrichment = Enrichment {
            executable: "/usr/bin/curl".to_string(),
            command_line: vec!["curl".to_string(), "https://example.com".to_string()],
            ppid: 900,
            process_start_time: 111,
        };
        let telemetry = build_telemetry_event(
            &exec_event(),
            &enrichment,
            Uuid::nil(),
            Uuid::nil(),
            "host",
            7,
            42,
        );
        assert_eq!(telemetry.pid, 1000);
        assert_eq!(telemetry.ppid, 900);
        assert_eq!(telemetry.uid, 501);
        assert_eq!(telemetry.sequence_number, 7);
        assert_eq!(telemetry.observed_at, 42);
        assert_eq!(telemetry.executable, "/usr/bin/curl");
        match telemetry.payload {
            EventPayload::ProcessExec { executable, command_line } => {
                assert_eq!(executable, "/usr/bin/curl");
                assert_eq!(command_line.len(), 2);
            }
            other => panic!("expected exec, got {other:?}"),
        }
    }

    #[test]
    fn executable_falls_back_to_comm_when_enrichment_empty() {
        let telemetry = build_telemetry_event(
            &exec_event(),
            &Enrichment::default(),
            Uuid::nil(),
            Uuid::nil(),
            "host",
            0,
            0,
        );
        assert_eq!(telemetry.executable, "curl");
    }

    #[test]
    fn open_maps_path_and_flags() {
        let mut event = KernelEvent::zeroed();
        event.event_type = KernelEventType::Open as u32;
        event.flags = 0o2;
        event.path_or_address[..11].copy_from_slice(b"/etc/passwd");
        match payload_for(&event, &Enrichment::default()) {
            EventPayload::FileOpen { path, flags } => {
                assert_eq!(path, "/etc/passwd");
                assert_eq!(flags, 2);
            }
            other => panic!("expected file_open, got {other:?}"),
        }
    }

    #[test]
    fn connect_maps_sockaddr() {
        let mut event = KernelEvent::zeroed();
        event.event_type = KernelEventType::Connect as u32;
        event.path_or_address[0..2].copy_from_slice(&2u16.to_ne_bytes());
        event.path_or_address[2..4].copy_from_slice(&443u16.to_be_bytes());
        event.path_or_address[4..8].copy_from_slice(&[1, 1, 1, 1]);
        match payload_for(&event, &Enrichment::default()) {
            EventPayload::NetworkConnect { destination_ip, destination_port, protocol } => {
                assert_eq!(destination_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                assert_eq!(destination_port, 443);
                assert_eq!(protocol, L4Protocol::Tcp);
            }
            other => panic!("expected network_connect, got {other:?}"),
        }
    }
}
