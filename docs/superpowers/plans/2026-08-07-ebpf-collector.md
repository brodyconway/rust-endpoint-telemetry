# eBPF Collector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace synthetic telemetry with real endpoint events captured by four eBPF tracepoints, enriched in userspace and mapped onto the existing `TelemetryEvent`.

**Architecture:** Kernel-side Aya tracepoint programs write fixed-size `KernelEvent` records into a shared `RingBuf`. A feature-gated userspace `EbpfCollector` loads/attaches them, polls the ring asynchronously, enriches each record from `/proc`, maps it to `TelemetryEvent`, and feeds the existing collector→batcher→sink pipeline. The synthetic collector stays for macOS/CI. All parsing/mapping logic lives in an always-compiled module so it is unit-tested without a kernel.

**Tech Stack:** Rust, Aya (`aya` userspace + `aya-ebpf` kernel + `aya-build`), tokio, `/proc`, existing `protocol`/`agent` crates.

## Global Constraints

- **No comments in any source file** (Rust, TOML, SQL) — per CLAUDE.md. Make names self-explanatory.
- **Minimum kernel: Linux 5.8** (ring buffer support).
- **eBPF only builds/runs on Linux.** All eBPF code and the `aya`/`libc` deps are behind cargo feature `ebpf`. The default build (no feature) must still compile and test on macOS.
- **`endpoint-ebpf` stays excluded from the main workspace** and is built as a `bpfel-unknown-none` target by `aya-build`.
- **Do not modify** `protocol`, `server`, `detection`, or `web`. The eBPF path produces the existing `TelemetryEvent`.
- **Aya API note:** exact symbol names can shift between Aya releases. If a name below is missing, consult `cargo doc -p aya`/`aya-ebpf` or the Aya book; keep the behavior.

## File Structure

- `ebpf/endpoint-ebpf-common/src/lib.rs` — shared `KernelEvent`, `KernelEventType`, byte-cast helpers (modify).
- `ebpf/endpoint-ebpf/Cargo.toml` — add `aya-ebpf` (modify).
- `ebpf/endpoint-ebpf/src/main.rs` — four tracepoint programs + maps (modify).
- `crates/agent/src/collector/kernel_event.rs` — always-compiled parsers + mapping (create).
- `crates/agent/src/collector/ebpf.rs` — feature-gated `EbpfCollector` (create).
- `crates/agent/src/collector/mod.rs` — add `Ebpf` variant (modify).
- `crates/agent/src/cli.rs` — add `CollectorKind::Ebpf` (modify).
- `crates/agent/src/main.rs` — construct ebpf collector / error without feature (modify).
- `crates/agent/Cargo.toml` — `ebpf` feature, optional `aya`/`libc`, build-deps (modify).
- `crates/agent/build.rs` — compile the eBPF object when `ebpf` feature is set (create).
- `README.md` — operator setup + completion test (modify).

---

### Task 1: Shared `KernelEvent` type

**Files:**
- Modify: `ebpf/endpoint-ebpf-common/src/lib.rs`

**Interfaces:**
- Produces: `KernelEvent` (`#[repr(C)]`, `Copy`), `KernelEventType` (`Exec=0, Exit=1, Open=2, Connect=3`), `COMM_LEN=16`, `PATH_LEN=256`, `KernelEvent::zeroed()`, `KernelEvent::event_type() -> Option<KernelEventType>`, `KernelEvent::as_bytes(&self) -> &[u8]`, `KernelEvent::from_bytes(&[u8]) -> Option<KernelEvent>`.

- [ ] **Step 1: Write the failing test**

Replace the file contents with the type plus tests. Note `#![cfg_attr(not(test), no_std)]` so the test harness gets `std`.

```rust
#![cfg_attr(not(test), no_std)]

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelEventType {
    Exec = 0,
    Exit = 1,
    Open = 2,
    Connect = 3,
}

pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelEvent {
    pub event_type: u32,
    pub _pad: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exit_code: i32,
    pub comm: [u8; COMM_LEN],
    pub path_or_address: [u8; PATH_LEN],
    pub flags: u64,
}

impl KernelEvent {
    pub const fn zeroed() -> Self {
        Self {
            event_type: 0,
            _pad: 0,
            timestamp_ns: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            exit_code: 0,
            comm: [0; COMM_LEN],
            path_or_address: [0; PATH_LEN],
            flags: 0,
        }
    }

    pub fn event_type(&self) -> Option<KernelEventType> {
        match self.event_type {
            0 => Some(KernelEventType::Exec),
            1 => Some(KernelEventType::Exit),
            2 => Some(KernelEventType::Open),
            3 => Some(KernelEventType::Connect),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self) as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let ptr = bytes.as_ptr() as *const Self;
        Some(unsafe { core::ptr::read_unaligned(ptr) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_bytes() {
        let mut event = KernelEvent::zeroed();
        event.event_type = KernelEventType::Open as u32;
        event.pid = 4321;
        event.flags = 0o644;
        event.comm[..4].copy_from_slice(b"bash");

        let decoded = KernelEvent::from_bytes(event.as_bytes()).expect("decode");

        assert_eq!(decoded.event_type(), Some(KernelEventType::Open));
        assert_eq!(decoded.pid, 4321);
        assert_eq!(decoded.flags, 0o644);
        assert_eq!(&decoded.comm[..4], b"bash");
    }

    #[test]
    fn rejects_short_slices() {
        assert!(KernelEvent::from_bytes(&[0u8; 4]).is_none());
    }
}
```

- [ ] **Step 2: Run test to verify it fails, then passes**

Run: `cargo test -p endpoint-ebpf-common`
Expected: compiles and both tests PASS. (This is a definition-only task; if it fails to compile, fix the type before continuing.)

- [ ] **Step 3: Commit**

```bash
git add ebpf/endpoint-ebpf-common/src/lib.rs
git commit -m "Add shared KernelEvent type for eBPF collector"
```

---

### Task 2: Userspace parsers (`/proc` + sockaddr + C-string)

**Files:**
- Create: `crates/agent/src/collector/kernel_event.rs`
- Modify: `crates/agent/src/collector/mod.rs` (add `pub mod kernel_event;`)

**Interfaces:**
- Consumes: `KernelEvent`, `KernelEventType`, `PATH_LEN` from `endpoint-ebpf-common`.
- Produces: `c_string(buf: &[u8]) -> String`, `parse_cmdline(bytes: &[u8]) -> Vec<String>`, `parse_stat_ppid_starttime(stat: &str) -> Option<(u32, u64)>`, `parse_sockaddr(bytes: &[u8]) -> Option<(IpAddr, u16)>`.

- [ ] **Step 1: Add the module declaration**

In `crates/agent/src/collector/mod.rs`, add near the top (keep it always-compiled, no feature gate):

```rust
pub mod kernel_event;
```

- [ ] **Step 2: Write the failing tests**

Create `crates/agent/src/collector/kernel_event.rs`:

```rust
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    let starttime = fields.nth(18)?.parse().ok()?;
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
}
```

- [ ] **Step 3: Run tests to verify they pass**

Run: `cargo test -p agent kernel_event`
Expected: all `kernel_event::tests::*` PASS. (No `ebpf` feature needed — this module is always compiled.)

- [ ] **Step 4: Commit**

```bash
git add crates/agent/src/collector/mod.rs crates/agent/src/collector/kernel_event.rs
git commit -m "Add userspace parsers for eBPF kernel events"
```

---

### Task 3: `KernelEvent` → `TelemetryEvent` mapping

**Files:**
- Modify: `crates/agent/src/collector/kernel_event.rs`

**Interfaces:**
- Consumes: parsers from Task 2; `KernelEvent`/`KernelEventType`; `protocol::{TelemetryEvent, EventPayload, L4Protocol, SCHEMA_VERSION}`; `uuid::Uuid`.
- Produces: `struct Enrichment { executable: String, command_line: Vec<String>, ppid: u32, process_start_time: u64 }`; `payload_for(event: &KernelEvent, enrichment: &Enrichment) -> EventPayload`; `build_telemetry_event(event: &KernelEvent, enrichment: &Enrichment, agent_id: Uuid, boot_id: Uuid, hostname: &str, sequence_number: u64, observed_at: u64) -> TelemetryEvent`.

- [ ] **Step 1: Write the failing tests**

Append to `crates/agent/src/collector/kernel_event.rs`. Add imports at the top of the file:

```rust
use endpoint_ebpf_common::{KernelEvent, KernelEventType};
use protocol::{EventPayload, L4Protocol, TelemetryEvent, SCHEMA_VERSION};
use uuid::Uuid;
```

Add the mapping code:

```rust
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
```

Add tests inside the existing `#[cfg(test)] mod tests`:

```rust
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
```

- [ ] **Step 2: Run tests to verify they pass**

Run: `cargo test -p agent kernel_event`
Expected: all tests (Task 2 + Task 3) PASS.

- [ ] **Step 3: Verify the default build and full suite still pass**

Run: `cargo test -p agent`
Expected: PASS, including existing synthetic tests (no `ebpf` feature involved).

- [ ] **Step 4: Commit**

```bash
git add crates/agent/src/collector/kernel_event.rs
git commit -m "Map kernel events to TelemetryEvent"
```

---

### Task 4: CLI wiring and feature scaffolding (no eBPF code yet)

**Files:**
- Modify: `crates/agent/Cargo.toml`
- Modify: `crates/agent/src/cli.rs`
- Modify: `crates/agent/src/collector/mod.rs`
- Modify: `crates/agent/src/main.rs`

**Interfaces:**
- Consumes: `CollectorKind` from `cli.rs`; `Collector` from `collector/mod.rs`.
- Produces: `CollectorKind::Ebpf`; a `Collector::Ebpf(EbpfCollector)` variant present only under `#[cfg(feature = "ebpf")]`; a `--collector ebpf` path in `main.rs` that errors clearly when the binary was built without the feature.

This task keeps everything compiling both with and without the feature. `EbpfCollector` is introduced as a stub here and filled in Task 6.

- [ ] **Step 1: Add the feature and optional deps to `crates/agent/Cargo.toml`**

Add to `[dependencies]` (optional so the default build excludes them):

```toml
aya = { version = "0.13", optional = true }
libc = { version = "0.2", optional = true }
```

Add a features section:

```toml
[features]
ebpf = ["dep:aya", "dep:libc"]
```

Add build-dependencies (used by Task 5's `build.rs`; harmless on macOS):

```toml
[build-dependencies]
aya-build = "0.1"
cargo_metadata = "0.18"
anyhow = "1"
```

- [ ] **Step 2: Add `CollectorKind::Ebpf` in `crates/agent/src/cli.rs`**

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum CollectorKind {
    Synthetic,
    Ebpf,
}
```

- [ ] **Step 3: Add the stub collector module and enum variant**

Create `crates/agent/src/collector/ebpf.rs` with a minimal stub (real body in Task 6):

```rust
use protocol::TelemetryEvent;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

pub struct EbpfCollector {
    agent_id: Uuid,
    max_events: Option<u64>,
}

impl EbpfCollector {
    pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self {
        Self { agent_id, max_events }
    }

    pub async fn run(self, _tx: Sender<TelemetryEvent>) {
        let _ = (self.agent_id, self.max_events);
    }
}
```

In `crates/agent/src/collector/mod.rs`, gate the module and add the variant:

```rust
pub mod kernel_event;
pub mod synthetic;

#[cfg(feature = "ebpf")]
pub mod ebpf;

use protocol::TelemetryEvent;
use tokio::sync::mpsc::Sender;

pub use synthetic::SyntheticCollector;

#[cfg(feature = "ebpf")]
pub use ebpf::EbpfCollector;

pub enum Collector {
    Synthetic(SyntheticCollector),
    #[cfg(feature = "ebpf")]
    Ebpf(EbpfCollector),
}

impl Collector {
    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        match self {
            Collector::Synthetic(collector) => collector.run(tx).await,
            #[cfg(feature = "ebpf")]
            Collector::Ebpf(collector) => collector.run(tx).await,
        }
    }
}
```

- [ ] **Step 4: Wire `main.rs`**

Replace the collector-construction `match` in `crates/agent/src/main.rs`:

```rust
    let collector = match cli.collector {
        CollectorKind::Synthetic => {
            Collector::Synthetic(SyntheticCollector::new(cli.max_events, identity.agent_id))
        }
        CollectorKind::Ebpf => build_ebpf_collector(cli.max_events, identity.agent_id)?,
    };
```

Add these helpers at the bottom of `main.rs`:

```rust
#[cfg(feature = "ebpf")]
fn build_ebpf_collector(max_events: Option<u64>, agent_id: uuid::Uuid) -> std::io::Result<Collector> {
    use agent::collector::EbpfCollector;
    Ok(Collector::Ebpf(EbpfCollector::new(max_events, agent_id)))
}

#[cfg(not(feature = "ebpf"))]
fn build_ebpf_collector(_max_events: Option<u64>, _agent_id: uuid::Uuid) -> std::io::Result<Collector> {
    Err(std::io::Error::other(
        "agent was built without the `ebpf` feature; rebuild with --features ebpf on Linux",
    ))
}
```

Ensure `uuid` is available to `main.rs` (add `uuid = { workspace = false }`? No — it is already a dependency of `agent`; reference it as `uuid::Uuid`). If `main.rs` lacks the import, use the fully-qualified `uuid::Uuid` as written.

- [ ] **Step 5: Verify the default (macOS) build and tests**

Run: `cargo build -p agent` then `cargo test -p agent`
Expected: PASS. `--collector ebpf` is accepted by the parser but returns the "built without ebpf feature" error at runtime (not tested here).

- [ ] **Step 6: Commit**

```bash
git add crates/agent/Cargo.toml crates/agent/src/cli.rs crates/agent/src/collector/mod.rs crates/agent/src/collector/ebpf.rs crates/agent/src/main.rs
git commit -m "Wire ebpf collector kind behind cargo feature"
```

---

### Task 5: eBPF build wiring (`build.rs` + kernel crate deps)

> **Linux-only from here.** Tasks 5–7 compile and run only inside the Linux VM with the toolchain from the README (Task 7). On macOS, only confirm the default build still works (`cargo build -p agent`).

**Files:**
- Create: `crates/agent/build.rs`
- Modify: `ebpf/endpoint-ebpf/Cargo.toml`

**Interfaces:**
- Produces: an embedded eBPF object at `concat!(env!("OUT_DIR"), "/endpoint-ebpf")`, consumed by Task 6 via `aya::include_bytes_aligned!`.

- [ ] **Step 1: Add `aya-ebpf` to the kernel crate**

In `ebpf/endpoint-ebpf/Cargo.toml`, add under `[dependencies]`:

```toml
aya-ebpf = "0.1"
```

Keep the existing `endpoint-ebpf-common` path dependency and `[[bin]]`/`[profile.release]` sections.

- [ ] **Step 2: Write `crates/agent/build.rs`**

This runs `aya-build` only when the `ebpf` feature is enabled. It points `cargo_metadata` at the excluded kernel crate's own manifest (it is not a workspace member).

```rust
use std::path::PathBuf;

fn main() {
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ebpf_manifest = manifest_dir
        .join("../../ebpf/endpoint-ebpf/Cargo.toml")
        .canonicalize()
        .expect("locate endpoint-ebpf manifest");

    let metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(&ebpf_manifest)
        .no_deps()
        .exec()
        .expect("read endpoint-ebpf metadata");

    let package = metadata
        .packages
        .into_iter()
        .find(|package| package.name.as_str() == "endpoint-ebpf")
        .expect("endpoint-ebpf package not found");

    let root_dir = package
        .manifest_path
        .parent()
        .expect("endpoint-ebpf manifest parent")
        .to_string();

    let package = aya_build::Package {
        name: "endpoint-ebpf",
        root_dir: &root_dir,
        ..Default::default()
    };

    aya_build::build_ebpf([package], aya_build::Toolchain::default())
        .expect("build endpoint-ebpf");

    println!("cargo:rerun-if-changed=../../ebpf/endpoint-ebpf/src");
    println!("cargo:rerun-if-changed=../../ebpf/endpoint-ebpf-common/src");
}
```

If `aya_build::Package`/`build_ebpf`/`Toolchain` signatures differ in the installed `aya-build`, adapt to the version's docs (`cargo doc -p aya-build --open`); the goal is: compile `endpoint-ebpf` for `bpfel-unknown-none` into `OUT_DIR/endpoint-ebpf`.

- [ ] **Step 3: Verify (macOS) the default build is unaffected**

Run: `cargo build -p agent`
Expected: PASS. `build.rs` returns early because `CARGO_FEATURE_EBPF` is unset; `aya-build` is a build-dependency but is not invoked.

- [ ] **Step 4: Commit**

```bash
git add crates/agent/build.rs ebpf/endpoint-ebpf/Cargo.toml
git commit -m "Compile eBPF object via aya-build under the ebpf feature"
```

- [ ] **Step 5 (Linux VM): defer full build verification to Task 6**

The `--features ebpf` build is exercised end-to-end in Task 6 Step 4, once the kernel programs and loader exist.

---

### Task 6: Kernel programs + userspace `EbpfCollector`

**Files:**
- Modify: `ebpf/endpoint-ebpf/src/main.rs`
- Modify: `crates/agent/src/collector/ebpf.rs` (replace the Task 4 stub)

**Interfaces:**
- Consumes: `KernelEvent`/`KernelEventType`/`COMM_LEN`/`PATH_LEN` from `endpoint-ebpf-common`; parsers + `Enrichment` + `build_telemetry_event` from `kernel_event.rs`; `aya`, `libc`.
- Produces: maps `EVENTS` (`RingBuf`) and `DROPPED` (`PerCpuArray<u64>`); tracepoint programs `sched_process_exec`, `sched_process_exit`, `sys_enter_openat`, `sys_enter_connect`; a working `EbpfCollector::run`.

- [ ] **Step 1: Write the kernel programs**

Replace `ebpf/endpoint-ebpf/src/main.rs`:

```rust
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use endpoint_ebpf_common::{KernelEvent, KernelEventType, PATH_LEN};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const OPENAT_FILENAME_OFFSET: usize = 24;
const OPENAT_FLAGS_OFFSET: usize = 32;
const CONNECT_USERVADDR_OFFSET: usize = 24;
const CONNECT_ADDRLEN_OFFSET: usize = 32;

fn record_dropped() {
    if let Some(counter) = DROPPED.get_ptr_mut(0) {
        unsafe {
            *counter += 1;
        }
    }
}

fn base_event(event_type: KernelEventType) -> KernelEvent {
    let mut event = KernelEvent::zeroed();
    event.event_type = event_type as u32;
    event.timestamp_ns = unsafe { bpf_ktime_get_ns() };
    event.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    event.uid = bpf_get_current_uid_gid() as u32;
    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }
    event
}

fn emit(event: KernelEvent) {
    match EVENTS.reserve::<KernelEvent>(0) {
        Some(mut entry) => {
            entry.write(event);
            entry.submit(0);
        }
        None => record_dropped(),
    }
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit(base_event(KernelEventType::Exec));
    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    emit(base_event(KernelEventType::Exit));
    0
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let mut event = base_event(KernelEventType::Open);
    unsafe {
        if let Ok(filename_ptr) = ctx.read_at::<*const u8>(OPENAT_FILENAME_OFFSET) {
            let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut event.path_or_address);
        }
        if let Ok(flags) = ctx.read_at::<i64>(OPENAT_FLAGS_OFFSET) {
            event.flags = flags as u64;
        }
    }
    emit(event);
    0
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let mut event = base_event(KernelEventType::Connect);
    unsafe {
        if let Ok(addr_ptr) = ctx.read_at::<*const u8>(CONNECT_USERVADDR_OFFSET) {
            let len = ctx
                .read_at::<u64>(CONNECT_ADDRLEN_OFFSET)
                .unwrap_or(0)
                .min(PATH_LEN as u64) as usize;
            if len > 0 {
                let _ = bpf_probe_read_user(
                    addr_ptr,
                    event.path_or_address.as_mut_ptr(),
                    len,
                );
            }
        }
    }
    emit(event);
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
```

Notes for the implementer:
- `#[tracepoint]` attaches by category/name at load time from userspace (Step 2), so the fn body doesn't name the tracepoint.
- Argument offsets (24/32) are the standard x86_64 layout for `sys_enter_openat`/`sys_enter_connect`. If events show empty paths/addresses on your kernel, confirm offsets against `/sys/kernel/tracing/events/syscalls/sys_enter_openat/format` and adjust the constants.
- If `bpf_probe_read_user`'s exact signature differs in your `aya-ebpf`, use the equivalent buffer read helper; the intent is to copy up to `len` sockaddr bytes into `path_or_address`.

- [ ] **Step 2: Write the userspace loader**

Replace `crates/agent/src/collector/ebpf.rs`:

```rust
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use aya::maps::{Array, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;
use endpoint_ebpf_common::KernelEvent;
use protocol::TelemetryEvent;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

use super::kernel_event::{
    build_telemetry_event, c_string, parse_cmdline, parse_stat_ppid_starttime, Enrichment,
};

pub struct EbpfCollector {
    agent_id: Uuid,
    max_events: Option<u64>,
}

struct SystemContext {
    boot_id: Uuid,
    boot_time_secs: u64,
    clock_ticks: u64,
    hostname: String,
}

impl EbpfCollector {
    pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self {
        Self { agent_id, max_events }
    }

    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        if let Err(error) = self.run_inner(tx).await {
            eprintln!("ebpf collector stopped: {error}");
        }
    }

    async fn run_inner(self, tx: Sender<TelemetryEvent>) -> anyhow::Result<()> {
        bump_memlock_rlimit();

        let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/endpoint-ebpf"
        )))?;

        attach(&mut bpf, "sched_process_exec", "sched", "sched_process_exec")?;
        attach(&mut bpf, "sched_process_exit", "sched", "sched_process_exit")?;
        attach(&mut bpf, "sys_enter_openat", "syscalls", "sys_enter_openat")?;
        attach(&mut bpf, "sys_enter_connect", "syscalls", "sys_enter_connect")?;

        let system = read_system_context();
        let mut ring = RingBuf::try_from(bpf.take_map("EVENTS").expect("EVENTS map"))?;
        let mut async_fd = AsyncFd::new(ring_fd(&ring))?;
        let mut sequence_number: u64 = 0;

        loop {
            let mut guard = async_fd.readable_mut().await?;
            while let Some(item) = ring.next() {
                let Some(event) = KernelEvent::from_bytes(&item) else {
                    continue;
                };
                let enrichment = enrich(&event, &system);
                let telemetry = build_telemetry_event(
                    &event,
                    &enrichment,
                    self.agent_id,
                    system.boot_id,
                    &system.hostname,
                    sequence_number,
                    unix_millis(),
                );
                if tx.send(telemetry).await.is_err() {
                    return Ok(());
                }
                sequence_number += 1;
                if let Some(max) = self.max_events {
                    if sequence_number >= max {
                        return Ok(());
                    }
                }
            }
            guard.clear_ready();
            log_dropped(&mut bpf);
        }
    }
}

fn attach(bpf: &mut Ebpf, program: &str, category: &str, name: &str) -> anyhow::Result<()> {
    let program: &mut TracePoint = bpf
        .program_mut(program)
        .ok_or_else(|| anyhow::anyhow!("program {program} missing"))?
        .try_into()?;
    program.load()?;
    program.attach(category, name)?;
    Ok(())
}

fn enrich(event: &KernelEvent, system: &SystemContext) -> Enrichment {
    let pid = event.pid;
    let executable = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let command_line = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| parse_cmdline(&bytes))
        .unwrap_or_default();
    let (ppid, process_start_time) = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| parse_stat_ppid_starttime(&stat))
        .map(|(ppid, ticks)| {
            let start_secs = system.boot_time_secs + ticks / system.clock_ticks.max(1);
            (ppid, start_secs * 1000)
        })
        .unwrap_or((0, 0));

    let command_line = if command_line.is_empty() {
        vec![c_string(&event.comm)]
    } else {
        command_line
    };

    Enrichment {
        executable,
        command_line,
        ppid,
        process_start_time,
    }
}

fn read_system_context() -> SystemContext {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        .unwrap_or_else(Uuid::new_v4);
    let boot_time_secs = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime "))
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap_or(0);
    let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "ebpf-host".to_string());

    SystemContext {
        boot_id,
        boot_time_secs,
        clock_ticks: clock_ticks.max(1),
        hostname,
    }
}

fn log_dropped(bpf: &mut Ebpf) {
    let Some(map) = bpf.map("DROPPED") else {
        return;
    };
    let Ok(dropped): Result<PerCpuArray<_, u64>, _> = PerCpuArray::try_from(map) else {
        return;
    };
    if let Ok(values) = dropped.get(&0, 0) {
        let total: u64 = values.iter().copied().sum();
        if total > 0 {
            eprintln!("ebpf dropped_events: {total}");
        }
    }
}

fn ring_fd(ring: &RingBuf<aya::maps::MapData>) -> std::os::fd::RawFd {
    use std::os::fd::AsRawFd;
    ring.as_raw_fd()
}

fn bump_memlock_rlimit() {
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit);
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
```

Add `anyhow = "1"` to `crates/agent/Cargo.toml` under the optional deps and include it in the feature: change the feature line to `ebpf = ["dep:aya", "dep:libc", "dep:anyhow"]` and add `anyhow = { version = "1", optional = true }`.

Notes for the implementer:
- `RingBuf::next()` yields a byte slice; `KernelEvent::from_bytes` copies it out. The exact `AsyncFd`/`ring_fd` wiring may need small adjustments to satisfy the installed aya's `RingBuf` fd accessor (`AsRawFd`); the intent is "await readability, then drain `ring.next()` until it returns `None`."
- `PerCpuArray::try_from` and `.get(&0, 0)` return per-CPU values; summing gives the total drops.

- [ ] **Step 3 (Linux VM): build with the feature**

Run: `cargo build -p agent --features ebpf`
Expected: compiles, including the embedded eBPF object. Fix any aya API drift per the notes above.

- [ ] **Step 4 (Linux VM): smoke-run against a local server**

Bring up the stack (`docker-compose up -d` for Postgres + server, or your usual dev server), enroll, then:

Run (as root): `sudo ./target/debug/endpoint-agent --collector ebpf --server-url http://127.0.0.1:8080 --enrollment-token <token>`
Expected: process starts, attaches four tracepoints, and events begin flowing. Leave it running for Task 7.

- [ ] **Step 5: Commit**

```bash
git add ebpf/endpoint-ebpf/src/main.rs crates/agent/src/collector/ebpf.rs crates/agent/Cargo.toml
git commit -m "Implement eBPF tracepoint programs and userspace collector"
```

---

### Task 7: Operator docs + completion test

**Files:**
- Modify: `README.md`

**Interfaces:** none (documentation + manual verification).

- [ ] **Step 1: Document Linux VM setup in `README.md`**

Add an "eBPF collector (Linux)" section covering:

```md
## eBPF collector (Linux)

The eBPF collector requires Linux (kernel >= 5.8) and root. It does not build or run on macOS; use `--collector synthetic` there.

### VM setup (Ubuntu 24.04)

    sudo apt-get update
    sudo apt-get install -y build-essential pkg-config libssl-dev llvm

    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source "$HOME/.cargo/env"
    rustup toolchain install nightly --component rust-src
    cargo install bpf-linker

### Build and run

    cargo build -p agent --features ebpf
    sudo ./target/debug/endpoint-agent \
      --collector ebpf \
      --server-url http://127.0.0.1:8080 \
      --enrollment-token <token>
```

- [ ] **Step 2 (Linux VM): run the completion test**

With the agent running (Task 6 Step 4) and the dashboard open, run:

```bash
/bin/echo "process test"
curl https://example.com
head -c 0 /etc/passwd
touch /tmp/endpoint-test
```

Expected in the dashboard:
- a `process_exec` for `/bin/echo` (and `curl`, `head`, `touch`),
- a `network_connect` to an `example.com` address on port 443,
- `file_open` events including `/etc/passwd` and `/tmp/endpoint-test`,
- `process_exit` events as the commands finish.

If any are missing, check: agent ran as root; kernel >= 5.8 (`uname -r`); tracepoints attached (agent logs); openat/connect offsets match the running kernel (see Task 6 notes).

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "Document eBPF collector setup and completion test"
```

---

## Self-Review

**Spec coverage:**
- Aya scaffolding hand-authored into existing dirs — Tasks 1, 5, 6. ✅
- Four tracepoints in order (exec, exit, openat, connect) — Task 6 Step 1. ✅
- Fixed-size kernel event with the specified fields — Task 1. ✅
- Ring buffer, kernel >= 5.8 — Task 6 (`RingBuf`), constraints + README. ✅
- Userspace enrichment via `/proc/<pid>/exe`, `/cmdline`, `/stat`, `boot_id` — Task 6 `enrich`/`read_system_context`; parsers Tasks 2–3. ✅
- `dropped_events` counter on ring-full — Task 6 `record_dropped`/`log_dropped`. ✅
- Keep synthetic, add `--collector ebpf`, feature gate, build-time embed — Tasks 4, 5. ✅
- Completion test (echo/curl/head/touch appear in dashboard) — Task 7. ✅
- CI/macOS mapping + parser unit tests — Tasks 2, 3. ✅

**Placeholder scan:** No "TBD"/"handle appropriately" left; every code step has full code. Aya-version adaptation notes are explicit fallbacks, not missing content. ✅

**Type consistency:** `KernelEvent`/`KernelEventType`/`COMM_LEN`/`PATH_LEN` (Task 1) used identically in Tasks 2/3/6. `Enrichment` fields (`executable`, `command_line`, `ppid`, `process_start_time`) match between Task 3 definition and Task 6 construction. `build_telemetry_event` signature matches its call in Task 6. `EbpfCollector::new(max_events, agent_id)` matches Task 4 stub and Task 6 replacement and the `main.rs` call. ✅
