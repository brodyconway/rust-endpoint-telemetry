# eBPF collector design

Date: 2026-08-07

## Goal

Replace synthetic telemetry with real endpoint events captured by eBPF
tracepoints. The kernel emits small fixed-size records over an Aya ring buffer;
the userspace agent enriches them from `/proc` and maps them onto the existing
`TelemetryEvent` so the server, detection engine, and dashboard are unchanged.

Four collectors, implemented in this order:

1. `sched_process_exec`
2. `sched_process_exit`
3. `sys_enter_openat`
4. `sys_enter_connect`

Tracepoints are chosen over kprobes because they are stable kernel
instrumentation points covering scheduler, syscall, and network activity.

## Scope decisions

- **Keep the synthetic collector.** eBPF only builds and runs on Linux; the
  synthetic path stays for macOS/CI unit tests. Add an `Ebpf` collector selected
  via `--collector ebpf`.
- **Feature gate.** The eBPF collector and the `aya` dependency live behind a
  cargo feature `ebpf`. The default build (no feature) compiles and tests on
  macOS exactly as today.
- **Embed the object at build time.** A `build.rs` compiles the kernel crate
  with `bpf-linker` and the agent embeds the resulting object with
  `include_bytes_aligned!`, only when the `ebpf` feature is enabled.
- **`dropped_events` is logged.** The kernel bumps a per-CPU counter on ring
  reserve failure; the agent reads it periodically and logs it. Not surfaced to
  the server in this iteration.
- **Hand-authored scaffolding.** Aya code is written into the existing
  `ebpf/endpoint-ebpf` and `ebpf/endpoint-ebpf-common` crates rather than
  generated with `cargo generate aya-template`, to match the existing workspace
  layout and the no-comments rule.

## Kernel event (shared type)

`ebpf/endpoint-ebpf-common` defines a `#[repr(C)]` fixed-size record shared by
both sides (`no_std`, no external deps):

```
event_type: u32        0=exec 1=exit 2=open 3=connect
_pad: u32
timestamp_ns: u64
pid: u32
ppid: u32
uid: u32
exit_code: i32         populated for exit only
comm: [u8; 16]
path_or_address: [u8; 256]
flags: u64             openat flags; or (family << 32) | port for connect
```

One struct for all four event types keeps ring-buffer records fixed-size. The
crate also exposes a `KernelEventType` and safe byte-cast helpers
(`as_bytes` / `from_bytes`) implemented manually, since `bytemuck` is not used
in `no_std` here. The struct is `Copy` and its size is a compile-time constant
used to size ring-buffer reservations.

## Kernel programs (`ebpf/endpoint-ebpf`)

Built as a standalone `bpfel-unknown-none` target, excluded from the main
workspace. Depends on `aya-ebpf` and `endpoint-ebpf-common`.

Maps:

- `EVENTS`: `RingBuf` shared by all four programs.
- `DROPPED`: `PerCpuArray<u64>` with a single slot, incremented whenever a
  ring-buffer reservation fails.

Programs:

- `sched_process_exec` (tracepoint `sched:sched_process_exec`): fill pid/ppid
  (from the task struct), uid (from `bpf_get_current_uid_gid`), comm (from
  `bpf_get_current_comm`), timestamp (`bpf_ktime_get_ns`).
- `sched_process_exit` (tracepoint `sched:sched_process_exit`): same identity
  fields plus exit code derived from the task exit state.
- `sys_enter_openat` (tracepoint `syscalls:sys_enter_openat`): read the
  `filename` argument into `path_or_address` with `bpf_probe_read_user_str`;
  store the `flags` argument in `flags`.
- `sys_enter_connect` (tracepoint `syscalls:sys_enter_connect`): read the
  `uservaddr` sockaddr bytes into `path_or_address` with `bpf_probe_read_user`;
  store `(family << 32) | port` in `flags` for common AF_INET / AF_INET6 cases.

Each program reserves a slot in `EVENTS`, writes the record, and commits. On
reserve failure it increments `DROPPED[0]` and returns.

Documented minimum kernel: Linux 5.8 (ring buffer support).

## Userspace collector

Two modules:

- `crates/agent/src/collector/kernel_event.rs` — **always compiled** (no feature
  gate, no `aya`). Holds the pure logic: decoding `path_or_address`, `/proc`
  `stat`/`cmdline` parsers, sockaddr parsing, and the `KernelEvent →
  TelemetryEvent` mapping. This is the module the CI unit tests exercise.
- `crates/agent/src/collector/ebpf.rs` — gated behind `#[cfg(feature = "ebpf")]`.
  Holds `EbpfCollector`, which owns the `aya` loading/attaching/ring-buffer
  polling and delegates all parsing/mapping to `kernel_event.rs`.

`EbpfCollector` exposes `run(self, tx: Sender<TelemetryEvent>)`, matching the
synthetic collector so the pipeline is unchanged. On start it:

1. Raises the memlock rlimit and loads the embedded object via `aya::Ebpf`.
2. Attaches the four tracepoint programs.
3. Reads `boot_id` once from `/proc/sys/kernel/random/boot_id` into a `Uuid`,
   and reads `/proc/stat` `btime` once to convert process start ticks to a wall
   clock time.
4. Polls the `RingBuf` asynchronously (via `tokio::io::unix::AsyncFd` around the
   ring buffer fd). For each `KernelEvent`:
   - **Enrich in userspace**:
     - `/proc/<pid>/exe` → `executable` (fall back to `comm` when the link is
       gone because the process already exited).
     - `/proc/<pid>/cmdline` → `command_line` (NUL-split; fall back to `[comm]`).
     - `/proc/<pid>/stat` → `process_start_time` (field 22 `starttime` in clock
       ticks, converted with `btime` and `sysconf(_SC_CLK_TCK)`).
   - Map to `EventPayload`:
     - exec → `ProcessExec { executable, command_line }`
     - exit → `ProcessExit { exit_code }`
     - open → `FileOpen { path, flags }` (path decoded from `path_or_address`)
     - connect → `NetworkConnect { destination_ip, destination_port, protocol }`
       parsed from the sockaddr bytes; protocol defaults to `Tcp` (connect is
       TCP in practice; UDP connect is rare and still recorded as a connect).
   - Build a `TelemetryEvent` with `schema_version = SCHEMA_VERSION`, a fresh
     `event_id`, the agent id, an incrementing `sequence_number`, `observed_at`
     from wall clock, the hostname, and `boot_id`.
   - Send on `tx`; stop when the channel closes.
5. On an interval (a few seconds), read `DROPPED` across CPUs, sum it, and log
   the total when it increases.

Enrichment failures never drop an event: missing `/proc` data falls back to the
kernel-provided `comm` and zeroed fields, so a `TelemetryEvent` is always
produced.

## Wiring and build

- `crates/agent/src/collector/mod.rs`: add `Ebpf(EbpfCollector)` to the
  `Collector` enum (behind `#[cfg(feature = "ebpf")]`).
- `crates/agent/src/cli.rs`: add `CollectorKind::Ebpf`.
- `crates/agent/src/main.rs`: construct the collector for `--collector ebpf`.
  When the binary is built without the `ebpf` feature, selecting `ebpf` exits
  with a clear error message.
- `crates/agent/Cargo.toml`: add feature `ebpf = ["dep:aya", "dep:libc"]`;
  `aya` and `libc` are optional. Add a `build.rs`.
- `crates/agent/build.rs`: when `CARGO_FEATURE_EBPF` is set, invoke the eBPF
  build (`cargo build --release` in `ebpf/endpoint-ebpf` with the bpf target)
  and expose the object path to the crate via an env var used by
  `include_bytes_aligned!`. When the feature is off, do nothing.

The server, detection crate, protocol `TelemetryEvent`, and web dashboard are
not modified.

## Testing

- **macOS / CI (no feature):** existing synthetic tests are untouched. Add a
  unit test module for the pure mapping and `/proc` parsing helpers, factored so
  they take input strings/bytes rather than reading the filesystem:
  - `KernelEvent` bytes round-trip (`as_bytes` / `from_bytes`).
  - `stat` parser extracts `starttime` correctly, including comms containing
    spaces or parentheses.
  - `cmdline` NUL-splitting, including trailing NUL and empty cmdline.
  - sockaddr parsing for AF_INET and AF_INET6 into ip/port.
  These helpers live in the always-compiled `kernel_event.rs` module, so they
  build and test without the `ebpf` feature.
- **Linux VM (completion test):** build with `--features ebpf`, run the agent as
  root with `--collector ebpf`, then run:
  - `/bin/echo "process test"`
  - `curl https://example.com`
  - `head -c 0 /etc/passwd`
  - `touch /tmp/endpoint-test`
  and confirm each appears in the dashboard.

## Operator setup (Linux VBox)

- Ubuntu 22.04+ (kernel ≥ 5.8), ideally 24.04.
- Install: `build-essential`, `pkg-config`, `libssl-dev`, kernel headers, LLVM
  (for `bpf-linker`), Rust via rustup with a nightly toolchain and the
  `rust-src` component, and `bpf-linker`.
- Build the agent with `--features ebpf`; run it as root (needs `CAP_BPF` /
  `CAP_SYS_ADMIN` and memlock).
- Exact commands are delivered with the implementation.
