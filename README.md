# rust-endpoint-telemetry

An endpoint telemetry and detection platform written in Rust. A privileged agent
collects process, file, and network activity from the Linux kernel over eBPF,
signs and batches it, and ships it to a central server that persists the events,
runs a rule engine over them, and raises alerts. Operators triage those alerts,
pivot into an event timeline and process tree, and manage detection rules from a
web dashboard. The design target is a tamper-evident pipeline that survives
network outages without losing telemetry and without letting an unenrolled or
spoofed agent inject events.

## Architecture

```
        ┌───────────────────────── Linux endpoint ──────────────────────────┐
        │  kernel                               userspace (endpoint-agent)   │
        │  ┌──────────────┐   perf/ring    ┌──────────────────────────────┐  │
        │  │ eBPF probes  │────buffer─────▶│ collector → batcher → sign    │  │
        │  │ (tracepoints)│                │   → zstd → disk spool (WAL)    │  │
        │  └──────────────┘                └───────────────┬──────────────┘  │
        └──────────────────────────────────────────────────┼─────────────────┘
                                                            │  HTTP(S)
                                                            │  ed25519-signed,
                                                            │  zstd batches
                                                            ▼
                            ┌───────────────── endpoint-server (Axum) ─────────────────┐
                            │ verify sig → dedup batch/event → persist → evaluate rules │
                            └───────────────┬──────────────────────────────┬───────────┘
                                            │                              │
                                            ▼                              ▼
                                       PostgreSQL                    SSE alert stream
                                            ▲                              │
                                            │           REST /v1           ▼
                                            └───────────────────── web dashboard (React)
```

### Repository layout

| Path                          | Purpose                                                        |
| ----------------------------- | ------------------------------------------------------------- |
| `crates/protocol`             | Shared wire types, telemetry event definitions, transport headers. |
| `crates/agent`                | Endpoint agent: collectors, batching, signing, spool, retries. |
| `crates/server`               | Ingestion + query server: Axum API, PostgreSQL access, auth.  |
| `crates/detection`            | Rule model and stateless per-event evaluator.                 |
| `ebpf/endpoint-ebpf`          | `no_std` kernel-side eBPF programs (separate build target).   |
| `ebpf/endpoint-ebpf-common`   | Fixed-size structs shared between the eBPF programs and userspace. |
| `web`                         | React/Vite dashboard.                                          |
| `migrations`                  | PostgreSQL migrations (run automatically on server startup).  |
| `deploy`                      | Dockerfiles, nginx config, systemd unit, install scripts.     |

The Cargo workspace includes every crate except that `ebpf/endpoint-ebpf` is kept
out of `default-members`, so host `cargo build`/`cargo test` skip it. It is
compiled only for `bpfel-unknown-none` by `aya-build` from the agent's `build.rs`
under the `ebpf` feature.

## Threat model

The pipeline assumes a hostile network between endpoints and the server and a
partially hostile endpoint population.

| Concern | Mitigation |
| ------- | ---------- |
| **Spoofed / unenrolled agents** | Each agent must enroll with a single-use token before it can send. Enrollment binds the agent's ed25519 public key to a server-issued `agent_id`; tokens are SHA-256 hashed at rest and consumed atomically (`agents.rs`, `crypto.rs`). |
| **Tampered batches in transit** | Every batch is signed with the agent's ed25519 key over the exact compressed body. The server rejects any batch whose signature does not verify against the enrolled public key (`crypto::verify`, `verify_strict`). |
| **Replay of captured batches** | `batch_id` is deduplicated with `INSERT … ON CONFLICT (batch_id) DO NOTHING`; a replayed batch stores zero events. Individual events dedupe on `event_id` (`events.rs`). |
| **Decompression bombs** | The zstd decoder is bounded to `MAX_DECOMPRESSED_BYTES` (64 MiB) per batch. |
| **Agent key theft** | Private keys are written `0600` and never leave the endpoint. Compromise is contained to one `agent_id`; revocation is deleting the agent row. |
| **Dashboard / API abuse** | All query and rule-management routes sit behind a session middleware. Passwords are Argon2-hashed; sessions are random 256-bit tokens in HttpOnly cookies (`auth.rs`, `crypto.rs`). |
| **Privilege on the endpoint** | The systemd unit runs the agent under a dynamic user with only `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_RESOURCE`. |

Out of scope: the transport itself is plain HTTP — TLS is expected to be
terminated by a reverse proxy in front of the server (see
[Known limitations](#known-limitations)). Signing protects integrity and origin,
not confidentiality.

## Event schema

`schema_version` is currently `1`. Every event carries a common envelope plus a
tagged payload (`crates/protocol/src/event.rs`).

| Field | Type | Notes |
| ----- | ---- | ----- |
| `schema_version` | `u32` | Wire-format version. |
| `event_id` | UUID | Unique per event; server dedup key. |
| `agent_id` | UUID | Assigned at enrollment; must match the batch header. |
| `sequence_number` | `u64` | Monotonic per agent boot. |
| `observed_at` | `u64` | Milliseconds since the Unix epoch. |
| `hostname` | string | Reporting host. |
| `boot_id` | UUID | Identifies a single boot; part of process identity. |
| `pid` / `ppid` / `uid` | `u32` | Process and owner identifiers. |
| `process_start_time` | `u64` | Disambiguates recycled PIDs. |
| `executable` | string | Absolute path of the acting process. |
| `payload` | tagged union | One of the variants below (`kind` discriminator). |

Payload variants:

| `kind` | Fields |
| ------ | ------ |
| `process_exec` | `executable`, `command_line: [string]` |
| `process_exit` | `exit_code: i32` |
| `file_open` | `path`, `flags: i32` |
| `network_connect` | `destination_ip`, `destination_port: u16`, `protocol: tcp\|udp` |

Example (`process_exec`):

```json
{
  "schema_version": 1,
  "event_id": "8f1c…",
  "agent_id": "e086bff5-db1e-4a68-8bce-408ce8381683",
  "sequence_number": 900002,
  "observed_at": 1754963642000,
  "hostname": "db-primary-02",
  "boot_id": "cccccccc-…",
  "pid": 4055,
  "ppid": 4021,
  "uid": 0,
  "process_start_time": 1754963642000,
  "executable": "/tmp/.x/dropper",
  "payload": {
    "kind": "process_exec",
    "executable": "/tmp/.x/dropper",
    "command_line": ["/tmp/.x/dropper"]
  }
}
```

`(agent_id, boot_id, pid, process_start_time)` forms a stable process-instance
identity, which the investigation views use to reconstruct process trees.

## Signing and retry design

**Batching.** The batcher flushes a batch when it reaches `MAX_BATCH_SIZE` (100
events) or `MAX_BATCH_INTERVAL` (1 s), whichever comes first (`batcher.rs`).

**Signing.** For each batch the agent (`sink.rs`):

1. serializes the events to JSON and compresses with zstd,
2. signs the **compressed body** with its ed25519 key,
3. wraps it in a fixed 96-byte envelope and appends the body:

```
┌────────────┬────────────┬───────────────┬───────────────────────┐
│ agent_id   │ batch_id   │ signature     │ zstd(JSON events…)     │
│ 16 bytes   │ 16 bytes   │ 64 bytes      │ variable               │
└────────────┴────────────┴───────────────┴───────────────────────┘
```

On the wire the envelope is POSTed to `/v1/events/batch` with the `agent_id`,
`batch_id`, and base64 `signature` promoted to headers and `content-encoding:
zstd` (`sender.rs`). The server looks up the enrolled public key, runs
`verify_strict` over the body, then bounded-decompresses and parses it
(`events.rs`).

**Durability and retry.** Signing and sending are decoupled by an on-disk spool
that acts as a write-ahead log (`spool.rs`, `sender.rs`):

- Every signed envelope is written to the spool with a temp-file write, `fsync`,
  atomic rename, and directory `fsync` before it is considered durable.
- A separate sender task drains the spool oldest-first. On `2xx` the batch is
  removed; on network error, `5xx`, or `429` it is **retried** with exponential
  backoff (base 500 ms, doubling, capped at 30 s) plus full jitter; on a `4xx`
  (unrecoverable, e.g. bad signature) it is moved to a `rejected/` poison queue.
- The spool is a bounded ring buffer (`max_spool_batches`, default 10 000).
  When full it drops the **oldest** batches, so a long outage costs the stalest
  data rather than the freshest.
- The spool survives process restarts; batch IDs continue past existing files,
  and server-side `batch_id`/`event_id` dedup makes redelivery idempotent.

This is exercised end-to-end by `agent/tests/offline_recovery.rs` and
`agent/tests/forwarding_pipeline.rs`.

## Detection rules

Rules are JSON documents evaluated statelessly against each event
(`crates/detection`). A rule optionally pins an `event_type`, then evaluates a
tree of `all` / `any` nodes over leaf conditions.

**Operators:** `equals`, `not_equals`, `contains`, `starts_with`, `in`,
`greater_than`, `less_than`.

**Fields:** `executable`, `pid`, `ppid`, `uid`, `hostname`, `event_type`, and the
payload fields `command_line`, `path`, `flags`, `exit_code`, `destination_ip`,
`destination_port`, `protocol`.

Example — flag any process launched from a world-writable temp directory
(seeded as `Execution from temporary directory`):

```json
{
  "name": "Execution from temporary directory",
  "event_type": "process_exec",
  "severity": "high",
  "mitre_techniques": ["T1059.004"],
  "conditions": {
    "any": [
      { "field": "executable", "operator": "starts_with", "value": "/tmp/" },
      { "field": "executable", "operator": "starts_with", "value": "/dev/shm/" }
    ]
  }
}
```

Nesting `all`/`any` expresses compound logic, e.g. "a shell binary (`in` a list)
that makes a `network_connect`". On ingest the server evaluates every enabled
rule against every event in the batch and writes one alert per
`(rule_id, event_id)` match, deduplicated by a unique constraint and streamed to
the dashboard over SSE.

## MITRE ATT&CK mapping

Rules carry a `mitre_techniques` array. The seeded rule set
(`migrations/0004_rule_mitre_and_seeds.sql`) maps to:

| Rule | Technique | Name |
| ---- | --------- | ---- |
| Execution from temporary directory | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Command and Scripting Interpreter: Unix Shell |
| Shell process outbound connection | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Command and Scripting Interpreter: Unix Shell |
| Access to /etc/shadow | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | OS Credential Dumping: /etc/passwd and /etc/shadow |
| SSH authorized_keys modification | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Account Manipulation: SSH Authorized Keys |
| Cron persistence directory activity | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Scheduled Task/Job: Cron |

Techniques surface in the alert stream and on the alert table so triage can pivot
straight to ATT&CK context.

## Dashboard

The React dashboard (`web/`) proxies `/v1` to the server and renders overview
metrics, the raw event stream, live alerts, detection-rule management, and a
per-alert investigation view. Screenshots below are from the
[one-command demo](#one-command-demo) with synthetic data.

**Overview** — fleet health, 24-hour ingest volume, severity breakdown, latest alerts.

![Overview dashboard](docs/screenshots/overview.png)

**Alerts** — live-streaming detections with severity, host, process, and MITRE technique.

![Alerts](docs/screenshots/alerts.png)

**Events** — filterable raw telemetry across agents and event types.

![Events](docs/screenshots/events.png)

**Investigate** — a triggering alert expanded into its surrounding timeline and process tree.

![Investigation](docs/screenshots/investigation.png)

## One-command demo

Bring up PostgreSQL, the server, the dashboard, and a synthetic agent that
enrolls and streams events (which then trip the seeded rules):

```bash
cp .env.example .env && docker compose --profile demo up --build
```

Open the dashboard at `http://localhost:8081` and sign in with the
`ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env` (defaults
`admin@example.com` / `change-me-admin`). The synthetic agent seeds
`DEMO_EVENTS` events (default 5 000) and exits; the other services keep running.
Tear down with `docker compose --profile demo down -v`.

Omit `--profile demo` to run the same stack without the synthetic agent (an empty
console you can point real agents at).

## Build and test

Host build (skips the eBPF crate automatically):

```bash
cargo build
```

The integration tests use `sqlx::test`, which provisions an ephemeral database
per test. Point `DATABASE_URL` at a running PostgreSQL server (any database on it
works; the tests create and drop their own):

```bash
DATABASE_URL=postgres://localhost:5432/postgres cargo test
```

Coverage of the required test matrix:

| Area | Test |
| ---- | ---- |
| Protocol serialization | `crates/protocol/src/tests.rs` |
| Rule evaluator | `crates/detection/src/tests.rs` |
| Signature tampering | `server/tests/completion.rs::tampered_body_is_rejected` |
| Replay / idempotency | `server/tests/completion.rs::signed_batches_store_once_and_dedup_on_replay` |
| Database integration | `server/tests/*` (`sqlx::test`) |
| Offline-buffer recovery | `agent/tests/offline_recovery.rs` |
| Investigation correlation | `server/tests/investigations.rs` |
| API authorization | `server/tests/dashboard.rs`, `server/tests/enrollment.rs` |
| End-to-end synthetic | `agent/tests/forwarding_pipeline.rs`, `agent/tests/synthetic_pipeline.rs` |

The privileged eBPF collector cannot run on macOS or in CI without a kernel and
root; it is exercised manually on Linux (see [eBPF collector](#ebpf-collector-linux)).

## Benchmark results

Reproduce with:

```bash
cargo build --release -p server -p agent
EVENTS=100000 bash scripts/benchmark.sh
```

The harness creates a throwaway database, starts the release server, runs the
release agent with the synthetic collector shipping `EVENTS` events end-to-end
(generate → sign → zstd → HTTP → verify → persist → evaluate rules → commit),
then measures query-API latency against the loaded dataset. Detection latency is
measured separately by `cargo run --release --example detection_latency -p detection`.

Results below are from a single run on an Apple Silicon laptop (Darwin arm64,
PostgreSQL 14 on localhost), 2026-08-10. They are not tuned; ingest is a single
agent delivering 100-event batches serially with synchronous per-batch rule
evaluation.

| Metric | Result |
| ------ | ------ |
| Events ingested | 100,000 |
| Alerts generated | 4,138 |
| End-to-end throughput | 2,215 events/s |
| API `/v1/events` latency (p50 / p95) | 2.8 ms / 95 ms |
| API `/v1/stats/overview` (p50 / p95) | 71 ms / 720 ms |
| Agent peak RSS | 19.1 MB |
| Server peak RSS | 14.1 MB |
| Detection latency (5 rules) | 144 ns/event |
| Detection throughput | 6.9M events/s |

## Deployment

### Local stack

`docker compose up --build` (without `--profile demo`) starts three services:

| Service | Container port | Host port (default) | Purpose |
| ------- | -------------- | ------------------- | ------- |
| `db` | 5432 | `POSTGRES_PORT` | PostgreSQL storage. |
| `server` | 8080 | `SERVER_PORT` | Ingestion + query API. |
| `dashboard` | 80 | `DASHBOARD_PORT` | Web UI, proxies `/v1` to server. |

Each service defines a health check; the server runs migrations on startup and
seeds the admin user and enrollment token from the environment, and emits
structured JSON logs at `RUST_LOG` verbosity. `SESSION_COOKIE_SECURE` defaults to
`false` for local HTTP; set it to `true` when serving over HTTPS.

### Agent deployment (Linux)

Build the agent with the eBPF collector and install it as a systemd service:

```bash
cargo build -p agent --release --features ebpf
sudo deploy/install-agent.sh \
  --server-url http://your-server:8080 \
  --enrollment-token <token>
sudo systemctl start endpoint-agent
```

The agent is configured through `/etc/endpoint-agent/agent.conf` (an
`EnvironmentFile` read by the systemd unit). The unit restarts on failure and
runs under a dynamic user with only `CAP_BPF`, `CAP_PERFMON`, and
`CAP_SYS_RESOURCE`. Remove it with:

```bash
sudo deploy/uninstall-agent.sh          # keep config and state
sudo deploy/uninstall-agent.sh --purge  # also remove config, identity, spool
```

### eBPF collector (Linux)

The eBPF collector requires Linux (kernel ≥ 5.8) and root. It does not build or
run on macOS; use `--collector synthetic` there.

VM setup (Ubuntu 24.04):

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libssl-dev llvm
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

Build and run:

```bash
cargo build -p agent --features ebpf
sudo ./target/debug/endpoint-agent \
  --collector ebpf \
  --server-url http://127.0.0.1:8080 \
  --enrollment-token <token>
```

## Known limitations

- **Transport encryption is external.** The server speaks plain HTTP; TLS must be
  terminated by a reverse proxy. Signing gives integrity and origin, not
  confidentiality.
- **Stateless detection.** Rules match single events. There is no cross-event
  correlation, thresholding, or time-window sequencing in the rule engine.
- **eBPF probes are Linux-only and not covered by CI.** They require kernel ≥ 5.8
  and privileges; non-Linux hosts use the synthetic collector.
- **Single-node server and database.** No horizontal sharding, partitioning, or
  retention/rollup of the events table is implemented.
- **Coarse access control.** A single admin identity gates the API; there is no
  multi-user RBAC, and enrollment tokens are workspace-wide and single-use with
  no built-in rotation of agent keys.
- **eBPF coverage.** The kernel probes emit process, file-open, and
  network-connect events; other syscall families are not yet instrumented.
