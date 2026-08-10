# rust-endpoint-telemetry

An endpoint telemetry and detection platform written in Rust, using eBPF for
kernel-level event collection.

## Layout

| Path                          | Purpose                                                        |
| ----------------------------- | ------------------------------------------------------------- |
| `crates/protocol`             | Shared wire types and telemetry event definitions.            |
| `crates/agent`                | Endpoint agent: loads eBPF programs and ships telemetry.      |
| `crates/server`               | Ingestion server: receives, persists, and serves telemetry.  |
| `crates/detection`            | Rule-based detection engine over collected telemetry.        |
| `ebpf/endpoint-ebpf`          | `no_std` kernel-side eBPF programs (separate build target).   |
| `ebpf/endpoint-ebpf-common`   | Types shared between the eBPF programs and userspace.         |
| `web`                         | Web UI / dashboard.                                           |
| `migrations`                  | Database migrations.                                          |
| `deploy`                      | Deployment manifests and Dockerfiles.                         |
| `demo`                        | Demo scenarios and sample data.                               |

## Build

```bash
cargo build
```

The `ebpf/endpoint-ebpf` crate is excluded from the main workspace and is built
separately against the `bpfel-unknown-none` target.

## Local stack

Copy the example environment file and adjust the credentials, then bring the
stack up:

```bash
cp .env.example .env
docker compose up --build
```

This starts three services:

| Service     | Container port | Host port (default) | Purpose                          |
| ----------- | -------------- | ------------------- | -------------------------------- |
| `db`        | 5432           | `POSTGRES_PORT`     | PostgreSQL storage.              |
| `server`    | 8080           | `SERVER_PORT`       | Ingestion + query API.           |
| `dashboard` | 80             | `DASHBOARD_PORT`    | Web UI, proxies `/v1` to server. |

The dashboard is served at `http://localhost:${DASHBOARD_PORT}` (default
`8081`). Each service defines a health check; the server runs database
migrations on startup and seeds the admin user and enrollment token from the
environment. The server emits structured JSON logs at `RUST_LOG` verbosity.

`SESSION_COOKIE_SECURE` defaults to `false` for local HTTP; set it to `true`
when serving the dashboard over HTTPS.

## Release builds

Build optimized server and agent binaries:

```bash
cargo build --release -p server
cargo build --release -p agent
```

The agent's eBPF collector is compiled only under the `ebpf` feature on Linux
(see below); the release binary above uses the synthetic collector unless built
with `--features ebpf`.

Build the container images:

```bash
docker compose build
```

## Agent deployment (Linux)

Build the agent with the eBPF collector, then install it as a systemd service:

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
`CAP_SYS_RESOURCE` — the capabilities required to load and operate the
tracepoint probes. Remove it with:

```bash
sudo deploy/uninstall-agent.sh          # keep config and state
sudo deploy/uninstall-agent.sh --purge  # also remove config, identity, spool
```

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
