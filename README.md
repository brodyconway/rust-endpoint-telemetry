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

```bash
docker compose up
```
