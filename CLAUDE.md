# CLAUDE.md

## Code style

- **No comments.** Do not write comments in any source file — no line comments, block comments, or doc-comments. Make code self-explanatory through naming and structure instead. This applies to Rust, TypeScript, SQL, and configuration files alike.

## Architecture

```
rust-endpoint-telemetry/
├── Cargo.toml
├── crates/
│   ├── protocol/
│   ├── agent/
│   ├── server/
│   └── detection/
├── ebpf/
│   ├── endpoint-ebpf/
│   └── endpoint-ebpf-common/
├── web/
├── migrations/
├── deploy/
├── demo/
└── docker-compose.yml
```

### Responsibilities

- `protocol`: shared event structures and serialization
- `agent`: collectors, batching, signing, retries, disk spool
- `server`: Axum API and PostgreSQL access
- `detection`: rule definitions and evaluator
- `endpoint-ebpf`: kernel-side probes
- `endpoint-ebpf-common`: fixed-size structs shared with userspace

### Workspace notes

- The Cargo workspace includes `crates/protocol`, `crates/agent`, `crates/server`, `crates/detection`, and `ebpf/endpoint-ebpf-common`.
- `ebpf/endpoint-ebpf` is built as a separate `no_std` target and is excluded from the main workspace.
- `web/` is a separate pnpm/Vite frontend.
- `migrations/` holds PostgreSQL migrations for the `server`.
