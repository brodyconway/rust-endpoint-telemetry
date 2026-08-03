# Secure Enrollment and Signed Telemetry

## Goal

Bind every agent to an Ed25519 keypair through a single-use enrollment token,
and make signed + Zstandard-compressed batches the only accepted ingest format.
The server verifies each batch signature before decompressing or storing
anything, rejects unknown agents, and dedups by batch ID so retries are
idempotent.

## Completion criteria

- Changing one byte of a batch body causes the server to reject it.
- Submitting the same batch twice stores its events exactly once.
- Ingest with an unknown agent ID is rejected.
- An enrollment token works exactly once; a second enrollment with the same
  token is rejected.

## Decisions

- Enrollment token is single-use: consumed on first successful enrollment,
  stored in the database as a SHA-256 hash.
- Batch ID is an agent-generated `UUIDv4`, minted when the batch is formed and
  persisted in the spool envelope so retries reuse it.
- Signed + compressed is the only accepted ingest format; the previous unsigned
  JSON-array path is removed.

## Shared protocol (`crates/protocol`)

Two modules keep agent and server in lockstep:

- `protocol::transport`: header-name constants `x-agent-id`, `x-batch-id`,
  `x-signature`.
- `protocol::enrollment`: `EnrollRequest { enrollment_token, public_key,
  hostname, os, kernel_version }` and `EnrollResponse { agent_id }`, both
  `Serialize + Deserialize`, shared by both crates.

`public_key` and `signature` travel as standard base64. The signature is 64
raw bytes; the public key is 32 raw bytes.

## Database (`migrations/0002_secure_enrollment.sql`)

- `agents`: add `os TEXT`, add `kernel_version TEXT`, set `public_key NOT NULL`,
  drop `NOT NULL` on `boot_id` (enrollment no longer sends a boot ID; each event
  still carries its own).
- New table:

```
enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    used_by_agent UUID REFERENCES agents(id),
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
```

The `token_hash` is the base64-encoded SHA-256 digest of the token. Plaintext
tokens are never stored.

## Server

### Startup

Read the `ENROLLMENT_TOKEN` environment variable. Seed its hash into
`enrollment_tokens` with `ON CONFLICT (token_hash) DO NOTHING` so restarts do
not reset the used flag.

### Enroll (`POST /v1/agents/enroll`)

One transaction:

1. Insert the agent row (`id`, `hostname`, `public_key`, `os`,
   `kernel_version`).
2. `UPDATE enrollment_tokens SET used_by_agent = $id, used_at = now() WHERE
   token_hash = $hash AND used_by_agent IS NULL RETURNING 1`.
3. Zero rows updated → roll back → `401`.

Returns `EnrollResponse { agent_id }`.

### Ingest (`POST /v1/events/batch`)

Handler signature becomes `(State, HeaderMap, Bytes)`:

1. Parse `x-agent-id`, `x-batch-id`, `x-signature`. Malformed or missing → `400`.
2. Load the agent's `public_key` by `x-agent-id`. Not found → `401`.
3. `verify_strict` the signature over the exact compressed body bytes. Failure →
   `401`. Nothing is decompressed or stored before this passes.
4. Dedup: `INSERT INTO event_batches (batch_id, agent_id, event_count) VALUES
   (...) ON CONFLICT (batch_id) DO NOTHING`. Already present → return
   `stored: 0`.
5. `zstd::decode_all` the body into `Vec<TelemetryEvent>`. Reject if any event's
   `agent_id` differs from the header agent ID. Insert events with the existing
   `ON CONFLICT (event_id) DO NOTHING`.

The current ingest-time `INSERT INTO agents ... ON CONFLICT` upsert is removed:
an unknown agent is rejected, not auto-created.

New `AppError::Unauthorized(String)` maps to `401`. New dependencies: `zstd`,
`ed25519-dalek`, `sha2`.

## Agent

### `identity.rs`

`Identity { agent_id, signing_key }`.

`load_or_enroll(dir, base_url, token, client)`:

- If `<dir>/agent.key` and `<dir>/agent.id` both exist, load them.
- Otherwise generate a `SigningKey`, write `<dir>/agent.key` as raw 32 bytes
  with `0600` permissions, gather host info (`os` = `std::env::consts::OS`,
  `kernel_version` = best-effort `uname -r`, else `"unknown"`), POST the
  enrollment request, and persist the returned `agent_id` to `<dir>/agent.id`.

The private key is written before enrollment; the agent ID is written after.

### `signed_batch.rs`

`SignedBatch { agent_id, batch_id, signature: [u8; 64], body: Vec<u8> }` with
`encode` / `decode`. On-disk framing is a fixed 96-byte header
(`agent_id` 16 | `batch_id` 16 | `signature` 64) followed by the compressed
body. This is the spool envelope.

### `SigningSink` (`sink.rs`)

Replaces `SpoolSink` in the forwarding pipeline. Per batch:

1. `serde_json::to_vec(events)`.
2. `zstd::encode_all`.
3. Sign the compressed bytes.
4. `batch_id = Uuid::new_v4()`.
5. Spool the encoded `SignedBatch`; notify the sender.

### `sender.rs`

`deliver` decodes the envelope and POSTs the compressed body with `x-agent-id`,
`x-batch-id`, and `x-signature` set. Retry / reject / dead-letter logic is
unchanged, so a retry resends identical bytes and batch ID and is idempotent.

### Collector and CLI

- `SyntheticCollector::new(max_events, agent_id)` takes the enrolled agent ID
  instead of minting its own.
- `--server-url` becomes a base URL; enroll is `<base>/v1/agents/enroll` and
  batch is `<base>/v1/events/batch`.
- Add `--enrollment-token` and `--identity-dir` (default `identity`).
- `main` enrolls (or loads identity) first, then builds the collector and the
  signing sink. New dependencies: `ed25519-dalek`, `zstd`, `base64`, `sha2`.

## Tests

### Server (`crates/server/tests/completion.rs`)

A helper builds a signed, compressed batch from a keypair. New tests:

- Tampered byte → `401`.
- Same batch twice → events appear once.
- Unknown agent ID → `401`.
- Single-use token consumed → second enroll with the same token → `401`.

### Agent

- `http_sender.rs`: sender turns a spooled envelope into the correct headers and
  body; target path is `/v1/events/batch`.
- `forwarding_pipeline.rs` and `synthetic_pipeline.rs`: the mock server
  decompresses the body and verifies the signature; both are rewritten to the
  signed format.

## Scope boundaries

Out of scope: key rotation, mTLS or certificate chains, token TTL beyond
single-use, and any dual unsigned ingest path. Known edge case, documented but
not solved: if an agent crashes after enrolling but before persisting
`agent.id`, its single-use token is spent and a new token is required.
