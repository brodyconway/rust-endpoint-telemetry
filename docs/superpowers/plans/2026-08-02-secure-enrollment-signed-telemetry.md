# Secure Enrollment and Signed Telemetry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bind each agent to an Ed25519 keypair through a single-use enrollment token, and make signed + Zstandard-compressed batches the only accepted ingest format, verified before anything is decompressed or stored.

**Architecture:** Shared header/DTO constants live in `protocol`. The server seeds a single-use token at startup, consumes it on enrollment, and verifies each batch's signature against the enrolled public key before dedup + insert. The agent persists a keypair + agent ID on disk, signs every compressed batch, and spools a self-describing envelope the sender turns back into headers + body.

**Tech Stack:** Rust, Axum, sqlx/PostgreSQL, `ed25519-dalek` 2.x, `zstd` 0.13, `sha2` 0.10, `base64` 0.22, reqwest, wiremock.

## Global Constraints

- **No comments in any source file** — Rust, SQL, TOML alike. Self-explanatory naming only. (CLAUDE.md)
- `ed25519-dalek = "2"`; agent + tests that generate keys use `features = ["rand_core"]`. Server (verify-only) needs no features.
- `zstd = "0.13"`, `sha2 = "0.10"`, `base64 = "0.22"`.
- Signature is over the **exact compressed body bytes**; nothing is decompressed or stored until it verifies.
- `public_key` and `signature` on the wire are standard-base64. Public key = 32 raw bytes, signature = 64 raw bytes.
- Transport headers: `x-agent-id`, `x-batch-id`, `x-signature`. Batch endpoint: `POST /v1/events/batch`. Enroll endpoint: `POST /v1/agents/enroll`.
- Batch ID is an agent-generated `UUIDv4`, persisted in the spool envelope.

## File Structure

- `crates/protocol/src/transport.rs` (new) — header-name constants.
- `crates/protocol/src/enrollment.rs` (new) — `EnrollRequest` / `EnrollResponse`.
- `crates/protocol/src/lib.rs` (modify) — declare new modules.
- `migrations/0002_secure_enrollment.sql` (new) — schema changes + `enrollment_tokens`.
- `crates/server/src/crypto.rs` (new) — `token_hash`, `verify`.
- `crates/server/src/error.rs` (modify) — `Unauthorized`.
- `crates/server/src/models.rs` (modify) — `AgentRow` fields.
- `crates/server/src/routes/agents.rs` (modify) — single-use enroll.
- `crates/server/src/routes/events.rs` (modify) — signed ingest.
- `crates/server/src/main.rs` (modify) — seed token.
- `crates/server/src/lib.rs` (modify) — declare `crypto`.
- `crates/server/tests/completion.rs` (rewrite) — signed completion tests.
- `crates/agent/src/signed_batch.rs` (new) — spool envelope.
- `crates/agent/src/identity.rs` (new) — keypair + enrollment.
- `crates/agent/src/sink.rs` (modify) — `SigningSink`.
- `crates/agent/src/sender.rs` (modify) — envelope → headers.
- `crates/agent/src/collector/synthetic.rs` (modify) — take agent ID.
- `crates/agent/src/pipeline.rs` (modify) — wire identity into sink.
- `crates/agent/src/cli.rs` / `main.rs` (modify) — base URL, token, identity dir.
- `crates/agent/src/lib.rs` (modify) — declare new modules.
- `crates/agent/tests/*.rs` (modify) — signed format.
- `crates/{agent,server}/Cargo.toml` (modify) — dependencies.

---

### Task 1: Shared protocol modules

**Files:**
- Create: `crates/protocol/src/transport.rs`
- Create: `crates/protocol/src/enrollment.rs`
- Modify: `crates/protocol/src/lib.rs`
- Test: `crates/protocol/src/enrollment.rs` (inline `#[cfg(test)]`)

**Interfaces:**
- Produces: `protocol::transport::{AGENT_ID_HEADER, BATCH_ID_HEADER, SIGNATURE_HEADER}` (`&'static str`).
- Produces: `protocol::enrollment::EnrollRequest { enrollment_token: String, public_key: String, hostname: String, os: String, kernel_version: String }` and `EnrollResponse { agent_id: uuid::Uuid }`, both `Serialize + Deserialize + Debug + Clone`.

- [ ] **Step 1: Read current lib.rs**

Read `crates/protocol/src/lib.rs` to see how modules are declared (it currently exposes `event`, `process_id`, and re-exports).

- [ ] **Step 2: Write `transport.rs`**

```rust
pub const AGENT_ID_HEADER: &str = "x-agent-id";
pub const BATCH_ID_HEADER: &str = "x-batch-id";
pub const SIGNATURE_HEADER: &str = "x-signature";
```

- [ ] **Step 3: Write `enrollment.rs` with a round-trip test**

```rust
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub public_key: String,
    pub hostname: String,
    pub os: String,
    pub kernel_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_request_round_trips_through_json() {
        let request = EnrollRequest {
            enrollment_token: "secret".to_string(),
            public_key: "cHVia2V5".to_string(),
            hostname: "host-1".to_string(),
            os: "linux".to_string(),
            kernel_version: "6.1.0".to_string(),
        };
        let json = serde_json::to_string(&request).unwrap();
        let back: EnrollRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.enrollment_token, "secret");
        assert_eq!(back.public_key, "cHVia2V5");
        assert_eq!(back.os, "linux");
    }

    #[test]
    fn enroll_response_round_trips_through_json() {
        let id = Uuid::new_v4();
        let json = serde_json::to_string(&EnrollResponse { agent_id: id }).unwrap();
        let back: EnrollResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back.agent_id, id);
    }
}
```

- [ ] **Step 4: Declare the modules in `lib.rs`**

Add `pub mod transport;` and `pub mod enrollment;` alongside the existing `pub mod` lines.

- [ ] **Step 5: Run the tests**

Run: `cargo test -p protocol`
Expected: PASS (including the two new round-trip tests).

- [ ] **Step 6: Commit**

```bash
git add crates/protocol/src/transport.rs crates/protocol/src/enrollment.rs crates/protocol/src/lib.rs
git commit -m "Add shared transport headers and enrollment DTOs"
```

---

### Task 2: Database migration and server enrollment

**Files:**
- Create: `migrations/0002_secure_enrollment.sql`
- Create: `crates/server/src/crypto.rs`
- Modify: `crates/server/src/lib.rs`, `crates/server/src/error.rs`, `crates/server/src/models.rs`
- Modify: `crates/server/src/routes/agents.rs`, `crates/server/src/main.rs`, `crates/server/Cargo.toml`
- Test: `crates/server/tests/enrollment.rs` (new)

**Interfaces:**
- Consumes: `protocol::enrollment::{EnrollRequest, EnrollResponse}`.
- Produces: `server::crypto::token_hash(token: &str) -> String` (base64 SHA-256).
- Produces: `AppError::Unauthorized(String) -> 401`.
- Produces: enroll handler returning `(StatusCode::CREATED, Json(EnrollResponse))`; token consumed on success.

- [ ] **Step 1: Add server dependencies**

In `crates/server/Cargo.toml` `[dependencies]` add:
```toml
ed25519-dalek = "2"
zstd = "0.13"
sha2 = "0.10"
```
(`base64`, `uuid`, `serde`, `sqlx` already present.)

- [ ] **Step 2: Write the migration**

Create `migrations/0002_secure_enrollment.sql`:
```sql
ALTER TABLE agents ADD COLUMN os TEXT;
ALTER TABLE agents ADD COLUMN kernel_version TEXT;
ALTER TABLE agents ALTER COLUMN boot_id DROP NOT NULL;

CREATE TABLE enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    used_by_agent UUID REFERENCES agents(id),
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```
(`public_key` stays nullable in the DB and is enforced in code — this keeps the interim build green while the ingest upsert still exists; Task 3 removes that upsert.)

- [ ] **Step 3: Write `crypto.rs` (token_hash only for now)**

```rust
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};

pub fn token_hash(token: &str) -> String {
    STANDARD.encode(Sha256::digest(token.as_bytes()))
}
```
Add `pub mod crypto;` to `crates/server/src/lib.rs`.

- [ ] **Step 4: Add the `Unauthorized` error variant**

In `crates/server/src/error.rs`, add to the enum:
```rust
    #[error("unauthorized: {0}")]
    Unauthorized(String),
```
And in `into_response`'s match:
```rust
            AppError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, self.to_string()),
```

- [ ] **Step 5: Update `AgentRow`**

In `crates/server/src/models.rs`, change `AgentRow`:
```rust
#[derive(Debug, FromRow, Serialize)]
pub struct AgentRow {
    pub id: Uuid,
    pub hostname: String,
    pub boot_id: Option<Uuid>,
    pub public_key: Option<String>,
    pub os: Option<String>,
    pub kernel_version: Option<String>,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}
```

- [ ] **Step 6: Write the failing enrollment test**

Create `crates/server/tests/enrollment.rs`:
```rust
use std::net::SocketAddr;

use protocol::enrollment::{EnrollRequest, EnrollResponse};
use server::crypto::token_hash;
use sqlx::PgPool;

async fn spawn_server(pool: PgPool) -> SocketAddr {
    let app = server::app(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn request(token: &str) -> EnrollRequest {
    EnrollRequest {
        enrollment_token: token.to_string(),
        public_key: "cHVia2V5".to_string(),
        hostname: "host-1".to_string(),
        os: "linux".to_string(),
        kernel_version: "6.1.0".to_string(),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn enrollment_token_works_exactly_once(pool: PgPool) {
    sqlx::query("INSERT INTO enrollment_tokens (token_hash) VALUES ($1)")
        .bind(token_hash("bootstrap-secret"))
        .execute(&pool)
        .await
        .unwrap();

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/agents/enroll");
    let client = reqwest::Client::new();

    let first = client.post(&url).json(&request("bootstrap-secret")).send().await.unwrap();
    assert_eq!(first.status().as_u16(), 201, "first enrollment accepted");
    let body: EnrollResponse = first.json().await.unwrap();

    let used: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT used_by_agent FROM enrollment_tokens WHERE token_hash = $1")
            .bind(token_hash("bootstrap-secret"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(used, Some(body.agent_id), "token bound to the enrolled agent");

    let second = client.post(&url).json(&request("bootstrap-secret")).send().await.unwrap();
    assert_eq!(second.status().as_u16(), 401, "reused token rejected");

    let agent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agent_count, 1, "failed enrollment did not create an agent");
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_token_is_rejected(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/agents/enroll");
    let client = reqwest::Client::new();

    let response = client.post(&url).json(&request("never-seeded")).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 401);

    let agent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agent_count, 0);
}
```

- [ ] **Step 7: Run it to confirm it fails**

Run: `cargo test -p server --test enrollment`
Expected: FAIL to compile / assert — enroll still uses the old `EnrollRequest` and returns `AgentRow`.

- [ ] **Step 8: Rewrite the enroll handler**

Replace the `EnrollRequest` struct and `enroll` fn in `crates/server/src/routes/agents.rs` (keep `heartbeat` and `list`, updating their column lists per Step 9):
```rust
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use protocol::enrollment::{EnrollRequest, EnrollResponse};

use crate::crypto::token_hash;
use crate::error::{AppError, AppResult};
use crate::models::AgentRow;
use crate::AppState;

pub async fn enroll(
    State(state): State<AppState>,
    Json(request): Json<EnrollRequest>,
) -> AppResult<(StatusCode, Json<EnrollResponse>)> {
    let agent_id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;

    sqlx::query(
        "INSERT INTO agents (id, hostname, public_key, os, kernel_version) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(agent_id)
    .bind(&request.hostname)
    .bind(&request.public_key)
    .bind(&request.os)
    .bind(&request.kernel_version)
    .execute(&mut *tx)
    .await?;

    let consumed = sqlx::query_scalar::<_, i32>(
        "UPDATE enrollment_tokens SET used_by_agent = $1, used_at = now() \
         WHERE token_hash = $2 AND used_by_agent IS NULL RETURNING 1",
    )
    .bind(agent_id)
    .bind(token_hash(&request.enrollment_token))
    .fetch_optional(&mut *tx)
    .await?;

    if consumed.is_none() {
        return Err(AppError::Unauthorized(
            "invalid or already-used enrollment token".to_string(),
        ));
    }

    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(EnrollResponse { agent_id })))
}
```
(When `Err` returns, `tx` is dropped and the agent insert rolls back.)

- [ ] **Step 9: Update `heartbeat` and `list` column lists**

In both queries in `agents.rs`, replace the returned/selected column list `id, hostname, boot_id, public_key, enrolled_at, last_seen_at` with `id, hostname, boot_id, public_key, os, kernel_version, enrolled_at, last_seen_at` so they match the new `AgentRow`.

- [ ] **Step 10: Seed the token at startup**

In `crates/server/src/main.rs`, after `sqlx::migrate!(...).run(&pool).await?;`:
```rust
    if let Ok(token) = std::env::var("ENROLLMENT_TOKEN") {
        sqlx::query(
            "INSERT INTO enrollment_tokens (token_hash) VALUES ($1) ON CONFLICT (token_hash) DO NOTHING",
        )
        .bind(server::crypto::token_hash(&token))
        .execute(&pool)
        .await?;
    }
```

- [ ] **Step 11: Run the enrollment tests**

Run: `cargo test -p server --test enrollment`
Expected: PASS. Also run `cargo build -p server` to confirm `heartbeat`/`list` still compile.

- [ ] **Step 12: Commit**

```bash
git add migrations/0002_secure_enrollment.sql crates/server/src/crypto.rs crates/server/src/lib.rs crates/server/src/error.rs crates/server/src/models.rs crates/server/src/routes/agents.rs crates/server/src/main.rs crates/server/Cargo.toml crates/server/tests/enrollment.rs
git commit -m "Add single-use enrollment token flow"
```

---

### Task 3: Server signed-batch ingest

**Files:**
- Modify: `crates/server/src/crypto.rs`, `crates/server/src/routes/events.rs`, `crates/server/Cargo.toml`
- Rewrite: `crates/server/tests/completion.rs`

**Interfaces:**
- Consumes: `protocol::transport` header constants, `server::crypto::verify`.
- Produces: `server::crypto::verify(public_key_b64: &str, signature_b64: &str, message: &[u8]) -> bool`.
- Produces: `ingest_batch(State, HeaderMap, Bytes)` — verifies before decode; dedups by header batch ID.

- [ ] **Step 1: Add `verify` to `crypto.rs`**

Append to `crates/server/src/crypto.rs`:
```rust
use ed25519_dalek::{Signature, VerifyingKey};

pub fn verify(public_key_b64: &str, signature_b64: &str, message: &[u8]) -> bool {
    let Ok(pk_bytes) = STANDARD.decode(public_key_b64) else {
        return false;
    };
    let Ok(pk_array): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_array) else {
        return false;
    };
    let Ok(sig_bytes) = STANDARD.decode(signature_b64) else {
        return false;
    };
    let Ok(sig_array): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_array);
    verifying_key.verify_strict(message, &signature).is_ok()
}
```

- [ ] **Step 2: Add dev-dependencies for the completion tests**

In `crates/server/Cargo.toml` `[dev-dependencies]` add:
```toml
ed25519-dalek = { version = "2", features = ["rand_core"] }
zstd = "0.13"
rand = "0.8"
base64 = "0.22"
```

- [ ] **Step 3: Rewrite `completion.rs` with the three completion tests**

Replace `crates/server/tests/completion.rs` entirely:
```rust
use std::net::SocketAddr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use protocol::{EventPayload, TelemetryEvent, SCHEMA_VERSION};
use rand::rngs::OsRng;
use sqlx::PgPool;
use uuid::Uuid;

const TOTAL_EVENTS: usize = 10_000;
const BATCH_SIZE: usize = 100;

fn synthetic_events(agent_id: Uuid, boot_id: Uuid) -> Vec<TelemetryEvent> {
    (0..TOTAL_EVENTS as u64)
        .map(|sequence_number| TelemetryEvent {
            schema_version: SCHEMA_VERSION,
            event_id: Uuid::new_v4(),
            agent_id,
            sequence_number,
            observed_at: 1_700_000_000_000 + sequence_number,
            hostname: "synthetic-host".to_string(),
            boot_id,
            pid: (sequence_number % 40_000) as u32 + 2,
            ppid: 1,
            uid: 1000,
            process_start_time: 1_699_999_000_000,
            executable: "/usr/bin/curl".to_string(),
            payload: match sequence_number % 4 {
                0 => EventPayload::ProcessExec {
                    executable: "/usr/bin/curl".to_string(),
                    command_line: vec!["/usr/bin/curl".to_string(), "example.com".to_string()],
                },
                1 => EventPayload::ProcessExit { exit_code: 0 },
                2 => EventPayload::FileOpen {
                    path: "/etc/passwd".to_string(),
                    flags: 0,
                },
                _ => EventPayload::NetworkConnect {
                    destination_ip: "203.0.113.7".parse().unwrap(),
                    destination_port: 443,
                    protocol: protocol::L4Protocol::Tcp,
                },
            },
        })
        .collect()
}

async fn spawn_server(pool: PgPool) -> SocketAddr {
    let app = server::app(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn enroll_agent(pool: &PgPool, agent_id: Uuid, key: &SigningKey) {
    let public_key = STANDARD.encode(key.verifying_key().to_bytes());
    sqlx::query(
        "INSERT INTO agents (id, hostname, public_key, os, kernel_version) \
         VALUES ($1, 'synthetic-host', $2, 'linux', '6.1.0')",
    )
    .bind(agent_id)
    .bind(public_key)
    .execute(pool)
    .await
    .unwrap();
}

fn sign_batch(key: &SigningKey, events: &[TelemetryEvent]) -> (Uuid, Vec<u8>, String) {
    let json = serde_json::to_vec(events).unwrap();
    let body = zstd::encode_all(json.as_slice(), 0).unwrap();
    let signature = key.sign(&body);
    (Uuid::new_v4(), body, STANDARD.encode(signature.to_bytes()))
}

async fn post_batch(
    client: &reqwest::Client,
    url: &str,
    agent_id: Uuid,
    batch_id: Uuid,
    signature: &str,
    body: Vec<u8>,
) -> reqwest::Response {
    client
        .post(url)
        .header("x-agent-id", agent_id.to_string())
        .header("x-batch-id", batch_id.to_string())
        .header("x-signature", signature)
        .body(body)
        .send()
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn signed_batches_store_once_and_dedup_on_replay(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let mut batches = Vec::new();
    for chunk in events.chunks(BATCH_SIZE) {
        let (batch_id, body, signature) = sign_batch(&key, chunk);
        let response = post_batch(&client, &url, agent_id, batch_id, &signature, body.clone()).await;
        assert!(response.status().is_success());
        batches.push((batch_id, body, signature));
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count as usize, TOTAL_EVENTS);

    for (batch_id, body, signature) in &batches {
        let response = post_batch(&client, &url, agent_id, *batch_id, signature, body.clone()).await;
        assert!(response.status().is_success());
    }

    let count_after: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count_after as usize, TOTAL_EVENTS, "replay must not duplicate");
}

#[sqlx::test(migrations = "../../migrations")]
async fn tampered_body_is_rejected(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);
    enroll_agent(&pool, agent_id, &key).await;

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let (batch_id, mut body, signature) = sign_batch(&key, &events[..BATCH_SIZE]);
    body[10] ^= 0xff;

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let response = post_batch(&client, &url, agent_id, batch_id, &signature, body).await;
    assert_eq!(response.status().as_u16(), 401);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_agent_is_rejected(pool: PgPool) {
    let agent_id = Uuid::new_v4();
    let key = SigningKey::generate(&mut OsRng);

    let events = synthetic_events(agent_id, Uuid::new_v4());
    let (batch_id, body, signature) = sign_batch(&key, &events[..BATCH_SIZE]);

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/events/batch");
    let client = reqwest::Client::new();

    let response = post_batch(&client, &url, agent_id, batch_id, &signature, body).await;
    assert_eq!(response.status().as_u16(), 401);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
```

- [ ] **Step 4: Run to confirm failure**

Run: `cargo test -p server --test completion`
Expected: FAIL — ingest still parses `Json<Vec<TelemetryEvent>>`, so header/body requests are rejected or mis-handled.

- [ ] **Step 5: Rewrite the ingest handler**

In `crates/server/src/routes/events.rs`: remove `derive_batch_id`, `BATCH_NAMESPACE`, and the ingest-time `INSERT INTO agents ... ON CONFLICT`. Change imports and `ingest_batch`:
```rust
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use protocol::transport::{AGENT_ID_HEADER, BATCH_ID_HEADER, SIGNATURE_HEADER};
use protocol::{EventPayload, TelemetryEvent};

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::EventRow;
use crate::pagination::{decode_cursor, encode_cursor};
use crate::AppState;

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> AppResult<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::BadRequest(format!("missing or invalid header: {name}")))
}

fn header_uuid(headers: &HeaderMap, name: &str) -> AppResult<Uuid> {
    Uuid::parse_str(header_str(headers, name)?)
        .map_err(|_| AppError::BadRequest(format!("invalid uuid header: {name}")))
}

pub async fn ingest_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<IngestResponse>> {
    let agent_id = header_uuid(&headers, AGENT_ID_HEADER)?;
    let batch_id = header_uuid(&headers, BATCH_ID_HEADER)?;
    let signature = header_str(&headers, SIGNATURE_HEADER)?;

    let public_key: Option<String> =
        sqlx::query_scalar::<_, Option<String>>("SELECT public_key FROM agents WHERE id = $1")
            .bind(agent_id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    let public_key = public_key.ok_or_else(|| AppError::Unauthorized("unknown agent".to_string()))?;

    if !crypto::verify(&public_key, signature, &body) {
        return Err(AppError::Unauthorized("signature verification failed".to_string()));
    }

    let raw = zstd::decode_all(body.as_ref())
        .map_err(|_| AppError::BadRequest("invalid batch encoding".to_string()))?;
    let events: Vec<TelemetryEvent> = serde_json::from_slice(&raw)
        .map_err(|_| AppError::BadRequest("invalid batch payload".to_string()))?;

    if events.is_empty() {
        return Err(AppError::BadRequest("empty batch".to_string()));
    }
    if events.iter().any(|event| event.agent_id != agent_id) {
        return Err(AppError::BadRequest(
            "event agent_id does not match header".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await?;

    let batch_inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO event_batches (batch_id, agent_id, event_count) VALUES ($1, $2, $3) \
         ON CONFLICT (batch_id) DO NOTHING RETURNING id",
    )
    .bind(batch_id)
    .bind(agent_id)
    .bind(events.len() as i32)
    .fetch_optional(&mut *tx)
    .await?;

    if batch_inserted.is_none() {
        tx.commit().await?;
        return Ok(Json(IngestResponse {
            batch_id,
            received: events.len(),
            stored: 0,
        }));
    }

    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
        "INSERT INTO events (event_id, agent_id, batch_id, sequence_number, schema_version, \
         observed_at, hostname, boot_id, pid, ppid, uid, process_start_time, executable, \
         event_type, payload) ",
    );

    builder.push_values(events.iter(), |mut row, event| {
        let payload = serde_json::to_value(&event.payload).unwrap_or(serde_json::Value::Null);
        row.push_bind(event.event_id)
            .push_bind(event.agent_id)
            .push_bind(batch_id)
            .push_bind(event.sequence_number as i64)
            .push_bind(event.schema_version as i32)
            .push_bind(event.observed_at as i64)
            .push_bind(&event.hostname)
            .push_bind(event.boot_id)
            .push_bind(event.pid as i64)
            .push_bind(event.ppid as i64)
            .push_bind(event.uid as i64)
            .push_bind(event.process_start_time as i64)
            .push_bind(&event.executable)
            .push_bind(event_type(&event.payload))
            .push_bind(sqlx::types::Json(payload));
    });

    builder.push(" ON CONFLICT (event_id) DO NOTHING");

    let stored = builder.build().execute(&mut *tx).await?.rows_affected();

    tx.commit().await?;

    Ok(Json(IngestResponse {
        batch_id,
        received: events.len(),
        stored,
    }))
}
```
Keep `event_type`, `IngestResponse`, `ListQuery`, `ListResponse`, `list`, and `get_one` as they are.

- [ ] **Step 6: Run all server tests**

Run: `cargo test -p server`
Expected: PASS (completion + enrollment).

- [ ] **Step 7: Commit**

```bash
git add crates/server/src/crypto.rs crates/server/src/routes/events.rs crates/server/tests/completion.rs crates/server/Cargo.toml
git commit -m "Verify signed compressed batches on ingest"
```

---

### Task 4: Agent signed-batch envelope

**Files:**
- Create: `crates/agent/src/signed_batch.rs`
- Modify: `crates/agent/src/lib.rs`, `crates/agent/Cargo.toml`
- Test: inline `#[cfg(test)]` in `signed_batch.rs`

**Interfaces:**
- Produces: `agent::signed_batch::SignedBatch { agent_id: Uuid, batch_id: Uuid, signature: [u8; 64], body: Vec<u8> }` with `encode(&self) -> Vec<u8>` and `decode(bytes: &[u8]) -> io::Result<SignedBatch>`.
- Produces: `agent::signed_batch::HEADER_LEN: usize = 96`.

- [ ] **Step 1: Add agent dependencies**

In `crates/agent/Cargo.toml` `[dependencies]` add:
```toml
ed25519-dalek = { version = "2", features = ["rand_core"] }
zstd = "0.13"
base64 = "0.22"
```
And add `"json"` to the reqwest feature list so it reads `features = ["rustls-tls", "json"]`. Also add `"v5"`? No — keep uuid features as-is; envelope uses `v4` (already enabled) and `from_slice`.

- [ ] **Step 2: Write `signed_batch.rs` with a round-trip test**

```rust
use std::io;

use uuid::Uuid;

pub const HEADER_LEN: usize = 96;

pub struct SignedBatch {
    pub agent_id: Uuid,
    pub batch_id: Uuid,
    pub signature: [u8; 64],
    pub body: Vec<u8>,
}

impl SignedBatch {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.body.len());
        out.extend_from_slice(self.agent_id.as_bytes());
        out.extend_from_slice(self.batch_id.as_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.body);
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "batch envelope shorter than header",
            ));
        }
        let agent_id = Uuid::from_slice(&bytes[0..16])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad agent id"))?;
        let batch_id = Uuid::from_slice(&bytes[16..32])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad batch id"))?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[32..96]);
        let body = bytes[96..].to_vec();
        Ok(Self {
            agent_id,
            batch_id,
            signature,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trips() {
        let batch = SignedBatch {
            agent_id: Uuid::new_v4(),
            batch_id: Uuid::new_v4(),
            signature: [7u8; 64],
            body: vec![1, 2, 3, 4, 5],
        };
        let decoded = SignedBatch::decode(&batch.encode()).unwrap();
        assert_eq!(decoded.agent_id, batch.agent_id);
        assert_eq!(decoded.batch_id, batch.batch_id);
        assert_eq!(decoded.signature, batch.signature);
        assert_eq!(decoded.body, batch.body);
    }

    #[test]
    fn decode_rejects_short_input() {
        assert!(SignedBatch::decode(&[0u8; 10]).is_err());
    }
}
```
Add `pub mod signed_batch;` to `crates/agent/src/lib.rs`.

- [ ] **Step 3: Run the tests**

Run: `cargo test -p agent signed_batch`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add crates/agent/src/signed_batch.rs crates/agent/src/lib.rs crates/agent/Cargo.toml
git commit -m "Add signed batch spool envelope"
```

---

### Task 5: Agent identity and enrollment

**Files:**
- Create: `crates/agent/src/identity.rs`
- Modify: `crates/agent/src/lib.rs`
- Test: `crates/agent/tests/identity.rs` (new)

**Interfaces:**
- Produces: `agent::identity::Identity { pub agent_id: Uuid, /* private signing_key */ }` with:
  - `Identity::load_or_enroll(dir: &Path, base_url: &str, token: Option<&str>, client: &reqwest::Client) -> io::Result<Identity>`
  - `Identity::generate(agent_id: Uuid) -> Identity`
  - `Identity::sign(&self, message: &[u8]) -> [u8; 64]`
  - `Identity::verifying_key_b64(&self) -> String`

- [ ] **Step 1: Write `identity.rs`**

```rust
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey};
use protocol::enrollment::{EnrollRequest, EnrollResponse};
use rand::rngs::OsRng;
use reqwest::Client;
use uuid::Uuid;

const KEY_FILE: &str = "agent.key";
const ID_FILE: &str = "agent.id";

pub struct Identity {
    pub agent_id: Uuid,
    signing_key: SigningKey,
}

impl Identity {
    pub fn generate(agent_id: Uuid) -> Self {
        Self {
            agent_id,
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature: Signature = self.signing_key.sign(message);
        signature.to_bytes()
    }

    pub fn verifying_key_b64(&self) -> String {
        STANDARD.encode(self.signing_key.verifying_key().to_bytes())
    }

    pub async fn load_or_enroll(
        dir: &Path,
        base_url: &str,
        token: Option<&str>,
        client: &Client,
    ) -> io::Result<Self> {
        let key_path = dir.join(KEY_FILE);
        let id_path = dir.join(ID_FILE);

        if key_path.exists() && id_path.exists() {
            let key_bytes = fs::read(&key_path)?;
            let array: [u8; 32] = key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad key length"))?;
            let signing_key = SigningKey::from_bytes(&array);
            let id_text = fs::read_to_string(&id_path)?;
            let agent_id = Uuid::parse_str(id_text.trim())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad agent id"))?;
            return Ok(Self { agent_id, signing_key });
        }

        fs::create_dir_all(dir)?;
        let signing_key = SigningKey::generate(&mut OsRng);
        write_private_key(&key_path, &signing_key)?;

        let token = token.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "enrollment token required")
        })?;
        let request = EnrollRequest {
            enrollment_token: token.to_string(),
            public_key: STANDARD.encode(signing_key.verifying_key().to_bytes()),
            hostname: hostname(),
            os: std::env::consts::OS.to_string(),
            kernel_version: kernel_version(),
        };
        let url = format!("{}/v1/agents/enroll", base_url.trim_end_matches('/'));
        let response = client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "enrollment rejected: {}",
                response.status()
            )));
        }
        let enrolled: EnrollResponse = response.json().await.map_err(io::Error::other)?;
        fs::write(&id_path, enrolled.agent_id.to_string())?;

        Ok(Self {
            agent_id: enrolled.agent_id,
            signing_key,
        })
    }
}

fn write_private_key(path: &Path, key: &SigningKey) -> io::Result<()> {
    fs::write(path, key.to_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown-host".to_string())
}

fn kernel_version() -> String {
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
```
Add `pub mod identity;` to `crates/agent/src/lib.rs`.

- [ ] **Step 2: Write the integration test**

Create `crates/agent/tests/identity.rs`:
```rust
use std::os::unix::fs::PermissionsExt;

use agent::identity::Identity;
use protocol::enrollment::EnrollResponse;
use tempfile::tempdir;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn enrolls_persists_key_0600_and_agent_id() {
    let agent_id = Uuid::new_v4();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/agents/enroll"))
        .respond_with(ResponseTemplate::new(201).set_body_json(EnrollResponse { agent_id }))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let client = reqwest::Client::new();

    let identity =
        Identity::load_or_enroll(dir.path(), &server.uri(), Some("secret"), &client)
            .await
            .unwrap();
    assert_eq!(identity.agent_id, agent_id);

    let key_path = dir.path().join("agent.key");
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "private key must be 0600");
    assert_eq!(std::fs::read(&key_path).unwrap().len(), 32);

    let reloaded = Identity::load_or_enroll(dir.path(), &server.uri(), None, &client)
        .await
        .unwrap();
    assert_eq!(reloaded.agent_id, agent_id, "second call loads without a token");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "enrollment happens only once");
}
```

- [ ] **Step 3: Run to confirm failure, then it passes after Step 1 exists**

Run: `cargo test -p agent --test identity`
Expected: PASS (module written in Step 1). If it fails to compile, confirm `reqwest` has the `json` feature (added in Task 4) and `wiremock`/`tempfile` are dev-deps (already present).

- [ ] **Step 4: Commit**

```bash
git add crates/agent/src/identity.rs crates/agent/src/lib.rs crates/agent/tests/identity.rs
git commit -m "Add agent identity and enrollment"
```

---

### Task 6: Signing sink and sender headers

**Files:**
- Modify: `crates/agent/src/sink.rs`, `crates/agent/src/sender.rs`
- Rewrite: `crates/agent/tests/http_sender.rs`

**Interfaces:**
- Consumes: `agent::identity::Identity`, `agent::signed_batch::SignedBatch`, `protocol::transport` headers.
- Produces: `agent::sink::SigningSink::new(identity: Arc<Identity>, spool: Arc<Spool>, notify: Arc<Notify>) -> SigningSink` implementing `Sink`.
- Modifies: `HttpSender::deliver` to decode the envelope and set headers; `HttpConfig` unchanged.

- [ ] **Step 1: Add `SigningSink` to `sink.rs`**

Append (keep `Sink`, `StdoutSink`, `SpoolSink`):
```rust
use uuid::Uuid;

use crate::identity::Identity;
use crate::signed_batch::SignedBatch;

pub struct SigningSink {
    identity: Arc<Identity>,
    spool: Arc<Spool>,
    notify: Arc<Notify>,
}

impl SigningSink {
    pub fn new(identity: Arc<Identity>, spool: Arc<Spool>, notify: Arc<Notify>) -> Self {
        Self {
            identity,
            spool,
            notify,
        }
    }
}

impl Sink for SigningSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        let json = serde_json::to_vec(events).expect("serialize batch");
        let body = match zstd::encode_all(json.as_slice(), 0) {
            Ok(body) => body,
            Err(error) => {
                eprintln!("batch compression failed: {error}");
                return;
            }
        };
        let signature = self.identity.sign(&body);
        let batch = SignedBatch {
            agent_id: self.identity.agent_id,
            batch_id: Uuid::new_v4(),
            signature,
            body,
        };
        if let Err(error) = self.spool.write(&batch.encode()) {
            eprintln!("spool write failed: {error}");
            return;
        }
        self.notify.notify_one();
    }
}
```
(The existing `use std::sync::Arc;` and `use crate::spool::Spool;` at the top of the file already cover the new struct.)

- [ ] **Step 2: Rewrite `HttpSender::deliver`**

In `crates/agent/src/sender.rs`, add imports at the top:
```rust
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use protocol::transport::{AGENT_ID_HEADER, BATCH_ID_HEADER, SIGNATURE_HEADER};

use crate::signed_batch::SignedBatch;
```
Replace `deliver`:
```rust
    async fn deliver(&self, bytes: &[u8]) -> Delivery {
        let batch = match SignedBatch::decode(bytes) {
            Ok(batch) => batch,
            Err(_) => return Delivery::Rejected,
        };

        let response = self
            .client
            .post(&self.config.server_url)
            .header(AGENT_ID_HEADER, batch.agent_id.to_string())
            .header(BATCH_ID_HEADER, batch.batch_id.to_string())
            .header(SIGNATURE_HEADER, STANDARD.encode(batch.signature))
            .header("content-encoding", "zstd")
            .body(batch.body)
            .send()
            .await;

        match response {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    Delivery::Delivered
                } else if status.is_server_error() || status.as_u16() == 429 {
                    Delivery::Retry
                } else if status.is_client_error() {
                    Delivery::Rejected
                } else {
                    Delivery::Retry
                }
            }
            Err(_) => Delivery::Retry,
        }
    }
```

- [ ] **Step 3: Rewrite `http_sender.rs` to use envelopes**

Replace `crates/agent/tests/http_sender.rs`:
```rust
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use agent::sender::{HttpConfig, HttpSender};
use agent::signed_batch::SignedBatch;
use agent::spool::Spool;
use tempfile::tempdir;
use tokio::sync::Notify;
use uuid::Uuid;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config(server_url: String) -> HttpConfig {
    HttpConfig {
        server_url,
        request_timeout: Duration::from_secs(5),
        base_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        idle_poll: Duration::from_millis(10),
    }
}

fn drain_sender(server_url: String, spool: Arc<Spool>) -> HttpSender {
    HttpSender::new(
        config(server_url),
        spool,
        Arc::new(Notify::new()),
        Arc::new(AtomicBool::new(true)),
    )
}

fn envelope(body: &[u8]) -> Vec<u8> {
    SignedBatch {
        agent_id: Uuid::new_v4(),
        batch_id: Uuid::new_v4(),
        signature: [0u8; 64],
        body: body.to_vec(),
    }
    .encode()
}

#[tokio::test]
async fn delivers_all_spooled_batches_in_order_with_headers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events/batch"))
        .and(header_exists("x-agent-id"))
        .and(header_exists("x-batch-id"))
        .and(header_exists("x-signature"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"one")).unwrap();
    spool.write(&envelope(b"two")).unwrap();
    spool.write(&envelope(b"three")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "spool should be drained");

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<&[u8]> = requests.iter().map(|r| r.body.as_slice()).collect();
    assert_eq!(bodies, vec![b"one".as_slice(), b"two", b"three"]);
}

#[tokio::test]
async fn retries_until_server_recovers_without_losing_the_batch() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"payload")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests.last().unwrap().body, b"payload");
}

#[tokio::test]
async fn poison_batch_is_dead_lettered_not_retried_forever() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"bad")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap());
    assert_eq!(spool.rejected_len().unwrap(), 1);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
}
```

- [ ] **Step 4: Run the sender tests**

Run: `cargo test -p agent --test http_sender`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/agent/src/sink.rs crates/agent/src/sender.rs crates/agent/tests/http_sender.rs
git commit -m "Sign batches in the sink and send them with headers"
```

---

### Task 7: Wire identity through collector, pipeline, and CLI

**Files:**
- Modify: `crates/agent/src/collector/synthetic.rs`, `crates/agent/src/pipeline.rs`, `crates/agent/src/cli.rs`, `crates/agent/src/main.rs`
- Modify: `crates/agent/tests/synthetic_pipeline.rs`, `crates/agent/tests/forwarding_pipeline.rs`

**Interfaces:**
- Consumes: `agent::identity::Identity`, `agent::sink::SigningSink`.
- Modifies: `SyntheticCollector::new(max_events: Option<u64>, agent_id: Uuid)`.
- Modifies: `pipeline::run_forwarding(collector: Collector, config: ForwardConfig, identity: Arc<Identity>) -> io::Result<()>`.

- [ ] **Step 1: Make the collector take an agent ID**

In `crates/agent/src/collector/synthetic.rs`: change `SyntheticCollector` to hold `agent_id: Uuid`, change `new` to `pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self`, and in `run` remove `let agent_id = Uuid::new_v4();` — use `self.agent_id`.

- [ ] **Step 2: Swap `SpoolSink` for `SigningSink` in the forwarding pipeline**

In `crates/agent/src/pipeline.rs`: add `use crate::identity::Identity;` and `use crate::sink::SigningSink;` (remove the `SpoolSink` import). Change the signature to `pub async fn run_forwarding(collector: Collector, config: ForwardConfig, identity: Arc<Identity>) -> io::Result<()>` and build the sink with `let mut sink = SigningSink::new(identity, spool, notify.clone());`.

- [ ] **Step 3: Update the CLI**

In `crates/agent/src/cli.rs`, add fields:
```rust
    #[arg(long)]
    pub enrollment_token: Option<String>,

    #[arg(long, default_value = "identity")]
    pub identity_dir: PathBuf,
```
`server_url` now means the base URL (e.g. `http://host:8080`).

- [ ] **Step 4: Update `main.rs`**

```rust
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use agent::cli::{Cli, CollectorKind};
use agent::collector::{Collector, SyntheticCollector};
use agent::identity::Identity;
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cli = Cli::parse();

    let client = reqwest::Client::builder()
        .build()
        .expect("build http client");
    let identity = Arc::new(
        Identity::load_or_enroll(
            &cli.identity_dir,
            &cli.server_url,
            cli.enrollment_token.as_deref(),
            &client,
        )
        .await?,
    );

    let collector = match cli.collector {
        CollectorKind::Synthetic => {
            Collector::Synthetic(SyntheticCollector::new(cli.max_events, identity.agent_id))
        }
    };

    let batch_url = format!("{}/v1/events/batch", cli.server_url.trim_end_matches('/'));
    let config = ForwardConfig {
        spool_dir: cli.spool_dir,
        max_spool_batches: cli.max_spool_batches,
        http: HttpConfig {
            server_url: batch_url,
            request_timeout: Duration::from_secs(30),
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
        },
    };

    if cli.max_events.is_some() {
        pipeline::run_forwarding(collector, config, identity).await?;
    } else {
        tokio::select! {
            result = pipeline::run_forwarding(collector, config, identity) => result?,
            _ = tokio::signal::ctrl_c() => {}
        }
    }

    Ok(())
}
```

- [ ] **Step 5: Fix the synthetic pipeline test constructor**

In `crates/agent/tests/synthetic_pipeline.rs`, change the collector line to:
```rust
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(10_000), Uuid::new_v4()));
```
(`uuid::Uuid` is already imported in that file.)

- [ ] **Step 6: Rewrite the forwarding pipeline test to verify signed output**

Replace `crates/agent/tests/forwarding_pipeline.rs`:
```rust
use std::sync::Arc;
use std::time::Duration;

use agent::collector::{Collector, SyntheticCollector};
use agent::identity::Identity;
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;
use agent::spool::Spool;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use protocol::TelemetryEvent;
use tempfile::tempdir;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn forwards_synthetic_events_signed_and_verifiable() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events/batch"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let agent_id = Uuid::new_v4();
    let identity = Arc::new(Identity::generate(agent_id));
    let verifying_bytes: [u8; 32] = STANDARD
        .decode(identity.verifying_key_b64())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying_key = VerifyingKey::from_bytes(&verifying_bytes).unwrap();

    let dir = tempdir().unwrap();
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(250), agent_id));
    let config = ForwardConfig {
        spool_dir: dir.path().to_path_buf(),
        max_spool_batches: 10_000,
        http: HttpConfig {
            server_url: format!("{}/v1/events/batch", server.uri()),
            request_timeout: Duration::from_secs(5),
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            idle_poll: Duration::from_millis(10),
        },
    };

    pipeline::run_forwarding(collector, config, identity).await.unwrap();

    let spool = Spool::open(dir.path(), 10_000).unwrap();
    assert!(spool.is_empty().unwrap(), "spool should be drained on exit");

    let requests = server.received_requests().await.unwrap();
    let mut events: Vec<TelemetryEvent> = Vec::new();
    for request in &requests {
        let signature_b64 = request.headers.get("x-signature").unwrap().to_str().unwrap();
        let sig_bytes: [u8; 64] = STANDARD.decode(signature_b64).unwrap().try_into().unwrap();
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&request.body, &signature)
            .expect("signature verifies over the compressed body");

        let request_agent = request.headers.get("x-agent-id").unwrap().to_str().unwrap();
        assert_eq!(request_agent, agent_id.to_string());

        let raw = zstd::decode_all(request.body.as_slice()).unwrap();
        let batch: Vec<TelemetryEvent> = serde_json::from_slice(&raw).unwrap();
        assert!(batch.len() <= 100 && !batch.is_empty());
        events.extend(batch);
    }

    assert_eq!(events.len(), 250, "all events delivered exactly once");
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.sequence_number, index as u64, "sequence gap at {index}");
    }
}
```

- [ ] **Step 7: Run the whole agent test suite**

Run: `cargo test -p agent`
Expected: PASS (signed_batch unit, identity, http_sender, synthetic_pipeline, forwarding_pipeline).

- [ ] **Step 8: Full workspace build and test**

Run: `cargo test --workspace`
Expected: PASS across protocol, agent, server, detection.

- [ ] **Step 9: Commit**

```bash
git add crates/agent/src/collector/synthetic.rs crates/agent/src/pipeline.rs crates/agent/src/cli.rs crates/agent/src/main.rs crates/agent/tests/synthetic_pipeline.rs crates/agent/tests/forwarding_pipeline.rs
git commit -m "Wire enrolled identity through collector, pipeline, and CLI"
```

---

## Notes for the implementer

- **Interim green builds:** `public_key` stays nullable in the DB so the old ingest upsert compiles until Task 3 removes it. Do not add a `SET NOT NULL` migration.
- **`zstd::encode_all(reader, level)`** takes anything implementing `Read`; `&[u8]` / `json.as_slice()` qualifies. Level `0` is zstd's default.
- **`SigningKey::generate(&mut OsRng)`** needs `ed25519-dalek`'s `rand_core` feature and `rand::rngs::OsRng`; verify-only server code needs neither.
- **Unix perms** (`0o600`) use `std::os::unix::fs::PermissionsExt` — fine for this Linux/macOS endpoint agent; do not add a `cfg` fallback.
- **`sqlx` transaction rollback** happens on drop, so returning `Err` from the enroll handler after the agent `INSERT` correctly discards it.
- Run `cargo clippy --workspace` before finishing if available; keep zero comments per CLAUDE.md.
