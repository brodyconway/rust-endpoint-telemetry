# Offline Buffering — Design

Date: 2026-08-04
Scope: harden the agent's on-disk spool so completed batches survive server
downtime and agent/host crashes, and prove exactly-once end-to-end delivery.

## Context

The spool state machine already exists and structurally matches the plan:

- `Spool` (`crates/agent/src/spool.rs`): tmp-write then atomic rename, monotonic
  IDs that survive reopen, oldest-first read, remove-on-ack, reject (dead-letter)
  for poison batches, ring-buffer cap.
- `SigningSink` (`crates/agent/src/sink.rs`): compress, sign, write to spool,
  notify sender.
- `HttpSender` (`crates/agent/src/sender.rs`): drain oldest-first, delete only
  after a 2xx ack, retry on 5xx/429/network, dead-letter 4xx.
- Server exactly-once (`crates/server/src/routes/events.rs`, `migrations/0001_init.sql`):
  `event_batches.batch_id` UNIQUE, `events.event_id` UNIQUE, and
  `(agent_id, sequence_number)` UNIQUE, all with `ON CONFLICT DO NOTHING`.
  A redelivered batch after a lost ack is idempotent.

No structural rework is required. Three gaps remain against the plan.

## Naming decision

The plan illustrates `batch-id.tmp` -> `batch-id.pending`. The code names batches
by a monotonic counter (`{id:020}.json`), not the batch UUID. This is kept on
purpose: the sender drains oldest-first by sorting filenames, so a monotonic name
is required for strict FIFO ordering. Naming files by a random UUID would randomize
drain order. The `.json` extension is kept as the honest content type. The plan's
filenames are treated as illustrative.

## Changes

### 1. Crash-safe writes — `Spool::write`

Replace `fs::write` + `fs::rename` with a durable sequence:

1. `File::create(tmp)`, `write_all(bytes)`, `file.sync_all()` (fsync data + metadata).
2. `fs::rename(tmp, final_path)`.
3. Open the spool directory and `sync_all()` on it so the rename entry is durable
   across power loss.
4. Run existing `enforce_cap` ring-buffer.

`sync_all` failures propagate as `io::Error` — a write that cannot be made durable
fails loudly rather than silently losing the guarantee.

### 2. Backoff jitter — `HttpSender`

On `Delivery::Retry`, sleep a randomized full-jitter value in
`[base_backoff, current_backoff]`, then grow
`current_backoff = (current_backoff * 2).min(max_backoff)`. The 60s cap stays
driven by `max_backoff` from deploy config. Reset `current_backoff` to
`base_backoff` on `Delivered`/`Rejected` (unchanged). Uses `rand` 0.8, already a
dependency.

### 3. Completion test — `crates/agent/tests/offline_recovery.rs`

Mirror the plan's completion test end-to-end with wiremock:

- Phase 1 (server down): mock returns 503. Run the collector so ~1000 events
  batch into a temp spool. Assert the spool is non-empty.
- Phase 2 (server up): swap the mock to 200. Run `HttpSender` to drain.
- Assert: the union of all delivered events equals 1000, and every
  `sequence_number` in `0..1000` appears exactly once — no gaps, no duplicates.

This exercises spool persistence, oldest-first drain, and ack-then-delete together.

## Out of scope

- Renaming the spool file extension to `.pending` (cosmetic; would churn ID parsing
  and tests).
- Changing the default `spool_dir` to `/var/lib/endpoint-agent/spool` (deploy config
  sets the absolute path; the relative default stays for dev/tests).
- Any server-side change (exactly-once already enforced by UNIQUE constraints).
