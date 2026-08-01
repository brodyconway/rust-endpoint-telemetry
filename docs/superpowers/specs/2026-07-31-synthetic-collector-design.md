# Synthetic Collector Pipeline (agent)

## Goal

Build the agent's event pipeline against a synthetic event source, before any
eBPF work exists. The synthetic collector produces realistic `TelemetryEvent`s
so the channel, batching, and shutdown behavior can be developed and tested in
isolation.

Completion test: generate 10,000 synthetic events without panics, unbounded
memory growth, or sequence-number gaps.

## Scope

In scope for this step:

```
[collector task] --tokio::mpsc(4096)--> [batcher task] --> Sink (stdout)
```

Out of scope (later steps): disk spool, HTTP sender, signing, retries, eBPF.
The batcher writes batches to a stdout sink. A minimal `Sink` trait exists only
so tests can observe batches without parsing stdout.

## Update: full forwarding architecture (implemented)

The pipeline was subsequently extended to the complete
collector → channel → batcher → disk spool → HTTP sender path. Store-and-forward
durability: the batcher writes every batch through a `SpoolSink` to disk, and a
separate `HttpSender` task drains the spool.

```
collector → mpsc(4096) → batcher → SpoolSink → [spool dir] → HttpSender → server-url
```

- `spool.rs` — `Spool` writes each batch to `<id>.json` atomically (temp file +
  rename); oldest-first via zero-padded ids; `open` rescans the dir so leftover
  files from a previous run are picked up. Ring-buffer cap (`--max-spool-batches`)
  drops the oldest file when full so disk stays bounded during an outage. 4xx
  poison batches are moved to a `rejected/` dead-letter dir.
- `sender.rs` — `HttpSender` POSTs each spool file to `--server-url` via
  `reqwest`. 2xx deletes the file; 5xx/429/connection errors trigger exponential
  backoff and retry of the same file (at-least-once, order preserved); other 4xx
  are dead-lettered. Bounded runs finish when the batcher signals `writer_done`
  and the spool empties; unbounded runs exit on SIGINT.
- CLI adds `--server-url` (required), `--spool-dir` (default `spool`), and
  `--max-spool-batches` (default 10000).

Tests: spool unit tests (write/read ordering, ring-buffer cap, reopen, reject);
`HttpSender` tests via an in-process `wiremock` server (happy path in order,
5xx retry-until-recovered, reopened-spool drain, 4xx dead-letter); and an
end-to-end `run_forwarding` test delivering 250 synthetic events to a mock with
no gaps and an empty spool on exit.

## Architecture

Three concerns wired inside the existing `endpoint-agent` binary:

- A collector task that produces `TelemetryEvent`s and sends them into a
  bounded channel.
- A bounded Tokio MPSC channel with capacity 4096, providing backpressure.
- A batcher task that receives events, groups them into batches, and writes each
  batch to a sink.

The Tokio multi-thread runtime is started in `main`. The collector and batcher
run as spawned tasks; `main` awaits their completion.

## Components

New module layout under `crates/agent/src/`:

- `main.rs` — parse CLI, build runtime, spawn collector + batcher, await both.
- `cli.rs` — clap derive parser:
  - `--collector <synthetic>`: enum, only `synthetic` is valid today.
  - `--max-events <N>`: optional; when absent the collector runs until SIGINT.
- `collector/mod.rs` — `Collector` abstraction and shared identity.
- `collector/synthetic.rs` — synthetic generator.
- `batcher.rs` — batching loop and flush logic.
- `sink.rs` — `Sink` trait, `StdoutSink`, and a test in-memory sink.

### Synthetic generator

Holds fixed per-run identity:

- `agent_id: Uuid` (random per run)
- `boot_id: Uuid` (random per run)
- `hostname: String` (from the real host)
- `sequence_number: u64` starting at 0, incremented per event

Per event it randomizes (via `rand`): `pid`, `ppid`, `uid`,
`process_start_time`, `executable` (from a small fixed pool), and the
`EventPayload` variant across all four kinds (`ProcessExec`, `ProcessExit`,
`FileOpen`, `NetworkConnect`) with plausible field values. `observed_at` is the
current unix time in milliseconds. `schema_version` uses
`protocol::SCHEMA_VERSION`. `event_id` is a random `Uuid`.

The generator sends each event with `send().await`. When `max_events` is set, it
stops after that many events and drops its `Sender`.

### Batcher

Receives from the channel and accumulates events into a `Vec`. A batch flushes
when either condition is met:

- 100 events have accumulated, or
- 1 second has elapsed since the current batch's first event.

Implemented with `tokio::select!` over `rx.recv()` and a `tokio::time::sleep`
armed when the first event of a batch arrives. On flush, the batch is serialized
to a single compact JSON line via `serde_json` and handed to the sink.

When the channel closes (all senders dropped), the batcher flushes any remaining
partial batch and returns.

### Sink

```
trait Sink {
    fn write_batch(&mut self, events: &[TelemetryEvent]);
}
```

- `StdoutSink` — writes one compact JSON line per batch to stdout.
- Test in-memory sink — collects all events for assertions.

## Data flow and backpressure

Sequence numbers are assigned in the collector, so the single channel preserves
order and produces no gaps. When the channel is full (4096), the collector's
`send().await` suspends until the batcher drains capacity, bounding memory.

## Shutdown

- With `--max-events N`: collector emits N events, drops its `Sender`; the
  channel closes; the batcher drains and flushes the final partial batch; the
  process exits 0.
- Without it: runs until SIGINT.

## Testing

A `#[tokio::test]` drives collector → channel → batcher with `--max-events
10000` into the in-memory sink and asserts:

- exactly 10,000 events received,
- `sequence_number` covers 0..10000 with no gaps or duplicates,
- every batch contains at most 100 events.

Manual check:

```
cargo run -p agent -- --collector synthetic --max-events 10000
```

## Dependencies added to `agent`

`tokio` (rt-multi-thread, macros, sync, time), `clap` (derive), `serde_json`,
`rand`, `uuid`, `serde`. `protocol` is already a dependency.
