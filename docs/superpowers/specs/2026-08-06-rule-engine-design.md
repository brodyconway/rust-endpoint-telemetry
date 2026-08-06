# JSON Rule Engine Design

## Goal

Add a JSON-defined detection rule engine that evaluates telemetry events and
produces alerts. Rules are managed over a REST API and evaluated at ingest time.
Ship five seed detections mapped to MITRE ATT&CK.

Completion criterion: every malicious fixture triggers exactly its expected
alert, while benign fixtures produce no alert.

## Architecture

- `detection` crate: pure rule model and evaluator. Input is a `Rule` and a
  `TelemetryEvent`; output is a boolean. No database, no I/O.
- `server` crate: rule CRUD API, alert query API, and ingest-time evaluation
  that writes alerts. Depends on `detection`.
- `rules` and `alerts` tables already exist in `migrations/0001_init.sql`.
  Migration `0004` adds a `mitre_techniques` column and seeds the five rules.

## `detection` crate

Rule model, serialized to match the documented JSON format:

```rust
pub enum Operator { Equals, NotEquals, Contains, StartsWith, In, GreaterThan, LessThan }

pub struct Condition {
    field: String,
    operator: Operator,
    value: serde_json::Value,
}

pub enum ConditionNode {
    All(Vec<ConditionNode>),
    Any(Vec<ConditionNode>),
    Leaf(Condition),
}

pub struct Rule {
    id: Option<Uuid>,
    name: String,
    event_type: Option<String>,
    conditions: ConditionNode,
    severity: String,
    mitre_techniques: Vec<String>,
    enabled: bool,
}

pub fn evaluate(rule: &Rule, event: &TelemetryEvent) -> bool;
```

`ConditionNode` deserializes as: an object with an `all` key becomes `All`, an
object with an `any` key becomes `Any`, otherwise the object is a leaf
`Condition` with `field`/`operator`/`value`.

### Field resolution

A field name resolves to a `serde_json::Value` by flattening the event:

- Top-level: `executable`, `pid`, `ppid`, `uid`, `hostname`, `event_type`.
- Payload-specific for the active variant:
  - `process_exec`: `executable`, `command_line`
  - `process_exit`: `exit_code`
  - `file_open`: `path`, `flags`
  - `network_connect`: `destination_ip`, `destination_port`, `protocol`

An unknown or absent field yields no value and the condition evaluates to
`false`. It never errors.

### Operator semantics

- `equals` / `not_equals`: JSON value equality.
- `contains`: substring on strings; for array fields (`command_line`), true if
  any element contains the substring.
- `starts_with`: string prefix; for array fields, true if any element matches.
- `in`: the rule `value` is a JSON array; true if the field value equals any
  element.
- `greater_than` / `less_than`: numeric comparison.

Type mismatches (for example `greater_than` against a string) evaluate to
`false`, never an error.

### Evaluation

`evaluate` returns `false` immediately if the rule's `event_type` is set and does
not match the event's type. Otherwise it walks the condition tree: `All`
requires every child true, `Any` requires at least one, `Leaf` applies the
operator to the resolved field value.

## `server` crate

`server` depends on `detection` and reuses `detection::Rule` as the API and
storage type.

### Storage

Existing `rules` columns (`id`, `name`, `description`, `event_type`, `severity`,
`enabled`, `created_at`) are reused. Migration `0004` adds
`mitre_techniques TEXT[] NOT NULL DEFAULT '{}'`. The `conditions` tree is stored
in the existing `definition` JSONB column. `description` remains optional.

### Endpoints (`routes/rules.rs`)

```
POST   /v1/rules        body = rule JSON; returns 201 with the created rule
GET    /v1/rules        list all rules
PUT    /v1/rules/:id    replace a rule; validates and reserializes
DELETE /v1/rules/:id    returns 204
GET    /v1/alerts       paginated (cursor, like events); filter by agent_id, rule_id, severity
GET    /v1/alerts/:id   single alert enriched with rule name/severity and matched event
```

Malformed operators or condition trees are rejected during deserialization and
return `AppError::BadRequest`. `event_type` is optional; when absent the rule
matches any event type.

### Ingest-time evaluation

In `ingest_batch`, after inserting the batch's events and within the same
transaction:

1. Load enabled rules once: `SELECT ... FROM rules WHERE enabled`, deserialized
   into `Vec<detection::Rule>`.
2. For each event stored in this call and each rule, call `detection::evaluate`;
   collect matches as `(rule_id, event_id, agent_id, severity)`.
3. Bulk-insert into `alerts` with `ON CONFLICT (rule_id, event_id) DO NOTHING`.

Alerts are written only for events stored in this call, and the conflict clause
makes replays idempotent, so re-posting a batch produces no duplicate alerts.
`IngestResponse` gains an `alerts` count.

## Migration 0004: schema and seeds

`ALTER TABLE rules ADD COLUMN mitre_techniques TEXT[] NOT NULL DEFAULT '{}';`
then insert five seed rules with fixed UUIDs for idempotency.

| # | Name | event_type | Conditions | Severity | MITRE |
|---|------|-----------|-----------|----------|-------|
| 1 | Execution from temporary directory | `process_exec` | `any`: `executable` starts_with `/tmp/`, `/dev/shm/` | high | T1059.004 |
| 2 | Access to /etc/shadow | `file_open` | `all`: `path` equals `/etc/shadow` | high | T1003.008 |
| 3 | SSH authorized_keys modification | `file_open` | `all`: `path` contains `authorized_keys` | high | T1098.004 |
| 4 | Cron persistence directory activity | `file_open` | `any`: `path` starts_with `/etc/cron.d/`, `/etc/cron.daily/`, `/etc/cron.hourly/`, `/etc/cron.weekly/`, `/etc/cron.monthly/`, `/var/spool/cron/`, `/etc/crontab` | medium | T1053.003 |
| 5 | Shell process outbound connection | `network_connect` | `all`: `executable` in `[/bin/sh, /bin/bash, /bin/dash, /bin/zsh, /usr/bin/bash, /usr/bin/sh, /usr/bin/zsh]` | high | T1059.004 |

## Test plan

- `detection` unit tests: each operator including type mismatch to false, `in`
  membership, numeric comparisons; field resolution across all four payload
  variants; `all`/`any` nesting; the `event_type` gate.
- `server` completion test (`tests/detection.rs`, `#[sqlx::test]` running
  migrations so seeds are present): enroll an agent, ingest a batch mixing one
  malicious fixture per seed with benign fixtures (`/usr/bin/curl` exec,
  `/etc/passwd` open, connection from a non-shell). Assert each malicious
  fixture produced exactly its expected alert (correct `rule_id`) and benign
  fixtures produced zero alerts. Re-post the same batch and assert the alert
  count is unchanged.
