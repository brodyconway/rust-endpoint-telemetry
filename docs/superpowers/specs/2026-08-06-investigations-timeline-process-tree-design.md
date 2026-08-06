# Build Process Correlation and Investigations

## Goal

Given an alert, reconstruct the process activity around it so an analyst sees a
connected investigation rather than isolated events. Expose two read-only
endpoints:

- `GET /v1/investigations/:alert_id/timeline`
- `GET /v1/investigations/:alert_id/process-tree`

Completion criterion: a fixture of `sshd -> bash -> suspicious-script ->
outbound connection` renders as one connected investigation across both
endpoints, not four unrelated events.

## Data model context

Events are stored with `agent_id`, `boot_id`, `pid`, `ppid`, `uid`,
`process_start_time`, `executable`, `event_type`, `observed_at`, and a JSONB
`payload`. `observed_at` and `process_start_time` are unix milliseconds.

A process instance is identified by the tuple
`(agent_id, boot_id, pid, process_start_time)`. The protocol crate already
computes a `process_instance_id` (FNV-1a 128-bit over that tuple) but it is not
persisted; the server derives it the same way for response identifiers.

Events carry `ppid` but not the parent's `process_start_time`, so lineage is
resolved at query time rather than stored.

## Correlation rules

Let `T` be the triggering event of the alert, with instance tuple
`(agent, boot, pid, ppid, start)`.

- Triggering process: events whose instance tuple equals `T`'s.
- Parent: the process with `pid = T.ppid` on the same `(agent, boot)`, resolved
  to the `process_exec` row having the greatest `process_start_time <= T.start`.
  If no such exec exists, fall back to the most recent event with that pid on
  the same `(agent, boot)` whose `process_start_time <= T.start`.
- Grandparent: the same resolution applied to the parent's own `ppid` and
  `process_start_time`.
- Children: distinct process instances where `ppid = T.pid` on the same
  `(agent, boot)` and `process_start_time >= T.start`.
- Files opened: `file_open` events belonging to `T`'s instance.
- Network connections: `network_connect` events belonging to `T`'s instance.
- Surrounding events: events with the same `agent_id` and
  `abs(observed_at - T.observed_at) <= 300000` ms, capped by `limit`
  (default 500, max 1000), ordered by `observed_at`.

## Endpoints

### GET /v1/investigations/:alert_id/timeline

Query params: `limit` (optional, default 500, clamped 1..1000) bounding the
surrounding-events window.

Response:

```json
{
  "alert": {
    "id": "...",
    "rule_id": "...",
    "rule_name": "...",
    "severity": "...",
    "agent_id": "...",
    "created_at": "..."
  },
  "trigger_process_instance_id": "<32-hex>",
  "events": [
    {
      "event_id": "...",
      "role": "grandparent | parent | trigger | child | file_open | network_connect | surrounding",
      "process_instance_id": "<32-hex>",
      "pid": 1234,
      "ppid": 1000,
      "executable": "/usr/bin/bash",
      "event_type": "process_exec",
      "observed_at": 1234567890123,
      "sequence_number": 42,
      "payload": { }
    }
  ]
}
```

`events` is a single flat array ordered by `(observed_at, sequence_number)`.
Each event is tagged with its `role` in the investigation. An event may satisfy
more than one role (e.g. the trigger is also within the surrounding window); it
appears once, tagged with the most specific role using this precedence:
`trigger > grandparent > parent > child > network_connect > file_open >
surrounding`. The `trigger` role wins over lineage roles for the triggering
event itself.

### GET /v1/investigations/:alert_id/process-tree

Response:

```json
{
  "alert": { "id": "...", "agent_id": "...", "severity": "..." },
  "root": {
    "process_instance_id": "<32-hex>",
    "pid": 1000,
    "ppid": 1,
    "executable": "/usr/sbin/sshd",
    "process_start_time": 1234567890000,
    "event_count": 3,
    "is_trigger": false,
    "children": [
      {
        "process_instance_id": "<32-hex>",
        "pid": 1234,
        "executable": "/usr/bin/bash",
        "process_start_time": 1234567890100,
        "event_count": 5,
        "is_trigger": false,
        "children": [
          {
            "process_instance_id": "<32-hex>",
            "pid": 1300,
            "executable": "/tmp/suspicious-script",
            "process_start_time": 1234567890200,
            "event_count": 2,
            "is_trigger": true,
            "children": []
          }
        ]
      }
    ]
  }
}
```

The tree is rooted at the highest resolved ancestor (grandparent if present,
otherwise parent, otherwise the trigger process). Nesting is bounded by the
correlation rules: grandparent -> parent -> trigger -> children. The triggering
process node has `is_trigger: true`. If an ancestor cannot be resolved, the tree
roots at the highest node that could be resolved.

File and network activity are not tree nodes; they belong to a process and are
surfaced by the timeline endpoint (and reflected in each node's `event_count`).

## Error handling

- Unknown `alert_id` -> `404 Not Found` via existing `AppError::NotFound`.
- The alert's triggering event is guaranteed to exist by the `alerts.event_id`
  foreign key, so trigger resolution does not 404 independently.
- Unresolvable ancestors are omitted, not errors.

## Structure and files

- New `crates/server/src/routes/investigations.rs` with `timeline` and
  `process_tree` handlers plus their query/response types and a private
  process-resolution helper.
- Wire two routes in `crates/server/src/routes/mod.rs`.
- New migration `migrations/0005_investigation_lineage_indexes.sql` adding:
  - `events (agent_id, boot_id, pid, process_start_time)` for instance and
    child lookups.
  - `events (agent_id, boot_id, ppid)` for child and parent-of lookups.

No changes to ingest, protocol, or event schema.

## Testing

- Integration test seeding the `sshd -> bash -> suspicious-script ->
  network_connect` fixture (with an alert on the script's event) and asserting:
  - timeline links the trigger, parent (bash), grandparent (sshd), and the
    network_connect into one ordered array with correct roles;
  - process-tree nests sshd -> bash -> suspicious-script with `is_trigger` on
    the script node.
- Unit test for parent resolution: multiple `process_exec` rows reusing a pid,
  confirming the "greatest `process_start_time <= child start`" heuristic picks
  the correct instance.
- Not-found test: unknown `alert_id` returns 404 on both endpoints.
