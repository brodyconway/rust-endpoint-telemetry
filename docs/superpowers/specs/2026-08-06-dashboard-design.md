# React Dashboard with Auth and Live Alerts

Date: 2026-08-06

## Goal

Ship the operator-facing dashboard (item #10): five screens over the existing
telemetry APIs, an admin login, and live alert delivery. Completion is proven
when an operator creates a rule in the dashboard, a matching synthetic event is
ingested, and the resulting alert appears on the Alerts screen without a refresh.

## Scope

The server today has no authentication and no push channel, so this feature
spans both the Rust `server` crate and the `web` frontend.

Server work:

- Admin authentication: Argon2 password hashing, an HttpOnly session cookie, and
  middleware that guards the read/query APIs.
- A live `GET /v1/stream/alerts` Server-Sent Events endpoint fed by an
  in-process broadcast channel.
- A `GET /v1/stats/overview` aggregate endpoint for the Overview screen.

Frontend work:

- Five screens (Overview, Events, Alerts, Investigation, Rules) on
  `react-router` + `@tanstack/react-query` + Tailwind.
- A login gate and an `EventSource` that live-prepends alerts.

Agent endpoints (`enroll`, `heartbeat`, `events/batch`) keep their existing
ed25519-signature authentication and stay publicly reachable.

## Server: authentication

### Migration `0006_admin_auth.sql`

- `admin_users(id uuid pk default gen_random_uuid(), username text unique not
  null, password_hash text not null, created_at timestamptz not null default
  now())`
- `admin_sessions(token_hash bytea primary key, admin_id uuid not null
  references admin_users(id) on delete cascade, created_at timestamptz not null
  default now(), expires_at timestamptz not null)`
- Index on `admin_sessions(expires_at)` for cleanup.

The cookie carries a random 32-byte opaque token, base64url-encoded. The
database stores only its SHA-256 hash, mirroring the `enrollment_tokens`
hash-the-secret pattern. Lookups hash the presented cookie and compare.

### Provisioning

`server::seed_admin(pool, username, password)` Argon2-hashes the password and
upserts the admin row (`ON CONFLICT (username) DO UPDATE SET password_hash`).
`main.rs` calls it on boot when `ADMIN_USERNAME` and `ADMIN_PASSWORD` are both
set, mirroring the existing `ENROLLMENT_TOKEN` seeding block. The helper is also
used by integration tests.

### Routes (`routes/auth.rs`)

- `POST /v1/auth/login` — body `{username, password}`. Verifies the Argon2 hash,
  inserts a session row (TTL 7 days), and sets cookie `session`
  (`HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` matching the TTL, and `Secure`
  gated by `SESSION_COOKIE_SECURE` defaulting to `true`). Returns `{username}`.
  A bad username or password returns `401` with a constant-time-ish uniform
  response (always run one Argon2 verification to avoid a username oracle).
- `POST /v1/auth/logout` — deletes the session row and clears the cookie.
- `GET /v1/auth/me` — returns `{username}` for the current session; protected.

### Middleware `require_session`

`middleware::from_fn_with_state` reads the `session` cookie, hashes it, loads a
non-expired session joined to its admin, inserts an `AuthAdmin { id, username }`
into request extensions, and calls the next handler. Missing, unknown, or
expired sessions short-circuit to `401`.

## Server: router split

`routes/mod.rs` builds two groups:

- Public: `/v1/health`, all `/v1/agents/*`, `/v1/events/batch`,
  `POST /v1/auth/login`.
- Protected (wrapped with `require_session` via `route_layer`): `/v1/events`
  (list/get), `/v1/alerts` (list/get), `/v1/rules` (list/create/update/delete),
  `/v1/agents` list, `/v1/investigations/*`, `/v1/stats/overview`,
  `/v1/stream/alerts`, `POST /v1/auth/logout`, `GET /v1/auth/me`.

`GET /v1/agents` (list) is protected; the agent write endpoints stay public.

## Server: live alerts (SSE)

### Broadcast channel

`AppState` gains `alert_tx: tokio::sync::broadcast::Sender<AlertEvent>`, created
in `app()` (capacity ~256). `AlertEvent` mirrors an alert-list row:
`{id, rule_id, rule_name, severity, mitre_techniques, event_id, agent_id,
event_type, executable, observed_at, created_at}`.

### Publishing

`evaluate_and_store_alerts` changes its insert to `RETURNING id, rule_id,
event_id, agent_id, severity, created_at`. Each returned row (only genuinely
inserted rows survive `ON CONFLICT DO NOTHING`) is enriched from data already in
memory — `rule_name` and `mitre_techniques` from the loaded rules, and
`event_type`/`executable`/`observed_at` from the matched event — into an
`AlertEvent`. The events are collected and returned from the ingest handler,
which publishes them on `alert_tx` only **after** `tx.commit()` succeeds, so the
stream never emits an alert that was not persisted.

### Endpoint (`routes/stream.rs`)

`GET /v1/stream/alerts` subscribes to the channel and returns
`axum::response::sse::Sse`. Each broadcast `AlertEvent` becomes an SSE `data:`
frame with JSON. A `KeepAlive` comment (~15s) prevents idle proxy timeouts.
`Lagged` receiver errors are skipped rather than terminating the stream.

## Server: overview stats

`GET /v1/stats/overview` returns:

```
{
  "agents_total": <i64>,
  "agents_online": <i64>,            // last_seen_at within 5 minutes
  "events_total": <i64>,
  "alerts_total": <i64>,
  "alerts_by_severity": { "critical": n, "high": n, "medium": n, "low": n },
  "event_volume": [ { "bucket_start": <epoch_ms>, "count": <i64> } ],  // 24 hourly buckets
  "recent_alerts": [ <alert-list row>, ... ]                            // latest 5
}
```

Counts come from simple aggregate queries. `event_volume` buckets `received_at`
by hour over the last 24h.

## Server: dependencies

Add to `crates/server/Cargo.toml`: `argon2`, `axum-extra` (with the `cookie`
feature), `tokio-stream` (with `sync` for `BroadcastStream`), and promote `rand`
from a dev-dependency to a normal dependency. Enable tokio's `sync` feature
(broadcast). `sha2` is already present.

## Frontend

### Structure

```
web/src/
  main.tsx              QueryClientProvider + RouterProvider
  index.css             Tailwind entry + design tokens
  api/client.ts         fetch wrapper; 401 -> redirect to /login
  api/types.ts          typed API models
  api/hooks.ts          useEvents, useAlerts, useRules, useAgents, useOverview,
                        useTimeline, useProcessTree, rule mutations
  auth/AuthContext.tsx  session state from /v1/auth/me
  auth/Login.tsx        login form
  auth/RequireAuth.tsx  route guard
  stream/useAlertStream.ts  EventSource('/v1/stream/alerts'); pushes into the
                            alerts query cache + surfaces a toast
  components/           AppLayout (sidebar nav), DataTable, SeverityBadge,
                        MitreTag, Filters, JsonView, StatTile, Toast
  screens/Overview.tsx Events.tsx Alerts.tsx Investigation.tsx Rules.tsx
```

### Screens

1. **Overview** — stat tiles (online/total agents, events total, alert totals),
   a 24h event-volume bar chart (`recharts`), and a severity breakdown, from
   `/v1/stats/overview`.
2. **Events** — filterable table (agent, event_type, pid, executable, time
   range) with cursor pagination; row expands to the JSON payload.
3. **Alerts** — table with severity, rule, host/agent, process, MITRE technique;
   new alerts are prepended live via the SSE stream; row links to Investigation.
4. **Investigation** — timeline plus process tree for an alert id, from the
   existing investigations endpoints.
5. **Rules** — list with create/edit and an enable/disable toggle. The editor
   builds a `ConditionNode` tree (all/any/leaf with field/operator/value),
   severity, and MITRE techniques, driving `POST`/`PUT`/`DELETE /v1/rules`.

### Live alerts

`useAlertStream` opens `new EventSource('/v1/stream/alerts')` (same-origin, so
the session cookie is sent automatically). Each message is parsed and inserted
at the head of the cached alerts list via `queryClient.setQueryData`, and a
toast is shown. The stream is mounted once at the authenticated app shell.

### Dependencies and config

Add `react-router-dom`, `@tanstack/react-query`, `recharts`, `tailwindcss`,
`postcss`, `autoprefixer`. Add `tailwind.config.js`, `postcss.config.js`, and the
Tailwind entry in `index.css`.

`vite.config.ts`: replace the non-matching `/api` proxy with `/v1` ->
`http://localhost:8080` (SSE rides the same proxy).

## Error handling

- Login failure and any missing/expired session return `401`; the frontend
  client intercepts `401` and redirects to `/login`.
- The SSE stream tolerates `Lagged` broadcast errors and idle timeouts
  (keep-alive) without dropping the connection; the client `EventSource`
  auto-reconnects.
- Guarding the read APIs means the existing `investigations` integration tests
  must authenticate first (see Testing).

## Testing

### Rust integration tests (`crates/server/tests/`)

Reuse the existing `spawn_server` + reqwest pattern. Add a `login` helper that
seeds an admin via `server::seed_admin`, posts to `/v1/auth/login`, and returns a
`reqwest::Client` with `cookie_store(true)`.

- `auth.rs`: login success sets a cookie; wrong password is `401`; a protected
  route without a cookie is `401`, and succeeds with one.
- `stream.rs`: with a subscribed SSE client, ingesting a batch that matches an
  enabled rule delivers a matching `AlertEvent` frame; the alert id matches the
  row persisted in `alerts`.
- `stats.rs`: `/v1/stats/overview` returns the documented shape with correct
  counts for a seeded dataset.
- Update `investigations.rs` to authenticate before calling the guarded
  endpoints.

### Completion test

Manual/E2E acceptance: start Postgres + server (with `ADMIN_*` set) + `web` dev
server; log in; create a rule; run the synthetic signed-event sender against
`/v1/events/batch` with a matching event; confirm the alert appears on the
Alerts screen with no refresh. A synthetic sender is added under `demo/` (a
small Rust example or script that enrolls, signs, and posts a matching event)
since `demo/` is currently empty.

## Conventions

No comments in any source file (Rust, TypeScript, SQL, config), per `CLAUDE.md`.
Follow existing server patterns (`AppError`/`AppResult`, `QueryBuilder`, `FromRow`
models) and keep modules small and single-purpose.
