#!/usr/bin/env bash
set -euo pipefail

EVENTS="${EVENTS:-100000}"
PGHOST="${PGHOST:-localhost}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-$(whoami)}"
BENCH_DB="${BENCH_DB:-telemetry_bench}"
BIND="${BIND:-127.0.0.1:8099}"
BASE_URL="http://${BIND}"
ENROLLMENT_TOKEN="bench-enrollment-token"
ADMIN_USERNAME="admin@example.com"
ADMIN_PASSWORD="hunter2-strong-passphrase"
API_SAMPLES="${API_SAMPLES:-300}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="$ROOT/target/release/endpoint-server"
AGENT_BIN="$ROOT/target/release/endpoint-agent"
WORK="$(mktemp -d)"
COOKIES="$WORK/cookies.txt"
SERVER_PID=""

cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -qc "DROP DATABASE IF EXISTS $BENCH_DB WITH (FORCE);" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

peak_rss_mb() {
    local pid="$1"
    local kb
    kb="$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ')"
    [ -z "$kb" ] && echo 0 || echo "$kb"
}

percentile() {
    local file="$1" p="$2"
    sort -n "$file" | awk -v p="$p" '
        { a[NR]=$1 }
        END {
            if (NR==0) { print 0; exit }
            idx=int(p*NR + 0.9999); if (idx<1) idx=1; if (idx>NR) idx=NR;
            printf "%.3f", a[idx]
        }'
}

echo "==> preparing database $BENCH_DB"
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -qc "DROP DATABASE IF EXISTS $BENCH_DB WITH (FORCE);" >/dev/null
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -qc "CREATE DATABASE $BENCH_DB;" >/dev/null

export DATABASE_URL="postgres://${PGUSER}@${PGHOST}:${PGPORT}/${BENCH_DB}"
export BIND_ADDR="$BIND"
export ENROLLMENT_TOKEN ADMIN_USERNAME ADMIN_PASSWORD
export RUST_LOG=warn
export SESSION_COOKIE_SECURE=false

echo "==> starting server"
"$SERVER_BIN" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
    if curl -fsS "$BASE_URL/v1/health" >/dev/null 2>&1; then break; fi
    sleep 0.2
done
curl -fsS "$BASE_URL/v1/health" >/dev/null

echo "==> authenticating"
curl -fsS -c "$COOKIES" -H 'content-type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}" \
    "$BASE_URL/v1/auth/login" >/dev/null

echo "==> ingesting $EVENTS synthetic events (agent -> server)"
SERVER_PEAK=0
AGENT_PEAK=0
START=$(python3 -c 'import time; print(time.time())')
"$AGENT_BIN" \
    --collector synthetic \
    --max-events "$EVENTS" \
    --server-url "$BASE_URL" \
    --enrollment-token "$ENROLLMENT_TOKEN" \
    --identity-dir "$WORK/identity" \
    --spool-dir "$WORK/spool" >"$WORK/agent.log" 2>&1 &
AGENT_PID=$!

while kill -0 "$AGENT_PID" 2>/dev/null; do
    s=$(peak_rss_mb "$SERVER_PID"); [ "$s" -gt "$SERVER_PEAK" ] && SERVER_PEAK=$s
    a=$(peak_rss_mb "$AGENT_PID"); [ "$a" -gt "$AGENT_PEAK" ] && AGENT_PEAK=$a
    sleep 0.05
done
wait "$AGENT_PID"
END=$(python3 -c 'import time; print(time.time())')

STORED="$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$BENCH_DB" -tAc 'SELECT count(*) FROM events;')"
ALERTS="$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$BENCH_DB" -tAc 'SELECT count(*) FROM alerts;')"
ELAPSED=$(python3 -c "print(f'{$END - $START:.3f}')")
EPS=$(python3 -c "print(f'{$STORED / ($END - $START):.0f}')")

echo "==> measuring API latency ($API_SAMPLES samples per endpoint)"
: >"$WORK/events_ms"
: >"$WORK/overview_ms"
for _ in $(seq 1 "$API_SAMPLES"); do
    t=$(curl -fsS -b "$COOKIES" -o /dev/null -w '%{time_total}' "$BASE_URL/v1/events?limit=100")
    python3 -c "print(f'{$t*1000:.3f}')" >>"$WORK/events_ms"
    t=$(curl -fsS -b "$COOKIES" -o /dev/null -w '%{time_total}' "$BASE_URL/v1/stats/overview")
    python3 -c "print(f'{$t*1000:.3f}')" >>"$WORK/overview_ms"
done

EV_P50=$(percentile "$WORK/events_ms" 0.50)
EV_P95=$(percentile "$WORK/events_ms" 0.95)
OV_P50=$(percentile "$WORK/overview_ms" 0.50)
OV_P95=$(percentile "$WORK/overview_ms" 0.95)

echo "==> measuring detection latency"
DET_OUT="$(cargo run --release -q --example detection_latency -p detection 2>/dev/null)"
DET_NS=$(echo "$DET_OUT" | awk '/detection_latency_ns_per_event/ {print $2}')
DET_EPS=$(echo "$DET_OUT" | awk '/detection_events_per_sec/ {print $2}')

SERVER_PEAK_MB=$(python3 -c "print(f'{$SERVER_PEAK/1024:.1f}')")
AGENT_PEAK_MB=$(python3 -c "print(f'{$AGENT_PEAK/1024:.1f}')")

echo
echo "======================= BENCHMARK RESULTS ======================="
echo "host                          $(uname -sm)"
echo "events ingested               $STORED (requested $EVENTS)"
echo "alerts generated              $ALERTS"
echo "ingest wall time              ${ELAPSED} s"
echo "end-to-end throughput         ${EPS} events/s"
echo "API /v1/events p50 / p95      ${EV_P50} ms / ${EV_P95} ms"
echo "API /v1/stats/overview p50/p95 ${OV_P50} ms / ${OV_P95} ms"
echo "agent peak RSS                ${AGENT_PEAK_MB} MB"
echo "server peak RSS               ${SERVER_PEAK_MB} MB"
echo "detection latency             ${DET_NS} ns/event (5 rules)"
echo "detection throughput          ${DET_EPS} events/s"
echo "================================================================="
