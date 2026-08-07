import { useState } from "react";

import { useAgents, useEvents, type EventFilters } from "../api/hooks";
import type { EventRow } from "../api/types";
import { Empty, ErrorNote, EventTypeTag, Panel } from "../components/ui";
import { formatEpochMs } from "../lib/format";

const EVENT_TYPES = ["process_exec", "process_exit", "file_open", "network_connect"];

export function Events() {
  const [filters, setFilters] = useState<EventFilters>({});
  const { data: agents } = useAgents();
  const { data, isLoading, error, fetchNextPage, hasNextPage, isFetchingNextPage } =
    useEvents(filters);

  const rows = data?.pages.flatMap((page) => page.events) ?? [];

  function patch(key: keyof EventFilters, value: string) {
    setFilters((current) => ({
      ...current,
      [key]:
        value === ""
          ? undefined
          : key === "pid"
            ? Number(value)
            : value,
    }));
  }

  return (
    <div className="space-y-5">
      <header>
        <div className="eyebrow">raw telemetry</div>
        <h1 className="font-display text-2xl font-bold tracking-tight">Events</h1>
      </header>

      <div className="flex flex-wrap items-center gap-2">
        <select
          className="field"
          value={filters.agent_id ?? ""}
          onChange={(e) => patch("agent_id", e.target.value)}
        >
          <option value="">all agents</option>
          {agents?.map((agent) => (
            <option key={agent.id} value={agent.id}>
              {agent.hostname}
            </option>
          ))}
        </select>
        <select
          className="field"
          value={filters.event_type ?? ""}
          onChange={(e) => patch("event_type", e.target.value)}
        >
          <option value="">all types</option>
          {EVENT_TYPES.map((type) => (
            <option key={type} value={type}>
              {type}
            </option>
          ))}
        </select>
        <input
          className="field w-24"
          type="number"
          placeholder="pid"
          value={filters.pid ?? ""}
          onChange={(e) => patch("pid", e.target.value)}
        />
        <input
          className="field w-64"
          type="text"
          placeholder="executable path"
          value={filters.executable ?? ""}
          onChange={(e) => patch("executable", e.target.value)}
        />
      </div>

      {error && <ErrorNote message="Couldn't load events." />}

      <Panel className="overflow-hidden">
        <div className="grid grid-cols-[150px_130px_70px_1fr_90px] gap-3 border-b border-border px-4 py-2.5">
          {["observed", "type", "pid", "executable", "host"].map((h) => (
            <span key={h} className="eyebrow">
              {h}
            </span>
          ))}
        </div>
        {isLoading ? (
          <Empty message="Reading telemetry…" />
        ) : rows.length === 0 ? (
          <Empty message="No events match these filters." />
        ) : (
          <ul>
            {rows.map((event) => (
              <EventRowItem key={event.event_id} event={event} />
            ))}
          </ul>
        )}
      </Panel>

      {hasNextPage && (
        <button
          className="btn"
          onClick={() => fetchNextPage()}
          disabled={isFetchingNextPage}
        >
          {isFetchingNextPage ? "Loading…" : "Load more"}
        </button>
      )}
    </div>
  );
}

function EventRowItem({ event }: { event: EventRow }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="border-b border-border/60 last:border-0">
      <button
        onClick={() => setOpen((v) => !v)}
        className="grid w-full grid-cols-[150px_130px_70px_1fr_90px] items-center gap-3 px-4 py-2 text-left transition-colors hover:bg-surface-2/50"
      >
        <span className="font-mono text-[12px] text-muted">
          {formatEpochMs(event.observed_at)}
        </span>
        <EventTypeTag type={event.event_type} />
        <span className="font-mono text-[12px]">{event.pid}</span>
        <span className="truncate font-mono text-[12px]" title={event.executable}>
          {event.executable}
        </span>
        <span className="truncate font-mono text-[12px] text-muted">
          {event.hostname}
        </span>
      </button>
      {open && (
        <pre className="overflow-x-auto border-t border-border bg-bg px-4 py-3 font-mono text-[12px] text-muted">
          {JSON.stringify(
            { pid: event.pid, ppid: event.ppid, uid: event.uid, ...event.payload },
            null,
            2,
          )}
        </pre>
      )}
    </li>
  );
}
