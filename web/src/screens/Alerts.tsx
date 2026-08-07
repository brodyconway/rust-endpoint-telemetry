import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { useAgents, useAlerts, type AlertFilters } from "../api/hooks";
import { Empty, ErrorNote, MitreTag, Panel, SeverityBadge } from "../components/ui";
import { useLiveAlerts } from "../stream/LiveAlerts";
import { SEVERITIES, basename, relativeFromIso, shortId } from "../lib/format";

export function Alerts() {
  const [filters, setFilters] = useState<AlertFilters>({});
  const { data: agents } = useAgents();
  const { connected, lastAlert } = useLiveAlerts();
  const { data, isLoading, error, fetchNextPage, hasNextPage, isFetchingNextPage } =
    useAlerts(filters);

  const hostnames = useMemo(() => {
    const map = new Map<string, string>();
    agents?.forEach((agent) => map.set(agent.id, agent.hostname));
    return map;
  }, [agents]);

  const rows = data?.pages.flatMap((page) => page.alerts) ?? [];

  return (
    <div className="space-y-5">
      <header className="flex items-end justify-between">
        <div>
          <div className="eyebrow">detections</div>
          <h1 className="font-display text-2xl font-bold tracking-tight">Alerts</h1>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-signal live-dot" : "bg-muted"}`}
          />
          <span className="font-mono text-[11px] text-muted">
            {connected ? "streaming live" : "reconnecting…"}
          </span>
        </div>
      </header>

      <div className="flex flex-wrap items-center gap-2">
        <select
          className="field"
          value={filters.severity ?? ""}
          onChange={(e) =>
            setFilters((f) => ({ ...f, severity: e.target.value || undefined }))
          }
        >
          <option value="">all severities</option>
          {SEVERITIES.map((sev) => (
            <option key={sev} value={sev}>
              {sev}
            </option>
          ))}
        </select>
        <select
          className="field"
          value={filters.agent_id ?? ""}
          onChange={(e) =>
            setFilters((f) => ({ ...f, agent_id: e.target.value || undefined }))
          }
        >
          <option value="">all agents</option>
          {agents?.map((agent) => (
            <option key={agent.id} value={agent.id}>
              {agent.hostname}
            </option>
          ))}
        </select>
      </div>

      {error && <ErrorNote message="Couldn't load alerts." />}

      <Panel className="overflow-hidden">
        <div className="grid grid-cols-[110px_1fr_140px_1fr_140px_80px] gap-3 border-b border-border px-4 py-2.5">
          {["severity", "rule", "host", "process", "mitre", "seen"].map((h) => (
            <span key={h} className="eyebrow">
              {h}
            </span>
          ))}
        </div>
        {isLoading ? (
          <Empty message="Reading detections…" />
        ) : rows.length === 0 ? (
          <Empty message="No alerts yet. Matching events will appear here in real time." />
        ) : (
          <ul>
            {rows.map((alert) => (
              <li
                key={alert.id}
                className={alert.id === lastAlert?.id ? "row-enter" : undefined}
              >
                <Link
                  to={`/investigations/${alert.id}`}
                  className="grid grid-cols-[110px_1fr_140px_1fr_140px_80px] items-center gap-3 border-b border-border/60 px-4 py-2.5 transition-colors last:border-0 hover:bg-surface-2/50"
                >
                  <SeverityBadge severity={alert.severity} />
                  <span className="truncate text-sm">{alert.rule_name}</span>
                  <span className="truncate font-mono text-[12px] text-muted">
                    {hostnames.get(alert.agent_id) ?? shortId(alert.agent_id)}
                  </span>
                  <span
                    className="truncate font-mono text-[12px]"
                    title={alert.executable}
                  >
                    {basename(alert.executable)}
                  </span>
                  <span className="flex flex-wrap gap-1">
                    {alert.mitre_techniques.slice(0, 2).map((t) => (
                      <MitreTag key={t} technique={t} />
                    ))}
                  </span>
                  <span className="text-right font-mono text-[11px] text-muted">
                    {relativeFromIso(alert.created_at)}
                  </span>
                </Link>
              </li>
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
