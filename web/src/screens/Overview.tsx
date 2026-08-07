import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { useOverview } from "../api/hooks";
import type { Overview as OverviewData } from "../api/types";
import { Empty, ErrorNote, Panel, SeverityBadge } from "../components/ui";
import {
  SEVERITIES,
  basename,
  relativeFromIso,
  severityColor,
} from "../lib/format";

export function Overview() {
  const { data, isLoading, error } = useOverview();

  return (
    <div className="space-y-6">
      <header className="flex items-end justify-between">
        <div>
          <div className="eyebrow">console · live</div>
          <h1 className="font-display text-2xl font-bold tracking-tight">Overview</h1>
        </div>
      </header>

      {error && <ErrorNote message="Couldn't load the overview." />}
      {isLoading && <Empty message="Reading telemetry…" />}
      {data && <OverviewBody data={data} />}
    </div>
  );
}

function OverviewBody({ data }: { data: OverviewData }) {
  const peak = Math.max(1, ...data.event_volume.map((b) => b.count));

  return (
    <>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="agents online"
          value={data.agents_online}
          suffix={`/ ${data.agents_total}`}
          accent="var(--signal)"
        />
        <Stat label="events stored" value={data.events_total} />
        <Stat label="alerts raised" value={data.alerts_total} accent="var(--high)" />
        <Stat
          label="critical open"
          value={data.alerts_by_severity.critical ?? 0}
          accent="var(--crit)"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        <Panel className="p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <div className="eyebrow">event volume</div>
              <div className="text-sm text-muted">ingest, last 24 hours</div>
            </div>
            <div className="font-mono text-[11px] text-muted">peak {peak}/h</div>
          </div>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.event_volume} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
                <defs>
                  <linearGradient id="scope" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--signal)" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="var(--signal)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis
                  dataKey="bucket_start"
                  tickFormatter={(ms) =>
                    new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit" })
                  }
                  stroke="var(--muted)"
                  tick={{ fontSize: 11, fontFamily: "IBM Plex Mono" }}
                  tickLine={false}
                  axisLine={{ stroke: "var(--border)" }}
                  minTickGap={28}
                />
                <YAxis
                  stroke="var(--muted)"
                  tick={{ fontSize: 11, fontFamily: "IBM Plex Mono" }}
                  tickLine={false}
                  axisLine={false}
                  allowDecimals={false}
                  width={44}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                    borderRadius: 4,
                    fontSize: 12,
                  }}
                  labelStyle={{ color: "var(--muted)" }}
                  labelFormatter={(ms) => new Date(Number(ms)).toLocaleString()}
                  formatter={(value) => [value as number, "events"]}
                />
                <Area
                  type="monotone"
                  dataKey="count"
                  stroke="var(--signal)"
                  strokeWidth={1.5}
                  fill="url(#scope)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="p-5">
          <div className="eyebrow mb-4">severity breakdown</div>
          <div className="space-y-3">
            {SEVERITIES.map((sev) => {
              const count = data.alerts_by_severity[sev] ?? 0;
              const width = data.alerts_total
                ? Math.round((count / data.alerts_total) * 100)
                : 0;
              return (
                <div key={sev}>
                  <div className="mb-1 flex items-center justify-between">
                    <span className="font-mono text-[12px] capitalize text-muted">
                      {sev}
                    </span>
                    <span className="font-mono text-[12px]">{count}</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded bg-surface-2">
                    <div
                      className="h-full rounded"
                      style={{ width: `${width}%`, backgroundColor: severityColor(sev) }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      </div>

      <Panel className="p-5">
        <div className="eyebrow mb-4">latest alerts</div>
        {data.recent_alerts.length === 0 ? (
          <Empty message="No alerts yet. Create a rule and ingest a matching event." />
        ) : (
          <ul className="divide-y divide-border">
            {data.recent_alerts.map((alert) => (
              <li key={alert.id}>
                <Link
                  to={`/investigations/${alert.id}`}
                  className="flex items-center gap-4 py-2.5 transition-colors hover:text-signal"
                >
                  <SeverityBadge severity={alert.severity} />
                  <span className="min-w-0 flex-1 truncate text-sm">
                    {alert.rule_name}
                  </span>
                  <span className="truncate font-mono text-[12px] text-muted">
                    {basename(alert.executable)}
                  </span>
                  <span className="w-16 text-right font-mono text-[11px] text-muted">
                    {relativeFromIso(alert.created_at)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}

function Stat({
  label,
  value,
  suffix,
  accent,
}: {
  label: string;
  value: number;
  suffix?: string;
  accent?: string;
}) {
  return (
    <Panel className="p-4">
      <div className="eyebrow">{label}</div>
      <div className="mt-2 flex items-baseline gap-2">
        <span
          className="font-display text-3xl font-bold tabular-nums"
          style={{ color: accent }}
        >
          {value.toLocaleString()}
        </span>
        {suffix && <span className="font-mono text-sm text-muted">{suffix}</span>}
      </div>
    </Panel>
  );
}
