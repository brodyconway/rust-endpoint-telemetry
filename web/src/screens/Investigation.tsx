import { Link, useParams } from "react-router-dom";

import { useAlerts, useProcessTree, useTimeline } from "../api/hooks";
import type { ProcessNode, TimelineEvent } from "../api/types";
import { Empty, ErrorNote, EventTypeTag, Panel, SeverityBadge } from "../components/ui";
import { basename, formatEpochMs, relativeFromIso } from "../lib/format";

const ROLE_COLOR: Record<string, string> = {
  trigger: "var(--crit)",
  network_connect: "var(--high)",
  file_open: "var(--medium)",
  child: "var(--low)",
  parent: "var(--signal)",
  grandparent: "var(--muted)",
  surrounding: "var(--muted)",
};

export function Investigation() {
  const { alertId } = useParams();
  if (!alertId) return <AlertPicker />;
  return <InvestigationBody alertId={alertId} />;
}

function AlertPicker() {
  const { data, isLoading } = useAlerts({});
  const alerts = data?.pages.flatMap((p) => p.alerts) ?? [];

  return (
    <div className="space-y-5">
      <header>
        <div className="eyebrow">investigate</div>
        <h1 className="font-display text-2xl font-bold tracking-tight">
          Pick an alert to trace
        </h1>
      </header>
      <Panel className="overflow-hidden">
        {isLoading ? (
          <Empty message="Reading detections…" />
        ) : alerts.length === 0 ? (
          <Empty message="No alerts to investigate yet." />
        ) : (
          <ul className="divide-y divide-border">
            {alerts.slice(0, 20).map((alert) => (
              <li key={alert.id}>
                <Link
                  to={`/investigations/${alert.id}`}
                  className="flex items-center gap-4 px-4 py-2.5 transition-colors hover:bg-surface-2/50 hover:text-signal"
                >
                  <SeverityBadge severity={alert.severity} />
                  <span className="flex-1 truncate text-sm">{alert.rule_name}</span>
                  <span className="truncate font-mono text-[12px] text-muted">
                    {basename(alert.executable)}
                  </span>
                  <span className="font-mono text-[11px] text-muted">
                    {relativeFromIso(alert.created_at)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function InvestigationBody({ alertId }: { alertId: string }) {
  const timeline = useTimeline(alertId);
  const tree = useProcessTree(alertId);
  const alert = timeline.data?.alert ?? tree.data?.alert;

  return (
    <div className="space-y-5">
      <header className="flex items-start justify-between gap-4">
        <div>
          <Link to="/investigations" className="eyebrow hover:text-signal">
            ← investigate
          </Link>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight">
            {alert?.rule_name ?? "Investigation"}
          </h1>
          <p className="mt-1 font-mono text-[12px] text-muted">alert {alertId}</p>
        </div>
        {alert && <SeverityBadge severity={alert.severity} />}
      </header>

      {(timeline.error || tree.error) && (
        <ErrorNote message="This alert could not be traced. It may have been removed." />
      )}

      <div className="grid gap-4 lg:grid-cols-[1fr_360px]">
        <Panel className="p-5">
          <div className="eyebrow mb-4">timeline</div>
          {timeline.isLoading ? (
            <Empty message="Reconstructing timeline…" />
          ) : timeline.data && timeline.data.events.length > 0 ? (
            <ol className="relative space-y-0 border-l border-border pl-5">
              {timeline.data.events.map((event) => (
                <TimelineItem key={event.event_id} event={event} />
              ))}
            </ol>
          ) : (
            <Empty message="No surrounding activity found." />
          )}
        </Panel>

        <Panel className="p-5">
          <div className="eyebrow mb-4">process tree</div>
          {tree.isLoading ? (
            <Empty message="Resolving lineage…" />
          ) : tree.data ? (
            <div className="space-y-1 font-mono text-[12px]">
              <TreeNode node={tree.data.root} depth={0} />
            </div>
          ) : (
            <Empty message="No process lineage." />
          )}
        </Panel>
      </div>
    </div>
  );
}

function TimelineItem({ event }: { event: TimelineEvent }) {
  const color = ROLE_COLOR[event.role] ?? "var(--muted)";
  return (
    <li className="relative py-2.5">
      <span
        className="absolute -left-[23px] top-3.5 h-2 w-2 rounded-full ring-4 ring-surface"
        style={{ backgroundColor: color }}
      />
      <div className="flex items-center gap-2">
        <span
          className="font-mono text-[10px] uppercase tracking-wider"
          style={{ color }}
        >
          {event.role}
        </span>
        <EventTypeTag type={event.event_type} />
        <span className="ml-auto font-mono text-[11px] text-muted">
          {formatEpochMs(event.observed_at)}
        </span>
      </div>
      <div className="mt-1 truncate font-mono text-[12px]" title={event.executable}>
        {event.executable}
        <span className="text-muted"> · pid {event.pid}</span>
      </div>
    </li>
  );
}

function TreeNode({ node, depth }: { node: ProcessNode; depth: number }) {
  return (
    <div>
      <div
        className="flex items-center gap-2 rounded px-2 py-1"
        style={{
          marginLeft: depth * 14,
          backgroundColor: node.is_trigger
            ? "color-mix(in srgb, var(--crit) 12%, transparent)"
            : undefined,
        }}
      >
        <span style={{ color: node.is_trigger ? "var(--crit)" : "var(--muted)" }}>
          {node.is_trigger ? "◆" : "▸"}
        </span>
        <span className="truncate" title={node.executable}>
          {basename(node.executable)}
        </span>
        <span className="text-muted">pid {node.pid}</span>
        <span className="ml-auto text-muted">{node.event_count}ev</span>
      </div>
      {node.children.map((child) => (
        <TreeNode key={child.process_instance_id} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}
