import type { ReactNode } from "react";

import { severityColor } from "../lib/format";

export function SeverityBadge({ severity }: { severity: string }) {
  const color = severityColor(severity);
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider"
      style={{
        color,
        borderColor: `color-mix(in srgb, ${color} 45%, transparent)`,
        backgroundColor: `color-mix(in srgb, ${color} 12%, transparent)`,
      }}
    >
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{ backgroundColor: color }}
      />
      {severity}
    </span>
  );
}

export function MitreTag({ technique }: { technique: string }) {
  return (
    <a
      href={`https://attack.mitre.org/techniques/${technique.replace(".", "/")}/`}
      target="_blank"
      rel="noreferrer"
      className="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted transition-colors hover:border-signal/50 hover:text-signal"
    >
      {technique}
    </a>
  );
}

export function EventTypeTag({ type }: { type: string }) {
  return (
    <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">
      {type}
    </span>
  );
}

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <div className={`panel ${className}`}>{children}</div>;
}

export function Empty({ message }: { message: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
      <span className="live-dot h-2 w-2 rounded-full bg-border" />
      <p className="text-sm text-muted">{message}</p>
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <p className="rounded border border-crit/40 bg-crit/10 px-3 py-2 text-sm text-crit">
      {message}
    </p>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <span className="font-mono text-[13px] text-text">{children}</span>;
}
