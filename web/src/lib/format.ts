import type { Severity } from "../api/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function severityColor(severity: string): string {
  switch (severity) {
    case "critical":
      return "var(--crit)";
    case "high":
      return "var(--high)";
    case "medium":
      return "var(--medium)";
    default:
      return "var(--low)";
  }
}

export function formatEpochMs(ms: number): string {
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatIso(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function relativeFromIso(iso: string): string {
  return relative(Date.now() - new Date(iso).getTime());
}

export function relativeFromMs(ms: number): string {
  return relative(Date.now() - ms);
}

function relative(deltaMs: number): string {
  const seconds = Math.round(deltaMs / 1000);
  if (seconds < 0) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function basename(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const slash = trimmed.lastIndexOf("/");
  return slash >= 0 ? trimmed.slice(slash + 1) : trimmed;
}
