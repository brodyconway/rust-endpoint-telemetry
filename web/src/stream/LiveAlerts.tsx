import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQueryClient, type InfiniteData } from "@tanstack/react-query";

import type { AlertRow } from "../api/types";
import { useAuth } from "../auth/AuthContext";

interface Toast {
  key: number;
  alert: AlertRow;
}

interface LiveAlertsState {
  connected: boolean;
  flashKey: number;
  lastAlert: AlertRow | null;
}

const LiveAlertsContext = createContext<LiveAlertsState>({
  connected: false,
  flashKey: 0,
  lastAlert: null,
});

type AlertPage = { alerts: AlertRow[]; next_cursor: string | null };

export function LiveAlertsProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const client = useQueryClient();
  const [connected, setConnected] = useState(false);
  const [flashKey, setFlashKey] = useState(0);
  const [lastAlert, setLastAlert] = useState<AlertRow | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const counter = useRef(0);

  useEffect(() => {
    if (!user) return;

    const source = new EventSource("/v1/stream/alerts");
    source.onopen = () => setConnected(true);
    source.onerror = () => setConnected(false);
    source.onmessage = (event) => {
      let alert: AlertRow;
      try {
        alert = JSON.parse(event.data) as AlertRow;
      } catch {
        return;
      }

      client.setQueriesData<InfiniteData<AlertPage>>(
        { queryKey: ["alerts"] },
        (data) => {
          if (!data) return data;
          const [first, ...rest] = data.pages;
          if (!first || first.alerts.some((a) => a.id === alert.id)) return data;
          return {
            ...data,
            pages: [{ ...first, alerts: [alert, ...first.alerts] }, ...rest],
          };
        },
      );
      client.invalidateQueries({ queryKey: ["overview"] });

      counter.current += 1;
      const key = counter.current;
      setLastAlert(alert);
      setFlashKey(key);
      setToasts((current) => [...current, { key, alert }].slice(-4));
      window.setTimeout(
        () => setToasts((current) => current.filter((t) => t.key !== key)),
        6000,
      );
    };

    return () => source.close();
  }, [user, client]);

  return (
    <LiveAlertsContext.Provider value={{ connected, flashKey, lastAlert }}>
      {children}
      <ToastStack toasts={toasts} />
    </LiveAlertsContext.Provider>
  );
}

function ToastStack({ toasts }: { toasts: Toast[] }) {
  return (
    <div className="pointer-events-none fixed bottom-5 right-5 z-50 flex w-80 flex-col gap-2">
      {toasts.map(({ key, alert }) => (
        <div
          key={key}
          className="row-enter panel pointer-events-auto flex items-start gap-3 border-l-2 p-3 shadow-lg"
          style={{ borderLeftColor: `var(--${severityVar(alert.severity)})` }}
        >
          <div className="min-w-0">
            <div className="eyebrow">new alert · {alert.severity}</div>
            <div className="truncate text-sm font-medium text-text">
              {alert.rule_name}
            </div>
            <div className="truncate font-mono text-[11px] text-muted">
              {alert.executable}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function severityVar(severity: string): string {
  return severity === "critical"
    ? "crit"
    : severity === "high"
      ? "high"
      : severity === "medium"
        ? "medium"
        : "low";
}

export function useLiveAlerts() {
  return useContext(LiveAlertsContext);
}
