import { NavLink, Outlet } from "react-router-dom";

import { useAuth } from "../auth/AuthContext";
import { useLiveAlerts } from "../stream/LiveAlerts";

const NAV = [
  { to: "/", label: "Overview", end: true, glyph: "▤" },
  { to: "/events", label: "Events", end: false, glyph: "≣" },
  { to: "/alerts", label: "Alerts", end: false, glyph: "◆" },
  { to: "/investigations", label: "Investigate", end: false, glyph: "⌖" },
  { to: "/rules", label: "Rules", end: false, glyph: "⚑" },
];

export function AppLayout() {
  const { user, logout } = useAuth();
  const { connected, flashKey } = useLiveAlerts();

  return (
    <div className="grid h-full grid-cols-[220px_1fr]">
      <aside className="flex flex-col border-r border-border bg-surface">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <span className="live-dot inline-block h-2.5 w-2.5 rounded-full bg-signal shadow-[0_0_12px_var(--signal)]" />
          <div>
            <div className="font-display text-lg font-bold leading-none tracking-tight">
              SIGNAL
            </div>
            <div className="eyebrow mt-1">telemetry console</div>
          </div>
        </div>

        <nav className="flex flex-1 flex-col gap-1 px-3 py-2">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded px-3 py-2 text-sm transition-colors ${
                  isActive
                    ? "bg-surface-2 text-text"
                    : "text-muted hover:bg-surface-2/60 hover:text-text"
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <span
                    className="font-mono text-base"
                    style={{ color: isActive ? "var(--signal)" : undefined }}
                  >
                    {item.glyph}
                  </span>
                  {item.label}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-border px-5 py-4">
          <div className="flex items-center gap-2">
            <span
              className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-signal live-dot" : "bg-muted"}`}
            />
            <span className="font-mono text-[11px] text-muted">
              {connected ? "stream live" : "stream idle"}
            </span>
          </div>
          <div className="mt-3 truncate font-mono text-[11px] text-muted">
            {user?.username}
          </div>
          <button onClick={logout} className="btn mt-2 h-7 w-full text-[12px]">
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <div className="relative h-px w-full bg-border">
          <div
            key={flashKey}
            className={`absolute inset-0 bg-signal ${flashKey ? "wire-flash" : "opacity-0"}`}
          />
        </div>
        <main className="min-h-0 flex-1 overflow-auto px-8 py-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
