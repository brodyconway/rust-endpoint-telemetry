import { useState, type FormEvent } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "./AuthContext";

export function Login() {
  const { user, login } = useAuth();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (user) {
    const from = (location.state as { from?: string })?.from ?? "/";
    return <Navigate to={from} replace />;
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      await login(username, password);
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 401
          ? "Those credentials didn't match. Check the username and password."
          : "Couldn't reach the console. Try again.",
      );
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex h-full items-center justify-center bg-bg px-6">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center gap-3">
          <span className="live-dot inline-block h-2.5 w-2.5 rounded-full bg-signal shadow-[0_0_12px_var(--signal)]" />
          <div>
            <div className="font-display text-2xl font-bold tracking-tight text-text">
              SIGNAL
            </div>
            <div className="eyebrow">endpoint telemetry console</div>
          </div>
        </div>

        <form onSubmit={submit} className="panel space-y-4 p-6">
          <label className="block space-y-1.5">
            <span className="eyebrow">operator</span>
            <input
              className="field w-full"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin@example.com"
              autoFocus
            />
          </label>

          <label className="block space-y-1.5">
            <span className="eyebrow">passphrase</span>
            <input
              className="field w-full"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••"
            />
          </label>

          {error && (
            <p className="rounded border border-crit/40 bg-crit/10 px-3 py-2 text-sm text-crit">
              {error}
            </p>
          )}

          <button
            type="submit"
            className="btn btn-primary w-full"
            disabled={pending || !username || !password}
          >
            {pending ? "Authenticating…" : "Enter console"}
          </button>
        </form>

        <p className="mt-4 text-center font-mono text-[11px] text-muted">
          sessions are signed and http-only
        </p>
      </div>
    </div>
  );
}
