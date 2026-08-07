import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import "./index.css";
import { AppLayout } from "./components/AppLayout";
import { AuthProvider } from "./auth/AuthContext";
import { Login } from "./auth/Login";
import { RequireAuth } from "./auth/RequireAuth";
import { LiveAlertsProvider } from "./stream/LiveAlerts";
import { Overview } from "./screens/Overview";
import { Events } from "./screens/Events";
import { Alerts } from "./screens/Alerts";
import { Investigation } from "./screens/Investigation";
import { Rules } from "./screens/Rules";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, staleTime: 5000 },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <LiveAlertsProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/login" element={<Login />} />
              <Route
                element={
                  <RequireAuth>
                    <AppLayout />
                  </RequireAuth>
                }
              >
                <Route index element={<Overview />} />
                <Route path="events" element={<Events />} />
                <Route path="alerts" element={<Alerts />} />
                <Route path="investigations" element={<Investigation />} />
                <Route path="investigations/:alertId" element={<Investigation />} />
                <Route path="rules" element={<Rules />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </LiveAlertsProvider>
      </AuthProvider>
    </QueryClientProvider>
  </StrictMode>,
);
