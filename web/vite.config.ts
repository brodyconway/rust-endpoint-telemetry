import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // Proxy API calls to the Rust telemetry server during local dev.
    proxy: {
      "/api": "http://localhost:8080",
    },
  },
});
