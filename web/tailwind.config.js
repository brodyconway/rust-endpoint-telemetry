export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0b0f14",
        surface: "#121821",
        "surface-2": "#1a2230",
        border: "#263041",
        text: "#e4e9f1",
        muted: "#8a97ab",
        signal: "#46e0b0",
        crit: "#ff4d6d",
        high: "#ff8a3d",
        medium: "#e5c544",
        low: "#55c2ff",
      },
      fontFamily: {
        display: ["Space Grotesk", "system-ui", "sans-serif"],
        sans: ["IBM Plex Sans", "system-ui", "sans-serif"],
        mono: ["IBM Plex Mono", "ui-monospace", "monospace"],
      },
      borderRadius: {
        DEFAULT: "4px",
      },
    },
  },
  plugins: [],
};
