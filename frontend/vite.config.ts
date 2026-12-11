import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The backend (FastAPI) serves the built files from frontend/dist on the same origin.
// During development, `npm run dev` serves the UI on 127.0.0.1:5173 and proxies /api to the backend.
const BACKEND = "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "dist", emptyOutDir: true, sourcemap: false },
  server: {
    host: "127.0.0.1", // local only
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: BACKEND,
        changeOrigin: true, // Host header becomes 127.0.0.1:8000, which the backend accepts
        // The backend refuses state-changing requests from foreign origins. The dev page runs on
        // :5173, so present the backend's own origin. Only affects this local dev proxy.
        headers: { origin: BACKEND },
      },
    },
  },
});
