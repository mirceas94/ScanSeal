import fs from "node:fs"
import path from "node:path"
import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"
import { defineConfig } from "vite"

const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "package.json"), "utf8")) as { version?: string }

// Dev: the UI runs on 127.0.0.1:5173 and proxies /api (HTTP + WebSocket) to the local API (python -m backend).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version ?? "0.0.0"),
  },
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  // Served from disk by the desktop app, so bundle size costs no download time: only warn when it grows a lot
  build: { chunkSizeWarningLimit: 700 },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: { "/api": { target: "http://127.0.0.1:8731", ws: true } },
  },
})
