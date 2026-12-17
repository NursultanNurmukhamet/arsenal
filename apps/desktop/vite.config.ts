import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import process from "node:process";
import { defineConfig } from "vitest/config";

const host = process.env.TAURI_DEV_HOST;

export default defineConfig(({ command, mode }) => ({
  plugins: [react(), tailwindcss()],
  define: {
    // Демо-бэкенд попадает в сборку только в dev, тестах и при VITE_MOCK.
    __MOCK__: JSON.stringify(command === "serve" || mode === "test" || Boolean(process.env.VITE_MOCK)),
  },
  // CSP разрешает шрифты только с 'self', поэтому ассеты не встраиваются как data:.
  // Файлы читаются с диска, а не по сети, дробить сборку незачем.
  build: { assetsInlineLimit: 0, chunkSizeWarningLimit: 800, target: "es2022", outDir: process.env.ARSENAL_OUT_DIR || "dist" },
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host ? { protocol: "ws", host, port: 1421 } : undefined,
    watch: { ignored: ["**/src-tauri/**"] },
  },
  test: { environment: "jsdom", include: ["test/**/*.test.{ts,tsx}"], setupFiles: ["test/setup.ts"], testTimeout: 60000 },
}));
