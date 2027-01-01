import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // Part L6: the demo-preview entry (preview.html -> src/devPreview, mock IPC
  // + demo data) is built ONLY with `--mode preview`; the default production
  // build compiles index.html alone, so the mocks never reach the release
  // bundle. Proven by scripts/verify-no-mocks-in-release.mjs.
  const isPreview = mode === "preview";
  return {
    plugins: [react()],
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
    },
    build: {
      outDir: isPreview ? "dist-preview" : "dist",
      emptyOutDir: true,
      rollupOptions: {
        input: isPreview ? "preview.html" : "index.html",
      },
    },
    test: {
      environment: "node",
      include: ["tests/**/*.test.{ts,tsx}"],
    },
  };
});
