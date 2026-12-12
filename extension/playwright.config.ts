import { defineConfig } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));

// E2E with the unpacked extension loaded into a persistent Chromium context.
// The fixture site (login/signup/multistep/change/clickjack pages) is served
// by scripts/fixtures-server.mjs on 127.0.0.1:8901 (+ :8902 second origin).
export default defineConfig({
  testDir: "./visual",
  timeout: 120_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    viewport: { width: 1280, height: 800 },
  },
  projects: [{ name: "chromium-extension", use: { channel: undefined } }],
  webServer: {
    command: "node scripts/fixtures-server.mjs",
    url: "http://127.0.0.1:8901/login.html",
    reuseExistingServer: true,
    timeout: 30_000,
  },
  // The same server also runs the WebAuthn test RP on 127.0.0.1:8903.
  // The extension must be built before the run: pnpm build:chrome first.
  // (CI does: pnpm --filter studge-extension build:chrome && playwright test)
  metadata: { extensionDir: resolve(here, "dist", "chrome") },
});
