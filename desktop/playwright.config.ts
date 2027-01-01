import { defineConfig, devices } from "@playwright/test";

// Smoke test of the desktop web build (no Tauri runtime): the app must render
// the onboarding screen without crashing and without console errors.
export default defineConfig({
  testDir: "./visual",
  // The mock-IPC preview specs run under playwright.preview.config.ts only
  // (they need the --mode preview build); keep them out of this config,
  // which serves the production build.
  testIgnore: ["**/preview-shots.spec.ts", "**/list-tiles.spec.ts", "**/l3-controls.spec.ts"],
  timeout: 60_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    viewport: { width: 1080, height: 720 },
    deviceScaleFactor: 1,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm run build && pnpm exec vite preview --port 4173 --strictPort",
    url: "http://127.0.0.1:4173",
    reuseExistingServer: true,
    timeout: 180_000,
  },
});
