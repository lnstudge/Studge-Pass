import { defineConfig, devices } from "@playwright/test";

// Part L6: screenshots of the REAL App component running in a plain browser
// with Tauri's mock IPC (@tauri-apps/api/mocks) and demo data — the
// "after" images the founder asked for. Serves the preview build
// (vite build --mode preview -> dist-preview); the release build never
// contains the mocks (scripts/verify-no-mocks-in-release.mjs proves it).
export default defineConfig({
  testDir: "./visual",
  testMatch: ["preview-shots.spec.ts", "list-tiles.spec.ts", "l3-controls.spec.ts"],
  timeout: 90_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:4174",
    deviceScaleFactor: 1,
    launchOptions: {
      args: ["--disable-extensions", "--disable-component-extensions-with-background-pages"],
    },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm run build:preview && pnpm exec vite preview --mode preview --port 4174 --strictPort",
    url: "http://127.0.0.1:4174/preview.html",
    reuseExistingServer: true,
    timeout: 240_000,
  },
});
