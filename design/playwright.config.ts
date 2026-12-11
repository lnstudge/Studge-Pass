import { defineConfig, devices } from "@playwright/test";

// Visual-regression + a11y checks against the running Storybook.
// The dev server is started by Playwright's webServer (pnpm storybook).
export default defineConfig({
  testDir: "./visual",
  outputDir: "./test-results",
  snapshotDir: "./visual/__snapshots__",
  timeout: 60_000,
  fullyParallel: false,
  workers: 2,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:6006",
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 1,
    // Freeze animations (score ring, skeletons) for stable snapshots.
    reducedMotion: "reduce",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm storybook",
    url: "http://127.0.0.1:6006",
    reuseExistingServer: true,
    timeout: 120_000,
  },
});
