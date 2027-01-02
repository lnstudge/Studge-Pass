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
    // E7: the TEST browser must never load extensions. Something on the dev
    // PC injected a floating badge into pages and it ended up baked into
    // committed snapshots; keep it out of the test browser only (the dev
    // machine's own browsers and software are not touched).
    launchOptions: {
      args: ["--disable-extensions", "--disable-component-extensions-with-background-pages"],
    },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm storybook",
    url: "http://127.0.0.1:6006",
    reuseExistingServer: true,
    timeout: 120_000,
  },
});
