// Phase 8 screenshots (light + dark) of the popup into docs/screenshots/phase-08/.
// Runs with the unpacked extension loaded, after onboarding + one saved item.
import { test as base, expect, chromium, type BrowserContext } from "@playwright/test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(here, "..", "dist", "chrome");
const gallery = resolve(here, "..", "..", "docs", "screenshots", "phase-08");
const FIXTURE = "http://127.0.0.1:8901";

function test_password(): string {
  return Array(6).fill("pw").join("-");
}

const test = base.extend<{ ext: { context: BrowserContext; extId: string } }>({
  ext: async ({}, use) => {
    const userDataDir = mkdtempSync(join(tmpdir(), "studge-shots-"));
    const context = await chromium.launchPersistentContext(userDataDir, {
      channel: "chromium",
      headless: true,
      viewport: { width: 420, height: 640 },
      args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, "--no-sandbox"],
    });
    const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker", { timeout: 30_000 }));
    await use({ context, extId: new URL(sw.url()).host });
    await context.close();
    rmSync(userDataDir, { recursive: true, force: true });
  },
});

test("popup screenshots light+dark", async ({ ext }) => {
  mkdirSync(gallery, { recursive: true });
  const { context, extId } = ext;

  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html?theme=light`);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });
  await popup.screenshot({ path: join(gallery, "popup-onboarding-light.png") });

  // Seed one item via the save flow.
  const page = await context.newPage();
  await page.goto(`${FIXTURE}/login.html`);
  await page.locator('input[name="username"]').fill("demo.user");
  await page.locator('input[name="password"]').fill(test_password());
  await page.locator('button[type="submit"]').click();
  const popup2 = await context.newPage();
  await popup2.goto(`chrome-extension://${extId}/popup.html?theme=light`);
  await popup2.waitForSelector("text=Save login", { timeout: 30_000 });
  await popup2.getByRole("button", { name: "Save" }).click();
  await popup2.waitForTimeout(2500);

  await page.goto(`${FIXTURE}/login.html`);
  const shot = async (theme: "light" | "dark", name: string) => {
    const p = await context.newPage();
    await p.goto(`chrome-extension://${extId}/popup.html?theme=${theme}`);
    await p.waitForSelector("text=127.0.0.1", { timeout: 30_000 });
    await p.waitForTimeout(800);
    await p.screenshot({ path: join(gallery, name) });
    await p.close();
  };
  await shot("light", "popup-vault-light.png");
  await shot("dark", "popup-vault-dark.png");

  // Item detail with TOTP-less reveal (light).
  const p = await context.newPage();
  await p.goto(`chrome-extension://${extId}/popup.html?theme=light`);
  await p.waitForSelector("text=127.0.0.1", { timeout: 30_000 });
  await p.locator(".sd-vault-row").first().click();
  await p.waitForSelector("text=Reveal password", { timeout: 10_000 });
  await p.waitForTimeout(500);
  await p.screenshot({ path: join(gallery, "popup-item-detail-light.png") });
  await p.close();
});

// Phase 9 screenshots: the passkey picker window and the test RP page with
// its decoded WebAuthn log, into docs/screenshots/phase-09/.
const gallery9 = resolve(here, "..", "..", "docs", "screenshots", "phase-09");
const RP = "http://127.0.0.1:8903";

test("passkey picker + test RP screenshots", async ({ ext }) => {
  mkdirSync(gallery9, { recursive: true });
  const { context, extId } = ext;

  // onboard + unlock
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html?theme=light`);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });
  await popup.close();

  const page = await context.newPage();
  await page.setViewportSize({ width: 1100, height: 800 });
  await page.goto(`${RP}/rp.html`);
  await page.locator("#username").fill("alice");

  const pickerPromise = context.waitForEvent("page", {
    predicate: (p) => p.url().includes("picker=1"),
    timeout: 60_000,
  });
  await page.locator("#register").click();
  const picker = await pickerPromise;
  await picker.waitForLoadState("load");
  await expect(picker.getByText(/Create a passkey/i)).toBeVisible({ timeout: 30_000 });
  await picker.screenshot({ path: join(gallery9, "passkey-picker-create.png") });
  await picker.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.locator("#status")).toHaveText("registered: true", { timeout: 30_000 });

  // sign-in picker listing the stored passkey
  const picker2Promise = context.waitForEvent("page", {
    predicate: (p) => p.url().includes("picker=1"),
    timeout: 60_000,
  });
  await page.locator("#login").click();
  const picker2 = await picker2Promise;
  await picker2.waitForLoadState("load");
  await expect(picker2.getByText(/Choose a passkey/i)).toBeVisible({ timeout: 30_000 });
  await picker2.screenshot({ path: join(gallery9, "passkey-picker-signin.png") });
  await picker2.getByRole("button", { name: /alice|127\.0\.0\.1/i }).first().click();
  await expect(page.locator("#status")).toHaveText("verified: true", { timeout: 30_000 });
  await page.screenshot({ path: join(gallery9, "rp-decoded-log.png") });
});
