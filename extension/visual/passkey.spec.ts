// Phase 9 E2E: passkeys against the local WebAuthn test RP (127.0.0.1:8903,
// @simplewebauthn/server). Covers: register via the extension picker,
// sign in via the picker, and the phishing case (rpId "localhost" requested
// from a 127.0.0.1 page must be rejected, never signed).
import { test as base, expect, chromium, type BrowserContext, type Page } from "@playwright/test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(here, "..", "dist", "chrome");
const RP = "http://127.0.0.1:8903";

function test_password(): string {
  return Array(6).fill("pw").join("-");
}

async function launchWithExtension(): Promise<{ context: BrowserContext; extId: string; cleanup: () => void }> {
  const userDataDir = mkdtempSync(join(tmpdir(), "studge-pk-"));
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1280, height: 800 },
    args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, "--no-sandbox"],
  });
  let sw = context.serviceWorkers()[0];
  if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 30_000 });
  const extId = new URL(sw.url()).host;
  return { context, extId, cleanup: () => rmSync(userDataDir, { recursive: true, force: true }) };
}

async function onboard(context: BrowserContext, extId: string): Promise<void> {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });
  await popup.close();
}

// The browser may kill the service worker between steps (session = locked);
// unlock again through the popup before driving a WebAuthn ceremony.
async function ensureUnlocked(context: BrowserContext, extId: string): Promise<void> {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  const unlockInput = popup.getByLabel(/Master password/i).first();
  if (await unlockInput.count()) {
    await unlockInput.fill(test_password());
    await popup.getByRole("button", { name: /Unlock/i }).click();
  }
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });
  await popup.close();
}

async function waitForPicker(context: BrowserContext): Promise<Page> {
  const picker = await context.waitForEvent("page", {
    predicate: (p) => p.url().includes("picker=1"),
    timeout: 60_000,
  });
  await picker.waitForLoadState("load");
  return picker;
}

const test = base.extend<{ ext: { context: BrowserContext; extId: string } }>({
  ext: async ({}, use) => {
    const { context, extId, cleanup } = await launchWithExtension();
    await use({ context, extId });
    await context.close();
    cleanup();
  },
});

test("register + sign in with a vault passkey via the picker", async ({ ext }) => {
  const { context, extId } = ext;
  await onboard(context, extId);
  await ensureUnlocked(context, extId);

  const page = await context.newPage();
  await page.goto(`${RP}/rp.html`);
  await page.locator("#username").fill("alice");

  // Register: the RP asks, the extension picker opens, the user approves.
  const pickerPromise = waitForPicker(context);
  await page.locator("#register").click();
  const picker = await pickerPromise;
  await expect(picker.getByText(/Create a passkey/i)).toBeVisible({ timeout: 30_000 });
  await expect(picker.locator("code").first()).toHaveText("127.0.0.1");
  await picker.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.locator("#status")).toHaveText("registered: true", { timeout: 30_000 });

  // Sign in: the picker lists the stored passkey for rpId 127.0.0.1.
  const picker2Promise = waitForPicker(context);
  await page.locator("#login").click();
  const picker2 = await picker2Promise;
  await expect(picker2.getByText(/Choose a passkey/i)).toBeVisible({ timeout: 30_000 });
  await picker2.getByRole("button", { name: /alice|127\.0\.0\.1/i }).first().click();
  await expect(page.locator("#status")).toHaveText("verified: true", { timeout: 30_000 });

  // The readable log shows the real clientDataJSON origin (browser-set).
  const log = await page.locator("#log").textContent();
  expect(log).toContain("http://127.0.0.1:8903");
  expect(log).toContain("webauthn.get");
});

test("phishing: rpId mismatch from this origin is rejected, never signed", async ({ ext }) => {
  const { context, extId } = ext;
  await onboard(context, extId);
  await ensureUnlocked(context, extId);

  const page = await context.newPage();
  await page.goto(`${RP}/rp.html`);

  // No picker window may appear for the evil request.
  let pickerOpened = false;
  context.on("page", (p) => {
    if (p.url().includes("picker=1")) pickerOpened = true;
  });
  await page.locator("#evil").click();
  await expect(page.locator("#status")).toContainText("evil rejected", { timeout: 30_000 });
  await page.waitForTimeout(3_000);
  expect(pickerOpened).toBe(false);
  const log = await page.locator("#log").textContent();
  expect(log).toContain("rejected");
});
