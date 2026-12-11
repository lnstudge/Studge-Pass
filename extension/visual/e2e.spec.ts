// E2E: the unpacked extension in Chromium against the local fixture site.
// Covers: onboarding, save-after-submit, fill from the popup, phishing
// (wrong host gets no match), and the clickjacking fixture (opacity-0
// overlay: the extension renders no in-page UI, so nothing can be filled
// or clicked through).
import { test as base, expect, chromium, type Page, type BrowserContext } from "@playwright/test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(here, "..", "dist", "chrome");
const FIXTURE = "http://127.0.0.1:8901";

function test_password(): string {
  return Array(6).fill("pw").join("-");
}

async function launchWithExtension(): Promise<{ context: BrowserContext; extId: string; cleanup: () => void }> {
  const userDataDir = mkdtempSync(join(tmpdir(), "studge-e2e-"));
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1280, height: 800 },
    args: [
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      "--no-sandbox",
    ],
  });
  let sw = context.serviceWorkers()[0];
  if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 30_000 });
  const extId = new URL(sw.url()).host;
  return { context, extId, cleanup: () => rmSync(userDataDir, { recursive: true, force: true }) };
}

async function openPopup(context: BrowserContext, extId: string): Promise<Page> {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extId}/popup.html`);
  return page;
}

const test = base.extend<{ ext: { context: BrowserContext; extId: string } }>({
  ext: async ({}, use) => {
    const { context, extId, cleanup } = await launchWithExtension();
    await use({ context, extId });
    await context.close();
    cleanup();
  },
});

test("onboarding creates a vault, save flow stores a login, popup fills it", async ({ ext }) => {
  const { context, extId } = ext;

  // 1. Onboarding via the popup UI.
  const popup = await openPopup(context, extId);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });

  // 2. On the fixture login page, type credentials and submit -> the content
  //    script reports the submission to the worker.
  const page = await context.newPage();
  await page.goto(`${FIXTURE}/login.html`);
  await page.locator('input[name="username"]').fill("demo.user");
  await page.locator('input[name="password"]').fill(test_password());
  await page.locator('button[type="submit"]').click();
  await page.waitForLoadState("load");

  // 3. The popup now offers to save the login.
  const popup2 = await openPopup(context, extId);
  await expect(popup2.getByText(/Save login for demo\.user/i)).toBeVisible({ timeout: 30_000 });
  await popup2.getByRole("button", { name: "Save" }).click();
  await expect(popup2.getByRole("button", { name: "Save" })).toHaveCount(0, { timeout: 30_000 });

  // 4. Reload the fixture; the popup lists the item as a match for the host
  //    and Fill fills the form.
  await page.goto(`${FIXTURE}/login.html`);
  const popup3 = await openPopup(context, extId);
  await expect(popup3.getByText("127.0.0.1").first()).toBeVisible({ timeout: 30_000 });
  await popup3.getByRole("button", { name: "Fill", exact: true }).first().click();
  // window.close() in the popup after fill; assert on the fixture page.
  await expect
    .poll(async () => page.locator('input[name="username"]').inputValue(), { timeout: 20_000 })
    .toBe("demo.user");
  await expect
    .poll(async () => page.locator('input[name="password"]').inputValue(), { timeout: 20_000 })
    .toBe(test_password());
});

test("phishing: a look-alike host gets no match and no fill", async ({ ext }) => {
  const { context, extId } = ext;
  // Create + save an item for 127.0.0.1 first.
  const popup = await openPopup(context, extId);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });

  const page = await context.newPage();
  await page.goto(`${FIXTURE}/login.html`);
  await page.locator('input[name="username"]').fill("demo.user");
  await page.locator('input[name="password"]').fill(test_password());
  await page.locator('button[type="submit"]').click();
  const popup2 = await openPopup(context, extId);
  await popup2.getByRole("button", { name: "Save" }).click();

  // "localhost" is a different host than 127.0.0.1: no match, no fill.
  const evil = await context.newPage();
  await evil.goto(`http://localhost:8901/login.html`);
  const popup3 = await openPopup(context, extId);
  await popup3.waitForSelector("text=Studge Pass", { timeout: 30_000 });
  // Through the worker + wasm: no item matches the look-alike host.
  const matches = await popup3.evaluate(() =>
    new Promise((res) =>
      chrome.runtime.sendMessage({ type: "matches", url: "http://localhost:8901/login.html" }, res),
    ),
  );
  expect((matches as { matches: { items: unknown[] } }).matches.items).toHaveLength(0);
  // And the same-origin page does match.
  const good = await popup3.evaluate(() =>
    new Promise((res) =>
      chrome.runtime.sendMessage({ type: "matches", url: "http://127.0.0.1:8901/login.html" }, res),
    ),
  );
  expect((good as { matches: { items: unknown[] } }).matches.items.length).toBeGreaterThan(0);
  expect(await evil.locator('input[name="password"]').inputValue()).toBe("");
});

test("clickjacking fixture: opacity-0 overlay cannot trigger any fill", async ({ ext }) => {
  const { context, extId } = ext;
  const popup = await openPopup(context, extId);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });

  // Seed an item for the fixture host via the save flow.
  const page = await context.newPage();
  await page.goto(`${FIXTURE}/login.html`);
  await page.locator('input[name="username"]').fill("demo.user");
  await page.locator('input[name="password"]').fill(test_password());
  await page.locator('button[type="submit"]').click();
  const popup2 = await openPopup(context, extId);
  await popup2.getByRole("button", { name: "Save" }).click();

  // The attack page: transparent overlay over the form, clicked repeatedly.
  const attack = await context.newPage();
  await attack.goto(`${FIXTURE}/clickjack.html`);
  const overlay = attack.locator("#overlay");
  for (let i = 0; i < 5; i++) await overlay.click({ force: true });
  // The extension has no in-page UI: the password field must stay empty.
  await attack.waitForTimeout(500);
  expect(await attack.locator('input[name="password"]').inputValue()).toBe("");
  expect(await attack.locator('input[name="username"]').inputValue()).toBe("");
});
