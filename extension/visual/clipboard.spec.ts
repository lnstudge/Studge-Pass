// S3 C5 (2027-01-02) E2E: the clipboard countdown survives the popup closing.
// Real Chromium with the unpacked extension (dist/chrome, built first):
// onboard a vault, save a login on the fixture site, copy the revealed
// password from the popup, CLOSE the popup, wait past the countdown, and
// read the OS clipboard from outside the popup — first from a separate page
// (navigator.clipboard.readText in another renderer), and on Windows also
// from the OS itself (PowerShell Get-Clipboard). Then the compare-before-
// clear case: a later user copy must never be wiped.
import { test as base, expect, chromium, type Page, type BrowserContext } from "@playwright/test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(here, "..", "dist", "chrome");
const FIXTURE = "http://127.0.0.1:8901";
const SECRET = "pw-pw-pw-pw-pw-pw";
// The saved item takes the host as its title (same as visual/e2e.spec.ts).
const ITEM_TITLE = "127.0.0.1:8901";

function test_password(): string {
  return Array(6).fill("pw").join("-");
}

async function launchWithExtension(): Promise<{ context: BrowserContext; extId: string; cleanup: () => void }> {
  const userDataDir = mkdtempSync(join(tmpdir(), "studge-clipboard-e2e-"));
  // HEADED on purpose: headless Chromium uses an in-browser clipboard stub
  // that never reaches the OS clipboard, so the OS-level read below would
  // prove nothing. Headed Chromium shares the real OS clipboard (proven on
  // Chromium 160 / Windows; CI runs this spec on windows-latest, which
  // supports headed browsers).
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: false,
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

/** Onboard a vault and save one login on the fixture site (the proven
 *  flow from visual/e2e.spec.ts). Returns the fixture page. */
async function onboardAndSave(context: BrowserContext, extId: string): Promise<Page> {
  const popup = await openPopup(context, extId);
  await popup.getByLabel(/Master password/i).first().fill(test_password());
  await popup.getByLabel(/Repeat password/i).fill(test_password());
  await popup.getByRole("button", { name: "Create vault" }).click();
  await expect(popup.getByText("No items yet")).toBeVisible({ timeout: 60_000 });
  await popup.close();

  const page = await context.newPage();
  await page.goto(`${FIXTURE}/login.html`);
  await page.locator('input[name="username"]').fill("demo.user");
  await page.locator('input[name="password"]').fill(SECRET);
  await page.locator('button[type="submit"]').click();
  await page.waitForLoadState("load");

  const popup2 = await openPopup(context, extId);
  await expect(popup2.getByText(/Save login for demo\.user/i)).toBeVisible({ timeout: 30_000 });
  await popup2.getByRole("button", { name: "Save" }).click();
  await expect(popup2.getByRole("button", { name: "Save" })).toHaveCount(0, { timeout: 30_000 });
  await popup2.close();
  return page;
}

/** Open the popup on the fixture host, open the item detail, reveal the
 *  password and click Copy password. Returns the popup page. */
async function copyRevealedPassword(context: BrowserContext, extId: string, fixturePage: Page): Promise<Page> {
  await fixturePage.bringToFront();
  const popup = await openPopup(context, extId);
  // The vault row button (not the host header span, not the Fill button).
  const row = popup.locator("button.sd-vault-row", { hasText: ITEM_TITLE }).first();
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.click(); // opens the item detail (the Fill button is separate)
  await expect(popup.locator(`section[aria-label="${ITEM_TITLE}"]`)).toBeVisible({ timeout: 15_000 });
  await popup.getByRole("button", { name: "Reveal password" }).click();
  await expect(popup.getByText(SECRET)).toBeVisible({ timeout: 15_000 });
  await popup.getByRole("button", { name: "Copy password" }).click();
  return popup;
}

/** Read the clipboard from OUTSIDE the popup: a separate page in the same
 *  browser (different renderer process). */
async function readClipboardOutside(context: BrowserContext): Promise<string> {
  const page = await context.newPage();
  try {
    await context.grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: FIXTURE,
    });
    await page.goto(`${FIXTURE}/login.html`);
    return await page.evaluate(() => navigator.clipboard.readText());
  } finally {
    await page.close();
  }
}

function readClipboardFromOs(): string | null {
  if (process.platform !== "win32") return null;
  try {
    return execFileSync("powershell", ["-NoProfile", "-Command", "Get-Clipboard -Raw"], {
      encoding: "utf8",
    }).replace(/\r?\n$/, "");
  } catch {
    return null;
  }
}

const test = base.extend<{ ext: { context: BrowserContext; extId: string } }>({
  ext: async ({}, use) => {
    const { context, extId, cleanup } = await launchWithExtension();
    await use({ context, extId });
    await context.close();
    cleanup();
  },
});

test.describe.configure({ mode: "serial" });

test("copied password is cleared after the countdown even with the popup closed", async ({ ext }) => {
  const { context, extId } = ext;
  test.setTimeout(240_000);

  const fixturePage = await onboardAndSave(context, extId);
  const popup = await copyRevealedPassword(context, extId, fixturePage);

  // The clip holds the secret — read from outside the popup.
  await expect.poll(async () => readClipboardOutside(context), { timeout: 15_000 }).toBe(SECRET);
  const osBefore = readClipboardFromOs();
  if (osBefore !== null) expect(osBefore).toBe(SECRET);

  // CLOSE the popup — the countdown must still fire in the background.
  await popup.close();

  // Wait past the 30 s countdown; the clip must be empty for outside
  // readers too (the background cleared it, compare-then-clear).
  await expect
    .poll(async () => readClipboardOutside(context), { timeout: 60_000, intervals: [2_000] })
    .toBe("");
  const osAfter = readClipboardFromOs();
  if (osAfter !== null) expect(osAfter).toBe("");
});

test("a later user copy is never wiped by the background countdown", async ({ ext }) => {
  const { context, extId } = ext;
  test.setTimeout(240_000);

  const fixturePage = await onboardAndSave(context, extId);
  const popup = await copyRevealedPassword(context, extId, fixturePage);
  await expect.poll(async () => readClipboardOutside(context), { timeout: 15_000 }).toBe(SECRET);
  await popup.close();

  // The user copies something else (from a normal page, outside the popup).
  const userPage = await context.newPage();
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: FIXTURE });
  await userPage.goto(`${FIXTURE}/login.html`);
  await userPage.evaluate(() => navigator.clipboard.writeText("user-copied-this"));
  await userPage.close();

  // Past the countdown the user's copy must still be there — the background
  // compared first and refused to wipe it.
  await new Promise((r) => setTimeout(r, 35_000));
  expect(await readClipboardOutside(context)).toBe("user-copied-this");
});
