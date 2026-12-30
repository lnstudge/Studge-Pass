// Part L6 (PROMPT-2026-12-30c): "after" images from the REAL App component
// in the browser build with Tauri's mock IPC and demo data only — light and
// dark, at 1080 and 760 px wide. Images are written to
// docs/screenshots/phase-desktop-layout/ ONLY when STUDGE_UPDATE_GALLERY=1
// (same convention as the design package); the assertions always run.
//
// The mocks live only in the preview build (vite --mode preview); the
// release bundle is proven clean by scripts/verify-no-mocks-in-release.mjs.
import { test, expect, type Page } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = resolve(here, "..", "..", "docs", "screenshots", "phase-desktop-layout");
const updateGallery = process.env.STUDGE_UPDATE_GALLERY === "1";
if (updateGallery) mkdirSync(gallery, { recursive: true });

const DEMO_PASSWORD_FIELD = "demo-master-password";

// E7 (same vector as design/visual/foreign-injections.ts): AdGuard for
// Windows filters even localhost HTTP on this dev PC and injects an
// Assistant script that paints a floating green shield badge into screenshots.
// Layer 1: abort cross-origin script/stylesheet requests so the injected
// script never loads. Layer 2: assert no foreign DOM outside #root.
test.beforeEach(async ({ page }) => {
  let documentOrigin: string | null = null;
  await page.route("**/*", async (route) => {
    const req = route.request();
    const type = req.resourceType();
    if (type === "document") {
      try {
        documentOrigin = new URL(req.url()).origin;
      } catch {
        documentOrigin = null;
      }
      return route.continue();
    }
    if (type === "script" || type === "stylesheet") {
      let origin = "";
      try {
        origin = new URL(req.url()).origin;
      } catch {
        origin = "";
      }
      if (documentOrigin !== null && origin !== documentOrigin) {
        // Fulfill with an empty body instead of aborting: the foreign script
        // never executes, and no net::ERR_FAILED console error is raised.
        return route.fulfill({
          status: 200,
          contentType: type === "script" ? "application/javascript" : "text/css",
          body: "",
        });
      }
    }
    return route.continue();
  });
});

async function assertNoForeignElements(page: Page): Promise<void> {
  const foreign = await page.evaluate(() => {
    const out: string[] = [];
    const root = document.getElementById("root");
    const structural = new Set(["HTML", "HEAD", "BODY", "SCRIPT", "STYLE", "LINK", "NOSCRIPT", "META", "TITLE", "BASE"]);
    const walk = (el: Element, inRoot: boolean) => {
      const rootNow = inRoot || el === root;
      if (!rootNow && !structural.has(el.tagName)) {
        out.push(`<${el.tagName.toLowerCase()} id=${el.id} class=${String(el.className).slice(0, 60)}>`);
      }
      for (const child of Array.from(el.children)) walk(child, rootNow);
    };
    walk(document.documentElement, false);
    return out;
  });
  expect(foreign, "foreign element(s) in the page: " + foreign.join("; ")).toEqual([]);
}

async function unlock(page: Page, theme: "light" | "dark", width: number, height: number) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  await page.setViewportSize({ width, height });
  await page.goto(`/preview.html?theme=${theme}`);
  // Unlock screen (mock status: configured, locked).
  await expect(page.getByLabel("Master password").first()).toBeVisible();
  await page.getByLabel("Master password").first().fill(DEMO_PASSWORD_FIELD);
  await page.getByRole("button", { name: "Unlock" }).click();
  // Vault frame after the mocked unlock + list_items.
  await expect(page.locator(".sd-frame")).toBeVisible();
  await expect(page.locator(".sd-hero-card")).toBeVisible();
  // Blur the auto-focused search field so evidence shots show the rest state.
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  expect(errors, errors.join("\n")).toEqual([]);
  return errors;
}

async function shot(page: Page, name: string) {
  // Park the mouse so no hover highlight lands in the evidence images.
  await page.mouse.move(2, 2);
  await page.waitForTimeout(100);
  await assertNoForeignElements(page);
  if (updateGallery) {
    await page.screenshot({ path: join(gallery, name), fullPage: false });
  }
}

for (const theme of ["light", "dark"] as const) {
  test(`real app vault + detail ${theme} 1080px`, async ({ page }) => {
    const errors = await unlock(page, theme, 1080, 800);

    // L4/L5 visible in the real app: search icon inside the field, user
    // names on the hero card and login rows.
    await expect(page.locator(".sd-input-icon svg")).toBeVisible();
    await expect(page.locator(".sd-hero-card")).toContainText("@alexchen");
    await expect(page.locator(".sd-vault-row", { hasText: "Google" })).toContainText("alex@example.com");
    await shot(page, `realapp-vault-${theme}-1080.png`);

    // Detail column: open GitHub via the hero card.
    await page.locator(".sd-hero-card-head--button").click();
    await expect(page.locator(".sd-frame-detail")).toContainText("GitHub");
    await expect(page.locator(".sd-frame-detail")).toContainText("@alexchen");
    // L4: the edit button keeps the short visible text with the full name
    // for screen readers.
    const edit = page.locator(".sd-detail-actions button", { hasText: "Edit" });
    await expect(edit).toHaveAttribute("aria-label", "Edit login");
    await shot(page, `realapp-detail-${theme}-1080.png`);
    expect(errors, errors.join("\n")).toEqual([]);
  });

  test(`real app per-field reveal ${theme} 1080px`, async ({ page }) => {
    const errors = await unlock(page, theme, 1080, 800);
    // Open the card (three secret fields) and reveal ONLY the number.
    await page.locator(".sd-vault-row", { hasText: "Payment card" }).click();
    await expect(page.locator(".sd-frame-detail")).toContainText("Payment card");
    await page.getByRole("button", { name: "Reveal Card number" }).click();
    await expect(page.locator(".sd-frame-detail")).toContainText("4242 4242 4242 4242");
    // L2: the value shows only in the number field — CVV and PIN keep dots.
    const boxes = page.locator(".sd-frame-detail .sd-detail-field");
    const cvv = boxes.filter({ hasText: "CVV" });
    const pin = boxes.filter({ hasText: "PIN" });
    await expect(cvv).not.toContainText("4242");
    await expect(pin).not.toContainText("4242");
    // The revealed field offers the hide button.
    await expect(page.getByRole("button", { name: "Hide Card number" })).toBeVisible();
    await shot(page, `realapp-revealed-${theme}-1080.png`);
    expect(errors, errors.join("\n")).toEqual([]);
  });

  test(`real app vault + detail ${theme} 760px`, async ({ page }) => {
    const errors = await unlock(page, theme, 760, 900);
    await shot(page, `realapp-vault-${theme}-760.png`);
    // Narrow window: the details open INSTEAD of the list.
    await page.locator(".sd-hero-card-head--button").click();
    await expect(page.locator(".sd-frame-detail")).toContainText("GitHub");
    await expect(page.locator(".sd-frame")).toHaveAttribute("data-detail-open", "true");
    await shot(page, `realapp-detail-${theme}-760.png`);
    expect(errors, errors.join("\n")).toEqual([]);
  });
}
