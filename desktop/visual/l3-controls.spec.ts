// Part L3 (PROMPT-2027-01-01b): two controls on the REAL App component
// (mock IPC, demo data only), both themes:
//  - the plus (add item) button carries the design's round background —
//    the design spec (specs/desktop/VaultList__filter-your-vault-*.json)
//    draws the round button next to the search field as a 50x50 circle,
//    radius 25, fill #FFFFFF light / #202124 dark (= --color-bg-raised);
//  - the detail pane's edit button shows "Edit login" visibly for logins
//    (founder decision 6) and "Edit" for other kinds.
// Runs under playwright.preview.config.ts only (needs the --mode preview
// build). Red before the fix: the plus button was transparent and the
// login edit button read just "Edit".
import { test, expect, type Page } from "@playwright/test";

// E7 (same vector as preview-shots.spec.ts): block cross-origin
// script/stylesheet requests so the dev PC's injected software never loads.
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

async function unlock(page: Page, theme: "light" | "dark") {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.setViewportSize({ width: 1080, height: 800 });
  await page.goto(`/preview.html?theme=${theme}`);
  await expect(page.getByLabel("Master password").first()).toBeVisible();
  await page.getByLabel("Master password").first().fill("demo-master-password");
  await page.getByRole("button", { name: "Unlock" }).click();
  await expect(page.locator(".sd-frame")).toBeVisible();
  expect(errors, errors.join("\n")).toEqual([]);
}

for (const theme of ["light", "dark"] as const) {
  test(`plus button has the design's round background [${theme}]`, async ({ page }) => {
    await unlock(page, theme);
    const add = page.getByRole("button", { name: "Add item" });
    await expect(add).toBeVisible();
    const m = await add.evaluate((el) => {
      const s = getComputedStyle(el);
      return { background: s.backgroundColor, radius: s.borderRadius, width: s.width, height: s.height };
    });
    // The design's round button is filled with the raised surface colour:
    // #FFFFFF in light mode, #202124 in dark mode.
    const expected = theme === "light" ? "rgb(255, 255, 255)" : "rgb(32, 33, 36)";
    expect(m.background, `plus button background must be ${expected}`).toBe(expected);
    // Round: the radius is at least half the button's size (a circle/pill).
    const w = parseFloat(m.width);
    const r = parseFloat(m.radius);
    expect(r, `border-radius ${m.radius} must make the button round`).toBeGreaterThanOrEqual(w / 2);
  });

  test(`edit button reads "Edit login" for logins and "Edit" for cards [${theme}]`, async ({ page }) => {
    await unlock(page, theme);
    // Login item -> visible "Edit login" (founder decision 6).
    await page.locator(".sd-vault-row", { hasText: "Google" }).click();
    await expect(page.locator(".sd-frame-detail")).toContainText("Google");
    const loginEdit = page.locator(".sd-detail-actions button", { hasText: "Edit login" });
    await expect(loginEdit).toBeVisible();
    await expect(loginEdit).toHaveAttribute("aria-label", "Edit login");
    // Card item -> visible text stays the short "Edit", full name for
    // screen readers.
    await page.locator(".sd-vault-row", { hasText: "Payment card" }).click();
    await expect(page.locator(".sd-frame-detail")).toContainText("Payment card");
    const cardEdit = page.locator(".sd-detail-actions button", { hasText: "Edit" }).first();
    await expect(cardEdit).toHaveText("Edit");
    await expect(cardEdit).toHaveAttribute("aria-label", "Edit card");
  });
}
