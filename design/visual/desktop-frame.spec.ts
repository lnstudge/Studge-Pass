// Part L (desktop layout first step): the desktop frame + vault screen at
// the supported window widths — 1280 (design width), 1024 (three columns
// still fit) and 760 (Tauri minWidth; details open INSTEAD of the list) —
// in both themes. Snapshot + axe + no-horizontal-overflow at every width,
// plus explicit narrow-behaviour and keyboard-focus checks.
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";
import { updateGallery } from "./gallery";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-desktop-layout");
if (updateGallery) mkdirSync(gallery, { recursive: true });

const stories = ["desktopframe--vault", "desktopframe--vault-detail"];
const widths = [1280, 1024, 760];

test.beforeEach(async ({ page }) => {
  await blockForeignInjections(page);
});

async function openStory(page: Page, id: string, theme: "light" | "dark", width: number) {
  await page.setViewportSize({ width, height: 820 });
  await page.goto(`/iframe.html?id=${id}&globals=theme:${theme}&viewMode=story`);
  await page.waitForSelector("#storybook-root > *");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
  await assertNoForeignElements(page);
}

for (const id of stories) {
  for (const theme of ["light", "dark"] as const) {
    for (const width of widths) {
      test(`${id} [${theme}] ${width}px snapshot + axe + no cut-off`, async ({ page }) => {
        await openStory(page, id, theme, width);

        // L5: no text is cut off — the page must not overflow horizontally.
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - window.innerWidth,
        );
        expect(overflow, `horizontal overflow of ${overflow}px at ${width}px`).toBeLessThanOrEqual(0);

        const name = `${id.replace(/--/g, "-")}-${theme}-${width}.png`;
        if (updateGallery) await page.screenshot({ path: join(gallery, name), fullPage: true });
        await expect(page).toHaveScreenshot(name, {
          fullPage: true,
          maxDiffPixelRatio: 0.02,
          animations: "disabled",
        });

        let results;
        for (let attempt = 0; ; attempt++) {
          try {
            results = await new AxeBuilder({ page })
              .disableRules(["color-contrast", "document-title"])
              .analyze();
            break;
          } catch (err) {
            if (attempt >= 2 || !String(err).includes("already running")) throw err;
            await page.waitForTimeout(500);
          }
        }
        const blocking = results.violations.filter(
          (v) => v.impact === "critical" || v.impact === "serious",
        );
        expect(blocking, JSON.stringify(blocking, null, 2)).toEqual([]);
      });
    }
  }
}

// L5: in a narrow window the details open INSTEAD of the list.
test("narrow window: details replace the list and the back button appears", async ({ page }) => {
  await openStory(page, "desktopframe--vault-detail", "light", 760);
  await expect(page.locator(".sd-frame-main")).toBeHidden();
  await expect(page.locator(".sd-frame-detail")).toBeVisible();
  await expect(page.locator(".sd-frame-back")).toBeVisible();

  await openStory(page, "desktopframe--vault", "light", 760);
  await expect(page.locator(".sd-frame-main")).toBeVisible();
  await expect(page.locator(".sd-frame-detail")).toBeHidden();
});

// Wide window: list and details side by side, no back button.
test("wide window: list and details side by side", async ({ page }) => {
  await openStory(page, "desktopframe--vault-detail", "light", 1280);
  await expect(page.locator(".sd-frame-main")).toBeVisible();
  await expect(page.locator(".sd-frame-detail")).toBeVisible();
  await expect(page.locator(".sd-frame-back")).toBeHidden();
});

// L5: keyboard use with a visible focus indicator. Tab from the top of the
// story reaches the side-menu entries and then the search field; the focused
// element must show an outline.
test("keyboard focus is visible on nav entries and the search field", async ({ page }) => {
  await openStory(page, "desktopframe--vault", "light", 1280);
  const outlineOf = (selector: string) =>
    page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return "missing";
      const style = getComputedStyle(el);
      return `${style.outlineStyle} ${style.outlineWidth}`;
    }, selector);

  // First Tab focuses the first side-menu entry.
  await page.keyboard.press("Tab");
  const first = await page.evaluate(() => {
    const el = document.activeElement;
    return el ? el.className : "none";
  });
  expect(String(first)).toContain("sd-side-menu-item");
  expect(await outlineOf(".sd-side-menu-item:focus")).not.toContain("none");

  // Tab on until the search field is focused (bounded), then check its ring.
  // The design system marks input focus with a border-colour change
  // (outline: none + border-color: accent-text), so compare against the
  // unfocused transparent border.
  let found = false;
  for (let i = 0; i < 20 && !found; i++) {
    await page.keyboard.press("Tab");
    found = await page.evaluate(() => document.activeElement?.tagName === "INPUT");
  }
  expect(found, "search input reachable by keyboard").toBe(true);
  // The border-colour change is transitioned (0.15s), so poll until it lands.
  await expect
    .poll(() =>
      page.evaluate(() => {
        const el = document.activeElement;
        return el ? getComputedStyle(el).borderColor : "none";
      }),
    )
    .not.toBe("rgba(0, 0, 0, 0)");
});

// Part L4 (PROMPT-2026-12-30c): the detail-pane tile is WHITE with dark
// letters in both themes (design export: #FFFFFF tile, also in dark) — it
// was the default lime-tinted avatar before the fix.
for (const theme of ["light", "dark"] as const) {
  test(`detail tile is white [${theme}]`, async ({ page }) => {
    await openStory(page, "desktopframe--vault-detail", theme, 1280);
    const bg = await page.evaluate(() => {
      const el = document.querySelector(".sd-detail-pane-head .sd-avatar");
      return el ? getComputedStyle(el).backgroundColor : "missing";
    });
    expect(bg).toBe("rgb(255, 255, 255)");
  });
}
