// Visual-regression snapshots + axe a11y scan for every story, in both
// themes. Curated screenshots also land in docs/screenshots/phase-06b/ for
// the preview gallery.
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  assertNoForeignElements,
  blockForeignInjections,
  findForeignElements,
} from "./foreign-injections";
import { updateGallery } from "./gallery";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-06b");
if (updateGallery) mkdirSync(gallery, { recursive: true });

const componentStories = [
  "components--buttons",
  "components--inputs",
  "components--controls",
  "components--feedback",
  "components--cards-states",
  "components--dialogs",
  "components--domain",
  "components--vault-rows",
  "components--score-ring-fit",
];

const pageStories = [
  "mockups--onboarding",
  "mockups--unlock",
  "mockups--vault-list",
  "mockups--item-detail",
  "mockups--item-editor",
  "mockups--generator",
  "mockups--security-dashboard",
  "mockups--empty-vault",
  "mockups--cards-rows",
];

const popupStories = [
  "mockups--popup-onboarding",
  "mockups--popup-unlock",
  "mockups--popup-vault-list",
  "mockups--popup-item-detail",
  "mockups--popup-item-editor",
  "mockups--popup-generator",
  "mockups--popup-security-dashboard",
  "mockups--popup-empty-vault",
  "mockups--popup-cards-rows",
];

const all = [...componentStories, ...pageStories, ...popupStories];

// E7: keep third-party injections (proven: AdGuard Assistant on the dev PC)
// out of the test browser, and fail if any foreign element reaches the page.
test.beforeEach(async ({ page }) => {
  await blockForeignInjections(page);
});

async function gotoStory(page: Page, id: string, theme: "light" | "dark") {
  await page.goto(`/iframe.html?id=${id}&globals=theme:${theme}&viewMode=story`);
  await page.waitForSelector("#storybook-root > *");
  // Let fonts settle.
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
}

async function openStory(page: Page, id: string, theme: "light" | "dark") {
  await gotoStory(page, id, theme);
  await assertNoForeignElements(page);
}

// E7 self-test: the check must actually fire on the vectors seen in the
// wild — a fixed badge in <body> and a div appended to <html> itself (the
// AdGuard Assistant vector). Foreign script execution is prevented one
// layer earlier, in blockForeignInjections (network level).
test("foreign-element check catches injected overlays", async ({ page }) => {
  await gotoStory(page, "components--buttons", "light");
  await page.evaluate(() => {
    const badge = document.createElement("div");
    badge.id = "foreign-selftest-badge";
    badge.style.cssText =
      "position:fixed;right:8px;bottom:8px;width:40px;height:40px;border-radius:50%;background:#22c55e;z-index:2147483647";
    document.body.appendChild(badge);
    const htmlLevel = document.createElement("div");
    htmlLevel.id = "foreign-selftest-html-level";
    document.documentElement.appendChild(htmlLevel);
  });
  const joined = (await findForeignElements(page)).join("; ");
  expect(joined).toContain("foreign-selftest-badge");
  expect(joined).toContain("foreign-selftest-html-level");
});

for (const id of all) {
  const isPopup = id.includes("popup");
  for (const theme of ["light", "dark"] as const) {
    test(`${id} [${theme}] snapshot + axe`, async ({ page }) => {
      if (isPopup) await page.setViewportSize({ width: 360, height: 600 });
      await openStory(page, id, theme);

      const name = `${id.replace(/--/g, "-")}-${theme}.png`;
      if (updateGallery) await page.screenshot({ path: join(gallery, name), fullPage: true });
      await expect(page).toHaveScreenshot(name, {
        fullPage: true,
        maxDiffPixelRatio: 0.02,
        animations: "disabled",
      });

      // The Storybook a11y addon runs its own axe pass on story render; run
      // ours after it finishes instead of racing it ("Axe is already
      // running" — issue #119). Same retry as flows.spec.ts/health.spec.ts;
      // no rule is removed or loosened.
      let results;
      for (let attempt = 0; ; attempt++) {
        try {
          results = await new AxeBuilder({ page })
            // color-contrast is covered exactly by tests/contrast.test.ts;
            // document-title is meaningless inside Storybook's iframe.html.
            .disableRules(["color-contrast", "document-title"])
            .analyze();
          break;
        } catch (err) {
          if (attempt >= 2 || !String(err).includes("already running")) throw err;
          await page.waitForTimeout(500);
        }
      }
      const blocking = results.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
      expect(blocking, JSON.stringify(blocking, null, 2)).toEqual([]);
    });
  }
}
