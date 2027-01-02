// Phase 7 flow screenshots into docs/screenshots/phase-07/ (light + dark,
// desktop + the 360px editor popup), plus axe on each.
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";
import { updateGallery } from "./gallery";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-07");
if (updateGallery) mkdirSync(gallery, { recursive: true });

const stories = [
  "flows-phase-7--search-and-list",
  "flows-phase-7--item-detail-with-totp",
  "flows-phase-7--item-editor",
  "flows-phase-7--generator",
  "flows-phase-7--import",
  "flows-phase-7--devices",
  "flows-phase-7--settings",
  "flows-phase-7--popup-editor",
];

test.beforeEach(async ({ page }) => {
  await blockForeignInjections(page);
});

async function openStory(page: Page, id: string, theme: "light" | "dark") {
  await page.goto(`/iframe.html?id=${id}&globals=theme:${theme}&viewMode=story`);
  await page.waitForSelector("#storybook-root > *");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
  await assertNoForeignElements(page);
}

for (const id of stories) {
  const isPopup = id.includes("popup");
  for (const theme of ["light", "dark"] as const) {
    test(`${id} [${theme}] screenshot + axe`, async ({ page }) => {
      if (isPopup) await page.setViewportSize({ width: 360, height: 600 });
      await openStory(page, id, theme);
      if (updateGallery)
        await page.screenshot({ path: join(gallery, `${id.replace(/--/g, "-")}-${theme}.png`), fullPage: true });
      // The Storybook a11y addon runs its own axe pass on story render; retry
      // if we race it ("Axe is already running").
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
