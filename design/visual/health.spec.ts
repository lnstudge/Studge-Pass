// Phase 10 health-dashboard screenshots into docs/screenshots/phase-10/
// (light + dark, desktop width), plus axe on each story.
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";
import { updateGallery } from "./gallery";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-10");
if (updateGallery) mkdirSync(gallery, { recursive: true });

const stories = [
  "phase-10-health-dashboard--demo-vault",
  "phase-10-health-dashboard--demo-vault-breach-check-on",
  "phase-10-health-dashboard--empty-vault",
  "phase-10-health-dashboard--hostile-title",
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
  for (const theme of ["light", "dark"] as const) {
    test(`${id} [${theme}] screenshot + axe`, async ({ page }) => {
      await openStory(page, id, theme);
      if (updateGallery)
        await page.screenshot({ path: join(gallery, `${id.replace(/--/g, "-")}-${theme}.png`), fullPage: true });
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

// The hostile-title story must contain no live <img>/<script> from the title.
test("hostile title renders inert", async ({ page }) => {
  await openStory(page, "phase-10-health-dashboard--hostile-title", "light");
  expect(await page.locator("#storybook-root img[onerror]").count()).toBe(0);
  expect(await page.locator("#storybook-root script").count()).toBe(0);
  const text = await page.locator("#storybook-root").innerText();
  // the hostile action title renders as visible text, not markup
  expect(text).toContain("alert(2)");
});
