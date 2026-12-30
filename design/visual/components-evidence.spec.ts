// Shared-components PR evidence: before/after screenshots of the restyled
// component groups (light + dark) into docs/screenshots/phase-components/,
// plus an axe pass on each story. Run against the Storybook dev server
// (Playwright's webServer starts it, or reuse an existing one on :6006).
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";
import { updateGallery } from "./gallery";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-components");
if (updateGallery) mkdirSync(gallery, { recursive: true });

// The tag comes from SHOT_TAG so the same spec produces "before" and
// "after" sets without editing the file (SHOT_TAG=before / SHOT_TAG=after).
const tag = process.env.SHOT_TAG ?? "after";

const stories = ["components--buttons", "components--inputs"];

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
    test(`${id} [${theme}] ${tag} screenshot + axe`, async ({ page }) => {
      await openStory(page, id, theme);
      if (updateGallery)
        await page.screenshot({
          path: join(gallery, `${id}-${theme}-${tag}.png`),
          fullPage: true,
        });
      // Same axe convention as visual.spec.ts/flows.spec.ts: retry the
      // "already running" race with the Storybook a11y addon, color-contrast
      // is covered exactly by tests/contrast.test.ts, document-title is
      // meaningless inside Storybook's iframe.html. No rule is loosened
      // relative to the repo's own visual specs.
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
      const blocking = results.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
      expect(blocking, JSON.stringify(blocking, null, 2)).toEqual([]);
    });
  }
}
