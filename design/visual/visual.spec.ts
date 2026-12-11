// Visual-regression snapshots + axe a11y scan for every story, in both
// themes. Curated screenshots also land in docs/screenshots/phase-06b/ for
// the preview gallery.
import { test, expect, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const gallery = join(here, "..", "..", "docs", "screenshots", "phase-06b");
mkdirSync(gallery, { recursive: true });

const componentStories = [
  "components--buttons",
  "components--inputs",
  "components--controls",
  "components--feedback",
  "components--cards-states",
  "components--dialogs",
  "components--domain",
  "components--vault-rows",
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
];

const all = [...componentStories, ...pageStories, ...popupStories];

async function openStory(page: Page, id: string, theme: "light" | "dark") {
  await page.goto(`/iframe.html?id=${id}&globals=theme:${theme}&viewMode=story`);
  await page.waitForSelector("#storybook-root > *");
  // Let fonts settle.
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
}

for (const id of all) {
  const isPopup = id.includes("popup");
  for (const theme of ["light", "dark"] as const) {
    test(`${id} [${theme}] snapshot + axe`, async ({ page }) => {
      if (isPopup) await page.setViewportSize({ width: 360, height: 600 });
      await openStory(page, id, theme);

      const name = `${id.replace(/--/g, "-")}-${theme}.png`;
      await page.screenshot({ path: join(gallery, name), fullPage: true });
      await expect(page).toHaveScreenshot(name, {
        fullPage: true,
        maxDiffPixelRatio: 0.02,
        animations: "disabled",
      });

      const results = await new AxeBuilder({ page })
        // color-contrast is covered exactly by tests/contrast.test.ts;
        // document-title is meaningless inside Storybook's iframe.html.
        .disableRules(["color-contrast", "document-title"])
        .analyze();
      const blocking = results.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
      expect(blocking, JSON.stringify(blocking, null, 2)).toEqual([]);
    });
  }
}
