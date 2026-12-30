// Part L4 (PROMPT-2026-12-30c): in the narrow extension popup, row names and
// user names must not be cut off early when a trailing badge (Pinned) is
// present. Measured before the fix at the 360px popup width: the "Flight
// bookings" title needed 111px but received 95px (rendered "Flight
// booki..."), and its user name needed 102px but received 95px.
//
// The story sets its 360px width on a WRAPPER div (preview.tsx viewportWidth
// decorator), so this spec deliberately runs at the default wide viewport:
// the fix must key on the row's own width (container query), not on the
// browser viewport, or it would not fire here.
import { test, expect, type Page } from "@playwright/test";

async function gotoStory(page: Page, id: string) {
  await page.goto(`/iframe.html?id=${id}&viewMode=story`);
  await page.waitForSelector("#storybook-root > *");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
}

test("popup rows with a Pinned badge do not truncate names early", async ({ page }) => {
  // Default viewport (1280px): the story's own 360px wrapper drives layout.
  await gotoStory(page, "mockups--popup-cards-rows");
  const rows = page.locator(".sd-list .sd-vault-row");
  const count = await rows.count();
  expect(count).toBeGreaterThanOrEqual(3);
  // The story contains a row with the Pinned badge (Flight bookings).
  const pinned = page.locator(".sd-vault-row", { has: page.locator(".sd-badge") });
  await expect(pinned).toHaveCount(1);
  await expect(pinned.locator(".sd-vault-row-title")).toHaveText("Flight bookings");

  for (let i = 0; i < count; i++) {
    const row = rows.nth(i);
    for (const sel of [".sd-vault-row-title", ".sd-vault-row-sub"]) {
      const el = row.locator(sel);
      if ((await el.count()) === 0) continue;
      const m = await el.evaluate((node) => ({
        client: node.clientWidth,
        scroll: node.scrollWidth,
        text: node.textContent,
      }));
      expect(
        m.scroll,
        `"${m.text}" is truncated at popup width (${m.scroll}px needed, ${m.client}px available)`,
      ).toBeLessThanOrEqual(m.client + 1);
    }
  }
});
