// E4+C3 (2026-12-30): the score number must stay fully inside its ring at
// every ring configuration in use (32/2.5/11 row, 62/4/17 hero, 112 health)
// for scores 0/34/98/100, in light and dark. Measures the real rendered
// boxes: every corner of the value's box must lie within the ring stroke's
// inner edge (radius - strokeWidth/2), with a 1px safety margin. A second
// test proves a score of 98 still leaves a visible gap (flat arc ends —
// round caps would extend past the ends and close the gap).
import { test, expect } from "@playwright/test";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";

test.beforeEach(async ({ page }) => {
  await blockForeignInjections(page);
});

for (const theme of ["light", "dark"] as const) {
  test(`score number stays inside its ring [${theme}]`, async ({ page }) => {
    await page.goto(
      `/iframe.html?id=components--score-ring-fit&globals=theme:${theme}&viewMode=story`,
    );
    await page.waitForSelector("#storybook-root > *");
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(150);
    await assertNoForeignElements(page);

    const rings = page.locator(".sd-score-ring");
    const count = await rings.count();
    expect(count).toBe(12); // 3 sizes x 4 scores

    for (let i = 0; i < count; i++) {
      const ring = rings.nth(i);
      const size = Number(await ring.locator("svg").getAttribute("width"));
      const circle = ring.locator("circle").first();
      const r = Number(await circle.getAttribute("r"));
      const stroke = Number(await circle.getAttribute("stroke-width"));
      const value = ring.locator(".sd-score-ring-value");
      const text = ((await value.textContent()) ?? "").trim();
      const ringBox = await ring.boundingBox();
      const valueBox = await value.boundingBox();
      expect(ringBox).not.toBeNull();
      expect(valueBox).not.toBeNull();
      const inner = r - stroke / 2 - 1; // inner edge of the stroke, 1px margin
      const cx = ringBox!.x + ringBox!.width / 2;
      const cy = ringBox!.y + ringBox!.height / 2;
      const corners: [number, number][] = [
        [valueBox!.x, valueBox!.y],
        [valueBox!.x + valueBox!.width, valueBox!.y],
        [valueBox!.x, valueBox!.y + valueBox!.height],
        [valueBox!.x + valueBox!.width, valueBox!.y + valueBox!.height],
      ];
      for (const [x, y] of corners) {
        const d = Math.hypot(x - cx, y - cy);
        expect(
          d,
          `ring size ${size} score ${text} [${theme}]: value corner is ${d.toFixed(1)}px from the centre, inner radius is ${inner.toFixed(1)}px`,
        ).toBeLessThanOrEqual(inner);
      }
    }
  });

  test(`score 98 leaves a visible gap [${theme}]`, async ({ page }) => {
    await page.goto(
      `/iframe.html?id=components--score-ring-fit&globals=theme:${theme}&viewMode=story`,
    );
    await page.waitForSelector("#storybook-root > *");
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(150);
    await assertNoForeignElements(page);

    const rings = page.locator(".sd-score-ring");
    const count = await rings.count();
    expect(count).toBe(12);
    let checked98 = 0;

    for (let i = 0; i < count; i++) {
      const ring = rings.nth(i);
      const text = ((await ring.locator(".sd-score-ring-value").textContent()) ?? "").trim();
      const fg = ring.locator(".sd-score-ring-fg");
      const dasharray = Number(await fg.getAttribute("stroke-dasharray"));
      const dashoffset = Number(await fg.getAttribute("stroke-dashoffset"));
      const stroke = Number(await fg.getAttribute("stroke-width"));
      const linecap = await fg.getAttribute("stroke-linecap");
      // Visible gap = the undrawn arc minus what the line caps would cover.
      const capExtension = linecap === "round" ? stroke : 0;
      const gap = dashoffset - capExtension;
      if (text === "98") {
        checked98++;
        expect(
          gap,
          `ring score 98 [${theme}]: visible gap is ${gap.toFixed(2)}px (dashoffset ${dashoffset.toFixed(2)}, cap ${linecap}), need >= 1.5px`,
        ).toBeGreaterThanOrEqual(1.5);
      }
      if (text === "100") {
        expect(dashoffset, `ring score 100 [${theme}] must be a full circle`).toBe(0);
      }
      expect(dasharray).toBeGreaterThan(0);
    }
    expect(checked98).toBe(3); // one per ring configuration
  });
}
