// C1 (2026-12-30): automatic WCAG 2.2 contrast check for everything on the
// lime hero card, in both themes — text >= 4.5:1, icons and meaningful
// graphics >= 3:1, each measured against its effective background
// (semi-transparent layers and element opacity are composited). This catches
// the review finding that the copy icon on the card was near-white on lime
// in dark mode (~1.1:1). The decorative ring track (.sd-score-ring-bg) and
// the CSS pattern overlay are excluded on purpose: the track carries no
// information (the number and the foreground arc do), and the pattern is a
// <=7% black overlay that only darkens the lime slightly.
import { test, expect } from "@playwright/test";
import { assertNoForeignElements, blockForeignInjections } from "./foreign-injections";

test.beforeEach(async ({ page }) => {
  await blockForeignInjections(page);
});

for (const theme of ["light", "dark"] as const) {
  test(`hero card contrast [${theme}]`, async ({ page }) => {
    await page.goto(`/iframe.html?id=mockups--cards-rows&globals=theme:${theme}&viewMode=story`);
    await page.waitForSelector("#storybook-root > *");
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(150);
    await assertNoForeignElements(page);

    const result = await page.evaluate(() => {
      type RGB = { r: number; g: number; b: number; a: number };
      const parse = (s: string): RGB => {
        const m = s.match(/rgba?\(([^)]+)\)/);
        if (!m) return { r: 0, g: 0, b: 0, a: 0 };
        const p = m[1].split(",").map((x) => parseFloat(x.trim()));
        return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
      };
      const over = (fg: RGB, bg: RGB): RGB => ({
        r: fg.r * fg.a + bg.r * (1 - fg.a),
        g: fg.g * fg.a + bg.g * (1 - fg.a),
        b: fg.b * fg.a + bg.b * (1 - fg.a),
        a: 1,
      });
      const lum = (c: RGB) => {
        const ch = (v: number) => {
          const s = v / 255;
          return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
      };
      const ratio = (a: RGB, b: RGB) => {
        const [l1, l2] = [lum(a), lum(b)];
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      };
      const hex = (c: RGB) =>
        `#${[c.r, c.g, c.b].map((v) => Math.round(v).toString(16).padStart(2, "0")).join("")}`;

      // Effective background: composite background-colors from the element
      // upwards until an opaque one is found.
      const effectiveBg = (el: Element): RGB => {
        let acc: RGB = { r: 255, g: 255, b: 255, a: 1 };
        const stack: RGB[] = [];
        let node: Element | null = el;
        while (node) {
          const bg = parse(getComputedStyle(node).backgroundColor);
          if (bg.a > 0) stack.push(bg);
          if (bg.a >= 1) break;
          node = node.parentElement;
        }
        for (let i = stack.length - 1; i >= 0; i--) acc = over(stack[i], acc);
        return acc;
      };

      const card = document.querySelector(".sd-hero-card");
      if (!card) return { failures: ["no .sd-hero-card on the story"], checked: 0 };
      const failures: string[] = [];
      let checked = 0;

      const check = (sel: string, min: number, kind: "text" | "graphic", prop: "color" | "stroke") => {
        const el = card.querySelector(sel);
        if (!el) {
          failures.push(`${sel}: element missing (the check must not pass silently)`);
          return;
        }
        const cs = getComputedStyle(el);
        const opacity = parseFloat(cs.opacity);
        let fg = parse(prop === "stroke" ? cs.stroke : cs.color);
        if (opacity < 1) fg = { ...fg, a: fg.a * opacity };
        const bg = effectiveBg(el);
        const composited = over(fg, bg);
        const r = ratio(composited, bg);
        checked++;
        if (r < min) {
          failures.push(
            `${sel} (${kind}): ${hex(composited)} on ${hex(bg)} = ${r.toFixed(2)}:1, need >= ${min}:1`,
          );
        }
      };

      // Text: WCAG AA normal text.
      check(".sd-hero-card-title", 4.5, "text", "color");
      check(".sd-hero-card-sub", 4.5, "text", "color");
      check(".sd-password-dots", 4.5, "text", "color");
      check(".sd-pill-dark", 4.5, "text", "color");
      check(".sd-score-ring-value", 4.5, "text", "color");
      // Icons and meaningful graphics: WCAG 1.4.11 non-text contrast.
      check(".sd-hero-card .sd-icon-btn", 3, "graphic", "color");
      check(".sd-score-ring-fg", 3, "graphic", "stroke");

      return { failures, checked };
    });

    expect(result.checked).toBeGreaterThanOrEqual(7);
    expect(result.failures).toEqual([]);
  });
}
