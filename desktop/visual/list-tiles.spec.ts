// Part L2 (PROMPT-2027-01-01b): the letter tiles in the desktop vault list
// must be VISIBLE. In the design export the rows sit directly on the page
// background with thin lines between them and the tiles are white; before
// the fix the list was a raised card that is white in light mode, so the
// white tiles disappeared into it (white on white). Measured on the REAL
// App component (mock IPC, demo data only) in both themes. Runs under
// playwright.preview.config.ts only (needs the --mode preview build).
import { test, expect, type Page } from "@playwright/test";

// E7 (same vector as preview-shots.spec.ts): AdGuard for Windows filters
// even localhost HTTP on this dev PC and injects an Assistant script.
// Abort cross-origin script/stylesheet requests so it never loads.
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
  await expect(page.locator(".sd-vault-row").first()).toBeVisible();
  expect(errors, errors.join("\n")).toEqual([]);
}

for (const theme of ["light", "dark"] as const) {
  test(`list tiles are visible on the page background [${theme}]`, async ({ page }) => {
    await unlock(page, theme);
    const m = await page.evaluate(() => {
      const parse = (s: string) => {
        const match = s.match(/rgba?\(([^)]+)\)/);
        if (!match) return { r: 0, g: 0, b: 0, a: 0 };
        const p = match[1].split(",").map((x) => parseFloat(x.trim()));
        return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
      };
      // Effective background: composite background-colors from the element
      // upwards until an opaque one is found.
      const effectiveBg = (el: Element) => {
        let acc = { r: 255, g: 255, b: 255, a: 1 };
        const stack: { r: number; g: number; b: number; a: number }[] = [];
        let node: Element | null = el;
        while (node) {
          const bg = parse(getComputedStyle(node).backgroundColor);
          if (bg.a > 0) stack.push(bg);
          if (bg.a >= 1) break;
          node = node.parentElement;
        }
        for (let i = stack.length - 1; i >= 0; i--) {
          const f = stack[i];
          acc = {
            r: f.r * f.a + acc.r * (1 - f.a),
            g: f.g * f.a + acc.g * (1 - f.a),
            b: f.b * f.a + acc.b * (1 - f.a),
            a: 1,
          };
        }
        return acc;
      };
      const hex = (c: { r: number; g: number; b: number }) =>
        `#${[c.r, c.g, c.b].map((v) => Math.round(v).toString(16).padStart(2, "0")).join("")}`;
      const row = document.querySelector(".sd-vault-row");
      const tile = row?.querySelector(".sd-avatar");
      const list = document.querySelector(".sd-list");
      const wrappers = document.querySelectorAll(".sd-list > *");
      if (!row || !tile || !list || wrappers.length < 2) return null;
      // The thin line between two rows (::before on every wrapper but the first).
      const divider = getComputedStyle(wrappers[1], "::before");
      return {
        tileBg: hex(parse(getComputedStyle(tile).backgroundColor)),
        tileFg: hex(parse(getComputedStyle(tile).color)),
        // What is painted BEHIND the rows: the list's own background
        // composited with its ancestors (rows themselves are transparent
        // except hover/selected states, so the list is the right probe).
        behindRows: hex(effectiveBg(list)),
        dividerHeight: divider.height,
        dividerColor: divider.backgroundColor,
      };
    });
    expect(m, "row, tile, list and at least two rows must exist").not.toBeNull();
    // The tile itself is white in both themes, as in the design.
    expect(m!.tileBg).toBe("#ffffff");
    // The letters on the tile are dark (readable on the white tile).
    expect(m!.tileFg).not.toBe("#ffffff");
    // The rows sit on the PAGE background, not on a raised card: in light
    // mode that is #f5f5f1 (not white), in dark mode #141517 (not #202124).
    // Before the fix the light-mode list was a white card and the white
    // tiles were invisible against it.
    const pageBg = theme === "light" ? "#f5f5f1" : "#141517";
    expect(m!.behindRows, `rows must sit on the page background ${pageBg}`).toBe(pageBg);
    // The white tile must be distinguishable from what is behind it.
    expect(m!.tileBg).not.toBe(m!.behindRows);
    // Thin lines between the rows (1px, the line colour, not transparent).
    expect(m!.dividerHeight).toBe("1px");
    expect(m!.dividerColor).not.toBe("rgba(0, 0, 0, 0)");
    expect(m!.dividerColor).not.toBe("transparent");
  });
}
