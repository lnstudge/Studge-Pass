// E7: keep third-party injections out of the test browser and fail the test
// if any foreign element reaches the page.
//
// Proven on the dev PC (2026-12-28): AdGuard for Windows filters even
// localhost HTTP traffic and modifies every HTML response. `curl
// http://127.0.0.1:6006/iframe.html?...` returns extra
// <script src="//injections.adguard.org?...name=AdGuard%20Assistant...">
// tags; the Assistant script appends <div data-adguard-assistant-button> to
// <html> itself (outside <body>) and paints a floating green shield badge at
// the bottom-right corner via injected CSS. That badge ended up baked into
// committed snapshots (entered at 5b38fa7) and into evidence screenshots.
// The badge survives wiping document.body entirely and is absent on
// about:blank and data: URLs — it comes from the network-level injection,
// not from the page, Storybook, or any browser extension (Playwright's
// bundled Chromium loads no extensions anyway).
//
// The dev machine's AdGuard is NOT touched. Only the test browser is
// protected, in two layers:
// 1. blockForeignInjections — execution prevention at the network level:
//    script and stylesheet requests must come from the page's own origin
//    (compared after parsing the URL — no substring checks, no HTML
//    rewriting). The injected Assistant script never loads, so it never
//    runs and never adds its div.
// 2. assertNoForeignElements — artifact detection at the DOM level: fails
//    the test if anything outside #storybook-root (and Storybook's own
//    allowlisted infrastructure) is present — html-level divs (the
//    Assistant vector), pseudo-element badges, fixed/absolute overlays.
//    Shadow roots are pierced so hidden hosts cannot slip through.
//    Script/link refs are deliberately NOT judged here: layer 1 already
//    prevents foreign code from executing, and the tags AdGuard leaves in
//    the HTML are inert. Any DOM artifact an injected script creates is
//    still caught by the element rule below.
import { expect, type Page } from "@playwright/test";

export async function blockForeignInjections(page: Page): Promise<void> {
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
      // data:/blob: URLs parse with origin "null" and are aborted too —
      // the design loads all scripts and styles from its own origin.
      if (documentOrigin !== null && origin !== documentOrigin) return route.abort();
    }
    return route.continue();
  });
}

export async function findForeignElements(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const root = document.getElementById("storybook-root");
    // Storybook's own preview-iframe infrastructure ships with Storybook
    // itself and is allowlisted by exact id / class.
    const storybookIds = new Set(["storybook-docs", "storybook-highlights-root", "storybook-a11y-vision-filters"]);
    const isStorybookInfra = (el: Element) =>
      storybookIds.has(el.id) || el.classList.contains("sb-wrapper");
    const describe = (el: Element) =>
      `<${el.tagName.toLowerCase()} id=${el.id} class=${String(el.className).slice(0, 60)}>`;
    // The page skeleton and head metadata are the document's own; scripts,
    // styles and links are inert under layer 1 (foreign ones never load).
    const structural = new Set(["HTML", "HEAD", "BODY", "SCRIPT", "STYLE", "LINK", "NOSCRIPT"]);
    const headMetadata = new Set(["META", "TITLE", "BASE"]);
    const walk = (el: Element, inRoot: boolean, inInfra: boolean, inHead: boolean) => {
      const infra = inInfra || isStorybookInfra(el);
      const rootNow = inRoot || el === root;
      const headNow = inHead || el.tagName === "HEAD";
      const tag = el.tagName;
      const trusted =
        rootNow || infra || structural.has(tag) || (headNow && headMetadata.has(tag));
      if (!trusted) {
        out.push(`foreign element ${describe(el)}`);
        // A badge can be painted by a pseudo-element rather than a child.
        for (const pe of ["::before", "::after"] as const) {
          const cs = getComputedStyle(el, pe);
          const hasContent =
            !!cs.content && cs.content !== "none" && cs.content !== '""' && cs.content !== "normal";
          const hasBg = !!cs.backgroundImage && cs.backgroundImage !== "none";
          if (hasContent || hasBg) {
            out.push(`foreign pseudo ${describe(el)}${pe} content=${String(cs.content).slice(0, 40)}`);
          }
        }
      }
      for (const child of Array.from(el.children)) walk(child, rootNow, infra, headNow);
      const shadow = (el as HTMLElement).shadowRoot;
      if (shadow) for (const child of Array.from(shadow.children)) walk(child, rootNow, infra, headNow);
    };
    walk(document.documentElement, false, false, false);
    return out;
  });
}

export async function assertNoForeignElements(page: Page): Promise<void> {
  const foreign = await findForeignElements(page);
  expect(foreign, "foreign element(s) in the page: " + foreign.join("; ")).toEqual([]);
}
