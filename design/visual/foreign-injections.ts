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
// 1. blockForeignInjections — a route interceptor that aborts requests to
//    the injection domain and strips cross-origin <script src> tags from
//    HTML responses before the page parses them.
// 2. assertNoForeignElements — a DOM check that fails the test if anything
//    outside #storybook-root (and Storybook's own allowlisted
//    infrastructure) is present: html-level divs, foreign script srcs,
//    pseudo-element badges, fixed/absolute overlays. Shadow roots are
//    pierced so hidden hosts cannot slip through.
import { expect, type Page } from "@playwright/test";

export async function blockForeignInjections(page: Page): Promise<void> {
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = req.url();
    if (url.includes("injections.adguard.org")) return route.abort();
    if (req.resourceType() !== "document") return route.continue();
    const response = await route.fetch();
    const body = await response.text();
    // The test page must only run its own origin's scripts. Strip any
    // <script src> tag whose target origin differs from the document's.
    const docOrigin = new URL(url).origin;
    const cleaned = body.replace(/<script\b[^>]*?\bsrc="([^"]*)"[^>]*>\s*<\/script>/gi, (match, src: string) => {
      try {
        return new URL(src, url).origin === docOrigin ? match : "";
      } catch {
        return match;
      }
    });
    return route.fulfill({ response, body: cleaned });
  });
}

export async function findForeignElements(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const root = document.getElementById("storybook-root");
    const origin = location.origin;
    // Storybook's own preview-iframe infrastructure ships with Storybook
    // itself and is allowlisted by exact id / class.
    const storybookIds = new Set(["storybook-docs", "storybook-highlights-root", "storybook-a11y-vision-filters"]);
    const isStorybookInfra = (el: Element) =>
      storybookIds.has(el.id) || el.classList.contains("sb-wrapper");
    const describe = (el: Element) =>
      `<${el.tagName.toLowerCase()} id=${el.id} class=${String(el.className).slice(0, 60)}>`;
    // The page skeleton and head metadata are the document's own.
    const structural = new Set(["HTML", "HEAD", "BODY"]);
    const headMetadata = new Set(["META", "TITLE", "BASE"]);
    const walk = (el: Element, inRoot: boolean, inInfra: boolean, inHead: boolean) => {
      const infra = inInfra || isStorybookInfra(el);
      const rootNow = inRoot || el === root;
      const headNow = inHead || el.tagName === "HEAD";
      const tag = el.tagName;
      let trusted = rootNow || infra || structural.has(tag);
      if (headNow && (headMetadata.has(tag) || tag === "NOSCRIPT")) trusted = true;
      if (tag === "SCRIPT" || tag === "LINK") {
        // External scripts and links are judged by where they load from.
        // Inline scripts and styles are the document's own (Storybook's
        // iframe.html carries inline scripts in <head> and <body>); any DOM
        // artifact an injected script creates is caught by the
        // foreign-element rule below.
        const ref = tag === "SCRIPT" ? (el as HTMLScriptElement).src : (el as HTMLLinkElement).href;
        if (ref) {
          let refOrigin = "";
          try {
            refOrigin = new URL(ref, location.href).origin;
          } catch {
            refOrigin = "";
          }
          trusted = refOrigin === origin;
          if (!trusted) out.push(`foreign ${tag.toLowerCase()} ${describe(el)} ref=${ref.slice(0, 120)}`);
        } else {
          trusted = true;
        }
      }
      if (!trusted && tag !== "SCRIPT" && tag !== "LINK" && tag !== "STYLE") {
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
