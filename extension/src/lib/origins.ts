// C1 (work order 2027-01-02): extension-page checks must compare against the
// extension's OWN origin as reported by the browser, never a hard-coded
// scheme. Chrome extension pages are chrome-extension://<id>/..., Firefox
// pages are moz-extension://<uuid>/... — a hard-coded "chrome-extension://"
// prefix ignores every Firefox popup message (the popup stays empty).
import browser from "webextension-polyfill";

/** True when `url` is a page of THIS extension, in any browser scheme.
 *  With `exactPath`, the URL must be exactly this extension's page at that
 *  path (e.g. "offscreen.html") — no suffix or prefix tricks: a check that
 *  only looks at how a URL ends accepts pages that merely end the same way. */
export function isOwnExtensionUrl(url: unknown, exactPath?: string): url is string {
  if (typeof url !== "string") return false;
  if (exactPath !== undefined) return url === browser.runtime.getURL(exactPath);
  return url.startsWith(browser.runtime.getURL(""));
}