// Content script (isolated world). It detects login/signup/change/multistep
// forms and reports them to the background worker, and it performs fills only
// when the background sends credentials for THIS frame's origin (the origin
// comes from the browser's sender info, never from page data — AGENTS.md
// rule 11). It never renders any UI into the page: no fill or save prompt is
// ever drawn in page-controlled DOM (DEF CON 33 / SPEC §12.2).
import browser from "webextension-polyfill";
import { allForms, bestLoginForm, detectEmailOnlyForm, detectForm, fillForm } from "./lib/forms";
import type { FormInfo, Msg } from "./lib/messages";

const origin = location.origin;
document.documentElement.dataset.studgeCs = "1";

function report(type: "form-detected" | "form-submitted", form: FormInfo): void {
  const msg: Msg = { type, origin, frameId: window === window.top ? 0 : -1, form };
  // frameId is filled in by the browser on the sender side; we send what we
  // know and let the worker read sender.frameId (authoritative).
  void browser.runtime.sendMessage(msg).catch(() => undefined);
}

function scan(): void {
  for (const form of allForms(document)) {
    const info = detectForm(form) ?? detectEmailOnlyForm(form);
    if (info) report("form-detected", info);
  }
}

// Observe DOM changes (SPA login forms appear after page load).
const observer = new MutationObserver(() => scan());
observer.observe(document.documentElement, { childList: true, subtree: true });

for (const form of allForms(document)) {
  form.addEventListener("submit", () => {
    const info = detectForm(form);
    if (info && info.hasPassword) {
      // Capture the password at submit time, in the isolated world, and send
      // it to the worker only; the popup never sees it.
      const pw = Array.from(form.querySelectorAll<HTMLInputElement>('input[type="password"]')).find(
        (p) => p.value.length > 0,
      );
      report("form-submitted", { ...info, password: pw?.value ?? "" });
    }
  });
}

scan();

// Fire-and-forget: return undefined so the polyfill does not hold the message
// channel open (the background does not need a response).
browser.runtime.onMessage.addListener((raw: unknown) => {
  const msg = raw as { type?: string; username?: string; password?: string };
  if (!msg || msg.type !== "fill") return;
  // The background only sends "fill" to a frame whose own origin matched the
  // item in Rust core; we fill the best login form on this page.
  const form = bestLoginForm(document);
  if (form) fillForm(form, msg.username ?? "", msg.password ?? "");
});
