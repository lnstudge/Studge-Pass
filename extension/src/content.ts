// Content script (isolated world). It detects login/signup/change/multistep
// forms and reports them to the background worker, and it performs fills only
// when the background sends credentials for THIS frame's origin (the origin
// comes from the browser's sender info, never from page data — AGENTS.md
// rule 11). It never renders any UI into the page: no fill or save prompt is
// ever drawn in page-controlled DOM (DEF CON 33 / SPEC §12.2).
import browser from "webextension-polyfill";
import { allForms, bestLoginForm, detectEmailOnlyForm, detectForm, fillForm } from "./lib/forms";
import type { FormInfo, Msg } from "./lib/messages";
import { fromWire, toWire } from "./lib/webauthn";

document.documentElement.dataset.studgeCs = "1";

function report(type: "form-detected" | "form-submitted", form: FormInfo): void {
  // No origin in the body: the worker derives it from the browser's sender
  // data (senderOrigin), never from page-controlled message content.
  const msg: Msg = { type, frameId: window === window.top ? 0 : -1, form };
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

// ----- Phase 9 passkey bridge -----
// MAIN-world script -> this isolated world -> background worker. The page's
// postMessage is accepted only from the same window+origin; the worker's
// response is posted back only to the same window+origin. Options cross the
// runtime boundary as JSON-safe wire form (ArrayBuffers <-> { __b64 }).
window.addEventListener("message", (event) => {
  if (event.source !== window || event.origin !== location.origin) return;
  const data = event.data as { source?: string; dir?: string; id?: string; method?: string; options?: unknown } | null;
  if (!data || data.source !== "studge-pass" || data.dir !== "req") return;
  if (typeof data.id !== "string" || (data.method !== "create" && data.method !== "get")) return;
  const msg: Msg = {
    type: "webauthn-request",
    id: data.id,
    method: data.method,
    options: toWire(data.options),
  };
  void browser.runtime
    .sendMessage(msg)
    .then((res) => {
      const r = res as { type?: string; id?: string; ok?: boolean; result?: unknown; error?: string; fallback?: boolean } | null;
      if (!r || r.id !== data.id || (r.type !== "webauthn-response" && r.type !== "error")) return;
      window.postMessage(
        { source: "studge-pass", dir: "res", id: data.id, ok: r.ok, result: r.result ? fromWire(r.result) : undefined, error: r.error, fallback: r.fallback },
        location.origin,
      );
    })
    .catch(() => {
      window.postMessage(
        { source: "studge-pass", dir: "res", id: data.id, ok: false, error: "background unreachable" },
        location.origin,
      );
    });
});

browser.runtime.onMessage.addListener((raw: unknown) => {
  const msg = raw as { type?: string; id?: string; ok?: boolean; result?: unknown; error?: string; fallback?: boolean };
  if (!msg || msg.type !== "webauthn-response" || typeof msg.id !== "string") return;
  window.postMessage(
    {
      source: "studge-pass",
      dir: "res",
      id: msg.id,
      ok: msg.ok,
      result: msg.result ? fromWire(msg.result) : undefined,
      error: msg.error,
      fallback: msg.fallback,
    },
    location.origin,
  );
});
