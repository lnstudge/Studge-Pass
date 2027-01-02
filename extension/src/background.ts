// Background service worker: the only place where the unlocked session
// (core-wasm) lives. Content scripts and the popup are secret-less by
// default; secrets are delivered per fill, only to a frame whose own origin
// matched the item in Rust core (AGENTS.md rule 11, THREAT_MODEL R-0801).
//
// Locking: manual lock, chrome.idle (configurable), an alarms tick, and
// worker restart (browser kills the worker -> session is gone -> locked).
import browser from "webextension-polyfill";
import { loadCore, type Core } from "./lib/wasm";
import {
  loadKeys,
  loadSettings,
  loadStoreSnapshot,
  saveKeys,
  saveSettings,
  saveStoreSnapshot,
  type Settings,
} from "./lib/store";
import { isValidSender, senderOrigin, type FillRequest, type Msg } from "./lib/messages";
import { isOwnExtensionUrl } from "./lib/origins";
import { armCopyPersistent, clearArmed, clearOnLock, restoreArmed, type ArmedSnapshot, type ClipboardIo } from "./lib/clipboard";
import { runBreachCheck, HIBP_PERMISSION } from "./lib/hibp";
import { tokens } from "@studge/design/tokens";
import {
  allowCredentialIds,
  b64urlEncode,
  challengeOf,
  excludeCredentialIds,
  prfSaltOf,
  rpIdOf,
  userOf,
  uvRequired,
  wantsPrf,
  type WAPending,
} from "./lib/webauthn";

let core: Core | null = null;
let settings: Settings | null = null;
let lastActivity = Date.now();
let pendingSave: { tabId: number; origin: string; username: string; url: string; password: string } | null = null;
// Last tab where a login form was seen; used as the popup's context when the
// active tab is an extension page (e.g. the popup opened as a tab in tests).
let lastFormTab: { tabId: number; url: string; origin: string } | null = null;

async function persistStore(): Promise<void> {
  if (!core) return;
  await saveStoreSnapshot(core.export_store());
}

async function ensureCore(): Promise<Core> {
  if (!core) {
    core = await loadCore();
    const snap = await loadStoreSnapshot();
    if (snap) core.import_store(snap);
  }
  return core;
}

async function unlockWithStoredKeys(password: string): Promise<boolean> {
  const c = await ensureCore();
  const keys = await loadKeys();
  if (!keys?.secretKey || !keys.deviceSeed) return false;
  try {
    const status = c.unlock(password, keys.secretKey) as { unlocked: boolean };
    if (!status.unlocked) return false;
    c.set_device_seed(keys.deviceSeed);
    return true;
  } catch {
    return false;
  }
}

async function refreshBadge(): Promise<void> {
  const c = core;
  if (!c) return;
  try {
    const status = c.status() as { unlocked: boolean; item_count: number };
    if (pendingSave && status.unlocked) {
      await browser.action.setBadgeText({ text: "!" });
      await browser.action.setBadgeBackgroundColor({ color: tokens.color.accentText });
    } else {
      await browser.action.setBadgeText({ text: "" });
    }
  } catch {
    /* badge is cosmetic */
  }
}

async function currentTabContext(): Promise<{ tabId: number; url: string; origin: string } | null> {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) return null;
  try {
    return { tabId: tab.id, url: tab.url, origin: new URL(tab.url).origin };
  } catch {
    return null;
  }
}

/// Fill `itemId` into a specific frame. The frame's own origin (from the
/// sender/tab, never from page data) must match the item via core; a
/// cross-origin (iframe) fill additionally requires the explicit confirmation
/// flag from the popup, which names the iframe origin in its UI.
async function fillIntoFrame(req: FillRequest, itemId: string): Promise<{ ok: boolean; error?: string }> {
  const c = await ensureCore();
  let status: { unlocked: boolean };
  try {
    status = c.status() as { unlocked: boolean };
  } catch {
    return { ok: false, error: "locked" };
  }
  if (!status.unlocked) return { ok: false, error: "locked" };

  const originUrl = `${req.origin}/`;
  const matches = c.matches_for_url(originUrl) as { host: string; items: { id: string }[] };
  const item = matches.items.find((i) => i.id === itemId);
  if (!item) return { ok: false, error: "no match for this origin" };

  // Cross-origin iframe: top frame is frameId 0. Filling a non-top frame
  // whose origin differs from the tab's origin requires the confirmation.
  const tab = await browser.tabs.get(req.tabId).catch(() => null);
  const tabOrigin = tab?.url ? new URL(tab.url).origin : req.origin;
  if (req.frameId !== 0 && req.origin !== tabOrigin && !req.confirmCrossOrigin) {
    return { ok: false, error: `cross-origin iframe ${req.origin} needs confirmation` };
  }

  const username = c.reveal_field(itemId, "username");
  const password = c.reveal_field(itemId, "password");
  const payload = { username, password };
  // One-shot: wipe JS copies as soon as the content script acks.
  try {
    await browser.tabs.sendMessage(req.tabId, { type: "fill", ...payload, frameId: req.frameId }, { frameId: req.frameId });
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e) };
  } finally {
    // Best-effort clear of the locals (JS strings cannot be zeroized).
    void payload;
  }
}

async function hibpPermissionGranted(): Promise<boolean> {
  return browser.permissions.contains(HIBP_PERMISSION);
}

async function handleCommand(command: string): Promise<void> {
  if (command !== "fill-best-match") return;
  const ctx = await currentTabContext();
  if (!ctx) return;
  const c = await ensureCore();
  const status = c.status() as { unlocked: boolean };
  if (!status.unlocked) {
    await browser.action.openPopup().catch(() => undefined);
    return;
  }
  const matches = c.matches_for_url(`${ctx.origin}/`) as { items: { id: string }[] };
  const best = matches.items[0];
  if (!best) return;
  await fillIntoFrame(
    { tabId: ctx.tabId, frameId: 0, origin: ctx.origin, itemId: best.id, confirmCrossOrigin: false },
    best.id,
  );
}

browser.runtime.onInstalled.addListener(() => {
  browser.contextMenus.create({
    id: "fill-best-match",
    title: "Fill best-matching login",
    contexts: ["page", "editable"],
  });
});

browser.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "fill-best-match" || !tab?.id || !tab.url) return;
  let origin: string;
  try {
    origin = new URL(tab.url).origin;
  } catch {
    return;
  }
  const c = await ensureCore();
  const status = c.status() as { unlocked: boolean };
  if (!status.unlocked) return;
  const matches = c.matches_for_url(`${origin}/`) as { items: { id: string }[] };
  const best = matches.items[0];
  if (!best) return;
  await fillIntoFrame(
    { tabId: tab.id, frameId: 0, origin, itemId: best.id, confirmCrossOrigin: false },
    best.id,
  );
});

browser.commands.onCommand.addListener((command) => {
  void handleCommand(command);
});

// ----- auto-lock -----

browser.alarms.create("studge-lock-tick", { periodInMinutes: 1 });
browser.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === CLIP_ALARM) {
    await clearArmedClipboardIfDue();
    return;
  }
  if (alarm.name !== "studge-lock-tick") return;
  for (const [id, p] of pendingWA) {
    if (Date.now() > p.expiresAt) pendingWA.delete(id);
  }
  const s = settings ?? (await loadSettings());
  if (Date.now() - lastActivity >= s.autoLockMinutes * 60_000) {
    await doLock();
  }
});

browser.idle.onStateChanged.addListener(async (state) => {
  const s = settings ?? (await loadSettings());
  if ((state === "idle" || state === "locked") && s.autoLockMinutes > 0) {
    // Only lock on idle when the user has been idle for at least the
    // configured threshold (idle queryState granularity is 15s+).
    if (Date.now() - lastActivity >= s.autoLockMinutes * 60_000) {
      await doLock();
    }
  }
});

async function doLock(): Promise<void> {
  // C5 (2027-01-02): lock the vault FIRST — core.lock() before any
  // clipboard I/O — so locking never waits for the clipboard and the
  // vault is never left unlocked while a busy clipboard is awaited. A
  // copy that started before the lock re-checks `unlocked` right before
  // its write (see copy-secret), so nothing is written after the lock.
  if (core) {
    try {
      core.lock();
    } catch {
      /* already locked */
    }
  }
  // S3 C5: a copied secret must not survive the lock — clear the
  // clipboard after the vault is locked (compare-then-clear), then drop
  // the session. Chrome: the offscreen document owns the armed copy;
  // Firefox: this page does.
  if (hasOffscreen) {
    await clearOffscreenOnLock();
  } else {
    await clearOnLock(clipboardIo);
    // C2: the durable countdown state goes too — the key and hash must not
    // outlive the lock in storage.session.
    await clearDurableArmedState();
  }
  if (!core) return;
  await refreshBadge();
}

// ----- S3 C5: background-owned clipboard (countdown out of the popup) -----
//
// Chrome MV3: the service worker has no DOM, so clipboard I/O goes through
// an offscreen document (reason CLIPBOARD) that owns the countdown, the
// keyed hash and the clipboard I/O — it outlives the worker, whose own
// timers die when Chrome kills it after ~30 s idle. Firefox: the background
// page is a document and uses navigator.clipboard directly (clipboardWrite /
// clipboardRead permissions, no focus needed — MDN "Interact with the
// clipboard"). The keyed hash stays in memory only, never in storage.

interface OffscreenCapable {
  offscreen?: {
    createDocument(o: { url: string; reasons: string[]; justification: string }): Promise<void>;
    closeDocument?(): Promise<void>;
  };
  runtime: {
    getURL(path: string): string;
    getContexts?(o: { contextTypes: string[] }): Promise<{ documentUrl: string }[]>;
  };
}

const chromeApi = (globalThis as { chrome?: OffscreenCapable }).chrome;
const hasOffscreen = typeof chromeApi?.offscreen?.createDocument === "function";

let offscreenReady: Promise<void> | null = null;
// C6: the epoch of the last arm sent to the offscreen document and
// whether an arm is in flight — the worker closes the document on an
// offscreen-idle message only when the settled epoch matches the last
// arm and no arm is in flight, so a close can never kill a newer copy's
// countdown.
let lastOffscreenArmEpoch: number | null = null;
let offscreenArmInFlight = false;

async function ensureOffscreen(): Promise<void> {
  if (!hasOffscreen || !chromeApi?.offscreen) return;
  if (offscreenReady) return offscreenReady;
  offscreenReady = (async () => {
    await chromeApi.offscreen!.createDocument({
      url: chromeApi.runtime.getURL("offscreen.html"),
      reasons: ["CLIPBOARD"],
      justification: "Copy secrets to the OS clipboard and clear them after the countdown.",
    });
  })().catch((e) => {
    if (/already exists|single offscreen/i.test(String(e))) {
      // A previous worker life created it; it is usable as is.
      offscreenReady = Promise.resolve();
      return;
    }
    offscreenReady = null;
    throw e;
  });
  return offscreenReady;
}

async function offscreenSend<T>(msg: Record<string, unknown>): Promise<T> {
  await ensureOffscreen();
  const res = (await browser.runtime.sendMessage({ target: "offscreen-clipboard", ...msg })) as
    | { ok?: boolean; text?: string; error?: string }
    | undefined;
  if (!res || res.ok !== true) throw new Error(res?.error ?? "offscreen clipboard refused");
  return res as T;
}

/** True when an offscreen document currently exists (without creating one). */
async function offscreenExists(): Promise<boolean> {
  if (!hasOffscreen || !chromeApi?.runtime.getContexts) return offscreenReady !== null;
  try {
    const contexts = await chromeApi.runtime.getContexts({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
    });
    return contexts.some((c) => isOwnExtensionUrl(c.documentUrl, "offscreen.html"));
  } catch {
    return offscreenReady !== null;
  }
}

/** Clear-on-lock for Chrome: only if a document exists — never create one
 *  just to clear (nothing can be armed without one). Best effort. */
async function clearOffscreenOnLock(): Promise<void> {
  if (!hasOffscreen) return;
  try {
    if (!(await offscreenExists())) return;
    await offscreenSend({ op: "clearNow" });
  } catch {
    // best effort — locking must never fail because of the clipboard
  }
}

const clipboardIo: ClipboardIo = {
  // Firefox background page (a document): direct Clipboard API. Chrome never
  // uses this object — its countdown lives in the offscreen document.
  write: (text: string) => navigator.clipboard.writeText(text),
  read: () => navigator.clipboard.readText(),
};

// ----- C2: Firefox durable clipboard countdown -----
// Firefox stops the background page after ~30 s without events and the
// page's timers and in-memory hash die with it (found on real Firefox 162:
// the copied password was still on the clip after 90 s with the popup
// closed). The countdown therefore ends via browser.alarms (browser-level,
// wakes the page) and the HMAC key + hash + end time live in
// browser.storage.session: in-memory only, never written to disk, and NOT
// readable by content scripts (MDN storage.session: access is limited to
// extension pages and service workers; content scripts get "Access to
// storage is not allowed from this context" unless setAccessLevel opens it
// up — this extension never calls setAccessLevel). The plaintext is never
// stored: only the key and the hash. Approved for the key and hash only.
const CLIP_ALARM = "studge-clipboard-clear";
const ARMED_STORAGE_KEY = "studge.clipboardArmed";

async function loadArmedSnapshot(): Promise<ArmedSnapshot | null> {
  const got = await browser.storage.session.get(ARMED_STORAGE_KEY);
  return (got[ARMED_STORAGE_KEY] as ArmedSnapshot | undefined) ?? null;
}

async function saveArmedSnapshot(s: ArmedSnapshot | null): Promise<void> {
  if (s === null) await browser.storage.session.remove(ARMED_STORAGE_KEY);
  else await browser.storage.session.set({ [ARMED_STORAGE_KEY]: s });
}

async function clearDurableArmedState(): Promise<void> {
  try {
    await saveArmedSnapshot(null);
  } catch {
    /* best effort */
  }
  try {
    await browser.alarms.clear(CLIP_ALARM);
  } catch {
    /* best effort */
  }
}

/** C2: run at page start and when the countdown alarm fires. If the end
 *  time has passed, clear at once (compare-then-clear: a later user copy is
 *  never wiped) and delete the snapshot after the clear. If it has not
 *  passed yet (early alarm), re-arm for the remaining time. */
export async function clearArmedClipboardIfDue(): Promise<void> {
  let snap: ArmedSnapshot | null = null;
  try {
    snap = await loadArmedSnapshot();
  } catch {
    return; // storage unavailable: nothing durable to clear
  }
  if (snap === null) return;
  if (Date.now() < snap.endsAt) {
    try {
      await browser.alarms.create(CLIP_ALARM, { when: snap.endsAt });
    } catch {
      /* best effort */
    }
    return;
  }
  try {
    await restoreArmed(snap);
    await clearArmed(clipboardIo);
  } finally {
    // Delete the key and hash after the clear (whether it cleared or the
    // clip no longer held our copy — the armed copy is over either way).
    try {
      await saveArmedSnapshot(null);
    } catch {
      /* best effort */
    }
  }
}

// Page start: if the page was stopped and starts again past the end time,
// clear at once (C2).
void clearArmedClipboardIfDue();

// Any validated message counts as user activity.
function touch(): void {
  lastActivity = Date.now();
}

/** Test hook: the last user-activity timestamp (C6 auto-lock tests). */
export function lastActivityForTests(): number {
  return lastActivity;
}

// ----- Phase 9 passkeys (WebAuthn interception) -----
// A MAIN-world script wraps navigator.credentials.create/get and forwards the
// page's request here through the content script. SECURITY (R-0901): the
// origin used for every decision is the browser-reported sender origin,
// never page data; clientDataJSON is built HERE from that origin; rpId is
// re-validated in Rust core (rp_id_allowed: https only, loopback exception,
// registrable-suffix rule via the PSL) before any key is touched. UV
// "required" falls back to the platform authenticator (a software authenticator
// cannot do UV). With zero matching passkeys a get() falls back too, so the
// site's security-key flow still works.

interface PendingWA {
  id: string;
  tabId: number;
  frameId: number;
  origin: string;
  method: "create" | "get";
  options: unknown;
  rpId: string;
  expiresAt: number;
}

const pendingWA = new Map<string, PendingWA>();
let pickerWindowId: number | null = null;
const WA_PICKER_TTL_MS = 120_000;

function hostOfOrigin(origin: string): string {
  try {
    return new URL(origin).hostname; // no port: rpIds never contain one
  } catch {
    return "";
  }
}

function b64urlUtf8(text: string): string {
  return b64urlEncode(new TextEncoder().encode(text));
}

async function respondWA(
  p: PendingWA,
  payload: { ok: boolean; result?: unknown; error?: string; fallback?: boolean },
): Promise<void> {
  try {
    await browser.tabs.sendMessage(
      p.tabId,
      { type: "webauthn-response", id: p.id, ...payload },
      { frameId: p.frameId },
    );
  } catch {
    /* tab gone; nothing to do */
  }
}

async function openPicker(): Promise<void> {
  try {
    if (pickerWindowId !== null) {
      const w = await browser.windows.get(pickerWindowId).catch(() => null);
      if (w) {
        await browser.windows.update(pickerWindowId, { focused: true }).catch(() => undefined);
        return;
      }
      pickerWindowId = null;
    }
    const w = await browser.windows.create({
      url: browser.runtime.getURL("popup.html?picker=1"),
      type: "popup",
      width: 420,
      height: 560,
      focused: true,
    });
    pickerWindowId = w.id ?? null;
  } catch {
    pickerWindowId = null;
  }
}

browser.windows.onRemoved.addListener((id) => {
  if (id === pickerWindowId) pickerWindowId = null;
});

async function handleWebauthnRequest(
  msg: { id: string; method: "create" | "get"; options: unknown },
  sender: { id?: string; tab?: { id?: number }; frameId?: number; origin?: string; url?: string },
): Promise<unknown> {
  const c = await ensureCore();
  const origin = senderOrigin(sender);
  if (!origin || !isValidSender(sender, browser.runtime.id)) {
    return { type: "error", id: msg.id, error: "bad sender" };
  }
  const host = hostOfOrigin(origin);
  const rpId = rpIdOf(msg.options, host);
  if (!rpId) return { type: "error", id: msg.id, error: "not a publicKey request" };
  const challenge = challengeOf(msg.options);
  if (!challenge) return { type: "error", id: msg.id, error: "missing challenge" };
  // Core decides: https-only (loopback exception), registrable-suffix rule.
  if (!c.rp_id_allowed(`${origin}/`, rpId)) {
    return { type: "error", id: msg.id, error: "rpId not allowed for this origin" };
  }
  const status = c.status() as { unlocked: boolean };
  if (!status.unlocked) {
    return { type: "error", id: msg.id, error: "locked" };
  }
  if (uvRequired(msg.options)) {
    // Software authenticator cannot do user verification; let the browser's
    // platform authenticator handle it.
    return { type: "webauthn-response", id: msg.id, ok: true, fallback: true };
  }

  let candidates: WAPending["candidates"] = [];
  if (msg.method === "get") {
    const all = c.passkeys_for_rp(rpId) as WAPending["candidates"];
    const allow = allowCredentialIds(msg.options);
    const exclude = new Set(excludeCredentialIds(msg.options));
    candidates = all.filter((p) => {
      if (exclude.has(p.credential_id)) return false;
      if (allow && !allow.includes(p.credential_id)) return false;
      return true;
    });
    if (allow && candidates.length === 0) {
      return { type: "error", id: msg.id, error: "no matching passkey for allowCredentials" };
    }
    if (candidates.length === 0) {
      // No Studge Pass passkey for this rpId: fall back to the browser's
      // native implementation (security keys etc.).
      return { type: "webauthn-response", id: msg.id, ok: true, fallback: true };
    }
  }

  const p: PendingWA = {
    id: msg.id,
    tabId: sender.tab!.id,
    frameId: sender.frameId ?? 0,
    origin,
    method: msg.method,
    options: msg.options,
    rpId,
    expiresAt: Date.now() + WA_PICKER_TTL_MS,
  };
  pendingWA.set(p.id, p);
  await openPicker();
  return { type: "webauthn-queued", id: p.id };
}

async function handleWebauthnPick(
  id: string,
  choice: { type: "item"; itemId: string } | { type: "create" } | { type: "fallback" },
): Promise<unknown> {
  const c = await ensureCore();
  const p = pendingWA.get(id);
  if (!p) return { type: "error", error: "no such pending request" };
  pendingWA.delete(id);
  if (pickerWindowId !== null) {
    await browser.windows.remove(pickerWindowId).catch(() => undefined);
    pickerWindowId = null;
  }
  if (Date.now() > p.expiresAt) {
    await respondWA(p, { ok: false, error: "request expired" });
    return { type: "error", error: "request expired" };
  }
  if (choice.type === "fallback") {
    await respondWA(p, { ok: true, fallback: true });
    return { type: "ok" };
  }

  // clientDataJSON is built here, from the browser-reported origin. The page
  // never supplies it.
  const challenge = challengeOf(p.options);
  const cdj = JSON.stringify({
    type: p.method === "create" ? "webauthn.create" : "webauthn.get",
    challenge,
    origin: p.origin,
    crossOrigin: false,
  });
  const cdjB64 = b64urlUtf8(cdj);

  try {
    if (p.method === "create") {
      if (choice.type !== "create") throw new Error("bad choice");
      const user = userOf(p.options) ?? { id: "", name: "", displayName: "" };
      // Link the new passkey to the best-matching login for this origin.
      let link: string | null = null;
      const matches = c.matches_for_url(`${p.origin}/`) as { items: { id: string; kind: string }[] };
      const login = matches.items.find((i) => i.kind === "login");
      if (login) link = login.id;
      const created = c.create_passkey(
        `${p.origin}/`,
        p.rpId,
        user.id,
        user.name,
        user.displayName,
        link,
      ) as { item_id: string; credential_id: string; attestation_object: string };
      await persistStore();
      await respondWA(p, {
        ok: true,
        result: {
          kind: "attestation",
          id: created.credential_id,
          rawId: created.credential_id,
          clientDataJSON: cdjB64,
          attestationObject: created.attestation_object,
        },
      });
      return { type: "ok" };
    }
    if (choice.type !== "item") throw new Error("bad choice");
    const assertion = c.sign_assertion(
      choice.itemId,
      p.rpId,
      `${p.origin}/`,
      cdj,
      false,
      wantsPrf(p.options),
      prfSaltOf(p.options),
    ) as {
      credential_id: string;
      user_handle: string;
      authenticator_data: string;
      signature: string;
      prf?: string;
    };
    await respondWA(p, {
      ok: true,
      result: {
        kind: "assertion",
        id: assertion.credential_id,
        rawId: assertion.credential_id,
        clientDataJSON: cdjB64,
        authenticatorData: assertion.authenticator_data,
        signature: assertion.signature,
        userHandle: assertion.user_handle,
        prf: assertion.prf,
      },
    });
    return { type: "ok" };
  } catch (e) {
    await respondWA(p, { ok: false, error: String(e) });
    return { type: "error", error: String(e) };
  }
}

// ----- messaging -----
// ONE listener for every inbound message. Validation (R-0801): sender.id must
// be this extension. Content-script messages (form-detected, form-submitted)
// additionally require a browser-reported tab, frameId and http(s) origin.
// Popup/worker messages (unlock, fill, ...) have no tab; a fill then names
// the target tab explicitly, and the secret is only released if that tab's
// origin matches the item in Rust core.

const CONTENT_TYPES = new Set(["form-detected", "form-submitted", "webauthn-request"]);

interface Sender {
  id?: string;
  tab?: { id?: number };
  frameId?: number;
  origin?: string;
  url?: string;
}
// webextension-polyfill: an async listener returning the response value is
// the supported pattern for onMessage (returning `true` is not reliable with
// the polyfill in a module service worker).
browser.runtime.onMessage.addListener((async (raw: unknown, sender: Sender) => {
  try {
  const msg = raw as Msg & { tabId?: number; frameId?: number };
  if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return { type: "error", error: "bad message" };
  if (sender.id !== browser.runtime.id) return undefined; // foreign extension/page: ignore
  // C6: "clipboard-clear" and "offscreen-idle" come from the offscreen
  // document at countdown end / settle — automatic clears, not user
  // activity. They must not reset the auto-lock timer.
  if (msg.type !== "clipboard-clear" && msg.type !== "offscreen-idle") touch();

  const isContent = CONTENT_TYPES.has(msg.type);
  if (isContent) {
    // Content-script message: must come from a real frame.
    if (!isValidSender(sender, browser.runtime.id)) return undefined;
  } else if (!isOwnExtensionUrl(sender.url)) {
    // Extension-page message must come from one of THIS extension's own
    // pages — any browser scheme (C1: chrome-extension:// in Chrome,
    // moz-extension:// in Firefox; a hard-coded prefix ignored Firefox).
    return undefined;
  }
  const origin = senderOrigin(sender);

  {
    const c = await ensureCore();
    switch (msg.type) {
      case "popup-ready": {
        return { type: "status", status: c.status() };
      }
      case "get-context": {
        let ctx = await currentTabContext();
        if (ctx && !ctx.origin.startsWith("http")) ctx = lastFormTab;
        if (!ctx) ctx = lastFormTab;
        const status = c.status();
        // matches_for_url only accepts http(s) origins; the active tab may be
        // an extension page (e.g. the popup itself opened as a tab).
        const isHttp = ctx?.origin.startsWith("http") ?? false;
        const matches =
          ctx && isHttp && (status as { unlocked: boolean }).unlocked
            ? c.matches_for_url(`${ctx.origin}/`)
            : { host: ctx && isHttp ? new URL(ctx.url).host : "", items: [] };
        return { type: "context", tab: ctx, status, matches, pendingSave };
      }
      case "form-detected": {
        if (isContent && isValidSender(sender, browser.runtime.id) && origin) {
          lastFormTab = { tabId: sender.tab!.id, url: sender.url ?? origin, origin };
        }
        return { type: "ok" };
      }
      case "form-submitted": {
        if (isContent && origin && isValidSender(sender, browser.runtime.id)) {
          const form = (msg as unknown as { form: { hasPassword: boolean; username: string; password?: string } }).form;
          if (origin) lastFormTab = { tabId: sender.tab!.id, url: sender.url ?? origin, origin };
          if (form.hasPassword) {
            pendingSave = {
              tabId: sender.tab!.id,
              origin,
              username: form.username,
              url: sender.url ?? origin,
              password: form.password ?? "",
            };
            await refreshBadge();
          }
        }
        return { type: "ok" };
      }
      case "fill": {
        // Resolve the target tab: content scripts fill their own, the popup
        // names the tab it is showing context for.
        let tabId: number | null = null;
        let frameId = 0;
        let targetOrigin: string | null = null;
        if (isContent && isValidSender(sender, browser.runtime.id)) {
          tabId = sender.tab!.id;
          frameId = sender.frameId;
          targetOrigin = origin;
        } else {
          const named = msg.tabId;
          if (typeof named === "number" && named > 0) {
            // Without the "tabs" permission, tab.url is only visible for the
            // active tab, so the origin comes from the tab the content script
            // last reported a form on (lastFormTab), never from page data.
            if (lastFormTab && lastFormTab.tabId === named) {
              tabId = named;
              targetOrigin = lastFormTab.origin;
            } else {
              const t = await browser.tabs.get(named).catch(() => null);
              if (t?.id && t.url) {
                tabId = t.id;
                targetOrigin = new URL(t.url).origin;
              }
            }
          }
          if (typeof msg.frameId === "number") frameId = msg.frameId;
        }
        if (tabId === null || !targetOrigin) {
          return { type: "fill-result", ok: false, error: "no target tab" };
        }
        const res = await fillIntoFrame(
          {
            tabId,
            frameId,
            origin: targetOrigin,
            itemId: msg.itemId,
            confirmCrossOrigin: msg.confirmCrossOrigin === true,
          },
          msg.itemId,
        );
        return { type: "fill-result", ...res };
      }
      case "save-pending": {
        return { type: "pending", pending: pendingSave };
      }
      case "save-pending-confirm": {
        // Popup confirmed the save; the password came from the content script
        // and never crossed into the popup. Commit and wipe.
        const pending = pendingSave;
        pendingSave = null;
        await refreshBadge();
        if (!pending) {
          return { type: "error", error: "nothing to save" };
        }
        try {
          const host = (() => {
            try {
              return new URL(pending.url).host;
            } catch {
              return pending.origin;
            }
          })();
          c.add_item({
            kind: "login",
            fields: [
              ["title", host],
              ["username", pending.username],
              ["password", pending.password],
            ],
            urls: [pending.url],
            tags: [],
            favourite: false,
          });
          await persistStore();
          return { type: "saved" };
        } catch (e) {
          return { type: "error", error: String(e) };
        }
        break;
      }
      case "dismiss-pending": {
        pendingSave = null;
        await refreshBadge();
        return { type: "ok" };
      }
      case "lock-now": {
        await doLock();
        return { type: "status", status: c.status() };
      }
      case "offscreen-idle": {
        // C6: the offscreen document settled (cleared or no longer ours)
        // and nothing is waiting to be cleared there — close it. Only
        // when the settled epoch matches the last arm we sent and no arm
        // is in flight, so the close can never kill a newer copy's
        // countdown. Resetting offscreenReady lets the next copy recreate
        // the document.
        const epoch = (msg as unknown as { epoch?: number }).epoch;
        if (
          typeof epoch === "number" &&
          epoch === lastOffscreenArmEpoch &&
          !offscreenArmInFlight
        ) {
          try {
            await chromeApi?.offscreen?.closeDocument?.();
          } catch {
            /* already closed */
          }
          offscreenReady = null;
          lastOffscreenArmEpoch = null;
        }
        return { type: "ok" };
      }
      case "clipboard-clear": {
        // S3 C5: only the offscreen document may ask for this — it has just
        // compared the clip against its keyed hash and found our own copy.
        // The popup can never clear blindly through this path.
        // C1: exact comparison against our own offscreen.html — a check that
        // only looks at how the URL ends accepts pages that merely end the
        // same way.
        if (!isOwnExtensionUrl(sender.url, "offscreen.html")) {
          return { type: "error", error: "refused" };
        }
        // Chrome 157+: the worker's own Clipboard API write truly empties
        // the clip. Older Chrome has no worker clipboard — the offscreen
        // document falls back to its own mechanisms.
        const clip = (globalThis as { navigator?: { clipboard?: { writeText(t: string): Promise<void> } } })
          .navigator?.clipboard;
        if (!clip || typeof clip.writeText !== "function") {
          return { type: "error", error: "worker clipboard unavailable" };
        }
        try {
          await clip.writeText("");
          return { type: "ok" };
        } catch (e) {
          return { type: "error", error: String(e) };
        }
      }
      case "copy-secret": {
        // S3 C5: the popup delegates secret copies to the background so the
        // countdown clear survives the popup closing. Refuse while locked
        // (same rule as the desktop Rust side, S3 C3): nothing is written.
        const { value, seconds } = msg as unknown as { value?: string; seconds?: number };
        if (typeof value !== "string" || value.length === 0) {
          return { type: "error", error: "empty secret" };
        }
        if (!c.status().unlocked) {
          return { type: "error", error: "locked" };
        }
        try {
          const secs = typeof seconds === "number" && seconds > 0 ? seconds : 30;
          if (hasOffscreen) {
            // Chrome: the offscreen document writes, arms the countdown and
            // owns the keyed hash (it outlives this worker). C5: creating
            // the document can take a moment and a lock can land in
            // between — re-check `unlocked` AFTER it is ready, right
            // before the write, so no copy slips in after the lock.
            await ensureOffscreen();
            if (!c.status().unlocked) {
              return { type: "error", error: "locked" };
            }
            offscreenArmInFlight = true;
            try {
              const res = await offscreenSend<{ epoch?: number }>({ op: "arm", text: value, seconds: secs });
              if (typeof res.epoch === "number") lastOffscreenArmEpoch = res.epoch;
            } finally {
              offscreenArmInFlight = false;
            }
          } else {
            // Firefox (C2): arm with a serializable snapshot, keep key+hash+
            // end time in storage.session and end the countdown with a
            // browser alarm — both survive the page being stopped.
            const snap = await armCopyPersistent(clipboardIo, value, secs);
            try {
              await saveArmedSnapshot(snap);
              await browser.alarms.create(CLIP_ALARM, { when: snap.endsAt });
            } catch {
              // storage/alarms unavailable: the in-memory armed copy still
              // compares and clears on lock; the countdown is best effort.
            }
          }
          return { type: "ok" };
        } catch (e) {
          return { type: "error", error: String(e) };
        }
      }
      case "unlock": {
        const { password } = msg as unknown as { password: string };
        const ok = await unlockWithStoredKeys(password);
        if (ok) {
          await persistStore();
          await refreshBadge();
          return { type: "status", status: c.status() };
        } else {
          return { type: "error", error: "wrong master password" };
        }
        break;
      }
      case "init": {
        const { password } = msg as unknown as { password: string };
        const keys = await loadKeys();
        if (keys) {
          return { type: "error", error: "already configured" };
        }
        const info = c.init(password) as {
          account_id: string;
          secret_key: string;
          device_seed: string;
        };
        const s = settings ?? (await loadSettings());
        await saveKeys({
          accountId: info.account_id,
          secretKey: s.rememberKeys ? info.secret_key : undefined,
          deviceSeed: s.rememberKeys ? info.device_seed : undefined,
        });
        await persistStore();
        const status = c.unlock(password, info.secret_key);
        c.set_device_seed(info.device_seed);
        await persistStore();
        await refreshBadge();
        return { type: "status", status };
      }
      case "list":
        return { type: "items", items: c.list_items() };
      case "matches": {
        const { url } = msg as unknown as { url: string };
        return { type: "matches", matches: c.matches_for_url(url) };
      }
      case "search": {
        const { query } = msg as unknown as { query: string };
        return { type: "items", items: c.search_items(query) };
      }
      case "item-view": {
        const { id } = msg as unknown as { id: string };
        return { type: "item", item: c.item_view(id) };
      }
      case "reveal": {
        const { id, field } = msg as unknown as { id: string; field: string };
        return { type: "value", value: c.reveal_field(id, field) };
      }
      case "add-item": {
        const { input } = msg as unknown as { input: unknown };
        const summary = c.add_item(input as never);
        await persistStore();
        return { type: "items", items: c.list_items(), added: summary };
      }
      case "delete-item": {
        const { id } = msg as unknown as { id: string };
        c.delete_item(id);
        await persistStore();
        return { type: "items", items: c.list_items() };
      }
      case "generate": {
        const { length, symbols } = msg as unknown as { length: number; symbols: boolean };
        return { type: "value", value: c.generate_password(length, symbols) };
      }
      case "totp": {
        const { id } = msg as unknown as { id: string };
        return { type: "totp", totp: c.totp_code(id) };
      }
      case "import": {
        const { format, content } = msg as unknown as { format: string; content: string };
        const report = c.import_items(format, content);
        await persistStore();
        return { type: "import-report", report };
      }
      case "export-cxf": {
        const envelope = c.export_cxf() as string;
        return { type: "cxf-envelope", envelope };
      }
      case "import-cxf": {
        const { envelope } = msg as unknown as { envelope: string };
        const report = c.import_cxf(envelope);
        await persistStore();
        return { type: "import-report", report };
      }
      case "health-report": {
        // (permission check helper lives here; lib/hibp stays polyfill-free)
        const st = settings ?? (await loadSettings());
        let breached: string[] = [];
        let hibpState: "off" | "denied" | "ran" = "off";
        if (st.hibpEnabled) {
          if (await hibpPermissionGranted()) {
            hibpState = "ran";
            breached = await runBreachCheck(c, persistStore);
          } else {
            hibpState = "denied";
          }
        }
        const report = c.health_report(JSON.stringify(breached)) as unknown as Record<string, unknown> & { hibp?: string };
        report.hibp = hibpState;
        return { type: "health-report", report };
      }
      case "share-kt-entry": {
        // "entry:sig" hex pair for POST /v1/keys (relay submission is #80).
        return { type: "share-kt-entry", payload: c.share_kt_entry_publish() };
      }
      case "share-invite-create": {
        if (typeof msg.role !== "string") return { type: "error", error: "bad role" };
        const vaultId = c.status().vault_id;
        const invite = c.share_invite_create(vaultId, msg.role) as { link: string; code: string };
        return { type: "share-invite-create", invite };
      }
      case "share-build-acceptance": {
        if (typeof msg.link !== "string" || typeof msg.code !== "string") return { type: "error", error: "bad input" };
        return { type: "share-build-acceptance", acceptance: c.share_acceptance(msg.link, msg.code) };
      }
      case "share-verify-acceptance": {
        if (typeof msg.link !== "string" || typeof msg.code !== "string" || typeof msg.acceptanceHex !== "string")
          return { type: "error", error: "bad input" };
        return { type: "share-verify-acceptance", result: c.share_verify_acceptance(msg.link, msg.code, msg.acceptanceHex) };
      }
      case "share-safety-code": {
        if (typeof msg.otherEntryHex !== "string") return { type: "error", error: "bad input" };
        return { type: "share-safety-code", code: c.share_safety_code(msg.otherEntryHex) };
      }
      case "recovery-status": {
        // Banner only (SPEC §10.10): armed state + lockout guard. No secrets.
        const status = c.recovery_status() as Record<string, unknown>;
        return { type: "recovery-status", status };
      }
      case "get-settings":
        settings = await loadSettings();
        return { type: "settings", settings };
      case "set-settings": {
        const { settings: next } = msg as unknown as { settings: Settings };
        const prev = settings ?? (await loadSettings());
        settings = sanitizeSettings(next);
        await saveSettings(settings);
        // Switching the breach check off wipes the encrypted cache.
        if (prev.hibpEnabled && !settings.hibpEnabled) {
          try {
            c.hibp_cache_clear();
            await persistStore();
          } catch {
            // locked or no cache: nothing to wipe
          }
        }
        return { type: "settings", settings };
      }
      case "webauthn-request": {
        const m = msg as unknown as { id: string; method: "create" | "get"; options: unknown };
        return await handleWebauthnRequest(m, sender);
      }
      case "webauthn-pending": {
        const list: WAPending[] = [...pendingWA.values()]
          .filter((p) => Date.now() <= p.expiresAt)
          .map((p) => ({
            id: p.id,
            method: p.method,
            rpId: p.rpId,
            origin: p.origin,
            userName: p.method === "create" ? (userOf(p.options)?.name ?? undefined) : undefined,
            userDisplayName:
              p.method === "create" ? (userOf(p.options)?.displayName ?? undefined) : undefined,
            userHandle: p.method === "create" ? (userOf(p.options)?.id ?? undefined) : undefined,
            candidates:
              p.method === "get"
                ? (c.passkeys_for_rp(p.rpId) as WAPending["candidates"])
                : [],
          }));
        return { type: "webauthn-pending-list", pending: list };
      }
      case "webauthn-pick": {
        const m = msg as unknown as {
          id: string;
          choice: { type: "item"; itemId: string } | { type: "create" } | { type: "fallback" };
        };
        return await handleWebauthnPick(m.id, m.choice);
      }
      default:
        return { type: "error", error: "unknown message" };
    }
  }
  return { type: "error", error: "unknown message" };
  } catch (e) {
    console.error("onMessage handler error:", e);
    return { type: "error", error: String(e) };
  }
}) as never);

function sanitizeSettings(s: Settings): Settings {
  return {
    autoLockMinutes: Math.min(1440, Math.max(0, Math.floor(s.autoLockMinutes))),
    rememberKeys: s.rememberKeys === true,
    theme: s.theme === "dark" || s.theme === "light" ? s.theme : "system",
    hibpEnabled: s.hibpEnabled === true,
  };
}

// Restore settings + badge on worker start (the worker may be killed and
// revived by the browser; the session is gone, so we are locked).
void (async () => {
  settings = await loadSettings();
  await refreshBadge();
})();
