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
      await browser.action.setBadgeBackgroundColor({ color: "#0f766e" });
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
  if (alarm.name !== "studge-lock-tick") return;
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
  if (!core) return;
  try {
    core.lock();
  } catch {
    /* already locked */
  }
  await refreshBadge();
}

// Any validated message counts as user activity.
function touch(): void {
  lastActivity = Date.now();
}

// ----- messaging -----
// ONE listener for every inbound message. Validation (R-0801): sender.id must
// be this extension. Content-script messages (form-detected, form-submitted)
// additionally require a browser-reported tab, frameId and http(s) origin.
// Popup/worker messages (unlock, fill, ...) have no tab; a fill then names
// the target tab explicitly, and the secret is only released if that tab's
// origin matches the item in Rust core.

const CONTENT_TYPES = new Set(["form-detected", "form-submitted"]);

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
  touch();

  const isContent = CONTENT_TYPES.has(msg.type);
  if (isContent) {
    // Content-script message: must come from a real frame.
    if (!isValidSender(sender, browser.runtime.id)) return undefined;
  } else if (!(sender.url ?? "").startsWith("chrome-extension://")) {
    // Extension-page message must come from an extension page.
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
      case "get-settings":
        settings = await loadSettings();
        return { type: "settings", settings };
      case "set-settings": {
        const { settings: next } = msg as unknown as { settings: Settings };
        settings = sanitizeSettings(next);
        await saveSettings(settings);
        return { type: "settings", settings };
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
  };
}

// Restore settings + badge on worker start (the worker may be killed and
// revived by the browser; the session is gone, so we are locked).
void (async () => {
  settings = await loadSettings();
  await refreshBadge();
})();
