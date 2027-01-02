// C5 (work order 2027-01-02): a copy must not slip in after a lock. In the
// Chrome path the popup's copy-secret awaits the offscreen document before
// the write; a lock can land in that wait. The handler must re-check that
// the vault is still unlocked AFTER the offscreen document is ready, right
// before the write. The chrome global is stubbed BEFORE importing the
// background module because `hasOffscreen` is computed at module load.
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const RUNTIME_ID = "test-extension-id";
const BASE = `chrome-extension://${RUNTIME_ID}/`;
const SECRET = "demo-only-password";

type Listener = (raw: unknown, sender: unknown) => Promise<unknown>;
let messageListener: Listener | null = null;

/** Mutable vault state: the offscreen creation hook flips this to simulate
 *  a lock landing while the document is being created. */
let vaultUnlocked = true;
const armMessages: unknown[] = [];
let closeCalls = 0;

const fakeBrowser = {
  runtime: {
    id: RUNTIME_ID,
    onMessage: {
      addListener: (fn: Listener) => {
        messageListener = fn;
      },
    },
    onInstalled: { addListener: () => undefined },
    getURL: (p: string) => `${BASE}${p}`,
    sendMessage: vi.fn(async (msg: unknown) => {
      const m = msg as { target?: string; op?: string };
      if (m?.target === "offscreen-clipboard") {
        armMessages.push(m);
        // C6: the offscreen document answers an arm with its epoch.
        return m?.op === "arm" ? { ok: true, epoch: 7 } : { ok: true };
      }
      return undefined;
    }),
  },
  storage: {
    session: {
      get: async () => ({}),
      set: async () => undefined,
      remove: async () => undefined,
    },
    local: { get: async () => ({}), set: async () => undefined, remove: async () => undefined },
  },
  alarms: {
    create: vi.fn(),
    clear: vi.fn(async () => true),
    onAlarm: { addListener: () => undefined },
  },
  action: {
    setBadgeText: vi.fn(async () => undefined),
    setBadgeBackgroundColor: vi.fn(async () => undefined),
    openPopup: vi.fn(async () => undefined),
  },
  tabs: {
    query: vi.fn(async () => []),
    get: vi.fn(async () => null),
    sendMessage: vi.fn(async () => undefined),
  },
  contextMenus: { create: vi.fn(), onClicked: { addListener: () => undefined } },
  commands: { onCommand: { addListener: () => undefined } },
  idle: { onStateChanged: { addListener: () => undefined } },
  windows: {
    onRemoved: { addListener: () => undefined },
    create: vi.fn(),
    get: vi.fn(async () => null),
    update: vi.fn(async () => undefined),
    remove: vi.fn(async () => undefined),
  },
  permissions: { contains: vi.fn(async () => false) },
};

vi.mock("webextension-polyfill", () => ({ default: fakeBrowser }));

const fakeCore = {
  status: () => ({ unlocked: vaultUnlocked, item_count: 0 }),
  matches_for_url: (url: string) => ({ host: new URL(url).host, items: [] }),
  import_store: () => undefined,
  lock: () => {
    vaultUnlocked = false;
  },
};

vi.mock("../src/lib/wasm", () => ({
  loadCore: async () => fakeCore,
}));

vi.mock("../src/lib/store", () => ({
  loadKeys: async () => null,
  loadSettings: async () => ({ autoLockMinutes: 5 }),
  loadStoreSnapshot: async () => null,
  saveKeys: async () => undefined,
  saveSettings: async () => undefined,
  saveStoreSnapshot: async () => undefined,
}));

const clip = { text: "" };

// Stub the chrome global BEFORE the background module is imported:
// `hasOffscreen` is computed at module load from this object.
(globalThis as Record<string, unknown>).chrome = {
  offscreen: {
    createDocument: async () => {
      // C5 test hook: the lock lands while the offscreen document is
      // being created — the worst moment for a copy in flight.
      vaultUnlocked = false;
    },
    closeDocument: async () => {
      closeCalls += 1;
    },
  },
  runtime: {
    getURL: (p: string) => `${BASE}${p}`,
    getContexts: async () => [],
  },
};

async function send(raw: unknown, sender: unknown): Promise<unknown> {
  if (!messageListener) throw new Error("worker listener not registered");
  return messageListener(raw, sender);
}

const popupSender = { id: RUNTIME_ID, url: `${BASE}popup.html` };

beforeAll(async () => {
  vi.stubGlobal("navigator", {
    clipboard: {
      writeText: async (t: string) => {
        clip.text = t;
      },
      readText: async () => clip.text,
    },
  });
  await import("../src/background");
});

beforeEach(() => {
  vaultUnlocked = true;
  armMessages.length = 0;
  clip.text = "";
  closeCalls = 0;
});

describe("C5: no copy slips in after a lock (Chrome offscreen path)", () => {
  it("refuses the copy when the lock lands while the offscreen document is created", async () => {
    const res = await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    expect(res).toEqual({ type: "error", error: "locked" });
    expect(armMessages).toHaveLength(0);
    expect(clip.text).toBe("");
  });

  it("still copies normally when no lock intervenes", async () => {
    // No lock this time: flip the hook off by pre-locking the flag back.
    const chromeObj = (globalThis as Record<string, unknown>).chrome as {
      offscreen: { createDocument: () => Promise<void> };
    };
    chromeObj.offscreen.createDocument = async () => {};
    const res = await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    expect(res).toEqual({ type: "ok" });
    expect(armMessages).toHaveLength(1);
    expect((armMessages[0] as { op?: string }).op).toBe("arm");
  });

  it("C6: closes the offscreen document on offscreen-idle when the epoch matches the last arm", async () => {
    const chromeObj = (globalThis as Record<string, unknown>).chrome as {
      offscreen: { createDocument: () => Promise<void> };
    };
    chromeObj.offscreen.createDocument = async () => {};
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    expect(armMessages).toHaveLength(1);
    const offscreenSender = { id: RUNTIME_ID, url: `${BASE}offscreen.html` };
    // The settled epoch matches the last arm (the mock answers epoch 7).
    await send({ type: "offscreen-idle", epoch: 7 }, offscreenSender);
    expect(closeCalls).toBe(1);
  });

  it("C6: refuses the close when the settled epoch is stale (a newer copy armed)", async () => {
    const chromeObj = (globalThis as Record<string, unknown>).chrome as {
      offscreen: { createDocument: () => Promise<void> };
    };
    chromeObj.offscreen.createDocument = async () => {};
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    const offscreenSender = { id: RUNTIME_ID, url: `${BASE}offscreen.html` };
    // A stale epoch (an older copy settled) must not close the document:
    // a newer copy's countdown lives in it.
    await send({ type: "offscreen-idle", epoch: 6 }, offscreenSender);
    expect(closeCalls).toBe(0);
  });
});
