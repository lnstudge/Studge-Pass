// C2 (work order 2027-01-02) wiring tests: the Firefox durable clipboard
// countdown. Firefox stops the background page after ~30 s without events,
// taking its timers and in-memory hash with it, so the countdown ends via
// browser.alarms and the HMAC key + hash + end time live in
// browser.storage.session (in-memory only, never on disk, not readable by
// content scripts — MDN storage.session). The plaintext is never stored.
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { resetArmedForTests } from "../src/lib/clipboard";

const RUNTIME_ID = "test-extension-id";
const MOZ_UUID = "12345678-1234-1234-1234-123456789abc";
const BASE = `moz-extension://${MOZ_UUID}/`;
const SECRET = "demo-only-password";
const ARMED_KEY = "studge.clipboardArmed";
const CLIP_ALARM = "studge-clipboard-clear";

type Listener = (raw: unknown, sender: unknown) => Promise<unknown>;
let messageListener: Listener | null = null;
let alarmListener: ((alarm: { name: string }) => Promise<void>) | null = null;

const sessionStore = new Map<string, unknown>();
const createdAlarms = new Map<string, number>();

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
    sendMessage: vi.fn(),
  },
  storage: {
    session: {
      get: async (key: string) => (sessionStore.has(key) ? { [key]: sessionStore.get(key) } : {}),
      set: async (obj: Record<string, unknown>) => {
        for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
      },
      remove: async (key: string) => {
        sessionStore.delete(key);
      },
    },
    local: {
      get: async () => ({}),
      set: async () => undefined,
      remove: async () => undefined,
    },
  },
  alarms: {
    create: vi.fn((name: string, info: { when?: number; periodInMinutes?: number }) => {
      createdAlarms.set(name, info.when ?? 0);
    }),
    clear: vi.fn(async (name: string) => {
      createdAlarms.delete(name);
      return true;
    }),
    onAlarm: {
      addListener: (fn: (alarm: { name: string }) => Promise<void>) => {
        alarmListener = fn;
      },
    },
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
  contextMenus: {
    create: vi.fn(),
    onClicked: { addListener: () => undefined },
  },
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
  status: () => ({ unlocked: true, item_count: 0 }),
  matches_for_url: (url: string) => ({ host: new URL(url).host, items: [] }),
  import_store: () => undefined,
  lock: () => {
    events.push("core.lock");
  },
};

/** C5 test hook: records the order of vault-lock vs clipboard I/O. */
const events: string[] = [];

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

// The fake OS clipboard behind navigator.clipboard (the Firefox background
// page's ClipboardIo reads it at call time).
const clip = { text: "" };
const writeText = vi.fn(async (t: string) => {
  clip.text = t;
});
const readText = vi.fn(async () => {
  events.push("clip.read");
  return clip.text;
});

async function send(raw: unknown, sender: unknown): Promise<unknown> {
  if (!messageListener) throw new Error("worker listener not registered");
  return messageListener(raw, sender);
}

const popupSender = { id: RUNTIME_ID, url: `${BASE}popup.html` };

beforeAll(async () => {
  vi.stubGlobal("navigator", { clipboard: { writeText, readText } });
  await import("../src/background");
});

beforeEach(() => {
  sessionStore.clear();
  createdAlarms.clear();
  clip.text = "";
  events.length = 0;
  writeText.mockClear();
  readText.mockClear();
  resetArmedForTests();
});

async function withNow<T>(now: number, fn: () => Promise<T>): Promise<T> {
  const spy = vi.spyOn(Date, "now").mockReturnValue(now);
  try {
    return await fn();
  } finally {
    spy.mockRestore();
  }
}

describe("C2 wiring: Firefox durable countdown", () => {
  it("copy-secret persists key+hash+end time in storage.session (never the plaintext) and sets the alarm", async () => {
    const res = await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    expect(res).toEqual({ type: "ok" });
    expect(clip.text).toBe(SECRET);
    const stored = sessionStore.get(ARMED_KEY) as {
      keyRaw: string;
      hash: string;
      epoch: number;
      endsAt: number;
    };
    expect(stored).toBeTruthy();
    expect(JSON.stringify(stored)).not.toContain(SECRET);
    expect(typeof stored.keyRaw).toBe("string");
    expect(typeof stored.hash).toBe("string");
    expect(stored.endsAt).toBeGreaterThan(Date.now());
    expect(createdAlarms.get(CLIP_ALARM)).toBe(stored.endsAt);
  });

  it("the countdown alarm clears the clip when due and deletes the snapshot", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    const stored = sessionStore.get(ARMED_KEY) as { endsAt: number };
    // The page was stopped in between: all in-memory state is gone.
    resetArmedForTests();
    await withNow(stored.endsAt + 1, () => alarmListener!({ name: CLIP_ALARM }));
    expect(clip.text).toBe("");
    expect(sessionStore.has(ARMED_KEY)).toBe(false);
  });

  it("an early alarm re-arms for the remaining time and clears nothing", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    const stored = sessionStore.get(ARMED_KEY) as { endsAt: number };
    resetArmedForTests();
    await withNow(stored.endsAt - 10_000, () => alarmListener!({ name: CLIP_ALARM }));
    expect(clip.text).toBe(SECRET);
    expect(createdAlarms.get(CLIP_ALARM)).toBe(stored.endsAt);
    expect(sessionStore.has(ARMED_KEY)).toBe(true);
  });

  it("the page-start path clears at once when the end time has passed", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    const stored = sessionStore.get(ARMED_KEY) as { endsAt: number };
    resetArmedForTests(); // page died and restarted
    const bg = (await import("../src/background")) as unknown as {
      clearArmedClipboardIfDue: () => Promise<void>;
    };
    await withNow(stored.endsAt + 5_000, () => bg.clearArmedClipboardIfDue());
    expect(clip.text).toBe("");
    expect(sessionStore.has(ARMED_KEY)).toBe(false);
  });

  it("never wipes a later user copy and still deletes the snapshot", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    const stored = sessionStore.get(ARMED_KEY) as { endsAt: number };
    resetArmedForTests();
    clip.text = "user-copied-this";
    await withNow(stored.endsAt + 1, () => alarmListener!({ name: CLIP_ALARM }));
    expect(clip.text).toBe("user-copied-this");
    expect(sessionStore.has(ARMED_KEY)).toBe(false);
  });

  it("locking deletes the durable snapshot and cancels the alarm", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    expect(sessionStore.has(ARMED_KEY)).toBe(true);
    await send({ type: "lock-now" }, popupSender);
    expect(sessionStore.has(ARMED_KEY)).toBe(false);
    expect(createdAlarms.has(CLIP_ALARM)).toBe(false);
  });

  it("C5: lock-now locks the vault BEFORE any clipboard I/O", async () => {
    await send({ type: "copy-secret", value: SECRET, seconds: 30 }, popupSender);
    events.length = 0; // ignore the copy's own write
    await send({ type: "lock-now" }, popupSender);
    const lockIdx = events.indexOf("core.lock");
    const readIdx = events.indexOf("clip.read");
    expect(lockIdx).toBeGreaterThanOrEqual(0);
    expect(readIdx).toBeGreaterThanOrEqual(0);
    expect(lockIdx).toBeLessThan(readIdx);
    // The clear still happens, after the lock.
    expect(clip.text).toBe("");
  });

  it("C6: clipboard-clear and offscreen-idle are not user activity for the auto-lock", async () => {
    const bg = (await import("../src/background")) as unknown as {
      lastActivityForTests: () => number;
    };
    const offscreenSender = { id: RUNTIME_ID, url: `${BASE}offscreen.html` };
    const spy = vi.spyOn(Date, "now").mockReturnValue(1_000_000);
    try {
      await send({ type: "popup-ready" }, popupSender);
      expect(bg.lastActivityForTests()).toBe(1_000_000);
      spy.mockReturnValue(2_000_000);
      // Automatic offscreen messages must NOT touch the activity timer.
      await send({ type: "clipboard-clear" }, offscreenSender);
      await send({ type: "offscreen-idle", epoch: 1 }, offscreenSender);
      expect(bg.lastActivityForTests()).toBe(1_000_000);
      // A real user message still does.
      spy.mockReturnValue(3_000_000);
      await send({ type: "popup-ready" }, popupSender);
      expect(bg.lastActivityForTests()).toBe(3_000_000);
    } finally {
      spy.mockRestore();
    }
  });
});
