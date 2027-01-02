// C1 (work order 2027-01-02): the extension-page message check must compare
// against the extension's OWN origin from browser.runtime.getURL(""), never a
// hard-coded "chrome-extension://" prefix. In Firefox extension pages are
// moz-extension://<uuid>/..., so every popup message was ignored and the
// popup stayed empty ("can't access property status, e is undefined").
// The "clipboard-clear" sender check must be an EXACT comparison against
// runtime.getURL("offscreen.html") — a check that only looks at how the URL
// ends accepts any own-origin page whose path merely ends in /offscreen.html.
import { beforeAll, describe, expect, it, vi } from "vitest";

const RUNTIME_ID = "test-extension-id";
const MOZ_UUID = "12345678-1234-1234-1234-123456789abc";
const BASE = `moz-extension://${MOZ_UUID}/`;

type Listener = (raw: unknown, sender: unknown) => Promise<unknown>;
let messageListener: Listener | null = null;

const fakeBrowser = {
  runtime: {
    id: RUNTIME_ID,
    onMessage: {
      addListener: (fn: Listener) => {
        messageListener = fn;
      },
    },
    onInstalled: { addListener: () => undefined },
    // Firefox scheme: moz-extension://<uuid>/
    getURL: (p: string) => `${BASE}${p}`,
    sendMessage: vi.fn(),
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
  alarms: { create: vi.fn(), onAlarm: { addListener: () => undefined } },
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

async function send(raw: unknown, sender: unknown): Promise<unknown> {
  if (!messageListener) throw new Error("worker listener not registered");
  return messageListener(raw, sender);
}

beforeAll(async () => {
  await import("../src/background");
});

describe("C1: Firefox extension pages (moz-extension://) are accepted", () => {
  it("answers a popup-ready message from the extension's own moz-extension URL", async () => {
    const res = await send({ type: "popup-ready" }, { id: RUNTIME_ID, url: `${BASE}popup.html` });
    expect(res).toEqual({ type: "status", status: { unlocked: true, item_count: 0 } });
  });

  it("still ignores a message from a foreign extension id", async () => {
    const res = await send({ type: "popup-ready" }, { id: "other-extension", url: `${BASE}popup.html` });
    expect(res).toBeUndefined();
  });

  it("still ignores an extension-page message from a web URL", async () => {
    const res = await send({ type: "popup-ready" }, { id: RUNTIME_ID, url: "https://evil.example/popup.html" });
    expect(res).toBeUndefined();
  });
});

describe("C1: clipboard-clear requires the EXACT offscreen document URL", () => {
  it("refuses an own-origin page whose path merely ends with /offscreen.html", async () => {
    const res = await send(
      { type: "clipboard-clear" },
      { id: RUNTIME_ID, url: `${BASE}nested/offscreen.html` },
    );
    expect(res).toEqual({ type: "error", error: "refused" });
  });

  it("ignores a web page whose URL ends with /offscreen.html (never reaches the clear)", async () => {
    const res = await send(
      { type: "clipboard-clear" },
      {
        id: RUNTIME_ID,
        tab: { id: 7 },
        frameId: 0,
        origin: "https://evil.example",
        url: "https://evil.example/offscreen.html",
      },
    );
    expect(res).toBeUndefined();
  });

  it("accepts the real offscreen document URL and empties the clip", async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const res = await send({ type: "clipboard-clear" }, { id: RUNTIME_ID, url: `${BASE}offscreen.html` });
    expect(res).toEqual({ type: "ok" });
    expect(writeText).toHaveBeenCalledWith("");
    vi.unstubAllGlobals();
  });
});
