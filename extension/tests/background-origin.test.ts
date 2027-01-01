// E1 (work order 2026-12-30c): proves against the REAL background worker
// listener that a message body carrying a false origin changes nothing —
// the origin the worker acts on always comes from the browser's sender
// data (senderOrigin), never from the message body.
import { beforeAll, describe, expect, it, vi } from "vitest";

const RUNTIME_ID = "test-extension-id";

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
    getURL: (p: string) => `chrome-extension://${RUNTIME_ID}/${p}`,
    sendMessage: vi.fn(),
  },
  action: {
    setBadgeText: vi.fn(async () => undefined),
    setBadgeBackgroundColor: vi.fn(async () => undefined),
    openPopup: vi.fn(async () => undefined),
  },
  tabs: {
    query: vi.fn(async () => [{ id: 99, url: `chrome-extension://${RUNTIME_ID}/popup.html` }]),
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

interface ContextResponse {
  type: string;
  tab: { tabId: number; url: string; origin: string } | null;
  pendingSave: { tabId: number; origin: string; username: string; url: string; password: string } | null;
}

async function send(raw: unknown, sender: unknown): Promise<unknown> {
  if (!messageListener) throw new Error("worker listener not registered");
  return messageListener(raw, sender);
}

const contentSender = (origin: string, url: string) => ({
  id: RUNTIME_ID,
  tab: { id: 7 },
  frameId: 0,
  origin,
  url,
});

const popupSender = { id: RUNTIME_ID, url: `chrome-extension://${RUNTIME_ID}/popup.html` };

const submittedForm = (password = "fake-pw" ) => ({
  kind: "login",
  username: "fake-user",
  hasPassword: true,
  password,
});

beforeAll(async () => {
  await import("../src/background");
});

describe("background worker: message-body origin is ignored (E1)", () => {
  it("a form-submitted whose body claims a false origin saves the SENDER's origin", async () => {
    const res = await send(
      // The body lies: it claims evil.example. The sender is really bank.example.
      { type: "form-submitted", origin: "https://evil.example", frameId: 0, form: submittedForm() },
      contentSender("https://bank.example", "https://bank.example/login"),
    );
    expect(res).toEqual({ type: "ok" });

    const ctx = (await send({ type: "get-context" }, popupSender)) as ContextResponse;
    expect(ctx.type).toBe("context");
    expect(ctx.pendingSave).not.toBeNull();
    expect(ctx.pendingSave!.origin).toBe("https://bank.example");
    expect(ctx.pendingSave!.origin).not.toBe("https://evil.example");
    expect(ctx.tab!.origin).toBe("https://bank.example");
  });

  it("the origin always comes from sender data: a body claiming bank.example cannot override an evil sender", async () => {
    await send(
      { type: "form-submitted", origin: "https://bank.example", frameId: 0, form: submittedForm() },
      contentSender("https://evil.example", "https://evil.example/phish"),
    );
    const ctx = (await send({ type: "get-context" }, popupSender)) as ContextResponse;
    expect(ctx.pendingSave!.origin).toBe("https://evil.example");
    expect(ctx.pendingSave!.origin).not.toBe("https://bank.example");
  });

  it("a message from a foreign sender id changes nothing", async () => {
    const res = await send(
      { type: "form-submitted", origin: "https://bank.example", frameId: 0, form: submittedForm() },
      { ...contentSender("https://bank.example", "https://bank.example/"), id: "other-extension" },
    );
    expect(res).toBeUndefined();
  });
});
