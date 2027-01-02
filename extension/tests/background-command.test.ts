// C8 (work order 2027-01-02): the fill-best-match command wiring —
// browser.commands.onCommand -> handleCommand -> fillIntoFrame. The
// manifest change (dropping the "commands" permission on Firefox) must
// not break the shortcut's handler chain; this pins the wiring.
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const RUNTIME_ID = "test-extension-id";
const BASE = `chrome-extension://${RUNTIME_ID}/`;

type Listener = (raw: unknown, sender: unknown) => Promise<unknown>;
let messageListener: Listener | null = null;
let commandListener: ((command: string) => void) | null = null;

const sentToTabs: { tabId: number; msg: unknown }[] = [];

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
  commands: {
    onCommand: {
      addListener: (fn: (command: string) => void) => {
        commandListener = fn;
      },
    },
  },
  tabs: {
    query: vi.fn(async () => [{ id: 42, url: "https://bank.example/login", active: true }]),
    get: vi.fn(async (id: number) => ({ id, url: "https://bank.example/login" })),
    sendMessage: vi.fn(async (tabId: number, msg: unknown) => {
      sentToTabs.push({ tabId, msg });
      return undefined;
    }),
  },
  action: {
    setBadgeText: vi.fn(async () => undefined),
    setBadgeBackgroundColor: vi.fn(async () => undefined),
    openPopup: vi.fn(async () => undefined),
  },
  contextMenus: { create: vi.fn(), onClicked: { addListener: () => undefined } },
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
  storage: {
    session: { get: async () => ({}), set: async () => undefined, remove: async () => undefined },
    local: { get: async () => ({}), set: async () => undefined, remove: async () => undefined },
  },
};

vi.mock("webextension-polyfill", () => ({ default: fakeBrowser }));

const fakeCore = {
  status: () => ({ unlocked: true, item_count: 1 }),
  matches_for_url: (url: string) => ({ host: new URL(url).host, items: [{ id: "item-1" }] }),
  reveal_field: (_itemId: string, field: string) =>
    field === "username" ? "demo.user" : "demo-only-password",
  import_store: () => undefined,
  lock: () => undefined,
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

beforeAll(async () => {
  await import("../src/background");
});

beforeEach(() => {
  sentToTabs.length = 0;
});

describe("C8: fill-best-match command wiring", () => {
  it("registers a commands.onCommand listener", () => {
    expect(commandListener).not.toBeNull();
    expect(messageListener).not.toBeNull();
  });

  it("fills the best match into the active tab when the command fires", async () => {
    expect(commandListener).not.toBeNull();
    commandListener!("fill-best-match");
    // handleCommand is fire-and-forget; wait for the fill message.
    await vi.waitFor(() => expect(sentToTabs.length).toBe(1), { timeout: 5000 });
    const { tabId, msg } = sentToTabs[0];
    expect(tabId).toBe(42);
    expect(msg).toMatchObject({
      type: "fill",
      username: "demo.user",
      password: "demo-only-password",
      frameId: 0,
    });
  });

  it("ignores unknown commands", async () => {
    commandListener!("some-other-command");
    await new Promise((r) => setTimeout(r, 300));
    expect(sentToTabs).toHaveLength(0);
  });
});
