// @vitest-environment jsdom
// Part L (desktop layout): App-level wiring tests with the Tauri api module
// mocked. L4 security properties tested here:
//  - a password is loaded ONLY when the user asks to show or copy it, never
//    for the list or when an item is selected;
//  - changing the item clears the details column at once;
//  - locking clears the details column at once.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

const mocks = vi.hoisted(() => ({
  revealItem: vi.fn<(id: string, field: string) => Promise<string>>(),
  copyItem: vi.fn<(id: string, field: string) => Promise<string>>(),
  itemView: vi.fn<(id: string) => Promise<unknown>>(),
  lock: vi.fn<() => Promise<unknown>>(),
  listItems: vi.fn<() => Promise<unknown>>(),
}));

vi.mock("../src/lib/api", () => {
  const demoItems = [
    { id: "1", kind: "login", title: "GitHub", favourite: true, username: "@alexchen" },
    { id: "2", kind: "login", title: "Google", favourite: false, username: "alex@example.com" },
    { id: "3", kind: "note", title: "Wifi words", favourite: false, username: null },
  ];
  const view = (id: string) => ({
    id,
    kind: id === "3" ? "note" : "login",
    title: id === "1" ? "GitHub" : id === "2" ? "Google" : "Wifi words",
    favourite: id === "1",
    tags: [],
    fields: [
      { name: "title", label: "Title", secret: false, required: true, value: "Demo" },
      { name: "username", label: "Username", secret: false, required: false, value: "@alex" },
      { name: "password", label: "Password", secret: true, required: true, value: null },
    ],
    urls: ["github.com"],
    custom: [],
    has_totp: false,
  });
  return {
    status: vi.fn(async () => ({ configured: true, unlocked: false, account_id: null, item_count: 3 })),
    getSettings: vi.fn(async () => ({
      auto_lock_minutes: 10,
      clipboard_seconds: 30,
      theme: "light",
      language: "en",
      hibp_enabled: false,
    })),
    setSettings: vi.fn(async (s: unknown) => s),
    templates: vi.fn(async () => []),
    listItems: mocks.listItems.mockResolvedValue(demoItems),
    itemView: mocks.itemView.mockImplementation(async (id: string) => view(id)),
    revealItem: mocks.revealItem.mockResolvedValue("demo-only-password"),
    copyItem: mocks.copyItem.mockResolvedValue("demo-only-password"),
    lock: mocks.lock.mockResolvedValue({ configured: true, unlocked: false }),
    unlock: vi.fn(async () => ({ configured: true, unlocked: true })),
    initAccount: vi.fn(),
    addItem: vi.fn(async () => demoItems[0]),
    updateItem: vi.fn(async () => demoItems[0]),
    deleteItem: vi.fn(async () => undefined),
    generatePassword: vi.fn(async () => "demo-only-generated"),
    importItems: vi.fn(async () => ({ imported: 0, skipped: 0 })),
    listDevices: vi.fn(async () => []),
    totpCode: vi.fn(async () => null),
    healthReport: vi.fn(async () => ({ report: { score: 0, empty: true, items: [], actions: [], roots: [], counts: {} }, hibp: "off" })),
    shareOverview: vi.fn(async () => ({ key_epoch: 0, members: [] })),
    shareKtEntry: vi.fn(),
    shareInviteCreate: vi.fn(),
    shareBuildAcceptance: vi.fn(),
    shareVerifyAcceptance: vi.fn(),
    shareSafetyCode: vi.fn(),
    shareAddMember: vi.fn(),
    shareRemoveMember: vi.fn(),
    recoveryKitData: vi.fn(),
    recoveryKitWrite: vi.fn(),
    recoveryKitConfirm: vi.fn(),
    recoveryGuardiansSetup: vi.fn(),
    recoveryStatus: vi.fn(async () => ({
      guardian_set_armed: false,
      recovery_epoch: 0,
      window_seconds: 0,
      emergency_grants: 0,
      kit_confirmed: false,
      lockout_ways: 1,
      lockout_warn: false,
    })),
    recoveryRequestCreate: vi.fn(),
    recoveryApprove: vi.fn(),
    recoveryCancel: vi.fn(),
    recoveryFinish: vi.fn(),
    emergencyGrant: vi.fn(),
    emergencyList: vi.fn(async () => []),
    emergencyRevoke: vi.fn(),
  };
});

import App from "../src/App";
import { initI18n } from "../src/i18n";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLDivElement;
let root: Root;

async function flush(times = 5) {
  for (let i = 0; i < times; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
  }
}

async function renderApp() {
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root.render(createElement(App));
  });
  await flush();
}

/** Boot the app and unlock through the real flow (the only path that loads
 * items — an already-unlocked boot never happens in practice). */
async function renderUnlockedApp() {
  await renderApp();
  const input = container.querySelector("input");
  expect(input, "master password input").not.toBeNull();
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")!.set!;
  act(() => {
    setter.call(input, "demo-master-password");
    input!.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const btn = Array.from(container.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "Unlock",
  );
  click(btn ?? null);
  await flush();
  expect(container.querySelector(".sd-frame"), "vault frame after unlock").not.toBeNull();
}

function click(el: Element | null) {
  expect(el, "element to click exists").not.toBeNull();
  act(() => {
    el!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
}

beforeEach(() => {
  initI18n("en");
  vi.clearAllMocks();
  mocks.listItems.mockResolvedValue([
    { id: "1", kind: "login", title: "GitHub", favourite: true, username: "@alexchen" },
    { id: "2", kind: "login", title: "Google", favourite: false, username: "alex@example.com" },
    { id: "3", kind: "note", title: "Wifi words", favourite: false, username: null },
  ]);
  mocks.itemView.mockImplementation(async (id: string) => ({
    id,
    kind: id === "3" ? "note" : "login",
    title: id === "1" ? "GitHub" : id === "2" ? "Google" : "Wifi words",
    favourite: id === "1",
    tags: [],
    fields: [
      { name: "title", label: "Title", secret: false, required: true, value: "Demo" },
      { name: "username", label: "Username", secret: false, required: false, value: "@alex" },
      { name: "password", label: "Password", secret: true, required: true, value: null },
    ],
    urls: ["github.com"],
    custom: [],
    has_totp: false,
  }));
  Object.assign(navigator, { clipboard: { writeText: vi.fn(async () => undefined) } });
  document.body.innerHTML = "";
});

describe("desktop frame (Part L)", () => {
  it("renders side menu, middle column and details placeholder; no secret is loaded", async () => {
    await renderUnlockedApp();
    // Frame + side menu with exactly the 8 working screens, in design order.
    expect(container.querySelector(".sd-frame")).not.toBeNull();
    const navButtons = container.querySelectorAll(".sd-side-menu-item");
    expect(navButtons.length).toBe(8);
    const labels = Array.from(navButtons).map((b) => b.textContent?.trim());
    expect(labels).toEqual([
      "Vault",
      "Generator",
      "Vault health",
      "Devices",
      "Share",
      "Recovery",
      "Import",
      "Settings",
    ]);
    // Lock stays reachable in the side-menu footer.
    expect(container.querySelector(".sd-side-menu-footer")?.textContent).toContain("Lock");
    // Middle column: search, hero card for the favourite, list without it.
    expect(container.querySelector(".sd-frame-main input")).not.toBeNull();
    expect(container.querySelector(".sd-hero-card")).not.toBeNull();
    expect(container.querySelectorAll(".sd-vault-row").length).toBe(2);
    // Details column placeholder while nothing is selected.
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain(
      "Select an item to see its details.",
    );
    // L4: rendering the list loaded no secret.
    expect(mocks.revealItem).not.toHaveBeenCalled();
    expect(mocks.copyItem).not.toHaveBeenCalled();
    expect(mocks.itemView).not.toHaveBeenCalled();
    act(() => root.unmount());
  });

  it("selecting an item opens the details column without loading any secret", async () => {
    await renderUnlockedApp();
    const rows = container.querySelectorAll(".sd-vault-row");
    click(rows[0]); // Google
    await flush();
    expect(mocks.itemView).toHaveBeenCalledWith("2");
    expect(mocks.revealItem).not.toHaveBeenCalled();
    expect(mocks.copyItem).not.toHaveBeenCalled();
    const detail = container.querySelector(".sd-frame-detail");
    expect(detail?.textContent).toContain("Google");
    // The password shows as hidden dots, not a value.
    expect(detail?.querySelector("[role='img'][aria-label='Password hidden']")).not.toBeNull();
    expect(detail?.textContent).not.toContain("demo-only-password");
    // Narrow-mode attribute follows the open details.
    expect(container.querySelector(".sd-frame")?.getAttribute("data-detail-open")).toBe("true");
    act(() => root.unmount());
  });

  it("reveals a secret only on an explicit click, and changing the item clears it at once", async () => {
    await renderUnlockedApp();
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google
    await flush();
    // Explicit reveal click.
    const revealBtn = container.querySelector("[aria-label='Reveal Password']");
    click(revealBtn);
    await flush();
    expect(mocks.revealItem).toHaveBeenCalledTimes(1);
    expect(mocks.revealItem).toHaveBeenCalledWith("2", "password");
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain("demo-only-password");
    // Changing the item clears the details column at once (L4).
    click(container.querySelectorAll(".sd-vault-row")[1]); // Wifi words
    await flush();
    expect(mocks.itemView).toHaveBeenCalledWith("3");
    const detail = container.querySelector(".sd-frame-detail");
    expect(detail?.textContent).toContain("Wifi words");
    expect(detail?.textContent).not.toContain("demo-only-password");
    expect(mocks.revealItem).toHaveBeenCalledTimes(1); // no new load
    act(() => root.unmount());
  });

  it("copy loads the secret only on an explicit click", async () => {
    await renderUnlockedApp();
    click(container.querySelectorAll(".sd-vault-row")[0]);
    await flush();
    expect(mocks.copyItem).not.toHaveBeenCalled();
    click(container.querySelector("[aria-label='Copy Password']"));
    await flush();
    expect(mocks.copyItem).toHaveBeenCalledTimes(1);
    expect(mocks.copyItem).toHaveBeenCalledWith("2", "password");
    act(() => root.unmount());
  });

  it("locking clears the details column at once (L4)", async () => {
    await renderUnlockedApp();
    click(container.querySelectorAll(".sd-vault-row")[0]);
    await flush();
    click(container.querySelector("[aria-label='Reveal Password']"));
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain("demo-only-password");
    // Lock via the side-menu footer button.
    const lockBtn = Array.from(container.querySelectorAll(".sd-side-menu-footer button")).find((b) =>
      b.textContent?.includes("Lock"),
    );
    click(lockBtn ?? null);
    await flush();
    expect(mocks.lock).toHaveBeenCalledTimes(1);
    // The frame and the revealed value are gone; the unlock screen shows.
    expect(container.querySelector(".sd-frame")).toBeNull();
    expect(container.textContent).not.toContain("demo-only-password");
    expect(container.textContent).toContain("Unlock");
    act(() => root.unmount());
  });

  it("arrow keys walk the list rows and Enter opens the active row", async () => {
    await renderUnlockedApp();
    const input = container.querySelector(".sd-frame-main input")!;
    const key = (k: string) =>
      act(() => {
        input.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true }));
      });
    // Rows are [Google, Wifi words] (GitHub is the hero card).
    key("ArrowDown"); // activeIndex 0 -> 1
    await flush(1);
    key("Enter"); // opens rows[1] = Wifi words
    await flush();
    expect(mocks.itemView).toHaveBeenCalledWith("3");
    act(() => root.unmount());
  });
});
