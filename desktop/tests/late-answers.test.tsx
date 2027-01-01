// @vitest-environment jsdom
// Part L1/L2/L3 (PROMPT-2026-12-30c): the REAL App component with delayed
// (deferred) IPC answers. Every test here reproduces a bug that exists
// before the fix and must pass after it:
//  - a late reveal/copy/one-time-code/select/list answer is tied to the item
//    id, the field and the unlock session and ignored when any changed;
//  - a late copy after a lock never writes to the clipboard;
//  - a late select after a lock never leaves the lock screen;
//  - a revealed secret is stored per field, shown only in that field, and
//    can be hidden again.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

// The factory is hoisted: it must not reference any top-level variable, so
// every export is a bare vi.fn() and beforeEach wires the implementations.
vi.mock("../src/lib/api", () => ({
  status: vi.fn(),
  getSettings: vi.fn(),
  setSettings: vi.fn(),
  templates: vi.fn(),
  listItems: vi.fn(),
  itemView: vi.fn(),
  revealItem: vi.fn(),
  copyItem: vi.fn(),
  totpCode: vi.fn(),
  lock: vi.fn(),
  unlock: vi.fn(),
  initAccount: vi.fn(),
  addItem: vi.fn(),
  updateItem: vi.fn(),
  deleteItem: vi.fn(),
  generatePassword: vi.fn(),
  importItems: vi.fn(),
  listDevices: vi.fn(),
  healthReport: vi.fn(),
  shareOverview: vi.fn(),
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
  recoveryStatus: vi.fn(),
  recoveryRequestCreate: vi.fn(),
  recoveryApprove: vi.fn(),
  recoveryCancel: vi.fn(),
  recoveryFinish: vi.fn(),
  emergencyGrant: vi.fn(),
  emergencyList: vi.fn(),
  emergencyRevoke: vi.fn(),
}));

import * as api from "../src/lib/api";
import type {
  DeviceView,
  HealthView,
  ItemSummary,
  ItemView,
  RecoveryStatusView,
  Settings,
  ShareOverview,
  Status,
} from "../src/lib/api";
import App from "../src/App";
import { initI18n } from "../src/i18n";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const DEMO_SECRET = "demo-only-password";
const DEMO_TOTP = " demo-only-totp ";

const demoItems = [
  { id: "1", kind: "login", title: "GitHub", favourite: true, username: "@alexchen" },
  { id: "2", kind: "login", title: "Google", favourite: false, username: "alex@example.com" },
  { id: "3", kind: "note", title: "Wifi words", favourite: false, username: null },
  { id: "4", kind: "card", title: "Payment card", favourite: false, username: null },
];

function demoView(id: string): ItemView {
  const base = {
    id,
    favourite: id === "1",
    tags: [],
    urls: id === "3" ? [] : ["example.com"],
    custom: [],
  };
  if (id === "4") {
    // Card with THREE secret fields (L2: number, CVV, PIN).
    return {
      ...base,
      kind: "card",
      title: "Payment card",
      has_totp: false,
      fields: [
        { name: "title", label: "Title", secret: false, required: true, value: "Payment card" },
        { name: "number", label: "Card number", secret: true, required: true, value: null },
        { name: "cvv", label: "CVV", secret: true, required: false, value: null },
        { name: "pin", label: "PIN", secret: true, required: false, value: null },
      ],
    };
  }
  if (id === "3") {
    return {
      ...base,
      kind: "note",
      title: "Wifi words",
      has_totp: false,
      fields: [{ name: "title", label: "Title", secret: false, required: true, value: "Wifi words" }],
    };
  }
  return {
    ...base,
    kind: "login",
    title: id === "1" ? "GitHub" : "Google",
    has_totp: true,
    fields: [
      { name: "title", label: "Title", secret: false, required: true, value: "Demo" },
      { name: "username", label: "Username", secret: false, required: false, value: "@alex" },
      { name: "password", label: "Password", secret: true, required: true, value: null },
    ],
  };
}

const mocked = vi.mocked(api);

let container: HTMLDivElement;
let root: Root;

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flush(times = 5) {
  for (let i = 0; i < times; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
  }
}

function click(el: Element | null) {
  expect(el, "element to click exists").not.toBeNull();
  act(() => {
    el!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
}

async function renderUnlockedApp() {
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root.render(createElement(App));
  });
  await flush();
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

function lockButton() {
  return Array.from(container.querySelectorAll(".sd-side-menu-footer button")).find((b) =>
    b.textContent?.includes("Lock"),
  );
}

/** Secret field boxes of the open detail pane, keyed by field label. */
function detailFieldBoxes(): Map<string, Element> {
  const map = new Map<string, Element>();
  for (const field of container.querySelectorAll(".sd-frame-detail .sd-detail-field")) {
    const label = field.querySelector(".sd-detail-field-label")?.textContent ?? "";
    const box = field.querySelector(".sd-detail-field-box");
    if (box) map.set(label, box);
  }
  return map;
}

beforeEach(() => {
  initI18n("en");
  vi.clearAllMocks();
  mocked.status.mockResolvedValue({ configured: true, unlocked: false, account_id: null, item_count: 4 });
  mocked.getSettings.mockResolvedValue({
    auto_lock_minutes: 10,
    clipboard_seconds: 30,
    theme: "light",
    language: "en",
    hibp_enabled: false,
  });
  mocked.setSettings.mockImplementation(async (s) => s);
  mocked.templates.mockResolvedValue([]);
  mocked.listItems.mockResolvedValue(demoItems);
  mocked.itemView.mockImplementation(async (id: string) => demoView(id));
  mocked.revealItem.mockResolvedValue(DEMO_SECRET);
  mocked.copyItem.mockResolvedValue(DEMO_SECRET);
  mocked.totpCode.mockResolvedValue(DEMO_TOTP);
  mocked.lock.mockResolvedValue({ configured: true, unlocked: false, account_id: null, item_count: 0 } satisfies Status);
  mocked.unlock.mockResolvedValue({ configured: true, unlocked: true, account_id: null, item_count: 4 } satisfies Status);
  mocked.addItem.mockResolvedValue(demoItems[0]);
  mocked.updateItem.mockResolvedValue(demoItems[0]);
  mocked.deleteItem.mockResolvedValue(undefined);
  mocked.generatePassword.mockResolvedValue("demo-only-generated");
  mocked.importItems.mockResolvedValue({ imported: 0, skipped: 0 });
  mocked.listDevices.mockResolvedValue([]);
  mocked.healthReport.mockResolvedValue({
    report: { score: 0, empty: true, items: [], actions: [], roots: [], counts: {} },
    hibp: "off",
  });
  mocked.shareOverview.mockResolvedValue({ key_epoch: 0, members: [] });
  mocked.recoveryStatus.mockResolvedValue({
    guardian_set_armed: false,
    recovery_epoch: 0,
    window_seconds: 0,
    emergency_grants: 0,
    kit_confirmed: false,
    lockout_ways: 1,
    lockout_warn: false,
  });
  mocked.emergencyList.mockResolvedValue([]);
  Object.assign(navigator, { clipboard: { writeText: vi.fn(async () => undefined) } });
  document.body.innerHTML = "";
});

describe("Part L1 — late answers with the real App (red before the fix)", () => {
  it("a late reveal answer for item A is not shown under item B", async () => {
    await renderUnlockedApp();
    const pending = deferred<string>();
    mocked.revealItem.mockImplementation(() => pending.promise);
    // Open Google (row 0) and ask to reveal its password.
    click(container.querySelectorAll(".sd-vault-row")[0]);
    await flush();
    click(container.querySelector("[aria-label='Reveal Password']"));
    // Switch to the Payment card (row 2, three secret fields) before the
    // answer arrives.
    click(container.querySelectorAll(".sd-vault-row")[2]);
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain("Payment card");
    // A's late answer arrives now.
    await act(async () => {
      pending.resolve(DEMO_SECRET);
      await pending.promise;
    });
    await flush();
    const detail = container.querySelector(".sd-frame-detail");
    expect(detail?.textContent).toContain("Payment card");
    expect(detail?.textContent).not.toContain(DEMO_SECRET);
    act(() => root.unmount());
  });

  it("a late copy answer after a lock never writes to the clipboard", async () => {
    await renderUnlockedApp();
    const pending = deferred<string>();
    mocked.copyItem.mockImplementation(() => pending.promise);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google
    await flush();
    click(container.querySelector("[aria-label='Copy Password']"));
    // Lock while the copy answer is still in flight.
    click(lockButton() ?? null);
    await flush();
    expect(container.querySelector(".sd-frame")).toBeNull();
    await act(async () => {
      pending.resolve(DEMO_SECRET);
      await pending.promise;
    });
    await flush();
    expect(navigator.clipboard.writeText).not.toHaveBeenCalled();
    expect(container.textContent).not.toContain("Copied");
    act(() => root.unmount());
  });

  it("a late select answer after a lock keeps the lock screen", async () => {
    await renderUnlockedApp();
    const pending = deferred<ItemView>();
    mocked.itemView.mockImplementation(() => pending.promise);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google; answer in flight
    click(lockButton() ?? null);
    await flush();
    expect(container.querySelector(".sd-frame")).toBeNull();
    // The late itemView answer arrives now.
    await act(async () => {
      pending.resolve(demoView("2"));
      await pending.promise;
    });
    await flush();
    // Still the lock screen: the master password input is there, no detail pane.
    expect(container.querySelector("input")).not.toBeNull();
    expect(container.querySelector(".sd-frame-detail")).toBeNull();
    expect(container.textContent).toContain("Unlock");
    act(() => root.unmount());
  });

  it("a late one-time-code answer for item A is not shown under item B", async () => {
    await renderUnlockedApp();
    const pending = deferred<string | null>();
    mocked.totpCode.mockImplementation(() => pending.promise);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google (has TOTP)
    await flush();
    const totpOption = Array.from(container.querySelectorAll(".sd-detail-option")).find((el) =>
      el.textContent?.includes("One-time code"),
    );
    click(totpOption ?? null);
    // Switch to GitHub via the hero card before the answer arrives.
    click(container.querySelector(".sd-hero-card-head--button"));
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain("GitHub");
    await act(async () => {
      pending.resolve(DEMO_TOTP);
      await pending.promise;
    });
    await flush();
    const detail = container.querySelector(".sd-frame-detail");
    expect(detail?.textContent).toContain("GitHub");
    expect(detail?.textContent).not.toContain(DEMO_TOTP.trim());
    act(() => root.unmount());
  });
});

describe("Part L2 — per-field reveal with the real App (red before the fix)", () => {
  it("revealing one secret field shows it only in that field and hides again", async () => {
    await renderUnlockedApp();
    // Open the card (row index 2: Google, Wifi words, Payment card).
    click(container.querySelectorAll(".sd-vault-row")[2]);
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain("Payment card");
    click(container.querySelector("[aria-label='Reveal Card number']"));
    await flush();
    expect(mocked.revealItem).toHaveBeenCalledWith("4", "number");
    const boxes = detailFieldBoxes();
    // Only the number field shows the value...
    expect(boxes.get("Card number")?.textContent).toContain(DEMO_SECRET);
    // ...the CVV and PIN fields keep their dots.
    expect(boxes.get("CVV")?.textContent).not.toContain(DEMO_SECRET);
    expect(boxes.get("PIN")?.textContent).not.toContain(DEMO_SECRET);
    // The revealed field offers a hide button.
    const hideBtn = container.querySelector("[aria-label='Hide Card number']");
    expect(hideBtn).not.toBeNull();
    click(hideBtn);
    await flush();
    const after = detailFieldBoxes();
    expect(after.get("Card number")?.textContent).not.toContain(DEMO_SECRET);
    act(() => root.unmount());
  });

  it("switching items clears a revealed field at once", async () => {
    await renderUnlockedApp();
    click(container.querySelectorAll(".sd-vault-row")[2]); // Payment card
    await flush();
    click(container.querySelector("[aria-label='Reveal Card number']"));
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).toContain(DEMO_SECRET);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google
    await flush();
    expect(container.querySelector(".sd-frame-detail")?.textContent).not.toContain(DEMO_SECRET);
    act(() => root.unmount());
  });
});

// Part L1 (PROMPT-2027-01-01b): the lock screen could go blank — open Share,
// lock while the answer is on the way, let it arrive: only the logo rendered,
// no password field. Same for Devices, delete and (by reading the code) save,
// because the late "navigate"/"shareOverview"/"devices"/"error" actions were
// not tied to the unlock session. Every screen of the side menu is covered
// below: start it, lock, let the answer arrive — the password field must be
// there, no vault data on the page, no error banner from a failed late answer.
// The share/devices/save/delete/settings-reject/health-reject tests failed
// against the pre-fix App (evidence in the commit message).
describe("Part L1 (2027-01-01b) — the lock screen cannot go blank (real App)", () => {
  function navButton(label: string) {
    return Array.from(container.querySelectorAll(".sd-side-menu-nav button")).find(
      (b) => b.querySelector(".sd-side-menu-label")?.textContent === label,
    );
  }

  function buttonByText(text: string, scope: ParentNode = container) {
    return Array.from(scope.querySelectorAll("button")).find((b) => b.textContent?.trim() === text);
  }

  function mainScope(): ParentNode {
    return container.querySelector(".sd-frame-main") ?? container;
  }

  function expectLockScreen() {
    expect(container.querySelector("input"), "master password input on the lock screen").not.toBeNull();
    expect(container.querySelector(".sd-frame"), "no app frame while locked").toBeNull();
    expect(container.querySelector(".sd-side-menu"), "no side menu while locked").toBeNull();
    expect(container.textContent).toContain("Unlock");
  }

  const VAULT_CANARIES = ["GitHub", "Google", "Wifi words", "Payment card", DEMO_SECRET, "@alexchen"];

  function expectNoVaultData() {
    for (const canary of VAULT_CANARIES) {
      expect(container.textContent).not.toContain(canary);
    }
  }

  it("share: lock while the overview is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<ShareOverview>();
    mocked.shareOverview.mockImplementation(() => pending.promise);
    click(navButton("Share") ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve({
        key_epoch: 7,
        members: [{ account_id: "accountcanary99", role: "owner", key_fingerprint: "fp" }],
      });
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("accountcanary99");
    expectNoVaultData();
    act(() => root.unmount());
  });

  it("devices: lock while the list is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<DeviceView[]>();
    mocked.listDevices.mockImplementation(() => pending.promise);
    click(navButton("Devices") ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve([{ id: "devcanary1234", created_at: "2027-01-01T00:00:00Z", revoked: false, current: true }]);
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("devcanary1234");
    expectNoVaultData();
    act(() => root.unmount());
  });

  it("save: lock while the update is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<ItemSummary>();
    mocked.updateItem.mockImplementation(() => pending.promise);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google
    await flush();
    click(container.querySelector("[aria-label='Edit login']"));
    await flush();
    click(buttonByText("Save", mainScope()) ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve(demoItems[0]);
      await pending.promise;
    });
    await flush();
    // The late list refresh and the late navigate must both be ignored.
    expectLockScreen();
    expectNoVaultData();
    act(() => root.unmount());
  });

  it("delete: lock while the deletion is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<void>();
    mocked.deleteItem.mockImplementation(() => pending.promise);
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    click(container.querySelectorAll(".sd-vault-row")[0]); // Google
    await flush();
    click(buttonByText("Delete", container.querySelector(".sd-frame-detail") ?? container) ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve();
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expectNoVaultData();
    confirmSpy.mockRestore();
    act(() => root.unmount());
  });

  it("settings: a failed late save after lock shows no error on the lock screen", async () => {
    await renderUnlockedApp();
    const pending = deferred<Settings>();
    mocked.setSettings.mockImplementation(() => pending.promise);
    click(navButton("Settings") ?? null);
    await flush();
    click(buttonByText("Save", mainScope()) ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.reject(new Error("demo late failure"));
      await pending.promise.catch(() => {});
    });
    await flush();
    expectLockScreen();
    expect(container.querySelector("[role='alert']"), "no error banner on the lock screen").toBeNull();
    expect(container.textContent).not.toContain("demo late failure");
    act(() => root.unmount());
  });

  it("health: lock while the report is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<HealthView>();
    mocked.healthReport.mockImplementation(() => pending.promise);
    click(navButton("Vault health") ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve({
        report: {
          score: 42,
          empty: false,
          items: [
            {
              item_id: "1",
              kind: "login",
              title: "GitHub",
              weight: 1,
              protection: 0,
              protection_reason: "demo",
              findings: [],
              urls: [],
            },
          ],
          actions: [],
          roots: [],
          counts: {},
        },
        hibp: "off",
      });
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("GitHub");
    expectNoVaultData();
    act(() => root.unmount());
  });

  it("health: a failed late report after lock shows no error on the lock screen", async () => {
    await renderUnlockedApp();
    const pending = deferred<HealthView>();
    mocked.healthReport.mockImplementation(() => pending.promise);
    click(navButton("Vault health") ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.reject(new Error("demo health failure"));
      await pending.promise.catch(() => {});
    });
    await flush();
    expectLockScreen();
    expect(container.querySelector("[role='alert']"), "no error banner on the lock screen").toBeNull();
    expect(container.textContent).not.toContain("demo health failure");
    act(() => root.unmount());
  });

  it("import: lock while the import is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<{ imported: number; skipped: number }>();
    mocked.importItems.mockImplementation(() => pending.promise);
    click(navButton("Import") ?? null);
    await flush();
    const fileInput = container.querySelector<HTMLInputElement>("#import-file");
    expect(fileInput, "import file input").not.toBeNull();
    const file = new File(["title,username\nDemo,x"], "demo.csv", { type: "text/csv" });
    Object.defineProperty(file, "text", { value: async () => "title,username\nDemo,x" });
    Object.defineProperty(fileInput, "files", { value: [file], configurable: true });
    act(() => {
      fileInput!.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await flush(); // choose() reads the file text
    click(buttonByText("Import", mainScope()) ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve({ imported: 1, skipped: 0 });
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("Imported");
    expectNoVaultData();
    act(() => root.unmount());
  });

  it("generator: lock while a generated password is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<string>();
    mocked.generatePassword.mockImplementation(() => pending.promise);
    click(navButton("Generator") ?? null);
    await flush();
    click(buttonByText("Regenerate", mainScope()) ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve("demo-only-generated-late");
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("demo-only-generated-late");
    act(() => root.unmount());
  });

  it("recovery: lock while the status load is in flight, then the answer arrives", async () => {
    await renderUnlockedApp();
    const pending = deferred<RecoveryStatusView>();
    mocked.recoveryStatus.mockImplementation(() => pending.promise);
    click(navButton("Recovery") ?? null);
    click(lockButton() ?? null);
    await flush();
    expectLockScreen();
    await act(async () => {
      pending.resolve({
        guardian_set_armed: false,
        recovery_epoch: 4242,
        window_seconds: 0,
        emergency_grants: 0,
        kit_confirmed: false,
        lockout_ways: 1,
        lockout_warn: false,
      });
      await pending.promise;
    });
    await flush();
    expectLockScreen();
    expect(container.textContent).not.toContain("4242");
    expectNoVaultData();
    act(() => root.unmount());
  });
});
