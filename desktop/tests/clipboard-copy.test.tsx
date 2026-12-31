// @vitest-environment jsdom
// S3 part C1: the copy flow must not leave the secret on the OS clipboard or
// in React state. The Rust side owns the OS clipboard (write + hash-compared
// clear at the end of the countdown, on lock and on quit); the webview only
// asks for the copy and shows the countdown. These tests pin the frontend
// half of that contract:
//   1. copying a field goes through copy_item and the webview NEVER calls
//      navigator.clipboard.writeText (pre-fix it did — the password stayed
//      on the computer's clipboard forever);
//   2. the "copied" action stores no secret value in React state.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

// jsdom has no clipboard; stub it so any webview write is observable.
const writeText = vi.fn().mockResolvedValue(undefined);
Object.assign(navigator, { clipboard: { writeText } });

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (k: string, params?: Record<string, unknown>) =>
      params ? `${k} ${Object.values(params).join(" ")}` : k,
    i18n: { language: "en" },
  }),
  initReactI18next: { type: "3rdParty", init: () => undefined },
}));

vi.mock("../src/i18n", () => ({
  initI18n: vi.fn(),
  resolveLanguage: () => "en",
  setLanguage: vi.fn(),
}));

const { ITEM_ID, SECRET } = vi.hoisted(() => ({
  ITEM_ID: "ab".repeat(16),
  SECRET: "demo-only-password",
}));

vi.mock("../src/lib/api", () => ({
  getSettings: vi.fn().mockResolvedValue({
    auto_lock_minutes: 10,
    clipboard_seconds: 30,
    theme: "system",
    language: "en",
    hibp_enabled: false,
  }),
  status: vi.fn().mockResolvedValue({ configured: true, unlocked: false, account_id: null, item_count: 1 }),
  templates: vi.fn().mockResolvedValue([]),
  unlock: vi.fn().mockResolvedValue({ configured: true, unlocked: true, account_id: null, item_count: 1 }),
  listItems: vi.fn().mockResolvedValue([{ id: ITEM_ID, kind: "login", title: "Demo login", favourite: false }]),
  itemView: vi.fn().mockResolvedValue({
    id: ITEM_ID,
    kind: "login",
    title: "Demo login",
    favourite: false,
    tags: [],
    fields: [{ name: "password", label: "Password", secret: true, required: true, value: null }],
    urls: [],
    custom: [],
    has_totp: false,
  }),
  // Pre-fix this resolved to the secret string; post-fix it resolves to
  // nothing. Resolving the secret either way keeps this file runnable
  // against both shapes so the pre-fix failure is observable.
  copyItem: vi.fn().mockResolvedValue(SECRET),
  // S3 C3: secret strings the webview already holds (generated password,
  // recovery codes/seeds, invite/safety codes) copy through this command.
  copySecretText: vi.fn().mockResolvedValue(undefined),
  lock: vi.fn().mockResolvedValue({ configured: true, unlocked: false, account_id: null, item_count: 0 }),
  // LockoutGuardBanner mounts on the vault screen and polls this.
  recoveryStatus: vi.fn().mockResolvedValue({
    guardian_set_armed: false,
    recovery_epoch: 0,
    window_seconds: 0,
    emergency_grants: 0,
    kit_confirmed: false,
    lockout_ways: 0,
    lockout_warn: false,
  }),
}));

import App from "../src/App";
import { Generator } from "../src/screens/Generator";
import * as api from "../src/lib/api";
import { initialState, reducer, CLIPBOARD_SECONDS } from "../src/lib/state";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function mount(ui: React.ReactElement): { root: Root; container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(ui));
  return { root, container };
}

function setInputValue(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")!.set!;
  setter.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

async function flush() {
  await act(async () => {
    await Promise.resolve();
  });
}

beforeEach(() => {
  writeText.mockClear();
  vi.mocked(api.copyItem).mockClear();
  vi.mocked(api.copySecretText).mockClear();
});

afterEach(() => {
  document.body.innerHTML = "";
});

describe("copy flow (C1)", () => {
  it("copies through copy_item and the webview never writes the OS clipboard", async () => {
    const { root, container } = mount(createElement(App));
    try {
      await flush(); // settings + status + templates resolve -> unlock screen

      const input = container.querySelector<HTMLInputElement>("input[placeholder='Master password']");
      expect(input).not.toBeNull();
      act(() => setInputValue(input!, "demo-master-password"));
      const unlockButton = [...container.querySelectorAll("button")].find((b) => b.textContent === "Unlock");
      expect(unlockButton).toBeDefined();
      await act(async () => {
        unlockButton!.click();
      });
      await flush(); // unlock + listItems resolve -> vault screen

      const row = [...container.querySelectorAll("button")].find((b) =>
        (b.textContent ?? "").includes("Demo login"),
      );
      expect(row).toBeDefined();
      await act(async () => {
        row!.click();
      });
      await flush(); // itemView resolves -> detail screen

      const copyButton = [...container.querySelectorAll("button")].find((b) => b.textContent === "detail.copy");
      expect(copyButton).toBeDefined();
      await act(async () => {
        copyButton!.click();
      });
      await flush();

      expect(api.copyItem).toHaveBeenCalledWith(ITEM_ID, "password");
      // The bug this test pins: pre-fix the webview wrote the secret to the
      // OS clipboard itself and nothing ever cleared it.
      expect(writeText).not.toHaveBeenCalled();
      // The secret must not render into the DOM either.
      expect(container.innerHTML).not.toContain(SECRET);
    } finally {
      act(() => root.unmount());
    }
  });

  it("the copied action stores no secret value in React state", () => {
    let s = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "copied", field: "password" });
    expect(s.clipboard).toStrictEqual({ field: "password", secondsLeft: CLIPBOARD_SECONDS });
    expect(JSON.stringify(s)).not.toContain(SECRET);
    // The countdown still runs down to zero and clears the display state.
    for (let i = 0; i < CLIPBOARD_SECONDS; i++) s = reducer(s, { type: "tick" });
    expect(s.clipboard).toBeNull();
  });

  it("the generator copy routes through the Rust clipboard guard (S3 C3)", async () => {
    const { root, container } = mount(
      createElement(Generator, { onGenerate: async () => SECRET }),
    );
    try {
      const genButton = [...container.querySelectorAll("button")].find(
        (b) => b.textContent === "generator.regenerate",
      );
      expect(genButton).toBeDefined();
      await act(async () => {
        genButton!.click();
      });
      await flush();
      // The password shows in a PasswordField input (value, not text).
      const pwInput = [...container.querySelectorAll("input")].find((i) => i.value === SECRET);
      expect(pwInput, "generated password input").toBeDefined();
      const copyButton = [...container.querySelectorAll("button")].find(
        (b) => b.textContent === "generator.copy",
      );
      expect(copyButton).toBeDefined();
      await act(async () => {
        copyButton!.click();
      });
      await flush();
      // S3 C3: the generated password is a secret — its copy must go
      // through the Rust-side guard (marked write + hash-compared clear),
      // never through the webview's own clipboard write.
      expect(api.copySecretText).toHaveBeenCalledWith(SECRET);
      expect(writeText).not.toHaveBeenCalled();
    } finally {
      act(() => root.unmount());
    }
  });
});
