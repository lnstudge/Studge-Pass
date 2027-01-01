// @vitest-environment jsdom
// S3 C5 (2027-01-02): the popup's secret copy buttons (revealed password,
// generated password) no longer touch navigator.clipboard themselves — they
// delegate to the background with a copy-secret message, and the background
// owns the clipboard write and the compare-then-clear at countdown end and
// on lock (tests/clipboard.test.ts covers that logic; visual/clipboard.spec.ts
// proves the whole chain in a real Chromium with the popup closed).
// These tests pin the delegation: the message is sent with the secret and
// the countdown length, the popup never writes the clipboard itself, and
// the popup's own copy of the secret is still wiped when its countdown
// ends (onExpire).
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

const writeText = vi.fn().mockResolvedValue(undefined);
const readText = vi.fn().mockResolvedValue("");
Object.assign(navigator, { clipboard: { writeText, readText } });

const sendMessage = vi.fn();
vi.mock("webextension-polyfill", () => ({
  default: { runtime: { sendMessage: (...args: unknown[]) => sendMessage(...args) } },
}));

import App from "../src/popup/App";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ITEM = {
  id: "ab".repeat(16),
  kind: "login",
  title: "Demo login",
  username: "user@demo.example",
  favourite: false,
  has_totp: false,
  urls: ["https://demo.example"],
};
const SECRET = "demo-only-password";

beforeEach(() => {
  writeText.mockClear();
  readText.mockClear();
  writeText.mockResolvedValue(undefined);
  readText.mockResolvedValue("");
  sendMessage.mockReset();
  sendMessage.mockImplementation(async (msg: { type: string }) => {
    switch (msg.type) {
      case "popup-ready":
        return { status: { configured: true, unlocked: true, account_id: "aa".repeat(16), item_count: 1 } };
      case "get-context":
        return { tab: null, matches: { host: "demo.example", items: [ITEM] }, pendingSave: null };
      case "list":
        return { items: [ITEM] };
      case "recovery-status":
        return {
          status: { guardian_set_armed: false, recovery_epoch: 0, emergency_grants: 0, lockout_ways: 1, lockout_warn: false },
        };
      case "reveal":
        return { value: SECRET };
      case "generate":
        return { value: SECRET };
      case "copy-secret":
        return { type: "ok" };
      default:
        return { type: "error", error: "unknown" };
    }
  });
});

afterEach(() => {
  document.body.replaceChildren();
});

function mount(): { root: Root; container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(createElement(App)));
  return { root, container };
}

async function flush(times = 5) {
  for (let i = 0; i < times; i++) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

function clickButton(container: HTMLElement, text: string) {
  const btn = [...container.querySelectorAll("button")].find((b) => b.textContent === text);
  expect(btn, `button "${text}"`).toBeDefined();
  return btn!;
}

/** Open the item detail and reveal the password (returns when the Copy
 *  password button is on screen). */
async function revealPassword(container: HTMLElement) {
  await flush(); // popup-ready + get-context + list + recovery-status
  const row = [...container.querySelectorAll("button")].find((b) =>
    (b.textContent ?? "").includes("Demo login"),
  );
  expect(row, "vault row").toBeDefined();
  await act(async () => {
    row!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  await flush(2);
  await act(async () => {
    clickButton(container, "Reveal password").dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  await flush(3);
  expect(container.textContent).toContain(SECRET);
}

function copySecretMessages() {
  return sendMessage.mock.calls
    .map((c) => c[0] as { type: string; value?: string; seconds?: number })
    .filter((m) => m.type === "copy-secret");
}

describe("popup secret copies delegate to the background (S3 C5)", () => {
  it("Copy password sends copy-secret with the value and never touches navigator.clipboard", async () => {
    const { root, container } = mount();
    try {
      await revealPassword(container);
      await act(async () => {
        clickButton(container, "Copy password").dispatchEvent(new MouseEvent("click", { bubbles: true }));
        await Promise.resolve();
      });
      await flush(2);
      const msgs = copySecretMessages();
      expect(msgs).toHaveLength(1);
      expect(msgs[0].value).toBe(SECRET);
      expect(msgs[0].seconds).toBe(30);
      expect(writeText).not.toHaveBeenCalled();
      expect(readText).not.toHaveBeenCalled();
    } finally {
      act(() => root.unmount());
    }
  });

  it("the popup wipes its own copy of the secret when its countdown ends", async () => {
    const { root, container } = mount();
    try {
      await revealPassword(container);
      vi.useFakeTimers();
      try {
        await act(async () => {
          clickButton(container, "Copy password").dispatchEvent(new MouseEvent("click", { bubbles: true }));
          await Promise.resolve();
        });
        await act(async () => {
          vi.advanceTimersByTime(31 * 1000);
        });
        await flush(4);
      } finally {
        vi.useRealTimers();
      }
      // onExpire ran: the revealed secret is gone from the popup state/DOM.
      expect(container.textContent).not.toContain(SECRET);
    } finally {
      act(() => root.unmount());
    }
  });

  it("a refused background copy starts no countdown and keeps the secret visible", async () => {
    const { root, container } = mount();
    try {
      await revealPassword(container);
      sendMessage.mockImplementation(async (msg: { type: string }) => {
        if (msg.type === "copy-secret") return { type: "error", error: "locked" };
        return { type: "error", error: "unknown" };
      });
      await act(async () => {
        clickButton(container, "Copy password").dispatchEvent(new MouseEvent("click", { bubbles: true }));
        await Promise.resolve();
      });
      await flush(2);
      // No countdown label appeared (the copy failed), secret still shown.
      expect(container.textContent).toContain(SECRET);
      expect(container.querySelector(".sd-copy-count"), "no countdown started").toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });

  it("the generator Copy also delegates to the background", async () => {
    const { root, container } = mount();
    try {
      await flush(); // refresh chain
      await act(async () => {
        container
          .querySelector("button[aria-label='Password generator']")!
          .dispatchEvent(new MouseEvent("click", { bubbles: true }));
      });
      await flush(2);
      await act(async () => {
        clickButton(container, "Generate").dispatchEvent(new MouseEvent("click", { bubbles: true }));
      });
      await flush(3);
      expect(container.textContent).toContain(SECRET);
      await act(async () => {
        clickButton(container, "Copy").dispatchEvent(new MouseEvent("click", { bubbles: true }));
        await Promise.resolve();
      });
      await flush(2);
      const msgs = copySecretMessages();
      expect(msgs).toHaveLength(1);
      expect(msgs[0].value).toBe(SECRET);
      expect(writeText).not.toHaveBeenCalled();
    } finally {
      act(() => root.unmount());
    }
  });
});
