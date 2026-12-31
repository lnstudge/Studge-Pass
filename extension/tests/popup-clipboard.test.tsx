// @vitest-environment jsdom
// S3 C3: the extension popup's secret copy buttons (revealed password,
// generated password) must clear the OS clipboard when the countdown ends —
// compare-then-clear, so a later copy by the user is never wiped. Pre-fix
// these buttons had NO clear at all: the password stayed on the computer's
// clipboard indefinitely. The clear needs clipboardRead (manifest test
// pins the permission); the popup-close residual is documented in
// THREAT_MODEL.md (R-1318).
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

/** Click copy, run the 30 s countdown on fake timers, flush the async
 *  compare-then-clear chain. */
async function copyAndExpire(container: HTMLElement, label: string) {
  vi.useFakeTimers();
  try {
    await act(async () => {
      clickButton(container, label).dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await Promise.resolve();
    });
    await act(async () => {
      vi.advanceTimersByTime(31 * 1000);
    });
    await flush(4);
  } finally {
    vi.useRealTimers();
  }
}

describe("popup secret copies (S3 C3)", () => {
  it("Copy password clears the OS clipboard at countdown end while it still holds our value", async () => {
    const { root, container } = mount();
    try {
      await revealPassword(container);
      readText.mockResolvedValue(SECRET);
      await copyAndExpire(container, "Copy password");
      expect(writeText).toHaveBeenCalledWith(SECRET);
      expect(readText).toHaveBeenCalled();
      expect(writeText).toHaveBeenCalledWith("");
    } finally {
      act(() => root.unmount());
    }
  });

  it("Copy password never wipes a later user copy", async () => {
    const { root, container } = mount();
    try {
      await revealPassword(container);
      await act(async () => {
        clickButton(container, "Copy password").dispatchEvent(new MouseEvent("click", { bubbles: true }));
        await Promise.resolve();
      });
      writeText.mockClear();
      readText.mockResolvedValue("user-copied-this");
      vi.useFakeTimers();
      try {
        await act(async () => {
          vi.advanceTimersByTime(31 * 1000);
        });
        await flush(4);
      } finally {
        vi.useRealTimers();
      }
      expect(writeText).not.toHaveBeenCalledWith("");
    } finally {
      act(() => root.unmount());
    }
  });

  it("the generator Copy clears the OS clipboard at countdown end", async () => {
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
      readText.mockResolvedValue(SECRET);
      await copyAndExpire(container, "Copy");
      expect(writeText).toHaveBeenCalledWith(SECRET);
      expect(writeText).toHaveBeenCalledWith("");
    } finally {
      act(() => root.unmount());
    }
  });
});
