// @vitest-environment jsdom
// E3e (2026-12-30): in the extension popup vault list, hidden-password dots
// appear only on items that have a password (logins) — never on notes or
// cards. Renders the real popup App with the worker messages mocked.
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

const sendMessage = vi.fn();
vi.mock("webextension-polyfill", () => ({
  default: { runtime: { sendMessage: (...args: unknown[]) => sendMessage(...args) } },
}));

import Popup from "../src/popup/App";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ITEMS = [
  {
    id: "1",
    kind: "login",
    title: "Demo Bank",
    username: "user@demo.example",
    favourite: false,
    has_totp: false,
    urls: ["https://demo.example"],
  },
  { id: "2", kind: "note", title: "Wifi words", username: "", favourite: false, has_totp: false, urls: [] },
  { id: "3", kind: "card", title: "Payment card", username: "", favourite: true, has_totp: false, urls: [] },
];

beforeEach(() => {
  sendMessage.mockReset();
  sendMessage.mockImplementation(async (msg: { type: string }) => {
    switch (msg.type) {
      case "popup-ready":
        return { status: { configured: true, unlocked: true, account_id: null, item_count: 3 } };
      case "get-context":
        return { tab: null, matches: { host: "", items: [] }, pendingSave: null };
      case "list":
        return { items: ITEMS };
      case "recovery-status":
        throw new Error("older worker without the recovery export");
      default:
        return { type: "error", error: "unknown" };
    }
  });
});

describe("popup vault list dots (E3e)", () => {
  it("shows dots only on the login item, never on notes or cards", async () => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root: Root = createRoot(container);
    await act(async () => {
      root.render(createElement(Popup));
    });
    // refresh() chains four worker calls; flush until the list is rendered.
    for (let i = 0; i < 100; i++) {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10));
      });
      if (container.querySelectorAll(".sd-vault-row").length === 3) break;
    }
    const rows = container.querySelectorAll(".sd-vault-row");
    expect(rows.length).toBe(3);
    expect(container.querySelectorAll(".sd-password-dots").length).toBe(1);
    expect(rows[0].querySelector(".sd-password-dots")).not.toBeNull();
    expect(rows[1].querySelector(".sd-password-dots")).toBeNull();
    expect(rows[2].querySelector(".sd-password-dots")).toBeNull();
    await act(async () => root.unmount());
  });
});
