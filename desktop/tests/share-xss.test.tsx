// @vitest-environment jsdom
// Phase 11 Share screen regression tests: hostile member data renders as
// inert text (no markup), and the owner's accept action stays blocked until
// the safety-code confirmation is ticked (never auto-accepts).
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createRoot, type Root } from "react-dom/client";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k, i18n: { language: "en" } }),
}));

vi.mock("../src/lib/api", () => ({
  shareOverview: vi.fn(),
  shareVerifyAcceptance: vi.fn().mockResolvedValue({
    invitee_account_id: "bb".repeat(16),
    invitee_key_fingerprint: "cd".repeat(32),
  }),
  shareSafetyCode: vi.fn().mockResolvedValue("11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 12345 67890"),
  shareInviteCreate: vi.fn(),
  shareBuildAcceptance: vi.fn(),
  shareKtEntry: vi.fn(),
  shareAddMember: vi.fn(),
  shareRemoveMember: vi.fn(),
}));

import { Share } from "../src/screens/Share";
import type { ShareOverview } from "../src/lib/api";

const PAYLOAD = '<img src=x onerror=window.__xss=1>';

function overview(): ShareOverview {
  return {
    key_epoch: 1,
    members: [
      { account_id: "aa".repeat(16), role: "owner", key_fingerprint: "ab".repeat(32) },
      { account_id: "bb".repeat(16), role: "editor", key_fingerprint: PAYLOAD },
    ],
  };
}

beforeEach(() => {
  (window as unknown as { __xss?: number }).__xss = 0;
});

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function mount(ui: React.ReactElement): { root: Root; container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(ui));
  return { root, container };
}

describe("Share screen (SPEC 9)", () => {
  it("hostile member data renders as inert text", () => {
    const html = renderToStaticMarkup(
      createElement(Share, { overview: overview(), onChanged: () => undefined, onError: () => undefined }),
    );
    expect(html).not.toContain("<img");
    // The fingerprint is shown truncated, but the escaped text is present.
    expect(html).toContain("&lt;img src=x onerr");
    expect((window as unknown as { __xss?: number }).__xss).toBe(0);
  });

  it("accept stays blocked until the safety code is confirmed — never auto-accepts", async () => {
    const { root, container } = mount(
      createElement(Share, { overview: overview(), onChanged: () => undefined, onError: () => undefined }),
    );
    const nativeSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")!.set!;
    const change = (el: HTMLInputElement, value: string) =>
      act(() => {
        nativeSetter.call(el, value);
        el.dispatchEvent(new Event("input", { bubbles: true }));
      });
    // The verify form's three text inputs (link, code, acceptance) are the last
    // three text inputs before the verify button.
    const texts = () =>
      Array.from(container.querySelectorAll("input")).filter(
        (i) => (i as HTMLInputElement).type !== "checkbox",
      ) as HTMLInputElement[];
    const t = texts();
    change(t[t.length - 3], "link");
    change(t[t.length - 2], "code");
    change(t[t.length - 1], "acc");
    const verifyBtn = Array.from(container.querySelectorAll("button")).find(
      (b) => b.textContent === "share.verify.button",
    );
    expect(verifyBtn).toBeTruthy();
    await act(async () => {
      verifyBtn!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
    // After verification the accept button exists but is disabled.
    const acceptBtn = () =>
      Array.from(container.querySelectorAll("button")).find(
        (b) => b.textContent === "share.verify.accept",
      ) as HTMLButtonElement | undefined;
    expect(acceptBtn()).toBeTruthy();
    expect(acceptBtn()!.disabled).toBe(true);
    // Tick the safety-code confirmation.
    const cb = container.querySelector('input[type="checkbox"]') as HTMLInputElement;
    expect(cb).toBeTruthy();
    await act(async () => {
      cb.click();
    });
    expect(acceptBtn()!.disabled).toBe(false);
    act(() => root.unmount());
  });
});
