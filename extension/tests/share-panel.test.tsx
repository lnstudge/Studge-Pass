// @vitest-environment jsdom
// Phase 11 popup Share panel: the accept button stays disabled until the
// safety-code confirmation is ticked (never auto-accepts), and the invite
// card renders the code with a code-only QR (the link is never encoded).
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

const sendMessage = vi.fn();
vi.mock("webextension-polyfill", () => ({
  default: { runtime: { sendMessage: (...args: unknown[]) => sendMessage(...args) } },
}));

import { SharePanel } from "../src/popup/Share";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const INVITE = { link: "https://relay.example/invite/abc", code: "AAAA BBBB CCCC DDDD" };

beforeEach(() => {
  sendMessage.mockReset();
  sendMessage.mockImplementation(async (msg: { type: string }) => {
    switch (msg.type) {
      case "share-invite-create":
        return { type: "share-invite-create", invite: INVITE };
      case "share-verify-acceptance":
        return { type: "share-verify-acceptance", result: { invitee_account_id: "bb".repeat(16), invitee_key_fingerprint: "cd".repeat(32) } };
      case "share-safety-code":
        return { type: "share-safety-code", code: "11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 12345 67890" };
      case "share-kt-entry":
        return { type: "share-kt-entry", payload: "KT-DEMO-PAYLOAD" };
      case "share-build-acceptance":
        return { type: "share-build-acceptance", acceptance: "ACC-DEMO-BLOB" };
      default:
        return { type: "error", error: "unknown" };
    }
  });
});

function mount(): { root: Root; container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(createElement(SharePanel, { onBack: () => undefined })));
  return { root, container };
}

const nativeSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")!.set!;
function change(container: HTMLElement, label: string, value: string) {
  const matches = Array.from(container.querySelectorAll(".sd-field")).filter(
    (f) => f.querySelector("label")?.textContent === label,
  );
  const field = matches[matches.length - 1]; // last match = the verify form
  const input = field?.querySelector("input") as HTMLInputElement;
  act(() => {
    nativeSetter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
function clickButton(container: HTMLElement, text: string) {
  const btn = Array.from(container.querySelectorAll("button")).find((b) => b.textContent === text);
  act(() => {
    btn!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  return btn as HTMLButtonElement | undefined;
}

describe("SharePanel (SPEC 9)", () => {
  it("creates an invite and shows link + code separately with a two-channel warning", async () => {
    const { root, container } = mount();
    await act(async () => {
      clickButton(container, "Create invite");
    });
    expect(container.textContent).toContain("AAAA BBBB CCCC DDDD");
    expect(container.textContent).toContain("https://relay.example/invite/abc");
    expect(container.textContent).toMatch(/different app/i);
    act(() => root.unmount());
  });

  it("blocks accept until the safety code is confirmed", async () => {
    const { root, container } = mount();
    change(container, "Invite link", "link-x");
    change(container, "One-time code", "code-x");
    change(container, "Acceptance (hex)", "acc-x");
    await act(async () => {
      clickButton(container, "Verify code");
    });
    const accept = () =>
      Array.from(container.querySelectorAll("button")).find((b) => b.textContent === "Accept member") as
        | HTMLButtonElement
        | undefined;
    expect(accept()).toBeTruthy();
    expect(accept()!.disabled).toBe(true);
    const cb = container.querySelector('input[type="checkbox"]') as HTMLInputElement;
    await act(async () => {
      cb.click();
    });
    expect(accept()!.disabled).toBe(false);
    act(() => root.unmount());
  });

  it("C7: every Share copy button routes the secret through copy-secret, never the popup's own clipboard", async () => {
    const directWrites: string[] = [];
    const nav = navigator as unknown as { clipboard?: { writeText: (t: string) => Promise<void> } };
    nav.clipboard = {
      writeText: async (t: string) => {
        directWrites.push(t);
      },
    };
    const { root, container } = mount();

    // KT payload (signed identity keys).
    await act(async () => {
      clickButton(container, "Build my KT entry");
    });
    expect(container.textContent).toContain("KT-DEMO-PAYLOAD");
    const ktRow = Array.from(container.querySelectorAll(".sd-row")).find((r) =>
      r.textContent?.includes("KT-DEMO-PAYLOAD"),
    )!;
    const ktCopy = Array.from(ktRow.querySelectorAll("button")).find((b) => b.textContent === "Copy")!;
    await act(async () => {
      ktCopy.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    // Acceptance blob. Fill the ACCEPT form specifically: the first
    // "Invite link" field and its own code label (the verify form below
    // has similar labels — the shared change() helper targets that one).
    const fields = Array.from(container.querySelectorAll(".sd-field"));
    const setInput = (field: Element, value: string) => {
      const input = field.querySelector("input") as HTMLInputElement;
      act(() => {
        nativeSetter.call(input, value);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
    };
    setInput(
      fields.find((f) => f.querySelector("label")?.textContent === "Invite link")!,
      "link-x",
    );
    setInput(
      fields.find((f) => f.querySelector("label")?.textContent === "One-time code (sent by a different app)")!,
      "code-x",
    );
    await act(async () => {
      clickButton(container, "Build acceptance");
    });
    const accRow = Array.from(container.querySelectorAll(".sd-row")).find((r) =>
      r.textContent?.includes("ACC-DEMO-BLOB"),
    )!;
    const accCopy = Array.from(accRow.querySelectorAll("button")).find((b) => b.textContent === "Copy")!;
    await act(async () => {
      accCopy.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    const copySecrets = sendMessage.mock.calls
      .map((c) => c[0] as { type?: string; value?: string })
      .filter((m) => m?.type === "copy-secret");
    expect(copySecrets.map((m) => m.value).sort()).toEqual(["ACC-DEMO-BLOB", "KT-DEMO-PAYLOAD"]);
    expect(directWrites).toEqual([]);
    act(() => root.unmount());
  });
});
