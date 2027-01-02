// @vitest-environment jsdom
// Phase 12 Recovery screen regression tests: hostile device names and grant
// data render as inert text (no markup execution), the approve action stays
// gated on an explicitly typed 10-digit code (never auto-approves), the
// lockout-guard banner renders on the Recovery screen and the home/health
// banner only when the guard warns, the kit write never takes a path from
// the frontend (Rust-side OS save dialog), and copying the confirmation
// code routes through the Rust-side clipboard guard (S3 C3) instead of the
// webview writing the OS clipboard itself.
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createRoot, type Root } from "react-dom/client";

// jsdom has no clipboard; stub it so copy flows resolve and can be asserted.
const writeText = vi.fn().mockResolvedValue(undefined);
Object.assign(navigator, { clipboard: { writeText } });

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (k: string, params?: Record<string, unknown>) =>
      params ? `${k} ${Object.values(params).join(" ")}` : k,
    i18n: { language: "en" },
  }),
}));

vi.mock("../src/lib/api", () => ({
  recoveryStatus: vi.fn().mockResolvedValue({
    guardian_set_armed: true,
    recovery_epoch: 1,
    window_seconds: 72 * 3600,
    emergency_grants: 1,
    kit_confirmed: false,
    lockout_ways: 1,
    lockout_warn: true,
  }),
  emergencyList: vi.fn().mockResolvedValue([
    {
      grant_id: "aa".repeat(16),
      contact_id: '<img src=x onerror=window.__xss=1>',
      vault_id: "bb".repeat(16),
      key_epoch: 1,
      wait_seconds: 7 * 86400,
      revoked: false,
    },
  ]),
  recoveryKitData: vi.fn(),
  recoveryKitWrite: vi.fn(),
  recoveryKitConfirm: vi.fn(),
  recoveryGuardiansSetup: vi.fn(),
  recoveryRequestCreate: vi.fn().mockResolvedValue({
    request: "cc".repeat(64),
    request_id: "dd".repeat(16),
    request_seed: "ee".repeat(32),
    confirmation_code: "1234567890",
  }),
  copySecretText: vi.fn().mockResolvedValue(undefined),
  recoveryApprove: vi.fn().mockResolvedValue("ff".repeat(64)),
  recoveryCancel: vi.fn(),
  recoveryFinish: vi.fn(),
  emergencyGrant: vi.fn(),
  emergencyRevoke: vi.fn(),
}));

import { Recovery, LockoutGuardBanner } from "../src/screens/Recovery";
import * as api from "../src/lib/api";

const PAYLOAD = '<img src=x onerror=window.__xss=1>';

beforeEach(() => {
  (window as unknown as { __xss?: number }).__xss = 0;
  writeText.mockClear();
});

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function mount(ui: React.ReactElement): { root: Root; container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(ui));
  return { root, container };
}

describe("Recovery screen (SPEC 10)", () => {
  it("hostile grant contact data renders as inert text", async () => {
    const { container } = mount(createElement(Recovery, { onError: () => undefined }));
    // Wait for the mocked status + grants to resolve.
    await act(async () => {
      await Promise.resolve();
    });
    const html = container.innerHTML;
    expect(html).not.toContain(PAYLOAD);
    expect(html).toContain("&lt;img src=x onerr");
    expect((window as unknown as { __xss?: number }).__xss).toBe(0);
  });

  it("server-rendered markup contains no raw hostile markup", () => {
    const html = renderToStaticMarkup(createElement(Recovery, { onError: () => undefined }));
    expect(html).not.toContain("<img src=x onerror");
  });

  it("approve stays gated on an explicitly typed 10-digit code", async () => {
    const { container } = mount(createElement(Recovery, { onError: () => undefined }));
    await act(async () => {
      await Promise.resolve();
    });
    const buttons = [...container.querySelectorAll("button")];
    const approve = buttons.find((b) => b.textContent === "recovery.approve");
    expect(approve).toBeDefined();
    // No code typed yet: the button must be disabled (never auto-approves).
    expect(approve!.hasAttribute("disabled")).toBe(true);
  });

  it("lockout warning banner renders when only one way remains", async () => {
    const { container } = mount(createElement(Recovery, { onError: () => undefined }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(container.textContent).toContain("recovery.lockoutWarn");
  });

  it("home/health lockout banner appears when the guard warns", async () => {
    const { container } = mount(createElement(LockoutGuardBanner));
    await act(async () => {
      await Promise.resolve();
    });
    expect(container.textContent).toContain("recovery.lockoutWarn");
  });

  it("home/health lockout banner renders nothing when the guard is satisfied", async () => {
    vi.mocked(api.recoveryStatus).mockResolvedValueOnce({
      guardian_set_armed: true,
      recovery_epoch: 1,
      window_seconds: 72 * 3600,
      emergency_grants: 1,
      kit_confirmed: true,
      lockout_ways: 4,
      lockout_warn: false,
    });
    const { container } = mount(createElement(LockoutGuardBanner));
    await act(async () => {
      await Promise.resolve();
    });
    expect(container.textContent).toBe("");
  });

  // --- Kit write: the frontend never supplies a path (Rust-side dialog) ---

  function setInputValue(input: HTMLInputElement, value: string) {
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      "value",
    )!.set!;
    act(() => {
      setter.call(input, value);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
  }

  function clickButton(container: HTMLElement, text: string): HTMLButtonElement {
    const btn = [...container.querySelectorAll("button")].find((b) => b.textContent === text);
    expect(btn, `button "${text}" exists`).toBeDefined();
    return btn as HTMLButtonElement;
  }

  const KIT_DATA = {
    account_id: "ab".repeat(16),
    secret_key: "SP1-DEMO-ONLY-DEMO-ONLY-DEMO",
    relay_url: "https://relay.invalid",
    created_at: "2026-01-01T00:00:00Z",
  };

  it("kit write sends only the HTML — no path from the frontend", async () => {
    vi.mocked(api.recoveryKitData).mockResolvedValue(KIT_DATA);
    vi.mocked(api.recoveryKitWrite).mockResolvedValue({
      path: "C:/safe/kit.html",
      cloud_warning: false,
    });
    const onError = vi.fn();
    const { container } = mount(createElement(Recovery, { onError }));
    await act(async () => {
      await Promise.resolve();
    });
    setInputValue(
      container.querySelector('input[type="password"]') as HTMLInputElement,
      "correct horse battery staple",
    );
    const writeBtn = clickButton(container, "recovery.kitWrite");
    expect(writeBtn.hasAttribute("disabled")).toBe(false);
    await act(async () => {
      writeBtn.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      // kitData -> QR build -> kitWrite are async; let them settle.
      await new Promise((r) => setTimeout(r, 250));
    });
    expect(onError).not.toHaveBeenCalled();
    const write = vi.mocked(api.recoveryKitWrite);
    expect(write).toHaveBeenCalledTimes(1);
    // Exactly one argument: the HTML. No path parameter exists anymore.
    expect(write.mock.calls[0]).toHaveLength(1);
    expect(write.mock.calls[0][0]).toContain("<!DOCTYPE html>");
    expect(container.textContent).toContain("recovery.kitWritten");
  });

  it("cancelling the save dialog shows no banner and no error", async () => {
    vi.mocked(api.recoveryKitData).mockResolvedValue(KIT_DATA);
    vi.mocked(api.recoveryKitWrite).mockResolvedValue(null);
    const onError = vi.fn();
    const { container } = mount(createElement(Recovery, { onError }));
    await act(async () => {
      await Promise.resolve();
    });
    setInputValue(
      container.querySelector('input[type="password"]') as HTMLInputElement,
      "correct horse battery staple",
    );
    await act(async () => {
      clickButton(container, "recovery.kitWrite").dispatchEvent(
        new MouseEvent("click", { bubbles: true }),
      );
      await new Promise((r) => setTimeout(r, 250));
    });
    expect(onError).not.toHaveBeenCalled();
    expect(container.textContent).not.toContain("recovery.kitWritten");
  });

  it("copying the confirmation code routes through the Rust clipboard guard", async () => {
    const { container } = mount(createElement(Recovery, { onError: () => undefined }));
    await act(async () => {
      await Promise.resolve();
    });
    await act(async () => {
      clickButton(container, "recovery.createRequest").dispatchEvent(
        new MouseEvent("click", { bubbles: true }),
      );
      await new Promise((r) => setTimeout(r, 50));
    });
    const codeEl = container.querySelector(".sd-confirm-code");
    expect(codeEl?.textContent).toBe("1234567890");
    const copyBtn = codeEl!.nextElementSibling as HTMLButtonElement;
    expect(copyBtn.tagName).toBe("BUTTON");
    vi.mocked(api.copySecretText).mockClear();
    await act(async () => {
      copyBtn.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await Promise.resolve();
    });
    // S3 C3: the copy goes through the Rust-side guard (marked write +
    // hash-compared clear at countdown end / lock / quit) — the webview
    // never writes the OS clipboard itself.
    expect(api.copySecretText).toHaveBeenCalledWith("1234567890");
    expect(writeText).not.toHaveBeenCalled();
    // The code stays readable on screen (out-of-band flow).
    expect(container.querySelector(".sd-confirm-code")?.textContent).toBe("1234567890");
  });

  it("copying the request seed routes through the Rust clipboard guard", async () => {
    const { container } = mount(createElement(Recovery, { onError: () => undefined }));
    await act(async () => {
      await Promise.resolve();
    });
    await act(async () => {
      clickButton(container, "recovery.createRequest").dispatchEvent(
        new MouseEvent("click", { bubbles: true }),
      );
      await new Promise((r) => setTimeout(r, 50));
    });
    const seed = "ee".repeat(32);
    // The seed input, then the first button after it in document order is
    // its CopyButton.
    const all = [...container.querySelectorAll("input, button")];
    const idx = all.findIndex((el) => el instanceof HTMLInputElement && el.value === seed);
    expect(idx).toBeGreaterThanOrEqual(0);
    const seedCopyBtn = all.slice(idx + 1).find((el) => el.tagName === "BUTTON") as HTMLButtonElement;
    expect(seedCopyBtn).toBeDefined();
    vi.mocked(api.copySecretText).mockClear();
    await act(async () => {
      seedCopyBtn.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await Promise.resolve();
    });
    expect(api.copySecretText).toHaveBeenCalledWith(seed);
    expect(writeText).not.toHaveBeenCalled();
  });
});
