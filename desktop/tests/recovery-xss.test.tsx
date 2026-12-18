// @vitest-environment jsdom
// Phase 12 Recovery screen regression tests: hostile device names and grant
// data render as inert text (no markup execution), the approve action stays
// gated on an explicitly typed 10-digit code (never auto-approves), and the
// lockout-guard banner renders on the Recovery screen and the home/health
// banner only when the guard warns.
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createRoot, type Root } from "react-dom/client";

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
});
