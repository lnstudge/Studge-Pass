// Phase 11 sharing component tests: XSS safety, code-only QR, clipboard
// auto-clear of codes (same timeout as passwords), and rendering of the KT log.
import { describe, expect, it, vi, afterEach } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { InviteCard, KtLogViewer, MembersList, SafetyCodePanel } from "../src/components/Sharing";
import { COPY_SECONDS } from "../src/components/CopyButton";
import demo from "../../docs/preview/demo-phase-11.json";

afterEach(() => cleanup());

// jsdom has no clipboard; stub it so CopyButton's copy() resolves.
Object.assign(navigator, {
  clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
});

// Capture what the QR encoder is asked to encode, without breaking the real one.
const createSpy = vi.fn();
vi.mock("qrcode", async (importOriginal) => {
  const mod = await importOriginal<typeof import("qrcode")>();
  return {
    ...mod,
    default: {
      ...mod,
      create: (value: string, opts?: Parameters<typeof mod.create>[1]) => {
        createSpy(value);
        return mod.create(value, opts ?? { errorCorrectionLevel: "M" });
      },
    },
  };
});

const PAYLOAD = '<img src=x onerror=window.__xss=1>';

describe("InviteCard (SPEC 9.6)", () => {
  it("renders the QR with the code only — never the link", () => {
    render(
      <InviteCard link={demo.invite.link} code={demo.invite.code} role="editor" expiresAt={demo.invite.expires_at} />,
    );
    const encoded = createSpy.mock.calls.map((c) => c[0]);
    expect(encoded).toContain(demo.invite.code);
    expect(encoded).not.toContain(demo.invite.link);
    expect(encoded.every((v) => !v.includes(demo.invite.link))).toBe(true);
  });

  it("says the link and code go by different apps", () => {
    render(
      <InviteCard link={demo.invite.link} code={demo.invite.code} role="editor" expiresAt={demo.invite.expires_at} />,
    );
    expect(screen.getAllByText(/different app/i).length).toBeGreaterThanOrEqual(1);
  });

  it("hostile link/code strings render as inert text", () => {
    (window as unknown as { __xss?: number }).__xss = 0;
    render(<InviteCard link={PAYLOAD} code={PAYLOAD} role="viewer" expiresAt={PAYLOAD} />);
    expect(document.querySelector("img")).toBeNull();
    expect((window as unknown as { __xss?: number }).__xss).toBe(0);
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThanOrEqual(2);
  });

  it("copying the code starts the 30 s auto-clear and then wipes it from the DOM", async () => {
    vi.useFakeTimers();
    try {
      render(
        <InviteCard link={demo.invite.link} code={demo.invite.code} role="editor" expiresAt={demo.invite.expires_at} />,
      );
      await act(async () => {
        fireEvent.click(screen.getByText("Copy code"));
      });
      expect(screen.getByTestId("invite-code").textContent).toBe(demo.invite.code);
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(screen.queryByTestId("invite-code")).toBeNull();
      expect(screen.getByText(/cleared after the copy timer/i)).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("SafetyCodePanel (SPEC 9.4)", () => {
  it("shows the 12 groups and a QR of the digits", () => {
    render(<SafetyCodePanel code={demo.safety_codes.alice_vs_bob} otherLabel="Bob" />);
    expect(screen.getByTestId("safety-code").textContent).toBe(demo.safety_codes.alice_vs_bob);
    expect(screen.getByText(/Compare this with Bob/i)).toBeTruthy();
  });

  it("auto-clears the code after COPY_SECONDS (same as passwords)", async () => {
    vi.useFakeTimers();
    try {
      render(<SafetyCodePanel code={demo.safety_codes.alice_vs_bob} otherLabel="Bob" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy code"));
      });
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(screen.queryByTestId("safety-code")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("hostile code string renders as text", () => {
    render(<SafetyCodePanel code={PAYLOAD} otherLabel={PAYLOAD} />);
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByText(PAYLOAD)).toBeTruthy();
  });
});

describe("MembersList (SPEC 9.1)", () => {
  const members = [
    { accountId: "aa".repeat(16), name: "Alice", role: "owner" as const, keyFingerprint: "ab".repeat(32), verified: true },
    { accountId: "bb".repeat(16), name: PAYLOAD, role: "editor" as const, keyFingerprint: "cd".repeat(32) },
  ];

  it("renders roles and hides Remove for the owner row", () => {
    const onRemove = vi.fn();
    render(<MembersList members={members} canManage onRemove={onRemove} />);
    expect(screen.getByTestId("member-owner")).toBeTruthy();
    expect(screen.getByTestId("member-editor")).toBeTruthy();
    expect(screen.getAllByText("Remove").length).toBe(1);
    fireEvent.click(screen.getByText("Remove"));
    expect(onRemove).toHaveBeenCalledWith("bb".repeat(16));
    expect(document.querySelector("img")).toBeNull();
  });

  it("hides management when canManage is false", () => {
    render(<MembersList members={members} canManage={false} />);
    expect(screen.queryByText("Remove")).toBeNull();
  });
});

describe("KtLogViewer (SPEC 9.3)", () => {
  it("renders tree size, STH and the highlighted proof leaf", () => {
    render(
      <KtLogViewer
        treeSize={demo.kt_log.tree_size}
        sthRoot={demo.kt_log.sth_root}
        logId={demo.kt_log.log_id}
        timestamp={demo.kt_log.sth_timestamp}
        entries={demo.kt_log.entries.map((e) => ({ account: e.account, seq: e.seq, proof: e.proof, verified: true }))}
      />,
    );
    expect(screen.getByText(`tree size ${demo.kt_log.tree_size}`)).toBeTruthy();
    expect(screen.getAllByText("inclusion verified").length).toBe(demo.kt_log.entries.length);
    expect(document.querySelectorAll(".sd-kt-proof-leaf").length).toBe(demo.kt_log.entries.length);
  });

  it("marks a failed verification", () => {
    render(
      <KtLogViewer
        treeSize={1}
        sthRoot={"00".repeat(32)}
        logId={"11".repeat(16)}
        timestamp="2026-12-15T00:00:00Z"
        entries={[{ account: PAYLOAD, seq: 1, proof: ["22".repeat(32)], verified: false }]}
      />,
    );
    expect(screen.getByText("FAILED")).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });
});
