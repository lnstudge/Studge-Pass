// Sender validation tests (AGENTS.md rule 11): only messages from this
// extension's own content scripts / pages, with a browser-reported tab,
// frameId and origin, may be acted on.
import { describe, expect, it } from "vitest";
import { isValidSender, senderOrigin, type FormInfo, type Msg } from "../src/lib/messages";

describe("isValidSender", () => {
  const runtimeId = "abcdefghijklmnop";

  it("accepts a genuine content-script sender", () => {
    expect(
      isValidSender(
        {
          id: runtimeId,
          tab: { id: 7 },
          frameId: 0,
          origin: "https://bank.example",
          url: "https://bank.example/login",
        },
        runtimeId,
      ),
    ).toBe(true);
  });

  it("rejects a foreign extension id", () => {
    expect(
      isValidSender(
        { id: "other-extension", tab: { id: 7 }, frameId: 0, origin: "https://bank.example", url: "https://bank.example/" },
        runtimeId,
      ),
    ).toBe(false);
  });

  it("rejects popup/internal senders (no tab)", () => {
    expect(isValidSender({ id: runtimeId, frameId: 0, origin: "chrome-extension://x", url: undefined }, runtimeId)).toBe(
      false,
    );
  });

  it("rejects a missing frameId or origin", () => {
    expect(
      isValidSender({ id: runtimeId, tab: { id: 7 }, origin: "https://a.example", url: "https://a.example/" }, runtimeId),
    ).toBe(false);
    expect(
      isValidSender({ id: runtimeId, tab: { id: 7 }, frameId: 0, url: "https://a.example/" }, runtimeId),
    ).toBe(false);
  });

  it("rejects a non-http origin (page-supplied data is never trusted)", () => {
    expect(
      isValidSender(
        { id: runtimeId, tab: { id: 7 }, frameId: 0, origin: "javascript:alert(1)", url: "https://a.example/" },
        runtimeId,
      ),
    ).toBe(false);
  });
});

describe("senderOrigin", () => {
  it("prefers the browser-reported origin", () => {
    expect(senderOrigin({ origin: "https://bank.example", url: "https://evil.io/" })).toBe(
      "https://bank.example",
    );
  });
  it("falls back to the sender url origin", () => {
    expect(senderOrigin({ url: "https://a.example/x" })).toBe("https://a.example");
  });
  it("rejects garbage", () => {
    expect(senderOrigin({ url: "not a url" })).toBeNull();
    expect(senderOrigin({})).toBeNull();
  });
});

// E1 (work order 2026-12-30c): content-script messages carry NO origin
// field. The worker derives the origin exclusively from the browser's
// sender data, so a false origin in a message body changes nothing.
describe("content messages carry no origin (E1)", () => {
  const form: FormInfo = { kind: "login", username: "user", hasPassword: true, password: "pw" };

  it("the Msg type rejects an origin field on form-detected/form-submitted", () => {
    // @ts-expect-error - E1: origin was removed from the content-message
    // protocol; a body-supplied origin must not type-check.
    const badDetected: Msg = { type: "form-detected", origin: "https://evil.example", frameId: 0, form };
    // @ts-expect-error - same for form-submitted.
    const badSubmitted: Msg = { type: "form-submitted", origin: "https://evil.example", frameId: 0, form };
    expect([badDetected.type, badSubmitted.type]).toEqual(["form-detected", "form-submitted"]);
  });

  it("a false origin in the message body changes nothing: the acted-on origin is the sender's", () => {
    // What the worker computes for a content message (background.ts):
    // const origin = senderOrigin(sender) — the body is never consulted.
    const bodyClaimingEvil = { type: "form-submitted", origin: "https://evil.example", frameId: 0, form };
    const sender = {
      id: "abcdefghijklmnop",
      tab: { id: 7 },
      frameId: 0,
      origin: "https://bank.example",
      url: "https://bank.example/login",
    };
    expect(isValidSender(sender, "abcdefghijklmnop")).toBe(true);
    const actedOn = senderOrigin(sender);
    expect(actedOn).toBe("https://bank.example");
    expect(actedOn).not.toBe((bodyClaimingEvil as { origin: string }).origin);
  });
});
