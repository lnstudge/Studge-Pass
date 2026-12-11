// Sender validation tests (AGENTS.md rule 11): only messages from this
// extension's own content scripts / pages, with a browser-reported tab,
// frameId and origin, may be acted on.
import { describe, expect, it } from "vitest";
import { isValidSender, senderOrigin } from "../src/lib/messages";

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
