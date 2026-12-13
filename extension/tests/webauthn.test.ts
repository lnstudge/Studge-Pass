// Phase 9 unit tests for the WebAuthn wire helpers (extension/tests/webauthn.test.ts).
import { describe, expect, it } from "vitest";
import {
  allowCredentialIds,
  b64urlDecode,
  b64urlEncode,
  challengeOf,
  excludeCredentialIds,
  fromWire,
  isB64Box,
  prfSaltOf,
  rpIdOf,
  toWire,
  userOf,
  uvRequired,
  wantsPrf,
} from "../src/lib/webauthn";

describe("b64url roundtrip", () => {
  it("round-trips bytes", () => {
    const bytes = new Uint8Array([0, 1, 250, 251, 255, 62, 63]);
    const enc = b64urlEncode(bytes);
    expect(enc).not.toMatch(/[+/=]/);
    expect([...b64urlDecode(enc)]).toEqual([...bytes]);
  });
});

describe("toWire/fromWire", () => {
  it("converts ArrayBuffers to __b64 and back", () => {
    const options = {
      publicKey: {
        challenge: new Uint8Array([1, 2, 3]).buffer,
        rp: { id: "example.com" },
        allowCredentials: [{ id: new Uint8Array([9, 8]).buffer, type: "public-key" }],
      },
    };
    const wire = toWire(options) as typeof options;
    expect(isB64Box((wire.publicKey as { challenge: unknown }).challenge)).toBe(true);
    const back = fromWire(wire) as typeof options;
    expect(new Uint8Array(back.publicKey.challenge)).toEqual(new Uint8Array([1, 2, 3]));
    expect(
      new Uint8Array((back.publicKey.allowCredentials[0].id as ArrayBuffer)),
    ).toEqual(new Uint8Array([9, 8]));
  });

  it("JSON survives the runtime boundary", () => {
    const wire = toWire({ publicKey: { challenge: new Uint8Array([7]).buffer } });
    expect(() => JSON.stringify(wire)).not.toThrow();
    expect(JSON.parse(JSON.stringify(wire))).toEqual(wire);
  });
});

describe("option readers", () => {
  const base = {
    publicKey: {
      challenge: "dGVzdA",
      rp: { id: "example.com" },
      user: { id: new Uint8Array([1, 2]).buffer, name: "alice", displayName: "Alice A" },
      authenticatorSelection: { userVerification: "required" },
      allowCredentials: [{ id: new Uint8Array([5]).buffer }],
      excludeCredentials: [{ id: "AAAA" }],
      extensions: { prf: { eval: { first: new Uint8Array([3, 3]).buffer } } },
    },
  };

  it("reads rpId, defaulting to host", () => {
    expect(rpIdOf(base, "login.example.com")).toBe("example.com");
    expect(rpIdOf({ publicKey: { rp: {} } }, "login.example.com")).toBe("login.example.com");
    expect(rpIdOf({ password: {} }, "example.com")).toBeNull();
  });

  it("reads challenge and user", () => {
    expect(challengeOf(base)).toBe("dGVzdA");
    expect(userOf(base)).toEqual({ id: b64urlEncode(new Uint8Array([1, 2])), name: "alice", displayName: "Alice A" });
  });

  it("reads UV, allow/exclude, PRF", () => {
    expect(uvRequired(base)).toBe(true);
    expect(uvRequired({ publicKey: { authenticatorSelection: { userVerification: "preferred" } } })).toBe(false);
    expect(allowCredentialIds(base)).toEqual([b64urlEncode(new Uint8Array([5]))]);
    expect(allowCredentialIds({ publicKey: {} })).toBeNull();
    expect(excludeCredentialIds(base)).toEqual(["AAAA"]);
    expect(wantsPrf(base)).toBe(true);
    expect(prfSaltOf(base)).toBe(b64urlEncode(new Uint8Array([3, 3])));
    expect(prfSaltOf({ publicKey: {} })).toBeNull();
  });
});
