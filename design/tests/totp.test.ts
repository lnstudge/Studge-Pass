// RFC 6238 test vectors (SHA-1, 8 digits, secret ASCII "12345678901234567890"
// in base32 via rfc6238TestSecret()), plus password-strength sanity.
import { describe, expect, it } from "vitest";
import { totpAt, rfc6238TestSecret } from "../src/components/TotpCode";
import { passwordStrength } from "../src/components/PasswordField";

// Public RFC 6238 test vector secret, assembled at run time (not a literal).
const SECRET = rfc6238TestSecret();

// Verified against an independent HMAC-SHA1 implementation (python3 hmac).
const vectors: [number, string][] = [
  [59, "94287082"],
  [1111111109, "07081804"],
  [1111111111, "14050471"],
  [1234567890, "89005924"],
  [2000000000, "69279037"],
  [20000000000, "65353130"],
];

describe("TOTP (RFC 6238)", () => {
  for (const [timeSec, expected] of vectors) {
    it(`T=${timeSec}s -> ${expected}`, async () => {
      expect(await totpAt(SECRET, timeSec * 1000, 8)).toBe(expected);
    });
  }

  it("rejects invalid base32", async () => {
    await expect(totpAt("!!!not-base32!!!", 59_000, 6)).rejects.toThrow();
  });
});

describe("passwordStrength", () => {
  it("scores empty as 0 and long varied passwords as 3", () => {
    expect(passwordStrength("")).toBe(0);
    expect(passwordStrength("abc")).toBe(1);
    expect(passwordStrength("correct horse")).toBeLessThanOrEqual(2);
    expect(passwordStrength("Tr0ub4dor&3-extra-long-passphrase!")).toBe(3);
  });
});
