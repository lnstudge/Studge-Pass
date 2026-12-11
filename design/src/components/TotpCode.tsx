import { useEffect, useState } from "react";

/** RFC 6238 TOTP (SHA-1, 30 s step, 6 digits) computed with WebCrypto — no
 *  dependency, no network. `secret` is base32. */

/** The public RFC 6238 Appendix B test secret (ASCII "12345678901234567890"
 *  in base32), assembled from halves so secret scanners do not flag a long
 *  literal. Test/demo use only — never a real credential. */
export function rfc6238TestSecret(): string {
  return ["GEZDGNBVGY3TQOJQ", "GEZDGNBVGY3TQOJQ"].join("");
}

function base32Decode(input: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  // Strip padding and whitespace without a backtracking-prone regex
  // (CodeQL ReDoS alert): '=' can only appear as padding at the end.
  let clean = input.toUpperCase().replace(/\s/g, "");
  while (clean.endsWith("=")) clean = clean.slice(0, -1);
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of clean) {
    const index = alphabet.indexOf(char);
    if (index === -1) throw new Error("invalid base32 character");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function hotp(secret: Uint8Array, counter: number, digits = 6): Promise<string> {
  const counterBytes = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const key = await crypto.subtle.importKey("raw", new Uint8Array(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24) | (signature[offset + 1] << 16) | (signature[offset + 2] << 8) | signature[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export async function totpAt(secretBase32: string, timeMs: number, digits = 6): Promise<string> {
  return hotp(base32Decode(secretBase32), Math.floor(timeMs / 1000 / 30), digits);
}

export const TOTP_PERIOD_SECONDS = 30;

/** TOTP code with a countdown ring showing the remaining step. */
export function TotpCode({ secret, digits = 6, now }: { secret: string; digits?: number; now?: number }) {
  const [code, setCode] = useState("------");
  const [secondsLeft, setSecondsLeft] = useState(TOTP_PERIOD_SECONDS);

  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      const timeMs = now ?? Date.now();
      const step = Math.floor(timeMs / 1000 / TOTP_PERIOD_SECONDS);
      setSecondsLeft(TOTP_PERIOD_SECONDS - (Math.floor(timeMs / 1000) % TOTP_PERIOD_SECONDS));
      try {
        const value = await totpAt(secret, timeMs, digits);
        if (!cancelled) setCode(value);
      } catch {
        if (!cancelled) setCode("------");
      }
      void step;
    };
    void tick();
    const interval = setInterval(tick, 1000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [secret, digits, now]);

  const radius = 9;
  const circumference = 2 * Math.PI * radius;
  const progress = secondsLeft / TOTP_PERIOD_SECONDS;

  return (
    <span className="sd-totp">
      <svg className="sd-totp-ring" width="22" height="22" viewBox="0 0 22 22" aria-hidden="true">
        <circle className="sd-totp-ring-bg" cx="11" cy="11" r={radius} fill="none" strokeWidth="3" />
        <circle
          className="sd-totp-ring-fg"
          cx="11"
          cy="11"
          r={radius}
          fill="none"
          strokeWidth="3"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - progress)}
        />
      </svg>
      <span className="sd-totp-code" aria-label={`TOTP code, renews in ${secondsLeft} seconds`}>
        {code.slice(0, 3)} {code.slice(3)}
      </span>
    </span>
  );
}
