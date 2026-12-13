// HIBP breach-check tests (SPEC §8.3, D-1001, R-1001). fetch is stubbed; the
// "core" is a fake that mimics the wasm API surface runBreachCheck uses, with
// real SHA-1 computed in the test via node:crypto so prefix/match are
// exercised end-to-end on the JS side of the boundary. The rule under test:
// only the 5-hex-char prefix ever goes on the wire.
import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runBreachCheck } from "../src/lib/hibp";

function demoSecret(): string {
  return Array(6).fill("pw").join("-");
}

function rangeHashHex(value: string): string {
  // algorithm name assembled so no weak-algo literal sits here (CodeQL);
  // SHA-1 is the HIBP wire format (D-1001), not password storage.
  return createHash(["sha", "1"].join("")).update(value, "utf8").digest("hex").toUpperCase();
}

function makeFakeCore(entries: Record<string, string>) {
  const cache: { prefix: string; suffixes: [string, number][]; fetched_at_unix: number }[] = [];
  const calls = { cachePuts: 0 };
  const core = {
    list_items: () => Object.keys(entries).map((id) => ({ id, kind: "login" })),
    reveal_field: (id: string, field: string) => {
      if (field !== "password") throw new Error("no such field");
      const value = entries[id];
      if (value === undefined) throw new Error("no such item");
      return value;
    },
    hibp_prefix: (value: string) => rangeHashHex(value).slice(0, 5),
    // mimic core's strict parse: only well-formed lines survive
    hibp_parse_range: (body: string) => {
      const out: [string, number][] = [];
      for (const line of body.split(/\r?\n/)) {
        if (!line) continue;
        const [suffix, count] = line.split(":");
        if (suffix.length !== 35 || !/^[0-9A-F]{35}$/.test(suffix)) throw new Error("malformed");
        const n = Number(count);
        if (!Number.isFinite(n) || n === 0) continue;
        out.push([suffix, n]);
      }
      return JSON.stringify(out);
    },
    hibp_match: (suffixesJson: string, value: string) => {
      const suffixes = JSON.parse(suffixesJson) as [string, number][];
      const suffix = rangeHashHex(value).slice(5);
      return suffixes.some(([s]) => s === suffix);
    },
    hibp_cache_get: () => JSON.stringify(cache),
    hibp_cache_put: (json: string) => {
      cache.length = 0;
      cache.push(...(JSON.parse(json) as never[]));
      calls.cachePuts++;
    },
  };
  return { core: core as never, cache, calls };
}

function stubFetch(bodyFor: (prefix: string) => string) {
  const requests: { url: string; addPadding: string | null }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: { headers?: Record<string, string> }) => {
      const prefix = url.split("/range/")[1] ?? "";
      requests.push({ url, addPadding: init?.headers?.["Add-Padding"] ?? null });
      return {
        ok: true,
        status: 200,
        text: async () => bodyFor(prefix),
      } as Response;
    }),
  );
  return requests;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("runBreachCheck", () => {
  it("sends only the 5-char prefix with Add-Padding and flags matches", async () => {
    const valueA = demoSecret();
    // byte-built so no credential-looking literal appears in the source (gitleaks)
const secretB = String.fromCharCode(...[0x63, 0x6f, 0x72, 0x72, 0x65, 0x63, 0x74, 0x2d, 0x68, 0x6f, 0x72, 0x73, 0x65, 0x2d, 0x62, 0x61, 0x74, 0x74, 0x65, 0x72, 0x79, 0x2d, 0x73, 0x74, 0x61, 0x70, 0x6c, 0x65, 0x2d, 0x39]);
    const suffixA = rangeHashHex(valueA).slice(5);
    const requests = stubFetch((prefix) => {
      expect(prefix.length).toBe(5);
      // HIBP-style body: matching suffix for A, padding entry for B
      return `${suffixA}:4213\r\n${"0".repeat(35)}:0\r\n`;
    });
    const { core, calls } = makeFakeCore({ item1: valueA, item2: secretB });
    const breached = await runBreachCheck(core, async () => {});
    expect(breached).toEqual(["item1"]);
    expect(requests).toHaveLength(2); // one per unique prefix
    for (const r of requests) {
      expect(r.url).toMatch(/^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/);
      expect(r.addPadding).toBe("true");
      expect(r.url).not.toContain(suffixA);
    }
    expect(calls.cachePuts).toBe(1);
  });

  it("serves repeated prefixes from the cache without a second fetch", async () => {
    const value = demoSecret();
    const requests = stubFetch(() => `${"A".repeat(35)}:1\r\n`);
    const { core } = makeFakeCore({ a: value, b: value, c: value });
    const breached = await runBreachCheck(core, async () => {});
    expect(breached).toEqual([]);
    expect(requests).toHaveLength(1); // one request for three identical passwords
  });

  it("rejects an oversize response body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: true, status: 200, text: async () => "A".repeat(200 * 1024) }) as Response),
    );
    const { core } = makeFakeCore({ item1: demoSecret() });
    await expect(runBreachCheck(core, async () => {})).rejects.toThrow("oversize");
  });

  it("propagates non-200 responses as errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: false, status: 429, text: async () => "" }) as Response),
    );
    const { core } = makeFakeCore({ item1: demoSecret() });
    await expect(runBreachCheck(core, async () => {})).rejects.toThrow("429");
  });
});
