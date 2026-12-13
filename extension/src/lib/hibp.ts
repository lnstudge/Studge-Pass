// Opt-in HIBP breach check (SPEC §8.3, D-1001, R-1001). Kept free of
// webextension-polyfill so it is unit-testable in vitest.
// Network happens ONLY in the background worker (background.ts), and only
// when the user enabled the setting and granted the optional host permission.
// Only the 5-hex-char prefix leaves the device; Add-Padding is always sent; the
// body is parsed strictly in Rust core (hibp_parse_range) and matched in core
// (hibp_match). Results are cached in the vault-encrypted cache for 7 days.
// NOTE: fetch() forbids setting User-Agent, so the extension sends the
// browser's UA; Add-Padding is the mitigation (see THREAT_MODEL R-1001).
export const HIBP_RANGE_ORIGIN = "https://api.pwnedpasswords.com";
export const HIBP_PERMISSION = { origins: [`${HIBP_RANGE_ORIGIN}/*`] };
const HIBP_MAX_BODY = 128 * 1024;
const HIBP_TIMEOUT_MS = 10_000;

export interface HibpCacheEntry {
  prefix: string;
  suffixes: [string, number][];
  fetched_at_unix: number;
}

/// The slice of the core-wasm API this flow uses (structural typing).
export interface HibpCore {
  list_items(): { id: string; kind: string }[];
  reveal_field(id: string, field: string): string;
  hibp_prefix(pw: string): string;
  hibp_parse_range(body: string): string;
  hibp_match(suffixesJson: string, pw: string): boolean;
  hibp_cache_get(now: bigint): string;
  hibp_cache_put(json: string): void;
}

async function hibpFetchRange(prefix: string): Promise<string> {
  const resp = await fetch(`${HIBP_RANGE_ORIGIN}/range/${prefix}`, {
    headers: { "Add-Padding": "true" },
    signal: AbortSignal.timeout(HIBP_TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error(`hibp http ${resp.status}`);
  const body = await resp.text();
  if (body.length > HIBP_MAX_BODY) throw new Error("hibp oversize");
  return body;
}

/// Returns the item ids whose password appears in HIBP ranges. One request
/// per unique prefix; at most one in flight (sequential loop). Passwords are
/// revealed only inside this worker, used transiently, never logged.
export async function runBreachCheck(c: HibpCore, persist: () => Promise<void>): Promise<string[]> {
  const now = Math.floor(Date.now() / 1000);
  const cached = JSON.parse((c.hibp_cache_get(BigInt(now)) as string) ?? "[]") as HibpCacheEntry[];
  const byPrefix = new Map(cached.map((e) => [e.prefix, e]));
  const entries: HibpCacheEntry[] = [...cached];
  const items = c.list_items() as { id: string; kind: string }[];
  const breached: string[] = [];
  for (const it of items) {
    if (it.kind !== "login") continue;
    let pw: string;
    try {
      pw = c.reveal_field(it.id, "password") as string;
    } catch {
      continue;
    }
    if (!pw) continue;
    const prefix = c.hibp_prefix(pw) as string;
    let entry = byPrefix.get(prefix);
    if (!entry) {
      const body = await hibpFetchRange(prefix);
      const suffixes = JSON.parse(c.hibp_parse_range(body) as string) as [string, number][];
      entry = { prefix, suffixes, fetched_at_unix: now };
      byPrefix.set(prefix, entry);
      entries.push(entry);
    }
    if (c.hibp_match(JSON.stringify(entry.suffixes), pw) === true) {
      breached.push(it.id);
    }
  }
  c.hibp_cache_put(JSON.stringify(entries));
  await persist();
  return breached;
}
