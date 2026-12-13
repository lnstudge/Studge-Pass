// WebAuthn interception helpers shared by the MAIN-world injected script, the
// isolated content script and the background worker.
//
// Data flow: page -> (window.postMessage, structured clone keeps ArrayBuffers)
// -> content script -> (runtime.sendMessage, JSON only: ArrayBuffers become
// { __b64 } markers) -> background -> core-wasm -> response back the same way.
// The background builds clientDataJSON itself from the browser-reported tab
// origin; page-supplied JSON is never trusted (THREAT_MODEL R-0901).

export type WAMethod = "create" | "get";

/** A JSON-safe stand-in for an ArrayBuffer inside extension messages. */
export interface B64Box {
  __b64: string;
}

export function b64urlEncode(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function b64urlDecode(text: string): Uint8Array {
  const b64 = text.replaceAll("-", "+").replaceAll("_", "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** base64url of a credential-id-like value: raw ArrayBuffer/typed array,
/// wire-form { __b64 }, or an already-base64 string. */
export function b64Of(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (isB64Box(v)) return v.__b64;
  if (v instanceof ArrayBuffer) return b64urlEncode(v);
  if (ArrayBuffer.isView(v)) return b64urlEncode(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
  return null;
}

export function isB64Box(v: unknown): v is B64Box {
  return (
    typeof v === "object" &&
    v !== null &&
    typeof (v as B64Box).__b64 === "string" &&
    Object.keys(v as object).length === 1
  );
}

/** Convert ArrayBuffers/typed arrays to { __b64 } markers so the value can go
/// through runtime.sendMessage (JSON). Pure data; no functions survive. */
export function toWire(value: unknown): unknown {
  if (value instanceof ArrayBuffer) return { __b64: b64urlEncode(value) };
  if (ArrayBuffer.isView(value)) {
    return { __b64: b64urlEncode(new Uint8Array(value.buffer, value.byteOffset, value.byteLength)) };
  }
  if (Array.isArray(value)) return value.map(toWire);
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = toWire(v);
    return out;
  }
  return value;
}

/** Inverse of {@link toWire}: { __b64 } markers become ArrayBuffers again. */
export function fromWire(value: unknown): unknown {
  if (isB64Box(value)) return b64urlDecode(value.__b64).buffer as ArrayBuffer;
  if (Array.isArray(value)) return value.map(fromWire);
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = fromWire(v);
    return out;
  }
  return value;
}

/** The page -> worker request, already in wire (JSON-safe) form. */
export interface WARequest {
  id: string;
  method: WAMethod;
  options: unknown; // PublicKeyCredential(Creation|Request)Options in wire form
}

/** Worker -> page result, in wire form (all binary fields base64url). */
export type WAResult =
  | {
      kind: "attestation";
      id: string;
      rawId: string;
      clientDataJSON: string;
      attestationObject: string;
    }
  | {
      kind: "assertion";
      id: string;
      rawId: string;
      clientDataJSON: string;
      authenticatorData: string;
      signature: string;
      userHandle: string;
      prf?: string;
    };

export interface WAPending {
  id: string;
  method: WAMethod;
  rpId: string;
  origin: string;
  userName?: string;
  userDisplayName?: string;
  userHandle?: string;
  candidates: { id: string; title: string; user_name: string; credential_id: string }[];
}

/** Extract the rpId the RP asked for: options.publicKey.rp.id, or the page
/// host when absent (WebAuthn default). The host comes from the sender origin,
/// not from the page. Returns null for non-publicKey requests. */
export function rpIdOf(options: unknown, host: string): string | null {
  const pk = (options as { publicKey?: { rp?: { id?: unknown }; rpId?: unknown } }).publicKey;
  if (!pk) return null;
  // Both shapes occur: { rp: { id } } (creation) and { rpId } (request,
  // e.g. @simplewebauthn/server returns the publicKey contents flat).
  const id = pk.rp?.id ?? pk.rpId;
  return typeof id === "string" && id.length > 0 ? id : host;
}

export function challengeOf(options: unknown): string | null {
  // The challenge crosses the content-script boundary as { __b64 } (wire
  // form); on the page side it is a BufferSource. Accept both plus strings.
  const ch = b64Of((options as { publicKey?: { challenge?: unknown } }).publicKey?.challenge);
  return ch && ch.length > 0 ? ch : null;
}

/** userVerification === "required" cannot be satisfied by a software
/// authenticator; the caller falls back to the platform authenticator. */
export function uvRequired(options: unknown): boolean {
  const uv = (options as { publicKey?: { authenticatorSelection?: { userVerification?: unknown } } })
    .publicKey?.authenticatorSelection?.userVerification;
  return uv === "required";
}

export function allowCredentialIds(options: unknown): string[] | null {
  const list = (options as { publicKey?: { allowCredentials?: unknown } }).publicKey?.allowCredentials;
  if (!Array.isArray(list) || list.length === 0) return null;
  const out: string[] = [];
  for (const c of list) {
    const b = b64Of((c as { id?: unknown }).id);
    if (b) out.push(b);
  }
  return out;
}

export function excludeCredentialIds(options: unknown): string[] {
  const list = (options as { publicKey?: { excludeCredentials?: unknown } }).publicKey?.excludeCredentials;
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const c of list) {
    const b = b64Of((c as { id?: unknown }).id);
    if (b) out.push(b);
  }
  return out;
}

/** PRF salt requested by the RP (extensions.prf.eval.first), if any. */
export function prfSaltOf(options: unknown): string | null {
  const prf = (options as { publicKey?: { extensions?: { prf?: { eval?: { first?: unknown } } } } })
    .publicKey?.extensions?.prf;
  return b64Of(prf?.eval?.first);
}

export function wantsPrf(options: unknown): boolean {
  const prf = (options as { publicKey?: { extensions?: { prf?: unknown } } }).publicKey?.extensions?.prf;
  return typeof prf === "object" && prf !== null;
}

export function userOf(options: unknown): { id: string; name: string; displayName: string } | null {
  const u = (options as { publicKey?: { user?: { id?: unknown; name?: unknown; displayName?: unknown } } })
    .publicKey?.user;
  if (!u) return null;
  return {
    id: b64Of(u.id) ?? "",
    name: typeof u.name === "string" ? u.name : "",
    displayName: typeof u.displayName === "string" ? u.displayName : "",
  };
}
