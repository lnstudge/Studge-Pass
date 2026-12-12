// MAIN-world injected script (Phase 9). Wraps navigator.credentials.create and
// .get for publicKey requests and forwards them, through the isolated
// content script, to the background worker. The page never sees our vault; the
// response is a plain PublicKeyCredential-shaped object built here from the
// worker's base64url fields.
//
// SECURITY (R-0901): the page controls `options`, but the worker rebuilds
// clientDataJSON from the browser-reported origin and validates rpId against
// it in Rust core. A malicious page can only ever get a signature for the
// origin it is actually running on. "Use another device" (or zero matching
// passkeys) falls back to the browser's original implementation.
//
// This file runs in the page's main world, so it must contain no extension
// APIs and no secrets: it only shuttles the (already public) request and the
// worker's response. CSP of the page does not apply to content-script-injected
// MAIN-world code, so keep this file free of eval/Function/innerHTML (the
// eslint config enforces it).
import { b64urlDecode, fromWire, type WAResult } from "./lib/webauthn";

interface Pending {
  resolve: (v: unknown) => void;
  reject: (e: DOMException) => void;
}

const pending = new Map<string, Pending>();
let seq = 0;
const WRAP_MARK = "__studgePassWrapped";

function postToContent(msg: unknown): void {
  // Same-window postMessage; the content script checks source/origin.
  window.postMessage(msg, window.location.origin);
}

window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  if (event.origin !== window.location.origin) return;
  const data = event.data as { source?: string; dir?: string; id?: string; ok?: boolean; result?: unknown; error?: string; fallback?: boolean } | null;
  if (!data || data.source !== "studge-pass" || data.dir !== "res" || typeof data.id !== "string") return;
  const p = pending.get(data.id);
  if (!p) return;
  pending.delete(data.id);
  if (data.fallback === true) {
    p.resolve({ __studgeFallback: true });
    return;
  }
  if (data.ok !== true || !data.result) {
    p.reject(new DOMException(data.error ?? "passkey request rejected", "NotAllowedError"));
    return;
  }
  const result = data.result as WAResult & { __wire?: boolean };
  try {
    p.resolve(buildCredential(fromWire(result) as WAResult));
  } catch (e) {
    p.reject(e instanceof DOMException ? e : new DOMException(String(e), "EncodingError"));
  }
});

function buf(b64: string): ArrayBuffer {
  return b64urlDecode(b64).buffer as ArrayBuffer;
}

function buildCredential(r: WAResult): unknown {
  const base = {
    type: "publickey",
    id: r.id,
    rawId: buf(r.rawId),
    authenticatorAttachment: "platform",
    getClientExtensionResults: () =>
      r.kind === "assertion" && r.prf
        ? { prf: { results: { first: buf(r.prf) } } }
        : {},
  };
  if (r.kind === "attestation") {
    return {
      ...base,
      response: {
        clientDataJSON: buf(r.clientDataJSON),
        attestationObject: buf(r.attestationObject),
        getTransports: () => ["internal"],
      },
    };
  }
  return {
    ...base,
    response: {
      clientDataJSON: buf(r.clientDataJSON),
      authenticatorData: buf(r.authenticatorData),
      signature: buf(r.signature),
      userHandle: buf(r.userHandle),
    },
  };
}

function wrapCredentials(): void {
  const nav = navigator as Navigator & { credentials?: CredentialsContainer; [WRAP_MARK]?: boolean };
  const creds = nav.credentials;
  if (!creds || (creds as unknown as Record<string, unknown>)[WRAP_MARK]) return;
  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const wrapped = creds as unknown as Record<string, unknown>;
  wrapped[WRAP_MARK] = true;

  creds.create = ((options?: CredentialCreationOptions) => {
    const pk = options?.publicKey;
    if (!pk) return origCreate(options);
    return new Promise((resolve, reject) => {
      const id = `wa-${Date.now().toString(36)}-${seq++}`;
      pending.set(id, { resolve, reject });
      postToContent({ source: "studge-pass", dir: "req", id, method: "create", options });
    }).then((v) => {
      const fb = v as { __studgeFallback?: boolean };
      if (fb.__studgeFallback) return origCreate(options);
      return v;
    });
  }) as typeof creds.create;

  creds.get = ((options?: CredentialRequestOptions) => {
    const pk = options?.publicKey;
    if (!pk) return origGet(options);
    return new Promise((resolve, reject) => {
      const id = `wa-${Date.now().toString(36)}-${seq++}`;
      pending.set(id, { resolve, reject });
      postToContent({ source: "studge-pass", dir: "req", id, method: "get", options });
    }).then((v) => {
      const fb = v as { __studgeFallback?: boolean };
      if (fb.__studgeFallback) return origGet(options);
      return v;
    });
  }) as typeof creds.get;
}

wrapCredentials();
