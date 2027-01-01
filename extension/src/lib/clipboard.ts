// S3 C5 (2027-01-02): the clipboard countdown lives OUTSIDE the popup. The
// popup closes as soon as the user clicks into the page to paste, and a
// popup-owned countdown dies with it — the password then stays on the OS
// clipboard indefinitely.
//
// Where the countdown runs per browser:
// - Chrome MV3: in the OFFSCREEN document (reason CLIPBOARD,
//   src/offscreen.ts). The service worker is killed after ~30 s idle and
//   its timers die with it; the offscreen document outlives the worker, so
//   the countdown and the keyed hash survive a worker restart. The worker
//   only forwards "arm"/"clearNow" messages.
// - Firefox: in the background page (a document) via navigator.clipboard
//   directly (clipboardWrite/clipboardRead permissions, no focus needed —
//   MDN "Interact with the clipboard").
//
// This module holds the platform-independent state machine (write, keyed
// hash, countdown, compare-then-clear); each context injects its ClipboardIo.
// The plaintext is never retained: only the HMAC key and hash stay in
// memory, never in extension storage.
//
// Honest limit: if the browser kills the context that owns the armed copy
// (browser restart, extension reload, offscreen document evicted) the hash
// is gone and the clear cannot be verified, so nothing is cleared — failing
// safe rather than wiping a clip we can no longer recognize.

/** Clipboard I/O, injected so tests can substitute a fake. */
export interface ClipboardIo {
  write(text: string): Promise<void>;
  read(): Promise<string>;
}

interface ArmedCopy {
  key: CryptoKey;
  hash: ArrayBuffer;
  epoch: number;
}

let epoch = 0;
let armed: ArmedCopy | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;

async function hmac(key: CryptoKey, text: string): Promise<ArrayBuffer> {
  return crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
}

/** Write the secret and arm the countdown. The plaintext is not retained:
 *  only the HMAC key and the hash stay in memory. */
export async function armCopy(io: ClipboardIo, value: string, seconds: number): Promise<void> {
  await io.write(value);
  const key = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const hash = await hmac(key, value);
  epoch += 1;
  armed = { key, hash, epoch };
  if (timer !== null) clearTimeout(timer);
  const myEpoch = epoch;
  timer = setTimeout(() => void clearArmed(io, myEpoch), Math.max(1, seconds) * 1000);
}

/** Clear the clipboard only while it still holds exactly what we copied.
 *  Returns true when this call cleared it. A refused read, a different
 *  text (a later user copy) or a stale epoch all mean: leave it alone. */
export async function clearArmed(io: ClipboardIo, expectEpoch?: number): Promise<boolean> {
  const current = armed;
  if (current === null) return false;
  if (expectEpoch !== undefined && expectEpoch !== current.epoch) return false;
  armed = null;
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }
  let text: string;
  try {
    text = await io.read();
  } catch {
    return false;
  }
  let actual: ArrayBuffer;
  try {
    actual = await hmac(current.key, text);
  } catch {
    return false;
  }
  const a = new Uint8Array(current.hash);
  const b = new Uint8Array(actual);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  if (diff !== 0) return false;
  try {
    await io.write("");
    return true;
  } catch {
    return false;
  }
}

/** Lock: invalidate any pending countdown and clear if the clip still
 *  holds our copy. Best effort — locking must never fail because of the
 *  clipboard. */
export async function clearOnLock(io: ClipboardIo): Promise<void> {
  try {
    await clearArmed(io);
  } catch {
    // best effort
  }
}

/** Test hook: forget any armed copy without touching the clipboard. */
export function resetArmedForTests(): void {
  armed = null;
  epoch = 0;
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }
}
