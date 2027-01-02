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
//   MDN "Interact with the clipboard"). C2: Firefox stops that page after
//   ~30 s without events, so the countdown ends via browser.alarms and the
//   key + hash + end time live in browser.storage.session (armCopyPersistent
//   / restoreArmed below); the in-page timer is NOT used there.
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

/** C2 (Firefox): the serializable form of an armed copy, kept in
 *  browser.storage.session so the countdown survives the background page
 *  being stopped. keyRaw is the raw HMAC key (base64), hash the HMAC of the
 *  copied text (base64), endsAt the countdown end (ms epoch). The plaintext
 *  is never part of it. Approved for the key and the hash only. */
export interface ArmedSnapshot {
  keyRaw: string;
  hash: string;
  epoch: number;
  endsAt: number;
}

let epoch = 0;
let armed: ArmedCopy | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;

/** C6 (2027-01-02): how often a clear retries a failed read/write and the
 *  pause between attempts — a few tries over a short period (~1.2 s),
 *  the same shape as the desktop Rust side. Product behaviour, not a
 *  test retry: another program can hold the clipboard open briefly, and
 *  giving up would leave the secret in place. A different text (a later
 *  user copy) or a stale epoch is NEVER retried. */
const CLEAR_RETRY_ATTEMPTS = 5;
const CLEAR_RETRY_DELAY_MS = 300;

/** C6: hook called when an armed copy settles (cleared or no longer
 *  ours) and nothing is armed any more, with the epoch that settled.
 *  The Chrome offscreen document uses it to ask the worker to close the
 *  document (only the worker can call chrome.offscreen.closeDocument). */
let onSettled: ((epoch: number) => void) | null = null;

export function setOnSettled(cb: ((epoch: number) => void) | null): void {
  onSettled = cb;
}

function notifySettled(settledEpoch: number): void {
  if (armed === null && onSettled) onSettled(settledEpoch);
}

/** The epoch of the currently armed copy, or null when nothing is armed. */
export function armedEpoch(): number | null {
  return armed === null ? null : armed.epoch;
}

function stopTimer(): void {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }
}

async function hmac(key: CryptoKey, text: string): Promise<ArrayBuffer> {
  return crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
}

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromBase64(b64: string): ArrayBuffer {
  const s = atob(b64);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes.buffer;
}

async function arm(
  io: ClipboardIo,
  value: string,
  seconds: number,
  extractable: boolean,
  withTimer: boolean,
): Promise<{ key: CryptoKey; hash: ArrayBuffer; epoch: number; endsAt: number }> {
  await io.write(value);
  const key = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, extractable, ["sign"]);
  const hash = await hmac(key, value);
  epoch += 1;
  const myEpoch = epoch;
  const ms = Math.max(1, seconds) * 1000;
  armed = { key, hash, epoch: myEpoch };
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }
  if (withTimer) timer = setTimeout(() => void clearArmed(io, myEpoch), ms);
  return { key, hash, epoch: myEpoch, endsAt: Date.now() + ms };
}

/** Write the secret and arm the countdown. The plaintext is not retained:
 *  only the HMAC key and the hash stay in memory. */
export async function armCopy(io: ClipboardIo, value: string, seconds: number): Promise<void> {
  await arm(io, value, seconds, false, true);
}

/** C2 (Firefox): like armCopy, but the key is extractable and a serializable
 *  snapshot is returned for browser.storage.session. No in-page timer is
 *  set — the durable countdown is the browser alarm (browser.alarms), which
 *  survives the background page being stopped. */
export async function armCopyPersistent(io: ClipboardIo, value: string, seconds: number): Promise<ArmedSnapshot> {
  const a = await arm(io, value, seconds, true, false);
  const keyRaw = await crypto.subtle.exportKey("raw", a.key);
  return { keyRaw: toBase64(keyRaw), hash: toBase64(a.hash), epoch: a.epoch, endsAt: a.endsAt };
}

/** C2 (Firefox): re-hydrate the in-memory armed copy from a snapshot after
 *  the page restarted. No timer is set — the browser alarm owns the
 *  countdown. */
export async function restoreArmed(s: ArmedSnapshot): Promise<void> {
  const key = await crypto.subtle.importKey(
    "raw",
    fromBase64(s.keyRaw),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  armed = { key, hash: fromBase64(s.hash), epoch: s.epoch };
  if (s.epoch > epoch) epoch = s.epoch;
}

/** Clear the clipboard only while it still holds exactly what we copied.
 *  Returns true when this call cleared it. C6: a failed read or write is
 *  retried a few times over a short window (another program can hold the
 *  clipboard open briefly); a different text (a later user copy), a stale
 *  epoch or a superseded arm is never retried and never wiped. When the
 *  clear worked or the clip is no longer ours the guard is dropped and
 *  the settle hook fires; when the whole window was busy the guard is
 *  KEPT so a later lock or countdown can still clear (honest limit,
 *  same rule as the desktop Rust side). */
export async function clearArmed(io: ClipboardIo, expectEpoch?: number): Promise<boolean> {
  const current = armed;
  if (current === null) return false;
  if (expectEpoch !== undefined && expectEpoch !== current.epoch) return false;
  for (let attempt = 0; attempt < CLEAR_RETRY_ATTEMPTS; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, CLEAR_RETRY_DELAY_MS));
    }
    // Superseded while retrying (a newer copy armed): stop — never touch
    // the newer copy's text.
    if (armed !== current) return false;
    let text: string;
    try {
      text = await io.read();
    } catch {
      continue; // busy clipboard: retry within the window
    }
    let actual: ArrayBuffer;
    try {
      actual = await hmac(current.key, text);
    } catch {
      continue;
    }
    const a = new Uint8Array(current.hash);
    const b = new Uint8Array(actual);
    let diff = a.length === b.length ? 0 : 1;
    for (let i = 0; i < a.length && i < b.length; i++) diff |= a[i] ^ b[i];
    if (diff !== 0) {
      // Not ours — a later user copy. The armed copy is over: drop the
      // guard, stop the timer, notify. Never retried, never wiped.
      if (armed === current) armed = null;
      stopTimer();
      notifySettled(current.epoch);
      return false;
    }
    try {
      await io.write("");
      if (armed === current) armed = null;
      stopTimer();
      notifySettled(current.epoch);
      return true;
    } catch {
      continue; // busy clipboard: retry within the window
    }
  }
  // Gave up after the retry window: keep the guard (a later lock or the
  // still-pending countdown can retry) — but this timer already fired.
  stopTimer();
  return false;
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
