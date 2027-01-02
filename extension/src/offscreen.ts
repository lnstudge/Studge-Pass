// S3 C5 (2027-01-02): runs inside the Chrome offscreen document created
// with reason CLIPBOARD (https://developer.chrome.com/docs/extensions/reference/api/offscreen).
//
// Why the countdown lives HERE and not in the service worker:
// - MV3 workers are killed after ~30 s without events and their timers die
//   with them — exactly when a 30 s clipboard countdown would fire.
// - An offscreen document outlives the worker that created it (createDocument
//   fails with "already exists" afterwards), so its timer and its in-memory
//   keyed hash survive a worker restart.
//
// Why execCommand fallbacks: an offscreen document is never focused, and
// navigator.clipboard.writeText/readText refuse with "Document is not
// focused" in an unfocused document (GoogleChrome/developer.chrome.com
// issue #4660; proven on Chromium 160, headed and headless). The worker's
// own navigator.clipboard can write on Chrome 157+ but reads are refused
// ("Read not supported in Worker"). document.execCommand("copy") and
// document.execCommand("paste") work in this unfocused extension document
// with the clipboardWrite/clipboardRead permissions — proven on Chromium
// 160. The Clipboard API is tried first in case a future Chrome lifts the
// focus requirement.
//
// Clearing: execCommand("copy") of an EMPTY selection is a no-op in Chrome
// (proven on Chromium 160), so an empty clip cannot be produced here.
// The clear therefore asks the service worker to write "" (its direct
// Clipboard API write truly empties the clip on Chrome 157+), then tries
// this document's own writeText, and finally falls back to copying a single
// space — the secret is gone in every case; on Chrome < 157 the clip holds
// one space instead of being empty (documented limit).
//
// The plaintext exists only inside these calls — it is never stored. Only
// the HMAC key and hash stay in memory (lib/clipboard.ts).

import { armCopy, armedEpoch, clearArmed, setOnSettled, type ClipboardIo } from "./lib/clipboard";

interface ClipboardMsg {
  target?: string;
  op?: string;
  text?: string;
  seconds?: number;
}

function execCommandCopy(text: string): void {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } finally {
    ta.remove();
  }
  if (!ok) throw new Error("execCommand copy was refused");
}

function execCommandPaste(): string {
  const ta = document.createElement("textarea");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.focus();
  let ok = false;
  try {
    ok = document.execCommand("paste");
  } catch (e) {
    ta.remove();
    throw e;
  }
  const value = ta.value;
  ta.remove();
  if (!ok) throw new Error("execCommand paste was refused");
  return value;
}

/** Ask the service worker to empty the clip with its own Clipboard API
 *  (Chrome 157+). Resolves true when the worker did it, false when the
 *  worker has no clipboard (older Chrome) or could not be reached. */
async function workerClear(): Promise<boolean> {
  try {
    const res = (await chrome.runtime.sendMessage({ type: "clipboard-clear" })) as
      | { type?: string }
      | undefined;
    return res?.type === "ok";
  } catch {
    return false;
  }
}

/** Empty the clipboard as completely as this browser allows. */
async function clearClipboard(): Promise<void> {
  if (await workerClear()) return;
  try {
    await navigator.clipboard.writeText("");
    return;
  } catch {
    // Unfocused document: fall through to the execCommand fallback.
  }
  // Last resort: one space. The secret is gone; the clip is not empty.
  execCommandCopy(" ");
}

const io: ClipboardIo = {
  write: async (text: string) => {
    if (text === "") {
      await clearClipboard();
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Unfocused document: fall back to execCommand.
    }
    execCommandCopy(text);
  },
  read: async () => {
    try {
      return await navigator.clipboard.readText();
    } catch {
      // Unfocused document: fall back to execCommand.
    }
    return execCommandPaste();
  },
};

// C6 (2027-01-02): when the armed copy settles (cleared or no longer
// ours) and nothing is waiting to be cleared, ask the worker to close
// this document — an offscreen document cannot call
// chrome.offscreen.closeDocument() itself, only the worker can. The
// epoch lets the worker refuse the close if a newer copy armed in the
// meantime. On a give-up (busy clipboard) the guard is kept, so no
// settle fires and the document stays open — something is still waiting.
setOnSettled((settledEpoch) => {
  void chrome.runtime
    .sendMessage({ type: "offscreen-idle", epoch: settledEpoch })
    .catch(() => {});
});

chrome.runtime.onMessage.addListener((msg: ClipboardMsg, _sender, sendResponse) => {
  if (msg?.target !== "offscreen-clipboard") return undefined;
  void (async () => {
    try {
      if (msg.op === "arm") {
        const seconds = typeof msg.seconds === "number" && msg.seconds > 0 ? msg.seconds : 30;
        await armCopy(io, typeof msg.text === "string" ? msg.text : "", seconds);
        // C6: the epoch lets the worker match a later offscreen-idle
        // against the last arm it sent.
        sendResponse({ ok: true, epoch: armedEpoch() });
      } else if (msg.op === "clearNow") {
        const cleared = await clearArmed(io);
        sendResponse({ ok: true, cleared });
      } else {
        sendResponse({ ok: false, error: "unknown op" });
      }
    } catch (e) {
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true; // async sendResponse
});
