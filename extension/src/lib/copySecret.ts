// C7 (work order 2027-01-02): EVERY copied secret goes through the
// background's copy-secret message, so the countdown clear survives the
// popup closing. A copy made by the popup itself (navigator.clipboard in
// the popup page) dies with the popup — the secret then stays on the OS
// clipboard indefinitely. The value travels over in-memory messaging
// only, never to storage; the background keeps only a keyed hash.
import browser from "webextension-polyfill";

export const COPY_SECRET_SECONDS = 30;

export async function copySecretViaBackground(value: string): Promise<void> {
  const res = (await browser.runtime.sendMessage({
    type: "copy-secret",
    value,
    seconds: COPY_SECRET_SECONDS,
  })) as { type?: string; error?: string } | undefined;
  if (!res || res.type === "error") throw new Error(res?.error ?? "copy refused");
}
