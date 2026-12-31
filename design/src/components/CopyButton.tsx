import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./Button";
import { cx } from "../lib/cx";

export const COPY_SECONDS = 30;

/** Copy-to-clipboard button with a visible countdown; calls onExpire when the
 *  countdown ends so the caller can wipe its copy of the secret.
 *
 *  Clipboard clearing (S3 C3): with `clearOnExpire` the OS clipboard is
 *  cleared at countdown end ONLY if it still holds exactly the copied value
 *  (read back and compared first) — a later copy by the user, here or in
 *  another app, is never wiped; if the read is refused, nothing is cleared.
 *  Use it for secret values (codes, seeds, passwords), not for links or
 *  ciphertext blobs. With `copyValue` the write goes through the given
 *  function instead of navigator.clipboard (the desktop app routes secret
 *  copies through the Rust side, which owns the clipboard and its
 *  hash-compared clear); the component then never touches
 *  navigator.clipboard and never clears — the copy implementation owns
 *  clearing. Honest limit: the countdown lives in this component, so if the
 *  host UI unmounts first (e.g. the extension popup closes) no clear fires. */
export function CopyButton({
  value,
  onCopied,
  onExpire,
  clearOnExpire = false,
  copyValue,
  label = "Copy",
  className,
}: {
  value: string;
  onCopied?: () => void;
  onExpire?: () => void;
  clearOnExpire?: boolean;
  copyValue?: (value: string) => Promise<void>;
  label?: string;
  className?: string;
}) {
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearInterval(timer.current);
  }, []);

  const copy = async () => {
    try {
      if (copyValue) {
        await copyValue(value);
      } else {
        await navigator.clipboard.writeText(value);
      }
    } catch {
      // Clipboard refused: nothing was copied, so no countdown starts.
      return;
    }
    setSecondsLeft(COPY_SECONDS);
    onCopied?.();
    if (timer.current) clearInterval(timer.current);
    timer.current = setInterval(() => {
      setSecondsLeft((s) => {
        if (s === null) return s;
        if (s <= 1) {
          if (timer.current) clearInterval(timer.current);
          if (clearOnExpire && !copyValue) {
            // Compare-then-clear (S3 C3): wipe the OS clipboard only while
            // it still holds exactly what we copied. A refused read or a
            // different text means the user copied something else — leave
            // it alone. Best-effort; the DOM wipe via onExpire happens
            // either way.
            void (async () => {
              try {
                const current = await navigator.clipboard.readText();
                if (current === value) await navigator.clipboard.writeText("");
              } catch {
                // Read or clear refused: never wipe unknown content.
              }
            })();
          }
          onExpire?.();
          return null;
        }
        return s - 1;
      });
    }, 1000);
  };

  const copied = secondsLeft !== null;
  return (
    <Button variant={copied ? "primary" : "secondary"} size="sm" onClick={copy} className={cx("sd-copy-btn", className)} aria-live="polite">
      {copied ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
      {copied ? (
        <span className="sd-copy-count" aria-label={`Copied, clears in ${secondsLeft} seconds`}>
          {secondsLeft}s
        </span>
      ) : (
        label
      )}
    </Button>
  );
}
