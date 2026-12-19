import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./Button";
import { cx } from "../lib/cx";

export const COPY_SECONDS = 30;

/** Copy-to-clipboard button with a visible countdown; calls onExpire when the
 *  countdown ends so the caller can wipe its copy of the secret. With
 *  `clearOnExpire` the OS clipboard is cleared too (writeText("")) — use it
 *  for secret values (codes, seeds), not for links or ciphertext blobs. */
export function CopyButton({
  value,
  onCopied,
  onExpire,
  clearOnExpire = false,
  label = "Copy",
  className,
}: {
  value: string;
  onCopied?: () => void;
  onExpire?: () => void;
  clearOnExpire?: boolean;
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
      await navigator.clipboard.writeText(value);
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
          if (clearOnExpire) {
            // Best-effort: the clipboard may be unavailable or the write
            // refused; the DOM wipe via onExpire still happens either way.
            void navigator.clipboard?.writeText("")?.catch(() => {});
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
