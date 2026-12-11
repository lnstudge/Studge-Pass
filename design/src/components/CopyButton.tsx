import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./Button";
import { cx } from "../lib/cx";

export const COPY_SECONDS = 30;

/** Copy-to-clipboard button with a visible countdown; calls onExpire when the
 *  countdown ends so the caller can wipe its copy of the secret. */
export function CopyButton({
  value,
  onCopied,
  onExpire,
  label = "Copy",
  className,
}: {
  value: string;
  onCopied?: () => void;
  onExpire?: () => void;
  label?: string;
  className?: string;
}) {
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearInterval(timer.current);
  }, []);

  const copy = async () => {
    await navigator.clipboard.writeText(value);
    setSecondsLeft(COPY_SECONDS);
    onCopied?.();
    if (timer.current) clearInterval(timer.current);
    timer.current = setInterval(() => {
      setSecondsLeft((s) => {
        if (s === null) return s;
        if (s <= 1) {
          if (timer.current) clearInterval(timer.current);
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
