import type { ReactNode } from "react";
import { cx } from "../lib/cx";
import { MonogramAvatar } from "./MonogramAvatar";
import { ScoreRing } from "./ScoreRing";

export interface VaultListRowProps {
  title: string;
  subtitle?: string;
  selected?: boolean;
  /** Lime feature treatment. At most one row per screen. */
  feature?: boolean;
  /** Hidden-password dots between the text and the trailing content. Only
   *  pass when the item has a password (E3e: never on notes or cards). */
  dots?: boolean;
  /** Accessible name of the dots (each app passes its own text). */
  dotsLabel?: string;
  /** Score ring. Only pass when per-item score data exists. */
  score?: number;
  onClick?: () => void;
  trailing?: ReactNode;
  className?: string;
}

/** One vault item row. `title`/`subtitle` are rendered as React text only —
 *  never as HTML — so item fields cannot inject markup (XSS, R-0701; tested
 *  in tests/xss.test.tsx). */
export function VaultListRow({ title, subtitle, selected = false, feature = false, dots = false, dotsLabel = "Password hidden", score, onClick, trailing, className }: VaultListRowProps) {
  return (
    <button
      type="button"
      className={cx("sd-vault-row", feature && "sd-vault-row--feature", className)}
      aria-current={selected ? "true" : undefined}
      onClick={onClick}
    >
      <MonogramAvatar name={title} />
      <span className="sd-vault-row-text">
        <span className="sd-vault-row-title">{title}</span>
        {subtitle && <span className="sd-vault-row-sub">{subtitle}</span>}
      </span>
      {dots && (
        <span className="sd-password-dots" role="img" aria-label={dotsLabel}>
          ••••••
        </span>
      )}
      {typeof score === "number" && (
        <ScoreRing score={score} size={32} strokeWidth={2.5} valueSize={11} showCaption={false} caption={`${title} score`} />
      )}
      {trailing}
    </button>
  );
}
