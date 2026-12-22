import type { ReactNode } from "react";
import { cx } from "../lib/cx";
import { MonogramAvatar } from "./MonogramAvatar";

export interface VaultListRowProps {
  title: string;
  subtitle?: string;
  selected?: boolean;
  /** Lime feature treatment. At most one row per screen. */
  feature?: boolean;
  onClick?: () => void;
  trailing?: ReactNode;
  className?: string;
}

/** One vault item row. `title`/`subtitle` are rendered as React text only —
 *  never as HTML — so item fields cannot inject markup (XSS, R-0701; tested
 *  in tests/xss.test.tsx). */
export function VaultListRow({ title, subtitle, selected = false, feature = false, onClick, trailing, className }: VaultListRowProps) {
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
      {trailing}
    </button>
  );
}
