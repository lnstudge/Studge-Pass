import type { ReactNode } from "react";
import { LogIn, Pin } from "lucide-react";
import { cx } from "../lib/cx";
import { MonogramAvatar } from "./MonogramAvatar";
import { ScoreRing } from "./ScoreRing";

export interface HeroCardProps {
  title: string;
  username?: string;
  /** Shows the dark "Pinned" pill (when there is no Fill action). Only pass
   *  when the favourite data exists. */
  favourite?: boolean;
  /** Renders the dark "Fill" pill button in the head. Only pass when a fill
   *  function exists. */
  onFill?: () => void;
  fillLabel?: string;
  pinnedLabel?: string;
  /** Hidden-password dots in the body. Only pass when the item has a
   *  password (E3e: never on notes or cards). */
  dots?: boolean;
  /** Accessible name of the dots (each app passes its own text). */
  dotsLabel?: string;
  /** Renders the score ring in the body. Only pass when per-item score data
   *  exists. */
  score?: number;
  /** Makes the title area a button that selects/opens the item. */
  onOpen?: () => void;
  /** Extra content in the body actions row, between the dots and the ring
   *  (e.g. a copy button, as in the design). */
  actions?: ReactNode;
  className?: string;
}

/** Green hero card with the CSS-drawn pattern (figma extension App__vault,
 *  desktop VaultList). Every optional part is data-driven: no score ring
 *  without score data, no Fill button without a fill function, no Pinned
 *  pill without favourite data. The monogram is generated locally — no site
 *  icons are fetched. Interactive elements are never nested: the title area
 *  is a button (when onOpen is given) and the Fill pill is its sibling. */
export function HeroCard({
  title,
  username,
  favourite = false,
  onFill,
  fillLabel = "Fill",
  pinnedLabel = "Pinned",
  dots = false,
  dotsLabel = "Password hidden",
  score,
  onOpen,
  actions,
  className,
}: HeroCardProps) {
  const titleArea = (
    <>
      <MonogramAvatar name={title} size={44} />
      <span style={{ minWidth: 0, flex: 1, textAlign: "left" }}>
        <span className="sd-hero-card-title" style={{ display: "block" }}>
          {title}
        </span>
        {username && (
          <span className="sd-hero-card-sub" style={{ display: "block" }}>
            {username}
          </span>
        )}
      </span>
    </>
  );
  return (
    <div className={cx("sd-hero-card", className)} role="group" aria-label={title}>
      <div className="sd-hero-card-head">
        {onOpen ? (
          <button type="button" className="sd-hero-card-head--button" onClick={onOpen}>
            {titleArea}
          </button>
        ) : (
          <span className="sd-hero-card-head--static">{titleArea}</span>
        )}
        {favourite && !onFill && (
          <span className="sd-pill-dark sd-pill-static">
            <Pin size={13} aria-hidden="true" />
            {pinnedLabel}
          </span>
        )}
        {onFill && (
          <button type="button" className="sd-pill-dark" onClick={onFill}>
            <LogIn size={14} aria-hidden="true" />
            {fillLabel}
          </button>
        )}
      </div>
      <div className="sd-hero-card-body">
        {dots && (
          <span className="sd-password-dots" role="img" aria-label={dotsLabel}>
            ••• •••
          </span>
        )}
        <span className="sd-hero-card-actions">
          {actions}
          {typeof score === "number" && (
            <ScoreRing score={score} size={62} strokeWidth={4} valueSize={17} showCaption={false} caption={`${title} score`} />
          )}
        </span>
      </div>
    </div>
  );
}
