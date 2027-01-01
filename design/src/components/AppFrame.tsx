import type { ReactNode } from "react";
import { ArrowLeft, ChevronRight, Copy, Eye, EyeOff, Globe, Timer } from "lucide-react";
import { cx } from "../lib/cx";
import { Button, IconButton } from "./Button";
import { MonogramAvatar } from "./MonogramAvatar";

/* Desktop app frame (figma desktop/VaultList__vault, 1280x820): a side menu
 * with the logo, a middle column and a details column on the right, separated
 * by 1px lines. Below 1024px the details open INSTEAD of the middle column
 * (data-detail-open on .sd-frame drives it; see components.css).
 *
 * Every part is data-driven: no nav entry without a working screen, no row
 * without the data behind it. Colours come from tokens only. */

export interface SideMenuItem {
  id: string;
  label: string;
  icon: ReactNode;
  onClick: () => void;
  current?: boolean;
}

export function SideMenu({
  logo,
  items,
  footer,
  label,
}: {
  logo: ReactNode;
  items: SideMenuItem[];
  footer?: ReactNode;
  /** Accessible name of the navigation landmark. */
  label: string;
}) {
  return (
    <div className="sd-side-menu">
      <div className="sd-side-menu-logo">{logo}</div>
      <nav className="sd-side-menu-nav" aria-label={label}>
        {items.map((item) => (
          <button
            key={item.id}
            type="button"
            className="sd-side-menu-item"
            aria-current={item.current ? "page" : undefined}
            onClick={item.onClick}
          >
            <span className="sd-side-menu-icon" aria-hidden="true">
              {item.icon}
            </span>
            <span className="sd-side-menu-label">{item.label}</span>
          </button>
        ))}
      </nav>
      {footer && <div className="sd-side-menu-footer">{footer}</div>}
    </div>
  );
}

export function AppFrame({
  side,
  main,
  detail,
  detailOpen = false,
  mainLabel,
  detailLabel,
}: {
  side: ReactNode;
  main: ReactNode;
  /** When absent, the middle column spans the remaining width. */
  detail?: ReactNode;
  /** Narrow windows: true shows the details instead of the middle column. */
  detailOpen?: boolean;
  mainLabel?: string;
  detailLabel?: string;
}) {
  return (
    <main
      className={cx("sd-frame", !detail && "sd-frame--single")}
      data-detail-open={detail ? String(detailOpen) : undefined}
    >
      <div className="sd-frame-side">{side}</div>
      {mainLabel ? (
        <div className="sd-frame-main" role="region" aria-label={mainLabel}>
          {main}
        </div>
      ) : (
        <div className="sd-frame-main">{main}</div>
      )}
      {detail &&
        (detailLabel ? (
          <div className="sd-frame-detail" role="region" aria-label={detailLabel}>
            {detail}
          </div>
        ) : (
          <div className="sd-frame-detail">{detail}</div>
        ))}
    </main>
  );
}

/* Details column (figma: the right-hand pane of desktop/VaultList__vault,
 * also the ItemDetail design). Presentational only: secret values arrive
 * solely through onReveal/onCopy, which the app wires to explicit user
 * actions — a field value is never loaded for the list or this pane. */

export interface DetailPaneField {
  name: string;
  label: string;
  secret: boolean;
  /** Null for secret fields: the value is not loaded until the user asks. */
  value: string | null;
}

export interface DetailPaneLabels {
  back: string;
  edit: string;
  /** Full accessible name of the edit button ("Edit login"); when given it
   *  overrides the short visible text for screen readers (Part L4). */
  editFull?: string;
  delete: string;
  reveal: string;
  /** Label of the hide button shown on a revealed field (Part L2). */
  hide: string;
  copy: string;
  /** Label of the lime copy button for the primary secret field. */
  copySecret: string;
  oneTimeCode: string;
  website: string;
  urls: string;
  /** Accessible name of the hidden-password dots. */
  hidden: string;
  /** Accessible name of a hidden one-time code. */
  codeHidden: string;
}

export function DetailPane({
  title,
  subtitle,
  fields,
  urls,
  hasTotp,
  totp,
  revealed,
  onReveal,
  onCopy,
  onTotp,
  onEdit,
  onDelete,
  onBack,
  labels,
}: {
  title: string;
  subtitle?: string;
  fields: DetailPaneField[];
  urls: string[];
  hasTotp: boolean;
  /** Revealed one-time code; null means hidden. */
  totp: string | null;
  /** Revealed secret value for ONE field; null means every secret field
   *  shows dots. Cleared on item change/lock (Part L2: a card's number,
   *  CVV and PIN are independent). */
  revealed: { field: string; value: string } | null;
  onReveal: (field: string) => void;
  onCopy: (field: string) => void;
  onTotp: () => void;
  onEdit: () => void;
  onDelete: () => void;
  /** Narrow windows only: back to the list. */
  onBack?: () => void;
  labels: DetailPaneLabels;
}) {
  const primarySecret = fields.find((f) => f.secret) ?? null;
  return (
    <div className="sd-detail-pane">
      {onBack && (
        <div className="sd-frame-back">
          <IconButton label={labels.back} onClick={onBack}>
            <ArrowLeft size={18} />
          </IconButton>
        </div>
      )}
      <div className="sd-detail-pane-head">
        <MonogramAvatar name={title} size={62} />
        <h2 className="sd-detail-pane-title">{title}</h2>
        {subtitle && <p className="sd-detail-pane-sub">{subtitle}</p>}
      </div>
      <div className="sd-detail-pane-fields">
        {fields.map((field) => {
          // Part L2: the revealed value shows only in the field it belongs
          // to; every other secret field keeps its dots.
          const isRevealed = field.secret && revealed?.field === field.name;
          return (
            <div key={field.name} className="sd-detail-field">
              <span className="sd-detail-field-label">{field.label}</span>
              <div className="sd-detail-field-box">
                {field.secret ? (
                  <>
                    {isRevealed ? (
                      <span className="sd-detail-field-value">{revealed!.value}</span>
                    ) : (
                      <span
                        className="sd-detail-field-value sd-password-dots-inline"
                        role="img"
                        aria-label={labels.hidden}
                      >
                        ••••••••••••
                      </span>
                    )}
                    <span className="sd-detail-field-actions">
                      <IconButton
                        label={`${isRevealed ? labels.hide : labels.reveal} ${field.label}`}
                        onClick={() => onReveal(field.name)}
                      >
                        {isRevealed ? <EyeOff size={18} /> : <Eye size={18} />}
                      </IconButton>
                      <IconButton label={`${labels.copy} ${field.label}`} onClick={() => onCopy(field.name)}>
                        <Copy size={18} />
                      </IconButton>
                    </span>
                  </>
                ) : (
                  <>
                    <span className="sd-detail-field-value">{field.value ?? "—"}</span>
                    {field.value != null && field.value !== "" && (
                      <span className="sd-detail-field-actions">
                        <IconButton label={`${labels.copy} ${field.label}`} onClick={() => onCopy(field.name)}>
                          <Copy size={18} />
                        </IconButton>
                      </span>
                    )}
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {(hasTotp || urls.length > 0) && (
        <div className="sd-detail-options">
          {hasTotp && (
            <button type="button" className="sd-detail-option" onClick={onTotp}>
              <Timer size={20} aria-hidden="true" />
              <span className="sd-detail-option-label">{labels.oneTimeCode}</span>
              {totp ? (
                <span className="sd-detail-option-value">{totp}</span>
              ) : (
                <span className="sd-detail-option-value" role="img" aria-label={labels.codeHidden}>
                  ••• •••
                </span>
              )}
              <ChevronRight size={18} aria-hidden="true" className="sd-detail-option-chevron" />
            </button>
          )}
          {urls.length > 0 && (
            <div className="sd-detail-option sd-detail-option--static">
              <Globe size={20} aria-hidden="true" />
              <span className="sd-detail-option-label">{labels.website}</span>
              <span className="sd-detail-option-value sd-detail-option-url">{urls[0]}</span>
            </div>
          )}
        </div>
      )}
      {urls.length > 1 && (
        <div className="sd-detail-urls">
          <span className="sd-detail-field-label">{labels.urls}</span>
          {urls.slice(1).map((url) => (
            <span key={url} className="sd-detail-option-url">
              {url}
            </span>
          ))}
        </div>
      )}
      {primarySecret && (
        <Button variant="primary" className="sd-detail-copy-secret" onClick={() => onCopy(primarySecret.name)}>
          <Copy size={18} aria-hidden="true" />
          {labels.copySecret}
        </Button>
      )}
      <div className="sd-detail-actions">
        <Button size="sm" onClick={onEdit} aria-label={labels.editFull}>
          {labels.edit}
        </Button>
        <Button size="sm" variant="danger-text" onClick={onDelete}>
          {labels.delete}
        </Button>
      </div>
    </div>
  );
}
