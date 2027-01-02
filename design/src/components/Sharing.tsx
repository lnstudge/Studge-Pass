import { useState } from "react";
import { Users, UserPlus, ShieldCheck, Link, KeyRound, QrCode as QrIcon } from "lucide-react";
import { Badge, Banner, Card } from "./Feedback";
import { Button } from "./Button";
import { CopyButton } from "./CopyButton";
import { MonogramAvatar } from "./MonogramAvatar";
import { QrCode } from "./QrCode";
import { cx } from "../lib/cx";

/* ------------------------------------------------------------------ */
/* SafetyCodePanel                                                     */
/* ------------------------------------------------------------------ */

export type SafetyCodePanelProps = {
  /** The 60-digit code, 12 space-separated groups of 5 (SPEC §9.4). */
  code: string;
  /** Whose key the other side should compare against. */
  otherLabel: string;
  /**
   * S3 C3: optional custom copy path for the code (the desktop app routes
   * it through the Rust-side clipboard guard, which owns the OS clipboard
   * and its hash-compared clear). When set, CopyButton never touches
   * navigator.clipboard itself.
   */
  copyValue?: (value: string) => Promise<void>;
  className?: string;
};

/**
 * Safety-code panel (SPEC §9.4). The code is held in component state and
 * wiped when the copy countdown fires (same 30 s timeout as passwords,
 * CopyButton/COPY_SECONDS) — after expiry the digits are no longer in the
 * DOM and the OS clipboard is cleared: compare-then-clear via
 * clearOnExpire, or the Rust-side guard when copyValue is given (S3 C3).
 */
export function SafetyCodePanel({ code, otherLabel, copyValue, className }: SafetyCodePanelProps) {
  const [shown, setShown] = useState<string | null>(code);
  return (
    <Card className={cx("sd-share-panel", className)}>
      <div className="sd-row sd-row--spread">
        <h3 className="sd-h3">
          <ShieldCheck size={16} aria-hidden="true" /> Safety code
        </h3>
        <Badge tone="accent">verify in person</Badge>
      </div>
      {shown === null ? (
        <p className="sd-muted">Code cleared from the screen after the copy timer expired.</p>
      ) : (
        <>
          <p className="sd-code" data-testid="safety-code" aria-label="Safety code, 12 groups of 5 digits">
            {shown}
          </p>
          <div className="sd-row">
            <CopyButton value={shown} label="Copy code" clearOnExpire copyValue={copyValue} onExpire={() => setShown(null)} />
            <QrCode value={shown} label="Safety code QR" size={128} />
          </div>
        </>
      )}
      <p className="sd-muted">
        Compare this with {otherLabel} in person or over a trusted call. If the codes differ, do
        not accept the invite — a key may have been substituted (R-1101).
      </p>
    </Card>
  );
}

/* ------------------------------------------------------------------ */
/* InviteCard                                                          */
/* ------------------------------------------------------------------ */

export type InviteCardProps = {
  /** The invite link (channel 1). Never encoded in the QR. */
  link: string;
  /** The one-time code, grouped base32 (channel 2). The QR encodes THIS only. */
  code: string;
  role: "editor" | "viewer";
  expiresAt: string;
  /**
   * S3 C3: optional custom copy path for the CODE (the desktop app routes
   * it through the Rust-side clipboard guard). The link copy is unaffected
   * (links are not secrets).
   */
  copyValue?: (value: string) => Promise<void>;
  className?: string;
};

/**
 * Invite card (SPEC §9.6). The link and the code are shown as separate,
 * separately-copyable values; the QR encodes the code only, never the link —
 * the two travel by different channels, and the UI says so (D-1109).
 * Both copies wipe from the DOM after COPY_SECONDS; the code copy also
 * clears the OS clipboard (compare-then-clear via clearOnExpire, or the
 * Rust-side guard when copyValue is given) — the link does not (S3 C3).
 */
export function InviteCard({ link, code, role, expiresAt, copyValue, className }: InviteCardProps) {
  const [linkShown, setLinkShown] = useState<string | null>(link);
  const [codeShown, setCodeShown] = useState<string | null>(code);
  return (
    <Card className={cx("sd-share-panel", className)}>
      <div className="sd-row sd-row--spread">
        <h3 className="sd-h3">
          <UserPlus size={16} aria-hidden="true" /> Invite ({role})
        </h3>
        <Badge tone="neutral">expires {expiresAt}</Badge>
      </div>
      <Banner variant="warning" title="Two channels, two apps">
        Send the <strong>link</strong> by one app (e.g. email) and the <strong>code</strong> by a
        different app (e.g. Signal). The QR contains the code only.
      </Banner>
      <div className="sd-invite-grid">
        <div>
          <p className="sd-label">
            <Link size={14} aria-hidden="true" /> Link (channel 1)
          </p>
          {linkShown === null ? (
            <p className="sd-muted">Link cleared after the copy timer expired.</p>
          ) : (
            <>
              <p className="sd-code sd-code--small" data-testid="invite-link">
                {linkShown}
              </p>
              <CopyButton value={linkShown} label="Copy link" onExpire={() => setLinkShown(null)} />
            </>
          )}
        </div>
        <div>
          <p className="sd-label">
            <KeyRound size={14} aria-hidden="true" /> Code (channel 2 — different app)
          </p>
          {codeShown === null ? (
            <p className="sd-muted">Code cleared after the copy timer expired.</p>
          ) : (
            <>
              <p className="sd-code" data-testid="invite-code">
                {codeShown}
              </p>
              <div className="sd-row">
                <CopyButton value={codeShown} label="Copy code" clearOnExpire copyValue={copyValue} onExpire={() => setCodeShown(null)} />
                <QrCode value={codeShown} label="Invite code QR (code only, never the link)" size={128} />
              </div>
            </>
          )}
        </div>
      </div>
    </Card>
  );
}

/* ------------------------------------------------------------------ */
/* MembersList                                                         */
/* ------------------------------------------------------------------ */

export type MemberView = {
  accountId: string;
  /** Display name chosen by the user; rendered as text only. */
  name: string;
  role: "owner" | "editor" | "viewer";
  keyFingerprint: string;
  verified?: boolean;
};

export type MembersListProps = {
  members: MemberView[];
  /** Whether the viewer may remove members (owner view). */
  canManage: boolean;
  onRemove?: (accountId: string) => void;
  className?: string;
};

/**
 * Member list (SPEC §9.1). Avatars are locally generated monograms — no
 * third-party favicon fetches. Removal of a member triggers a key rotation in
 * the caller; the row says so plainly (R-0105 wording lives in the screen).
 */
export function MembersList({ members, canManage, onRemove, className }: MembersListProps) {
  return (
    <Card className={cx("sd-share-panel", className)}>
      <h3 className="sd-h3">
        <Users size={16} aria-hidden="true" /> Members ({members.length})
      </h3>
      <ul className="sd-members">
        {members.map((m) => (
          <li key={m.accountId} className="sd-member" data-testid={`member-${m.role}`}>
            <MonogramAvatar name={m.name} />
            <div className="sd-member-info">
              <span className="sd-member-name">{m.name}</span>
              <span className="sd-muted sd-mono">{m.keyFingerprint.slice(0, 16)}…</span>
            </div>
            <Badge tone={m.role === "owner" ? "accent" : m.role === "editor" ? "neutral" : "warning"}>
              {m.role}
            </Badge>
            {m.verified ? <Badge tone="good">verified</Badge> : null}
            {canManage && m.role !== "owner" && onRemove ? (
              <Button variant="ghost" size="sm" onClick={() => onRemove(m.accountId)}>
                Remove
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </Card>
  );
}

/* ------------------------------------------------------------------ */
/* KtLogViewer                                                         */
/* ------------------------------------------------------------------ */

export type KtLogEntryView = {
  account: string;
  seq: number;
  proof: string[];
  verified: boolean;
};

export type KtLogViewerProps = {
  treeSize: number;
  sthRoot: string;
  logId: string;
  timestamp: string;
  entries: KtLogEntryView[];
  className?: string;
};

/**
 * Key-transparency log viewer (SPEC §9.3): tree size, signed tree head, and
 * each entry's inclusion proof with the verified leaf highlighted. All hex
 * strings are rendered as text (never markup).
 */
export function KtLogViewer({ treeSize, sthRoot, logId, timestamp, entries, className }: KtLogViewerProps) {
  return (
    <Card className={cx("sd-share-panel", className)}>
      <div className="sd-row sd-row--spread">
        <h3 className="sd-h3">
          <QrIcon size={16} aria-hidden="true" /> Key-transparency log
        </h3>
        <Badge tone="good">tree size {treeSize}</Badge>
      </div>
      <p className="sd-muted">
        STH <span className="sd-mono">{sthRoot.slice(0, 24)}…</span> · log{" "}
        <span className="sd-mono">{logId.slice(0, 16)}…</span> · {timestamp}
      </p>
      <ul className="sd-kt-entries">
        {entries.map((e) => (
          <li key={e.seq} className={cx("sd-kt-entry", e.verified && "sd-kt-entry--ok")} data-testid={`kt-entry-${e.seq}`}>
            <div className="sd-row sd-row--spread">
              <strong>{e.account}</strong>
              <Badge tone={e.verified ? "good" : "critical"}>{e.verified ? "inclusion verified" : "FAILED"}</Badge>
            </div>
            <p className="sd-muted">leaf #{e.seq} · proof: {e.proof.length} node(s)</p>
            <ol className="sd-kt-proof">
              {e.proof.map((h, i) => (
                <li key={i} className={cx("sd-mono", i === e.proof.length - 1 && "sd-kt-proof-leaf")}>
                  {h.slice(0, 24)}…
                </li>
              ))}
            </ol>
          </li>
        ))}
      </ul>
    </Card>
  );
}
