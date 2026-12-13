// HealthDashboard: presentational Phase 10 dashboard (SPEC §8). Pure — all
// data arrives via props (computed on-device by Rust core); titles/urls are
// rendered as text only (React escapes them). `t` localises the fixed labels;
// unknown keys fall back to built-in English so the extension popup works
// without an i18n bundle.
import { Button } from "./Button";
import { Badge, Banner, Card, EmptyState, Skeleton } from "./Feedback";
import { ScoreRing } from "./ScoreRing";
import { ShieldCheck } from "lucide-react";

export interface HealthItemView {
  item_id: string;
  kind: string;
  title: string;
  weight: number;
  protection: number;
  protection_reason: string;
  findings: string[];
  urls: string[];
}
export interface HealthActionView {
  item_id: string;
  title: string;
  finding: string;
  rank: number;
  action: string;
}
export interface HealthRootView {
  root: string;
  provider: string | null;
  item_ids: string[];
}
export interface HealthReportView {
  score: number;
  empty: boolean;
  items: HealthItemView[];
  actions: HealthActionView[];
  roots: HealthRootView[];
  counts: Record<string, number>;
}

const EN: Record<string, string> = {
  "health.title": "Security health",
  "health.score": "Health score",
  "health.refresh": "Refresh",
  "health.emptyTitle": "Nothing to score yet",
  "health.emptyText":
    "Add a few logins and the dashboard will score their strength, reuse, age and passkey coverage. Everything is computed on this device.",
  "health.hibpOffTitle": "Breach check is off",
  "health.hibpOffText":
    "Turn on the breach check in Settings to also test passwords against Have I Been Pwned. Only the first 5 characters of a SHA-1 hash ever leave this device.",
  "health.hibpDeniedTitle": "Permission needed",
  "health.hibpDeniedText": "Grant the api.pwnedpasswords.com permission in Settings to run the breach check.",
  "health.hibpErrorTitle": "Breach check could not reach the service",
  "health.hibpErrorText": "Cached results (if any) were used. The rest of the score is complete.",
  "health.findings.breached": "Breached",
  "health.findings.weak": "Weak",
  "health.findings.reused": "Reused",
  "health.findings.old": "Older than 2 years",
  "health.findings.no-2fa": "2FA available, not used",
  "health.findings.passkey-capable-password-only": "Passkey available, password only",
  "health.findings.fallback-password": "Passkey + fallback password",
  "health.findings.passkey-elsewhere": "Passkey in another manager",
  "health.tiles.passkeys": "Passkeys",
  "health.tiles.fallback": "Fallback passwords",
  "health.tiles.breached": "Breached",
  "health.actionsTitle": "Next best actions",
  "health.noActions": "Nothing to fix — everything looks strong.",
  "health.actions.fix-password": "Fix",
  "health.actions.add-2fa": "Add 2FA",
  "health.actions.upgrade-passkey": "Upgrade",
  "health.actions.retire": "Retire",
  "health.actions.import-passkey": "Import",
  "health.blastTitle": "Blast radius",
  "health.blastCount": "{{count}} accounts",
  "health.noRoots": "No shared recovery email or phone detected.",
  "health.portabilityTitle": "Passkey portability",
  "health.portabilityText":
    "{{passkeys}} passkeys stored here, {{fallback}} with a fallback password, {{elsewhere}} known to live in another manager (from import).",
};

const FINDING_TONE: Record<string, "critical" | "warning" | "neutral"> = {
  breached: "critical",
  weak: "critical",
  reused: "warning",
  old: "neutral",
  "no-2fa": "warning",
  "passkey-capable-password-only": "warning",
  "fallback-password": "warning",
  "passkey-elsewhere": "neutral",
};

export interface HealthDashboardProps {
  report: HealthReportView | null;
  /** "off" | "ran" | "error" | "denied" */
  hibp?: string;
  loading?: boolean;
  t?: (key: string, vars?: Record<string, unknown>) => string;
  onOpenItem?: (itemId: string) => void;
  onRefresh?: () => void;
}

export function HealthDashboard({ report, hibp = "off", loading = false, t, onOpenItem, onRefresh }: HealthDashboardProps) {
  const tr = (key: string, vars?: Record<string, unknown>): string => {
    const raw = t ? t(key, vars) : EN[key] ?? key;
    const base = EN[key] !== undefined && t && t(key, vars) === key ? EN[key] : raw;
    return base.replace(/\{\{(\w+)\}\}/g, (_, k) => String(vars?.[k] ?? ""));
  };

  if (loading && !report) {
    return (
      <div className="sd-stack" aria-label={tr("health.title")}>
        <Skeleton width="40%" height={28} />
        <Skeleton height={120} />
        <Skeleton height={200} />
      </div>
    );
  }
  if (!report) return null;

  if (report.empty) {
    return (
      <EmptyState
        icon={<ShieldCheck size={28} aria-hidden="true" />}
        title={tr("health.emptyTitle")}
        text={tr("health.emptyText")}
      />
    );
  }

  const passkeys = report.items.filter((i) => i.kind === "passkey").length;
  const fallback = report.counts["fallback-password"] ?? 0;
  const elsewhere = report.counts["passkey-elsewhere"] ?? 0;
  const tiles: [string, number][] = [
    ["breached", report.counts["breached"] ?? 0],
    ["weak", report.counts["weak"] ?? 0],
    ["reused", report.counts["reused"] ?? 0],
    ["no-2fa", report.counts["no-2fa"] ?? 0],
    ["passkey-capable-password-only", report.counts["passkey-capable-password-only"] ?? 0],
    ["old", report.counts["old"] ?? 0],
  ];

  return (
    <div className="sd-stack" aria-label={tr("health.title")}>
      <div className="sd-row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <h2 style={{ margin: 0 }}>{tr("health.title")}</h2>
        {onRefresh && (
          <Button size="sm" variant="ghost" onClick={onRefresh}>
            {tr("health.refresh")}
          </Button>
        )}
      </div>

      {hibp === "off" && (
        <Banner variant="info" title={tr("health.hibpOffTitle")}>
          {tr("health.hibpOffText")}
        </Banner>
      )}
      {hibp === "denied" && (
        <Banner variant="warning" title={tr("health.hibpDeniedTitle")}>
          {tr("health.hibpDeniedText")}
        </Banner>
      )}
      {hibp === "error" && (
        <Banner variant="warning" title={tr("health.hibpErrorTitle")}>
          {tr("health.hibpErrorText")}
        </Banner>
      )}

      <Card>
        <div className="sd-row" style={{ alignItems: "center", gap: 24, flexWrap: "wrap" }}>
          <ScoreRing score={report.score} caption={tr("health.score")} size={112} />
          <div className="sd-stack" style={{ gap: 8 }}>
            <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
              {tiles.map(([k, n]) => (
                <Badge key={k} tone={FINDING_TONE[k] ?? "neutral"}>
                  {tr(`health.findings.${k}`)}: {n}
                </Badge>
              ))}
            </div>
            <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone="neutral">{tr("health.tiles.passkeys")}: {passkeys}</Badge>
              <Badge tone="neutral">{tr("health.tiles.fallback")}: {fallback}</Badge>
            </div>
          </div>
        </div>
      </Card>

      <Card aria-label={tr("health.actionsTitle")}>
        <div className="sd-stack" style={{ gap: 8 }}>
          <h3 style={{ margin: 0 }}>{tr("health.actionsTitle")}</h3>
          {report.actions.length === 0 ? (
            <p style={{ margin: 0 }}>{tr("health.noActions")}</p>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0 }} className="sd-stack">
              {report.actions.slice(0, 12).map((a) => (
                <li key={`${a.item_id}-${a.action}`} className="sd-row" style={{ justifyContent: "space-between", gap: 8 }}>
                  <span>
                    <strong>{a.title}</strong>{" "}
                    <Badge tone={FINDING_TONE[a.finding] ?? "neutral"}>{tr(`health.findings.${a.finding}`)}</Badge>
                  </span>
                  {onOpenItem && (
                    <Button size="sm" onClick={() => onOpenItem(a.item_id)}>
                      {tr(`health.actions.${a.action}`)}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>

      <Card aria-label={tr("health.blastTitle")}>
        <div className="sd-stack" style={{ gap: 4 }}>
          <h3 style={{ margin: 0 }}>{tr("health.blastTitle")}</h3>
          {report.roots.length === 0 ? (
            <p style={{ margin: 0 }}>{tr("health.noRoots")}</p>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {report.roots.map((r) => (
                <li key={r.root}>
                  {r.root}
                  {r.provider ? ` (${r.provider})` : ""} —{" "}
                  {r.item_ids.length} {r.item_ids.length === 1 ? "account" : "accounts"}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>

      <Card aria-label={tr("health.portabilityTitle")}>
        <div className="sd-stack" style={{ gap: 4 }}>
          <h3 style={{ margin: 0 }}>{tr("health.portabilityTitle")}</h3>
          <p style={{ margin: 0 }}>
            {passkeys} {passkeys === 1 ? "passkey" : "passkeys"} stored here, {fallback}{" "}
            {fallback === 1 ? "account" : "accounts"} with a fallback password, {elsewhere}{" "}
            {elsewhere === 1 ? "passkey" : "passkeys"} known to live in another manager (from import).
          </p>
        </div>
      </Card>
    </div>
  );
}
