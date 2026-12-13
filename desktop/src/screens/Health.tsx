// Phase 10 health dashboard (SPEC §8). Everything shown here is computed on
// the device by Rust core; this screen renders ids/titles/urls as text only
// (React escapes them — a hostile item title cannot inject markup).
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { Badge, Banner, Button, Card, EmptyState, ScoreRing, Skeleton } from "@studge/design";
import { ShieldCheck } from "lucide-react";
import * as api from "../lib/api";

const ACTION_LABEL: Record<string, string> = {
  "fix-password": "actions.fix",
  "add-2fa": "actions.add2fa",
  "upgrade-passkey": "actions.upgrade",
  "retire": "actions.retire",
  "import-passkey": "actions.import",
};

export function Health({
  view,
  loading,
  onOpenItem,
  onRefresh,
}: {
  view: api.HealthView | null;
  loading: boolean;
  onOpenItem: (id: string) => void;
  onRefresh: () => void;
}) {
  const { t } = useTranslation();
  useEffect(() => {
    onRefresh();
  }, []); // load once per mount

  if (loading && !view) {
    return (
      <div className="sd-stack" aria-label={t("health.title")}>
        <Skeleton width="40%" height={28} />
        <Skeleton height={120} />
        <Skeleton height={200} />
      </div>
    );
  }
  if (!view) return null;
  const { report, hibp } = view;

  if (report.empty) {
    return (
      <EmptyState
        icon={<ShieldCheck size={28} aria-hidden="true" />}
        title={t("health.emptyTitle")}
        text={t("health.emptyText")}
      />
    );
  }

  const passkeyItems = report.items.filter((i) => i.kind === "passkey").length;
  const fallback = report.counts["fallback-password"] ?? 0;
  const tiles: { key: string; count: number; tone: "critical" | "warning" | "neutral" }[] = [
    { key: "breached", count: report.counts["breached"] ?? 0, tone: "critical" },
    { key: "weak", count: report.counts["weak"] ?? 0, tone: "critical" },
    { key: "reused", count: report.counts["reused"] ?? 0, tone: "warning" },
    { key: "no-2fa", count: report.counts["no-2fa"] ?? 0, tone: "warning" },
    { key: "passkey-capable-password-only", count: report.counts["passkey-capable-password-only"] ?? 0, tone: "warning" },
    { key: "old", count: report.counts["old"] ?? 0, tone: "neutral" },
  ];

  return (
    <div className="sd-stack" aria-label={t("health.title")}>
      <div className="sd-row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <h2 style={{ margin: 0 }}>{t("health.title")}</h2>
        <Button size="sm" variant="ghost" onClick={onRefresh}>
          {t("health.refresh")}
        </Button>
      </div>

      {hibp === "off" && (
        <Banner variant="info" title={t("health.hibpOffTitle")}>
          {t("health.hibpOffText")}
        </Banner>
      )}
      {hibp === "error" && (
        <Banner variant="warning" title={t("health.hibpErrorTitle")}>
          {t("health.hibpErrorText")}
        </Banner>
      )}

      <Card>
        <div className="sd-row" style={{ alignItems: "center", gap: 24 }}>
          <ScoreRing score={report.score} caption={t("health.score")} size={112} />
          <div className="sd-stack" style={{ gap: 8 }}>
            <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
              {tiles.map((tile) => (
                <Badge key={tile.key} tone={tile.tone}>
                  {t(`health.findings.${tile.key}`)}: {tile.count}
                </Badge>
              ))}
            </div>
            <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone="neutral">{t("health.tiles.passkeys")}: {passkeyItems}</Badge>
              <Badge tone="neutral">{t("health.tiles.fallback")}: {fallback}</Badge>
              <Badge tone="neutral">{t("health.tiles.breached")}: {report.counts["breached"] ?? 0}</Badge>
            </div>
          </div>
        </div>
      </Card>

      <Card aria-label={t("health.actionsTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("health.actionsTitle")}</h3>
          {report.actions.length === 0 ? (
            <p>{t("health.noActions")}</p>
          ) : (
            <ul className="sd-list" style={{ listStyle: "none", margin: 0, padding: 0 }}>
              {report.actions.slice(0, 12).map((a) => (
                <li key={`${a.item_id}-${a.action}`} className="sd-row" style={{ justifyContent: "space-between", gap: 8 }}>
                  <span>
                    <strong>{a.title}</strong>{" "}
                    <Badge tone="warning">{t(`health.findings.${a.finding}` as never) ?? a.finding}</Badge>
                  </span>
                  <Button size="sm" onClick={() => onOpenItem(a.item_id)}>
                    {t((ACTION_LABEL[a.action] ?? "actions.fix") as never)}
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>

      <Card aria-label={t("health.blastTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("health.blastTitle")}</h3>
          {report.roots.length === 0 ? (
            <p>{t("health.noRoots")}</p>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {report.roots.map((r) => (
                <li key={r.root}>
                  {r.root}
                  {r.provider ? ` (${r.provider})` : ""} — {t("health.blastCount", { count: r.item_ids.length })}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>

      <Card aria-label={t("health.portabilityTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("health.portabilityTitle")}</h3>
          <p>
            {t("health.portabilityText", {
              passkeys: passkeyItems,
              fallback,
              elsewhere: report.counts["passkey-elsewhere"] ?? 0,
            })}
          </p>
        </div>
      </Card>
    </div>
  );
}
