// Phase 10 health screen (SPEC §8): thin wrapper that loads the report from
// the health_report command and renders the shared @studge/design dashboard.
// The report is computed on-device by Rust core and is secret-free (ids,
// titles, urls, scores only); rendering is text-only (React escapes).
import { useTranslation } from "react-i18next";
import { HealthDashboard, type HealthReportView } from "@studge/design";
import type { HealthView } from "../lib/api";

export function Health({
  view,
  loading,
  onOpenItem,
  onRefresh,
}: {
  view: HealthView | null;
  loading: boolean;
  onOpenItem: (id: string) => void;
  onRefresh: () => void;
}) {
  const { t } = useTranslation();
  return (
    <HealthDashboard
      report={(view?.report as HealthReportView | null) ?? null}
      hibp={view?.hibp ?? "off"}
      loading={loading}
      t={(key, vars) => t(key, vars ?? {})}
      onOpenItem={onOpenItem}
      onRefresh={onRefresh}
    />
  );
}
