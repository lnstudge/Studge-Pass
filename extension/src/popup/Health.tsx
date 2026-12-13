// Phase 10 health tab in the popup. Data comes from the background worker's
// health-report message (computed on-device by Rust core); rendered by the
// shared @studge/design HealthDashboard (text-only, React-escaped).
import { useCallback, useEffect, useState } from "react";
import browser from "webextension-polyfill";
import { Button, HealthDashboard, type HealthReportView } from "@studge/design";

async function call<T>(msg: unknown): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

export function HealthPanel({ onBack }: { onBack: () => void }) {
  const [view, setView] = useState<{ report: HealthReportView; hibp: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const res = await call<{ report: HealthReportView & { hibp?: string } }>({ type: "health-report" });
      setView({ report: res.report, hibp: res.report.hibp ?? "off" });
    } catch (e) {
      setError(String(e));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="sd-stack" style={{ gap: 12 }}>
      {error ? (
        <p role="alert">{error}</p>
      ) : (
        <HealthDashboard
          report={view?.report ?? null}
          hibp={view?.hibp ?? "off"}
          loading={!view}
          onOpenItem={() => onBack()}
          onRefresh={() => void load()}
        />
      )}
      <Button size="sm" variant="ghost" onClick={onBack}>
        Back
      </Button>
    </div>
  );
}
