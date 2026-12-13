// Phase 10 health tab in the popup. All data comes from the background
// worker's health-report message (computed on-device by Rust core); titles
// are rendered as text by React (escaped — a hostile imported title cannot
// inject markup).
import { useCallback, useEffect, useState } from "react";
import browser from "webextension-polyfill";
import { Badge, Banner, Button, Card, ScoreRing, Skeleton } from "@studge/design";
import { ShieldCheck } from "lucide-react";

interface HealthItem {
  item_id: string;
  kind: string;
  title: string;
  weight: number;
  protection: number;
  protection_reason: string;
  findings: string[];
  urls: string[];
}
interface HealthAction {
  item_id: string;
  title: string;
  finding: string;
  rank: number;
  action: string;
}
interface HealthView {
  report: {
    score: number;
    empty: boolean;
    items: HealthItem[];
    actions: HealthAction[];
    roots: { root: string; provider: string | null; item_ids: string[] }[];
    counts: Record<string, number>;
  };
  hibp: string;
}

async function call<T>(msg: unknown): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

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

const ACTION_LABEL: Record<string, string> = {
  "fix-password": "Fix",
  "add-2fa": "Add 2FA",
  "upgrade-passkey": "Upgrade",
  retire: "Retire",
  "import-passkey": "Import",
};

export function HealthPanel({ onBack }: { onBack: () => void }) {
  const [view, setView] = useState<HealthView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const res = await call<{ report: HealthView["report"] & { hibp?: string }; type: string }>({
        type: "health-report",
      });
      setView(res.report as unknown as HealthView);
    } catch (e) {
      setError(String(e));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  if (error) return <Banner variant="critical" title="Health unavailable">{error}</Banner>;
  if (!view) {
    return (
      <div className="sd-stack" style={{ gap: 8 }}>
        <Skeleton width="60%" height={24} />
        <Skeleton height={110} />
        <Skeleton height={160} />
      </div>
    );
  }
  const { report } = view;
  const hibp = (view as unknown as { hibp?: string }).hibp ?? "off";
  const passkeys = report.items.filter((i) => i.kind === "passkey").length;
  const tiles = Object.entries(report.counts).filter(([, n]) => n > 0);

  return (
    <div className="sd-stack" style={{ gap: 12 }}>
      <div className="sd-row" style={{ justifyContent: "space-between" }}>
        <h2 className="sd-page-title" style={{ fontSize: 18 }}>
          Security health
        </h2>
        <Button size="sm" variant="ghost" onClick={() => void load()}>
          Refresh
        </Button>
      </div>
      {hibp === "off" && (
        <Banner variant="info" title="Breach check is off">
          Enable “Check passwords against known breaches” in Settings. Only a 5-character hash prefix ever leaves
          this device.
        </Banner>
      )}
      {hibp === "denied" && (
        <Banner variant="warning" title="Permission needed">
          Grant the api.pwnedpasswords.com permission in Settings to run the breach check.
        </Banner>
      )}
      {hibp === "error" && (
        <Banner variant="warning" title="Breach check could not reach the service">
          Cached results (if any) were used; the rest of the score is complete.
        </Banner>
      )}
      {report.empty ? (
        <Card>
          <div className="sd-stack" style={{ alignItems: "center", textAlign: "center", gap: 8 }}>
            <ShieldCheck size={28} aria-hidden="true" />
            <strong>Nothing to score yet</strong>
            <p style={{ margin: 0 }}>Add a few logins and this dashboard scores strength, reuse, age and passkeys.</p>
          </div>
        </Card>
      ) : (
        <>
          <Card>
            <div className="sd-row" style={{ alignItems: "center", gap: 16 }}>
              <ScoreRing score={report.score} caption="Health score" size={96} />
              <div className="sd-row" style={{ gap: 6, flexWrap: "wrap" }}>
                {tiles.map(([k, n]) => (
                  <Badge key={k} tone={FINDING_TONE[k] ?? "neutral"}>
                    {k}: {n}
                  </Badge>
                ))}
                <Badge tone="neutral">passkeys: {passkeys}</Badge>
              </div>
            </div>
          </Card>
          <Card aria-label="Next best actions">
            <div className="sd-stack" style={{ gap: 8 }}>
              <strong>Next best actions</strong>
              {report.actions.length === 0 ? (
                <p style={{ margin: 0 }}>Nothing to fix — everything looks strong.</p>
              ) : (
                <ul style={{ listStyle: "none", margin: 0, padding: 0 }} className="sd-stack">
                  {report.actions.slice(0, 8).map((a) => (
                    <li key={`${a.item_id}-${a.action}`} className="sd-row" style={{ justifyContent: "space-between", gap: 8 }}>
                      <span>
                        <strong>{a.title}</strong> <Badge tone={FINDING_TONE[a.finding] ?? "neutral"}>{a.finding}</Badge>
                      </span>
                      <Button size="sm" onClick={onBack}>
                        {ACTION_LABEL[a.action] ?? "Fix"}
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>
          {report.roots.length > 0 && (
            <Card aria-label="Blast radius">
              <div className="sd-stack" style={{ gap: 4 }}>
                <strong>Blast radius</strong>
                {report.roots.map((r) => (
                  <span key={r.root}>
                    {r.root}
                    {r.provider ? ` (${r.provider})` : ""} — {r.item_ids.length} accounts
                  </span>
                ))}
              </div>
            </Card>
          )}
        </>
      )}
      <Button size="sm" variant="ghost" onClick={onBack}>
        Back
      </Button>
    </div>
  );
}
