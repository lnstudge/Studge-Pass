import { useTranslation } from "react-i18next";
import { Badge, Card } from "@studge/design";
import type { DeviceView } from "../lib/api";

export function Devices({ devices }: { devices: DeviceView[] }) {
  const { t } = useTranslation();
  return (
    <Card aria-label={t("devices.title")}>
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>{t("devices.title")}</h2>
        <p className="sd-muted">{t("devices.text")}</p>
        {devices.map((d) => (
          <div key={d.id} className="sd-row" style={{ justifyContent: "space-between" }}>
            <span style={{ fontFamily: "monospace", fontSize: 13 }}>{d.id.slice(0, 16)}…</span>
            <span className="sd-row">
              {d.current && <Badge tone="accent">{t("devices.current")}</Badge>}
              {d.revoked && <Badge tone="critical">{t("devices.revoked")}</Badge>}
              <span className="sd-muted">{d.created_at}</span>
            </span>
          </div>
        ))}
      </div>
    </Card>
  );
}
