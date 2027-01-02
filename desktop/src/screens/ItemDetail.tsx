import { useTranslation } from "react-i18next";
import { Badge, Button, Card, IconButton } from "@studge/design";
import { ArrowLeft, Trash2 } from "lucide-react";
import type { ItemView } from "../lib/api";

export function ItemDetail({
  item,
  revealed,
  totp,
  onReveal,
  onCopy,
  onTotp,
  onEdit,
  onDelete,
  onBack,
}: {
  item: ItemView;
  revealed: string | null;
  totp: string | null;
  onReveal: (field: string) => void;
  onCopy: (field: string) => void;
  onTotp: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const { t } = useTranslation();
  return (
    <Card aria-label={t("detail.back")}>
      <div className="sd-stack">
        <div className="sd-row" style={{ justifyContent: "space-between" }}>
          <IconButton label={t("detail.back")} onClick={onBack}>
            <ArrowLeft size={18} />
          </IconButton>
          <div className="sd-row">
            <Button size="sm" onClick={onEdit}>{t("detail.edit")}</Button>
            <Button size="sm" variant="danger-text" onClick={onDelete}>
              <Trash2 size={16} aria-hidden="true" /> {t("detail.delete")}
            </Button>
          </div>
        </div>
        <div>
          <h2 style={{ margin: 0 }}>{item.title}</h2>
          <div className="sd-row" style={{ marginTop: 8 }}>
            <Badge tone="accent">{item.kind}</Badge>
            {item.tags.map((tag) => (
              <Badge key={tag}>{tag}</Badge>
            ))}
          </div>
        </div>
        {item.fields.map((field) => (
          <div key={field.name} className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">{field.label}</span>
            <span className="sd-row">
              {field.secret ? (
                <>
                  <code>{revealed ?? "••••••••"}</code>
                  <Button size="sm" onClick={() => onReveal(field.name)}>{t("detail.reveal")}</Button>
                  <Button size="sm" onClick={() => onCopy(field.name)}>{t("detail.copy")}</Button>
                </>
              ) : (
                <span>{field.value ?? "—"}</span>
              )}
            </span>
          </div>
        ))}
        {item.has_totp && (
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">{t("detail.totp")}</span>
            <span className="sd-row">
              <code aria-label="TOTP code">{totp ?? "------"}</code>
              <Button size="sm" onClick={onTotp}>{t("detail.reveal")}</Button>
            </span>
          </div>
        )}
        {item.urls.length > 0 && (
          <div className="sd-stack">
            <strong>{t("detail.urls")}</strong>
            {item.urls.map((url) => (
              <span key={url} className="sd-muted" style={{ wordBreak: "break-all" }}>{url}</span>
            ))}
          </div>
        )}
      </div>
    </Card>
  );
}
