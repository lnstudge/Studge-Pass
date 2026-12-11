import { Button, Card, IconButton, Badge } from "@studge/design";
import { ArrowLeft } from "lucide-react";
import type { ItemSummary } from "../lib/api";

const SECRET_FIELDS = ["password", "secret", "totp", "pin"];

export function ItemDetail({
  item,
  revealed,
  onReveal,
  onCopy,
  onBack,
}: {
  item: ItemSummary | undefined;
  revealed: string | null;
  onReveal: (field: string) => void;
  onCopy: (field: string) => void;
  onBack: () => void;
}) {
  if (!item) return null;
  return (
    <Card aria-label="Item detail">
      <div className="sd-stack">
        <div>
          <IconButton label="Back" onClick={onBack}>
            <ArrowLeft size={18} />
          </IconButton>
        </div>
        <div>
          <h2 style={{ margin: 0 }}>{item.title}</h2>
          <Badge tone="accent">{item.kind}</Badge>
        </div>
        {SECRET_FIELDS.map((field) => (
          <div key={field} className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">{field}: </span>
            <span className="sd-row">
              {revealed !== null ? <code>{revealed}</code> : <span aria-label="hidden">••••••••</span>}
              <Button size="sm" onClick={() => onReveal(field)}>Reveal</Button>
              <Button size="sm" onClick={() => onCopy(field)}>Copy</Button>
            </span>
          </div>
        ))}
      </div>
    </Card>
  );
}
