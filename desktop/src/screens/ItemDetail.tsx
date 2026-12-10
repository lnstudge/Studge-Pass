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
    <section className="card" aria-label="Item detail">
      <button onClick={onBack}>← Back</button>
      <h2>{item.title}</h2>
      <p className="muted">{item.kind}</p>
      {SECRET_FIELDS.map((field) => (
        <p key={field}>
          <span className="muted">{field}: </span>
          {revealed !== null ? (
            <code>{revealed}</code>
          ) : (
            <span aria-label="hidden">••••••••</span>
          )}{" "}
          <button onClick={() => onReveal(field)}>Reveal</button>{" "}
          <button onClick={() => onCopy(field)}>Copy</button>
        </p>
      ))}
    </section>
  );
}
