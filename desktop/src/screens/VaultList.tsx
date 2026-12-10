import type { ItemSummary } from "../lib/api";

export function VaultList({
  items,
  onSelect,
  clipboardSecondsLeft,
  clipboardField,
  clipboardTotal,
}: {
  items: ItemSummary[];
  onSelect: (id: string) => void;
  clipboardSecondsLeft: number | null;
  clipboardField: string | null;
  clipboardTotal: number;
}) {
  return (
    <section aria-label="Vault">
      {clipboardSecondsLeft !== null && clipboardField && (
        <p role="status">
          Copied {clipboardField} — clipboard clears in {clipboardSecondsLeft}s
          <progress value={clipboardSecondsLeft} max={clipboardTotal} aria-label="clipboard countdown" />
        </p>
      )}
      {items.length === 0 ? (
        <p className="muted">No items yet. Add one from the CLI or an import.</p>
      ) : (
        <ul style={{ listStyle: "none", padding: 0, margin: 0 }}>
          {items.map((item) => (
            <li key={item.id}>
              <button
                onClick={() => onSelect(item.id)}
                style={{
                  display: "flex",
                  width: "100%",
                  alignItems: "center",
                  gap: "var(--sp-3)",
                  marginBottom: "var(--sp-2)",
                  padding: "var(--sp-3) var(--sp-4)",
                  textAlign: "left",
                }}
              >
                <span
                  aria-hidden
                  style={{
                    width: 32,
                    height: 32,
                    borderRadius: 8,
                    background: "var(--accent)",
                    color: "var(--accent-fg)",
                    display: "inline-flex",
                    alignItems: "center",
                    justifyContent: "center",
                    fontSize: 14,
                  }}
                >
                  {(item.title[0] ?? "?").toUpperCase()}
                </span>
                <span>
                  <strong>{item.title}</strong>
                  <br />
                  <span className="muted">{item.kind}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
