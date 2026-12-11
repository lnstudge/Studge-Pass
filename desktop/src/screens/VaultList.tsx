import { EmptyState, ProgressBar, VaultListRow, Banner } from "@studge/design";
import { KeyRound, Lock } from "lucide-react";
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
    <section aria-label="Vault" className="sd-stack">
      {clipboardSecondsLeft !== null && clipboardField && (
        <Banner variant="info" title={`Copied ${clipboardField} — clipboard clears in ${clipboardSecondsLeft}s`}>
          <ProgressBar segments={[{ value: clipboardSecondsLeft, color: "var(--color-accent)" }, { value: clipboardTotal - clipboardSecondsLeft, color: "var(--color-border)" }]} />
        </Banner>
      )}
      {items.length === 0 ? (
        <EmptyState
          icon={<Lock size={24} />}
          title="No items yet"
          text="Add one from the CLI or an import. It is encrypted on this device before it syncs anywhere."
        />
      ) : (
        <div className="sd-stack">
          {items.map((item) => (
            <VaultListRow
              key={item.id}
              title={item.title}
              subtitle={item.kind}
              onClick={() => onSelect(item.id)}
              trailing={<KeyRound size={16} className="sd-muted" aria-hidden="true" />}
            />
          ))}
        </div>
      )}
    </section>
  );
}
