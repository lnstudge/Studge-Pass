import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Badge, Banner, EmptyState, Input, ProgressBar, VaultListRow } from "@studge/design";
import { KeyRound, Lock } from "lucide-react";
import type { ItemSummary } from "../lib/api";
import { filterItems } from "../lib/state";

export function VaultList({
  items,
  query,
  activeIndex,
  onQuery,
  onActiveIndex,
  onSelect,
  onKeyDown,
  clipboardSecondsLeft,
  clipboardField,
  clipboardTotal,
}: {
  items: ItemSummary[];
  query: string;
  activeIndex: number;
  onQuery: (q: string) => void;
  onActiveIndex: (i: number) => void;
  onSelect: (id: string) => void;
  onKeyDown: (e: React.KeyboardEvent) => void;
  clipboardSecondsLeft: number | null;
  clipboardField: string | null;
  clipboardTotal: number;
}) {
  const { t } = useTranslation();
  const visible = useMemo(() => filterItems(items, query), [items, query]);
  // Only the first favourite gets the lime card: one feature per screen.
  const featured = visible.findIndex((item) => item.favourite);
  return (
    <section aria-label={t("vault.title")} className="sd-stack">
      <Input
        aria-label={t("vault.search")}
        placeholder={t("vault.search")}
        value={query}
        onChange={(e) => onQuery(e.target.value)}
        onKeyDown={onKeyDown}
        autoFocus
        style={{ paddingLeft: 36 }}
      />
      {clipboardSecondsLeft !== null && clipboardField && (
        <Banner
          variant="info"
          title={t("detail.copied", { seconds: clipboardSecondsLeft })}
        >
          <ProgressBar
            segments={[
              { value: clipboardSecondsLeft, color: "var(--color-info)" },
              { value: Math.max(0, clipboardTotal - clipboardSecondsLeft), color: "var(--color-line)" },
            ]}
          />
        </Banner>
      )}
      {visible.length === 0 ? (
        items.length === 0 ? (
          <EmptyState
            icon={<Lock size={24} />}
            title={t("vault.empty")}
            text={t("vault.emptyText")}
          />
        ) : (
          <p className="sd-muted">{t("vault.noResults", { query })}</p>
        )
      ) : (
        <div
          className="sd-list"
          role="listbox"
          aria-label={t("vault.title")}
          onMouseLeave={() => onActiveIndex(-1)}
        >
          {visible.map((item, i) => (
            <div
              key={item.id}
              role="option"
              aria-selected={i === activeIndex}
              onMouseEnter={() => onActiveIndex(i)}
            >
              <VaultListRow
                title={item.title}
                subtitle={t(`vault.kinds.${item.kind}`, { defaultValue: item.kind })}
                selected={i === activeIndex}
                feature={i === featured}
                dots={item.kind === "login"}
                dotsLabel={t("vault.passwordHidden")}
                onClick={() => onSelect(item.id)}
                trailing={
                  <>
                    {item.favourite && <Badge tone="accent">{t("vault.pinned")}</Badge>}
                    <KeyRound size={16} className="sd-muted" aria-hidden="true" />
                  </>
                }
              />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
