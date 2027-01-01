import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Badge, Banner, EmptyState, HeroCard, IconButton, Input, ProgressBar, VaultListRow } from "@studge/design";
import { Lock, Plus, Search } from "lucide-react";
import type { ItemSummary } from "../lib/api";
import { vaultRows } from "../lib/state";

export function VaultList({
  items,
  query,
  activeIndex,
  selectedId,
  onQuery,
  onActiveIndex,
  onSelect,
  onAdd,
  onKeyDown,
  clipboardSecondsLeft,
  clipboardField,
  clipboardTotal,
}: {
  items: ItemSummary[];
  query: string;
  activeIndex: number;
  /** Item whose details are open in the right-hand column. */
  selectedId: string | null;
  onQuery: (q: string) => void;
  onActiveIndex: (i: number) => void;
  onSelect: (id: string) => void;
  onAdd: () => void;
  onKeyDown: (e: React.KeyboardEvent) => void;
  clipboardSecondsLeft: number | null;
  clipboardField: string | null;
  clipboardTotal: number;
}) {
  const { t } = useTranslation();
  // Same split as the app keyboard handler: first favourite matching the
  // query becomes the lime hero card and is not repeated in the list.
  const { featured, rows } = useMemo(() => vaultRows(items, query), [items, query]);
  return (
    <section aria-label={t("vault.title")} className="sd-stack">
      <div className="sd-row">
        {/* Part L4: the magnifier sits INSIDE the field, as in the design. */}
        <div className="sd-input-icon">
          <Search size={16} aria-hidden="true" />
          <Input
            aria-label={t("vault.search")}
            placeholder={t("vault.search")}
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            onKeyDown={onKeyDown}
            autoFocus
          />
        </div>
        {/* Part L3: the plus button carries the design's round filled
            background (--color-bg-raised), like the round button next to
            the search field in the design export. */}
        <IconButton label={t("vault.add")} onClick={onAdd} className="sd-icon-btn--raised">
          <Plus size={18} />
        </IconButton>
      </div>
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
      {featured && (
        <HeroCard
          title={featured.title}
          /* Part L5 / D-1320: user name for logins only. */
          username={featured.kind === "login" ? featured.username ?? undefined : undefined}
          favourite
          pinnedLabel={t("vault.pinned")}
          dots={featured.kind === "login"}
          dotsLabel={t("vault.passwordHidden")}
          onOpen={() => onSelect(featured.id)}
        />
      )}
      {rows.length === 0 && !featured ? (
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
          /* Part L2: rows directly on the page background with thin lines
             between them, as in the design — the white letter tiles stay
             visible (the plain .sd-list card is white in light mode). */
          className="sd-list sd-list--page"
          role="listbox"
          aria-label={t("vault.title")}
          onMouseLeave={() => onActiveIndex(-1)}
        >
          {rows.map((item, i) => (
            <div
              key={item.id}
              role="option"
              aria-selected={i === activeIndex}
              onMouseEnter={() => onActiveIndex(i)}
            >
              <VaultListRow
                title={item.title}
                /* Part L5 / D-1320: user name for logins only; every other
                   kind keeps its kind label (no other field is added). */
                subtitle={
                  item.kind === "login" && item.username
                    ? item.username
                    : t(`vault.kinds.${item.kind}`, { defaultValue: item.kind })
                }
                selected={item.id === selectedId || i === activeIndex}
                dots={item.kind === "login"}
                dotsLabel={t("vault.passwordHidden")}
                onClick={() => onSelect(item.id)}
                trailing={
                  item.favourite ? <Badge tone="accent">{t("vault.pinned")}</Badge> : undefined
                }
              />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
