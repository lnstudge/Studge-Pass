import { useTranslation } from "react-i18next";
import { DetailPane, type DetailPaneField } from "@studge/design";
import type { ItemView } from "../lib/api";
import type { RevealedValue } from "../lib/state";

/**
 * Details column (right-hand pane of the desktop frame). Maps the app's
 * ItemView onto the design-system DetailPane. Secret field values are null
 * here by construction (the Rust item_view never returns them); they reach
 * the pane only through onReveal/onCopy, which the app wires to explicit
 * user actions.
 *
 * Part L2: `revealed` carries the item id and the field with the value, so
 * a card's number, CVV and PIN are independent — the value shows only in
 * the field it was revealed for. The item-id check here is defence in depth
 * on top of the reducer's session/item checks.
 */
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
  revealed: RevealedValue | null;
  totp: string | null;
  onReveal: (field: string) => void;
  onCopy: (field: string) => void;
  onTotp: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const { t } = useTranslation();
  // The pane heading shows the title, so the template's title field row
  // would only duplicate it.
  const fields: DetailPaneField[] = item.fields
    .filter((f) => f.name !== "title")
    .map((f) => ({ name: f.name, label: f.label, secret: f.secret, value: f.value ?? null }));
  const username = item.fields.find((f) => f.name === "username")?.value;
  const subtitle =
    username || t(`vault.kinds.${item.kind}`, { defaultValue: item.kind });
  const primarySecret = fields.find((f) => f.secret);
  // Only a reveal that belongs to THIS item may reach the pane.
  const shown =
    revealed && revealed.itemId === item.id
      ? { field: revealed.field, value: revealed.value }
      : null;
  return (
    <DetailPane
      title={item.title}
      subtitle={subtitle}
      fields={fields}
      urls={item.urls}
      hasTotp={item.has_totp}
      totp={totp}
      revealed={shown}
      onReveal={onReveal}
      onCopy={onCopy}
      onTotp={onTotp}
      onEdit={onEdit}
      onDelete={onDelete}
      onBack={onBack}
      labels={{
        back: t("detail.back"),
        // Part L3 (2027-01-01b, founder decision 6): logins show the full
        // name visibly ("Edit login"), as in the design; other kinds keep
        // the short "Edit". Screen readers always get the full name.
        edit: item.kind === "login" ? t("detail.editFull", { kind: item.kind }) : t("detail.edit"),
        editFull: t("detail.editFull", { kind: item.kind }),
        delete: t("detail.delete"),
        reveal: t("detail.reveal"),
        hide: t("detail.hide"),
        copy: t("detail.copy"),
        copySecret: t("detail.copySecret", {
          field: (primarySecret?.label ?? t("detail.password")).toLowerCase(),
        }),
        oneTimeCode: t("detail.oneTimeCode"),
        website: t("detail.website"),
        urls: t("detail.urls"),
        hidden: t("vault.passwordHidden"),
        codeHidden: t("detail.codeHidden"),
      }}
    />
  );
}
