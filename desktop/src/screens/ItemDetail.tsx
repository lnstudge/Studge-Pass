import { useTranslation } from "react-i18next";
import { DetailPane, type DetailPaneField } from "@studge/design";
import type { ItemView } from "../lib/api";

/**
 * Details column (right-hand pane of the desktop frame). Maps the app's
 * ItemView onto the design-system DetailPane. Secret field values are null
 * here by construction (the Rust item_view never returns them); they reach
 * the pane only through onReveal/onCopy, which the app wires to explicit
 * user actions.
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
  // The pane heading shows the title, so the template's title field row
  // would only duplicate it.
  const fields: DetailPaneField[] = item.fields
    .filter((f) => f.name !== "title")
    .map((f) => ({ name: f.name, label: f.label, secret: f.secret, value: f.value ?? null }));
  const username = item.fields.find((f) => f.name === "username")?.value;
  const subtitle =
    username || t(`vault.kinds.${item.kind}`, { defaultValue: item.kind });
  const primarySecret = fields.find((f) => f.secret);
  return (
    <DetailPane
      title={item.title}
      subtitle={subtitle}
      fields={fields}
      urls={item.urls}
      hasTotp={item.has_totp}
      totp={totp}
      revealed={revealed}
      onReveal={onReveal}
      onCopy={onCopy}
      onTotp={onTotp}
      onEdit={onEdit}
      onDelete={onDelete}
      onBack={onBack}
      labels={{
        back: t("detail.back"),
        edit: t("detail.edit"),
        delete: t("detail.delete"),
        reveal: t("detail.reveal"),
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
