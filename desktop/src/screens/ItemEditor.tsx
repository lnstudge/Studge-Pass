import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, Card, Field, Input, PasswordField, SelectField } from "@studge/design";
import type { ItemInput, ItemView, KindView } from "../lib/api";

export function ItemEditor({
  kinds,
  existing,
  onSave,
  onCancel,
  onGenerate,
}: {
  kinds: KindView[];
  existing: ItemView | null;
  onSave: (input: ItemInput) => void;
  onCancel: () => void;
  onGenerate: () => Promise<string>;
}) {
  const { t } = useTranslation();
  const [kind, setKind] = useState(existing?.kind ?? "login");
  const [fields, setFields] = useState<Record<string, string>>(() => {
    const out: Record<string, string> = {};
    for (const f of existing?.fields ?? []) out[f.name] = f.value ?? "";
    if (!existing) out["title"] = "";
    return out;
  });
  const [urls, setUrls] = useState<string>(existing?.urls.join("\n") ?? "");
  const [tags, setTags] = useState(existing?.tags.join(", ") ?? "");
  const [favourite, setFavourite] = useState(existing?.favourite ?? false);

  const kindView = kinds.find((k) => k.kind === kind) ?? kinds[0];
  useEffect(() => {
    setFields((prev) => {
      const out: Record<string, string> = {};
      for (const f of kindView?.fields ?? []) out[f.name] = prev[f.name] ?? "";
      return out;
    });
  }, [kind]);

  const save = () => {
    onSave({
      kind,
      fields: Object.entries(fields).filter(([, v]) => v !== "" || kindView?.fields.some((f) => f.name === "" )),
      urls: urls.split("\n").map((u) => u.trim()).filter(Boolean),
      tags: tags.split(",").map((s) => s.trim()).filter(Boolean),
      favourite,
    });
  };

  return (
    <Card aria-label={t("editor.new")}>
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>{existing ? t("editor.edit") : t("editor.new")}</h2>
        <SelectField
          label={t("editor.kind")}
          value={kind}
          onValueChange={setKind}
          options={kinds.map((k) => ({ value: k.kind, label: k.kind }))}
        />
        {kindView?.fields.map((field) => (
          <Field key={field.name} label={field.label}>
            {field.secret ? (
              <div className="sd-row">
                <div style={{ flex: 1 }}>
                  <PasswordField
                    aria-label={field.label}
                    value={fields[field.name] ?? ""}
                    onChange={(e) => setFields({ ...fields, [field.name]: e.target.value })}
                  />
                </div>
                {field.name === "password" && (
                  <Button
                    size="sm"
                    onClick={async () => {
                      const pw = await onGenerate();
                      setFields((prev) => ({ ...prev, [field.name]: pw }));
                    }}
                  >
                    {t("editor.generate")}
                  </Button>
                )}
              </div>
            ) : (
              <Input
                aria-label={field.label}
                value={fields[field.name] ?? ""}
                onChange={(e) => setFields({ ...fields, [field.name]: e.target.value })}
              />
            )}
          </Field>
        ))}
        {kindView?.urls && (
          <Field label={t("editor.url")}>
            <Input
              aria-label={t("editor.url")}
              value={urls}
              onChange={(e) => setUrls(e.target.value)}
              placeholder="https://…"
            />
          </Field>
        )}
        <Field label={t("editor.tags")}>
          <Input
            aria-label={t("editor.tags")}
            value={tags}
            onChange={(e) => setTags(e.target.value)}
          />
        </Field>
        <label className="sd-check-row">
          <input
            type="checkbox"
            checked={favourite}
            onChange={(e) => setFavourite(e.target.checked)}
          />
          {t("editor.favourite")}
        </label>
        <div className="sd-row" style={{ justifyContent: "flex-end" }}>
          <Button onClick={onCancel}>{t("editor.cancel")}</Button>
          <Button variant="primary" onClick={save}>{t("editor.save")}</Button>
        </div>
      </div>
    </Card>
  );
}
