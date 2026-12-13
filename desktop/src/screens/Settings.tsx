import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, Card, Field, Input, SelectField } from "@studge/design";
import type { Settings as SettingsT } from "../lib/api";

export function Settings({
  settings,
  onSave,
}: {
  settings: SettingsT;
  onSave: (s: SettingsT) => void;
}) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState(settings);
  return (
    <Card aria-label={t("settings.title")}>
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>{t("settings.title")}</h2>
        <Field label={t("settings.autoLock")}>
          <Input
            aria-label={t("settings.autoLock")}
            type="number"
            min={1}
            max={1440}
            value={String(draft.auto_lock_minutes)}
            onChange={(e) => setDraft({ ...draft, auto_lock_minutes: Number(e.target.value) || 10 })}
          />
        </Field>
        <Field label={t("settings.clipboard")}>
          <Input
            aria-label={t("settings.clipboard")}
            type="number"
            min={5}
            max={300}
            value={String(draft.clipboard_seconds)}
            onChange={(e) => setDraft({ ...draft, clipboard_seconds: Number(e.target.value) || 30 })}
          />
        </Field>
        <SelectField
          label={t("settings.theme")}
          value={draft.theme}
          onValueChange={(theme) => setDraft({ ...draft, theme })}
          options={["system", "light", "dark"].map((v) => ({ value: v, label: t(`settings.themes.${v}`) }))}
        />
        <SelectField
          label={t("settings.language")}
          value={draft.language}
          onValueChange={(language) => setDraft({ ...draft, language })}
          options={[
            { value: "en", label: "English" },
            { value: "hi", label: "हिन्दी" },
          ]}
        />
        <Field label={t("settings.hibp")} hint={t("settings.hibpHint")}>
          <label className="sd-row" style={{ gap: 8, alignItems: "center", minHeight: 44 }}>
            <input
              type="checkbox"
              checked={draft.hibp_enabled}
              onChange={(e) => setDraft({ ...draft, hibp_enabled: e.target.checked })}
            />
            {t("settings.hibpToggle")}
          </label>
        </Field>
        <div>
          <Button variant="primary" onClick={() => onSave(draft)}>
            {t("settings.save")}
          </Button>
        </div>
      </div>
    </Card>
  );
}
