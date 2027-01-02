import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, Card, CopyButton, Field, Input, PasswordField, ProgressBar } from "@studge/design";
import * as api from "../lib/api";

export function Generator({
  onGenerate,
}: {
  onGenerate: (length: number, symbols: boolean) => Promise<string>;
}) {
  const { t } = useTranslation();
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [password, setPassword] = useState("");

  const regenerate = async () => {
    setPassword(await onGenerate(length, symbols));
  };

  return (
    <Card aria-label={t("generator.title")}>
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>{t("generator.title")}</h2>
        <Field label={t("generator.length")}>
          <Input
            aria-label={t("generator.length")}
            type="number"
            min={8}
            max={128}
            value={String(length)}
            onChange={(e) => setLength(Number(e.target.value) || 20)}
          />
        </Field>
        <label className="sd-check-row">
          <input
            type="checkbox"
            checked={symbols}
            onChange={(e) => setSymbols(e.target.checked)}
          />
          {t("generator.symbols")}
        </label>
        <Field label={t("generator.generated")}>
          <PasswordField showStrength value={password} onChange={() => {}} />
        </Field>
        <ProgressBar segments={[{ value: 100, color: "var(--color-good)" }]} />
        <div className="sd-row">
          <Button onClick={regenerate}>{t("generator.regenerate")}</Button>
          {password && (
            // S3 C3: a generated password is a secret — its copy goes
            // through the Rust-side clipboard guard (marked write +
            // hash-compared clear), not the webview's own clipboard write.
            <CopyButton value={password} copyValue={api.copySecretText} label={t("generator.copy")} />
          )}
        </div>
      </div>
    </Card>
  );
}
