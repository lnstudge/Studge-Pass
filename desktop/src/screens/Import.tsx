import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Banner, Button, Card, SelectField } from "@studge/design";

const FORMATS = ["csv", "bitwarden", "bitwarden-csv", "1password", "chrome", "dashlane", "proton", "apple"] as const;

export function Import({
  onImport,
}: {
  onImport: (format: string, content: string) => Promise<{ imported: number; skipped: number }>;
}) {
  const { t } = useTranslation();
  const [format, setFormat] = useState<string>("bitwarden");
  const [fileName, setFileName] = useState<string | null>(null);
  const [result, setResult] = useState<{ imported: number; skipped: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const contentRef = useRef<string>("");
  const [busy, setBusy] = useState(false);

  const choose = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    contentRef.current = await file.text();
    setResult(null);
    setError(null);
  };

  const run = async () => {
    if (!contentRef.current) return;
    setBusy(true);
    try {
      setResult(await onImport(format, contentRef.current));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card aria-label={t("import.title")}>
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>{t("import.title")}</h2>
        <p className="sd-muted">{t("import.text")}</p>
        <SelectField
          label={t("import.format")}
          value={format}
          onValueChange={setFormat}
          options={FORMATS.map((f) => ({ value: f, label: t(`import.formats.${f}`) }))}
        />
        <div className="sd-row">
          <Button onClick={() => document.getElementById("import-file")?.click()}>
            {t("import.choose")}
          </Button>
          <input id="import-file" type="file" accept=".csv,.json,.1pux,.kdbx,.zip" onChange={choose} style={{ display: "none" }} />
          {fileName && <span className="sd-muted">{fileName}</span>}
        </div>
        {error && <Banner variant="critical" title={error} />}
        {result && <Banner variant="good" title={t("import.done", { imported: result.imported, skipped: result.skipped })} />}
        <div>
          <Button variant="primary" onClick={run} disabled={busy || !contentRef.current}>
            {t("import.import")}
          </Button>
        </div>
      </div>
    </Card>
  );
}
