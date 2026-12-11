import { useState } from "react";
import { Banner, Button, Card, Field, PasswordField } from "@studge/design";
import * as api from "../lib/api";

export function Onboarding({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [kit, setKit] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (password.length < 12) {
      setError("Master password must be at least 12 characters.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const info = await api.initAccount(password);
      setPassword("");
      setConfirm("");
      setKit(info.recovery_kit);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  if (kit) {
    return (
      <Card aria-label="Recovery kit">
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>Save your recovery kit</h2>
          <p className="sd-muted">
            This is the only time the Secret Key is shown. Store it offline; without it the vault
            cannot be recovered.
          </p>
          <pre style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", margin: 0 }}>{kit}</pre>
          <div>
            <Button variant="primary" onClick={onDone}>
              Continue to unlock
            </Button>
          </div>
        </div>
      </Card>
    );
  }

  return (
    <Card aria-label="Create account">
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>Create your account</h2>
        <p className="sd-muted">
          The master password never leaves this device. We can't reset it — write it down.
        </p>
        <Field label="Master password">
          <PasswordField
            showStrength
            placeholder="Master password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
          />
        </Field>
        <Field label="Confirm master password">
          <PasswordField
            placeholder="Confirm master password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
          />
        </Field>
        {error && (
          <Banner variant="critical" title={error} />
        )}
        <div>
          <Button variant="primary" onClick={submit} disabled={busy}>
            {busy ? "Creating…" : "Create account"}
          </Button>
        </div>
      </div>
    </Card>
  );
}
