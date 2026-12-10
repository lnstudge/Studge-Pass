import { useState } from "react";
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
      <section className="card" aria-label="Recovery kit">
        <h2>Save your recovery kit</h2>
        <p className="muted">
          This is the only time the Secret Key is shown. Store it offline; without it the vault
          cannot be recovered.
        </p>
        <pre style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{kit}</pre>
        <button className="primary" onClick={onDone}>
          Continue to unlock
        </button>
      </section>
    );
  }

  return (
    <section className="card" aria-label="Create account">
      <h2>Create your account</h2>
      <p>
        <input
          type="password"
          placeholder="Master password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
        />
      </p>
      <p>
        <input
          type="password"
          placeholder="Confirm master password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
        />
      </p>
      {error && (
        <p role="alert" style={{ color: "var(--danger)" }}>
          {error}
        </p>
      )}
      <button className="primary" onClick={submit} disabled={busy}>
        {busy ? "Creating…" : "Create account"}
      </button>
    </section>
  );
}
