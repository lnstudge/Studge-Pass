import { Button, Card, Field, PasswordField } from "@studge/design";

export function Unlock({
  password,
  setPassword,
  onUnlock,
}: {
  password: string;
  setPassword: (v: string) => void;
  onUnlock: () => void;
}) {
  return (
    <Card aria-label="Unlock vault">
      <div className="sd-stack">
        <h2 style={{ margin: 0 }}>Unlock</h2>
        <Field label="Master password">
          <PasswordField
            placeholder="Master password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") onUnlock();
            }}
            autoComplete="current-password"
            autoFocus
          />
        </Field>
        <div>
          <Button variant="primary" onClick={onUnlock}>
            Unlock
          </Button>
        </div>
        <p className="sd-muted">The vault stays unlocked in memory until you lock it or the app closes.</p>
      </div>
    </Card>
  );
}
