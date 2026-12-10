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
    <section className="card" aria-label="Unlock vault">
      <h2>Unlock</h2>
      <p>
        <input
          type="password"
          placeholder="Master password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") onUnlock();
          }}
          autoComplete="current-password"
          autoFocus
        />
      </p>
      <button className="primary" onClick={onUnlock}>
        Unlock
      </button>
      <p className="muted">The vault stays unlocked in memory until you lock it or the app closes.</p>
    </section>
  );
}
