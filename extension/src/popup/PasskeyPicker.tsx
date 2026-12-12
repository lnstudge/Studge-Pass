// Passkey picker window (Phase 9). Opened by the background worker as
// popup.html?picker=1 when a page calls navigator.credentials.create/get. This is
// an extension-owned page (chrome-extension://) — never page DOM — so the user
// approval is trustworthy (R-0901). It lists only item ids/titles; secrets are
// never sent here, the worker signs.
import { useCallback, useEffect, useState } from "react";
import browser from "webextension-polyfill";
import { Button, EmptyState, VaultListRow, Banner } from "@studge/design";
import { KeyRound } from "lucide-react";

interface WAPending {
  id: string;
  method: "create" | "get";
  rpId: string;
  origin: string;
  userName?: string;
  userDisplayName?: string;
  candidates: { id: string; title: string; user_name: string; credential_id: string }[];
}

async function call<T = Record<string, unknown>>(msg: Record<string, unknown>): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

export default function PasskeyPicker() {
  const [pending, setPending] = useState<WAPending[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    const res = await call<{ pending: WAPending[] }>({ type: "webauthn-pending" });
    setPending(res.pending ?? []);
  }, []);

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 1000);
    return () => clearInterval(t);
  }, [refresh]);

  const pick = async (
    id: string,
    choice: { type: "item"; itemId: string } | { type: "create" } | { type: "fallback" },
  ) => {
    setError(null);
    await call({ type: "webauthn-pick", id, choice });
    window.close();
  };

  if (pending.length === 0) {
    return (
      <div className="picker">
        <h1 className="picker-title">Passkeys</h1>
        <EmptyState
          icon={<KeyRound size={28} />}
          title="No pending request"
          text="This window was opened by a passkey request. If you just clicked one on a page, it may have expired — try again."
        />
      </div>
    );
  }

  return (
    <div className="picker">
      {pending.map((p) => (
        <section key={p.id}>
          <h1 className="picker-title">
            {p.method === "create" ? "Create a passkey" : "Choose a passkey"}
          </h1>
          <p className="picker-origin">
            {p.origin} · rpId <code>{p.rpId}</code>
          </p>
          {error && <Banner variant="critical">{error}</Banner>}
          {p.method === "create" ? (
            <div className="picker-actions">
              <p className="picker-user">
                {p.userDisplayName || p.userName || "This site"} wants a passkey for{" "}
                <code>{p.rpId}</code>.
              </p>
              <Button variant="primary" onClick={() => void pick(p.id, { type: "create" })}>
                Create passkey
              </Button>
              <Button variant="ghost" onClick={() => void pick(p.id, { type: "fallback" })}>
                Use another device
              </Button>
            </div>
          ) : (
            <div className="picker-list">
              {p.candidates.map((cand) => (
                <VaultListRow
                  key={cand.id}
                  title={cand.title || cand.user_name || "Passkey"}
                  subtitle={p.rpId}
                  onClick={() => void pick(p.id, { type: "item", itemId: cand.id })}
                />
              ))}
              <div className="picker-actions">
                <Button variant="ghost" onClick={() => void pick(p.id, { type: "fallback" })}>
                  Use another device
                </Button>
              </div>
            </div>
          )}
        </section>
      ))}
    </div>
  );
}
