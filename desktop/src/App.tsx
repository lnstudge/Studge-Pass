import { useEffect, useReducer, useState } from "react";
import * as api from "./lib/api";
import { initialState, reducer, CLIPBOARD_SECONDS } from "./lib/state";
import { Onboarding } from "./screens/Onboarding";
import { Unlock } from "./screens/Unlock";
import { VaultList } from "./screens/VaultList";
import { ItemDetail } from "./screens/ItemDetail";

export default function App() {
  const [state, dispatch] = useReducer(reducer, initialState);
  const [password, setPassword] = useState("");

  useEffect(() => {
    api.status().then((s) =>
      dispatch({ type: "status", configured: s.configured, unlocked: s.unlocked }),
    ).catch(() => dispatch({ type: "status", configured: false, unlocked: false }));
  }, []);

  // Clipboard countdown: one tick per second; at zero the value is wiped.
  useEffect(() => {
    if (!state.clipboard) return;
    const t = setInterval(() => dispatch({ type: "tick" }), 1000);
    return () => clearInterval(t);
  }, [state.clipboard !== null]);

  const doUnlock = async () => {
    try {
      const s = await api.unlock(password);
      setPassword("");
      const items = await api.listItems();
      dispatch({ type: "unlocked", items });
      void s;
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const doLock = async () => {
    dispatch({ type: "locked" });
    try {
      await api.lock();
    } catch {
      /* already locked */
    }
  };

  const doCopy = async (id: string, field: string) => {
    try {
      const value = await api.copyItem(id, field);
      await navigator.clipboard.writeText(value);
      dispatch({ type: "copied", value, field });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const doReveal = async (id: string, field: string) => {
    try {
      const value = await api.revealItem(id, field);
      dispatch({ type: "revealed", value });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  return (
    <main style={{ maxWidth: 720, margin: "0 auto", padding: "var(--sp-8) var(--sp-4)" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h1 style={{ fontSize: 20 }}>Studge Pass</h1>
        {state.unlocked && (
          <button onClick={doLock} aria-label="Lock vault">
            Lock
          </button>
        )}
      </header>
      {state.error && (
        <p role="alert" style={{ color: "var(--danger)" }}>
          {state.error}
        </p>
      )}
      {state.screen === "onboarding" && <Onboarding onDone={() => dispatch({ type: "status", configured: true, unlocked: false })} />}
      {state.screen === "unlock" && (
        <Unlock password={password} setPassword={setPassword} onUnlock={doUnlock} />
      )}
      {state.screen === "vault" && (
        <VaultList
          items={state.items}
          onSelect={(id) => dispatch({ type: "select", id })}
          clipboardSecondsLeft={state.clipboard?.secondsLeft ?? null}
          clipboardField={state.clipboard?.field ?? null}
          clipboardTotal={CLIPBOARD_SECONDS}
        />
      )}
      {state.screen === "detail" && state.selectedId && (
        <ItemDetail
          item={state.items.find((i) => i.id === state.selectedId)}
          revealed={state.revealed}
          onReveal={(field) => doReveal(state.selectedId!, field)}
          onCopy={(field) => doCopy(state.selectedId!, field)}
          onBack={() => dispatch({ type: "status", configured: true, unlocked: true })}
        />
      )}
    </main>
  );
}
