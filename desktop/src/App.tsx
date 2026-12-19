import { useCallback, useEffect, useReducer, useState } from "react";
import { useTranslation } from "react-i18next";
import { Banner, Button, IconButton } from "@studge/design";
import logoUrl from "@studge/design/brand/logo.svg";
import { Lock, Plus, Download, KeyRound, Settings as SettingsIcon, MonitorSmartphone, ShieldCheck, Users, LifeBuoy } from "lucide-react";
import * as api from "./lib/api";
import { filterItems, initialState, reducer } from "./lib/state";
import { initI18n, setLanguage } from "./i18n";
import { Onboarding } from "./screens/Onboarding";
import { Unlock } from "./screens/Unlock";
import { VaultList } from "./screens/VaultList";
import { ItemDetail } from "./screens/ItemDetail";
import { ItemEditor } from "./screens/ItemEditor";
import { Generator } from "./screens/Generator";
import { Import } from "./screens/Import";
import { Devices } from "./screens/Devices";
import { Settings } from "./screens/Settings";
import { Health } from "./screens/Health";
import { Share } from "./screens/Share";
import { Recovery, LockoutGuardBanner } from "./screens/Recovery";

export default function App() {
  const [state, dispatch] = useReducer(reducer, initialState);
  const [password, setPassword] = useState("");
  const { t, i18n } = useTranslation();

  // i18n + settings bootstrap (language from settings, theme on <html>).
  useEffect(() => {
    api.getSettings()
      .then((s) => {
        dispatch({ type: "settings", settings: s });
        initI18n(s.language);
        applyTheme(s.theme);
      })
      .catch(() => initI18n("en"));
    api.status()
      .then((s) => dispatch({ type: "status", configured: s.configured, unlocked: s.unlocked }))
      .catch(() => dispatch({ type: "status", configured: false, unlocked: false }));
    api.templates()
      .then((kinds) => dispatch({ type: "kinds", kinds }))
      .catch(() => {});
  }, []);

  // Clipboard countdown: one tick per second; at zero the value is wiped.
  useEffect(() => {
    if (!state.clipboard) return;
    const timer = setInterval(() => dispatch({ type: "tick" }), 1000);
    return () => clearInterval(timer);
  }, [state.clipboard !== null]);

  // Auto-lock after the configured idle timeout.
  useEffect(() => {
    if (!state.unlocked) return;
    const minutes = state.settings.auto_lock_minutes || 10;
    const timer = setTimeout(() => void doLock(), minutes * 60 * 1000);
    return () => clearTimeout(timer);
  }, [state.unlocked, state.settings.auto_lock_minutes, state.items, state.screen]);

  const applyTheme = (theme: string) => {
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
  };

  const doUnlock = async () => {
    try {
      await api.unlock(password);
      setPassword("");
      const items = await api.listItems();
      dispatch({ type: "unlocked", items });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const doLock = useCallback(async () => {
    dispatch({ type: "locked" });
    try {
      await api.lock();
    } catch {
      /* already locked */
    }
  }, []);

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

  const openItem = async (id: string) => {
    try {
      const view = await api.itemView(id);
      dispatch({ type: "select", id, view });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const saveItem = async (input: api.ItemInput) => {
    try {
      if (state.selectedId && state.screen === "editor" && state.itemView) {
        await api.updateItem(state.selectedId, input);
      } else {
        await api.addItem(input);
      }
      const items = await api.listItems();
      dispatch({ type: "items", items });
      dispatch({ type: "navigate", screen: "vault" });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const doDelete = async () => {
    if (!state.selectedId) return;
    if (!window.confirm(t("detail.deleteConfirm"))) return;
    try {
      await api.deleteItem(state.selectedId);
      const items = await api.listItems();
      dispatch({ type: "items", items });
      dispatch({ type: "navigate", screen: "vault" });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const openHealth = async () => {
    dispatch({ type: "navigate", screen: "health" });
    dispatch({ type: "health", view: null, loading: true });
    try {
      const view = await api.healthReport();
      dispatch({ type: "health", view, loading: false });
    } catch (e) {
      dispatch({ type: "health", view: null, loading: false });
      dispatch({ type: "error", message: String(e) });
    }
  };

  const openShare = async () => {
    try {
      dispatch({ type: "shareOverview", overview: await api.shareOverview() });
      dispatch({ type: "navigate", screen: "share" });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const openDevices = async () => {
    try {
      dispatch({ type: "devices", devices: await api.listDevices() });
      dispatch({ type: "navigate", screen: "devices" });
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const saveSettings = async (s: api.Settings) => {
    try {
      await api.setSettings(s);
      dispatch({ type: "settings", settings: s });
      applyTheme(s.theme);
      if (s.language !== i18n.language) setLanguage(s.language as "en" | "hi");
    } catch (e) {
      dispatch({ type: "error", message: String(e) });
    }
  };

  const onVaultKeyDown = (e: React.KeyboardEvent) => {
    const visible = filterItems(state.items, state.query);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      dispatch({ type: "activeIndex", index: Math.min(state.activeIndex + 1, visible.length - 1) });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      dispatch({ type: "activeIndex", index: Math.max(state.activeIndex - 1, 0) });
    } else if (e.key === "Enter" && visible[state.activeIndex]) {
      void openItem(visible[state.activeIndex].id);
    }
  };

  const nav = state.unlocked ? (
    <nav className="sd-row" aria-label="Sections">
      <Button size="sm" variant={state.screen === "vault" ? "primary" : "ghost"} onClick={() => dispatch({ type: "navigate", screen: "vault" })}>
        {t("nav.vault")}
      </Button>
      <Button size="sm" variant={state.screen === "generator" ? "primary" : "ghost"} onClick={() => dispatch({ type: "navigate", screen: "generator" })}>
        <KeyRound size={16} aria-hidden="true" /> {t("nav.generator")}
      </Button>
      <Button size="sm" variant={state.screen === "import" ? "primary" : "ghost"} onClick={() => dispatch({ type: "navigate", screen: "import" })}>
        <Download size={16} aria-hidden="true" /> {t("nav.import")}
      </Button>
      <Button size="sm" variant={state.screen === "devices" ? "primary" : "ghost"} onClick={openDevices}>
        <MonitorSmartphone size={16} aria-hidden="true" /> {t("nav.devices")}
      </Button>
      <Button size="sm" variant={state.screen === "share" ? "primary" : "ghost"} onClick={() => void openShare()}>
        <Users size={16} aria-hidden="true" /> {t("nav.share")}
      </Button>
      <Button size="sm" variant={state.screen === "recovery" ? "primary" : "ghost"} onClick={() => dispatch({ type: "navigate", screen: "recovery" })}>
        <LifeBuoy size={16} aria-hidden="true" /> {t("nav.recovery")}
      </Button>
      <Button size="sm" variant={state.screen === "health" ? "primary" : "ghost"} onClick={openHealth}>
        <ShieldCheck size={16} aria-hidden="true" /> {t("nav.health")}
      </Button>
      <Button size="sm" variant={state.screen === "settings" ? "primary" : "ghost"} onClick={() => dispatch({ type: "navigate", screen: "settings" })}>
        <SettingsIcon size={16} aria-hidden="true" /> {t("nav.settings")}
      </Button>
    </nav>
  ) : null;

  return (
    <main className="sd-page">
      <header className="sd-page-header">
        <div className="sd-row">
          <img src={logoUrl} width={28} height={28} alt="" aria-hidden="true" />
          <h1 className="sd-page-title">{t("app.name")}</h1>
        </div>
        <div className="sd-row">
          {state.unlocked && (
            <>
              <IconButton label={t("vault.add")} onClick={() => dispatch({ type: "editor", itemId: null })}>
                <Plus size={18} />
              </IconButton>
              <Button size="sm" onClick={doLock}>
                <Lock size={16} aria-hidden="true" /> {t("common.lock")}
              </Button>
            </>
          )}
        </div>
      </header>
      {nav}
      {state.error && <Banner variant="critical" title={state.error} />}
      {state.screen === "onboarding" && (
        <Onboarding onDone={() => dispatch({ type: "status", configured: true, unlocked: false })} />
      )}
      {state.screen === "unlock" && (
        <Unlock password={password} setPassword={setPassword} onUnlock={doUnlock} />
      )}
      {state.screen === "vault" && (
        <>
          <LockoutGuardBanner />
          <VaultList
            items={state.items}
            query={state.query}
            activeIndex={state.activeIndex}
            onQuery={(q) => dispatch({ type: "query", query: q })}
            onActiveIndex={(i) => dispatch({ type: "activeIndex", index: i })}
            onSelect={(id) => void openItem(id)}
            onKeyDown={onVaultKeyDown}
            clipboardSecondsLeft={state.clipboard?.secondsLeft ?? null}
            clipboardField={state.clipboard?.field ?? null}
            clipboardTotal={state.settings.clipboard_seconds}
          />
        </>
      )}
      {state.screen === "detail" && state.itemView && (
        <ItemDetail
          item={state.itemView}
          revealed={state.revealed}
          totp={state.totp}
          onReveal={(field) => void doReveal(state.itemView!.id, field)}
          onCopy={(field) => void doCopy(state.itemView!.id, field)}
          onTotp={async () => {
            try {
              const code = await api.totpCode(state.itemView!.id);
              dispatch({ type: "totp", value: code });
            } catch (e) {
              dispatch({ type: "error", message: String(e) });
            }
          }}
          onEdit={() => dispatch({ type: "editor", itemId: state.itemView!.id })}
          onDelete={() => void doDelete()}
          onBack={() => dispatch({ type: "navigate", screen: "vault" })}
        />
      )}
      {state.screen === "editor" && (
        <ItemEditor
          kinds={state.kinds}
          existing={state.screen === "editor" && state.selectedId ? state.itemView : null}
          onSave={(input) => void saveItem(input)}
          onCancel={() => dispatch({ type: "navigate", screen: state.itemView ? "detail" : "vault" })}
          onGenerate={async () => api.generatePassword(20, true)}
        />
      )}
      {state.screen === "generator" && (
        <Generator onGenerate={async (len, sym) => api.generatePassword(len, sym)} />
      )}
      {state.screen === "import" && (
        <Import
          onImport={async (format, content) => {
            const result = await api.importItems(format, content);
            dispatch({ type: "importResult", result });
            const items = await api.listItems();
            dispatch({ type: "items", items });
            return result;
          }}
        />
      )}
      {state.screen === "devices" && <Devices devices={state.devices} />}
      {state.screen === "settings" && <Settings settings={state.settings} onSave={(s) => void saveSettings(s)} />}
      {state.screen === "share" && state.shareOverview && (
        <Share
          overview={state.shareOverview}
          onChanged={(o) => dispatch({ type: "shareOverview", overview: o })}
          onError={(message) => dispatch({ type: "error", message })}
        />
      )}
      {state.screen === "recovery" && (
        <Recovery onError={(message) => dispatch({ type: "error", message })} />
      )}
      {state.screen === "health" && (
        <>
          <LockoutGuardBanner />
          <Health
            view={state.health}
            loading={state.healthLoading}
            onOpenItem={(id) => void openItem(id)}
            onRefresh={() => void openHealth()}
          />
        </>
      )}
    </main>
  );
}
