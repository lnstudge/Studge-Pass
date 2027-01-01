import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AppFrame, Banner, Button, SideMenu } from "@studge/design";
import logoDarkUrl from "@studge/design/brand/monochrome/logo-dark.svg";
import logoLightUrl from "@studge/design/brand/monochrome/logo-light.svg";
import {
  Download,
  HeartPulse,
  LifeBuoy,
  Lock,
  MonitorSmartphone,
  Settings as SettingsIcon,
  Users,
  Vault,
  WandSparkles,
} from "lucide-react";
import * as api from "./lib/api";
import { initialState, reducer, vaultRows, type Action } from "./lib/state";
import { initI18n, resolveLanguage, setLanguage } from "./i18n";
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
  const [state, baseDispatch] = useReducer(reducer, initialState);
  // stateRef mirrors the reducer state SYNCHRONOUSLY on every dispatch, so
  // async continuations (IPC answers) always see the latest session and
  // selected item. The reducer is pure, so running it here and again inside
  // React yields the same state; this closes the race where a lock dispatch
  // and a late answer would otherwise interleave before React re-renders
  // (Part L1: a late copy after a lock must not write to the clipboard).
  const stateRef = useRef(state);
  const dispatch = useCallback((action: Action) => {
    stateRef.current = reducer(stateRef.current, action);
    baseDispatch(action);
  }, []);
  const [password, setPassword] = useState("");
  const { t, i18n } = useTranslation();

  // i18n + settings bootstrap (language from settings, theme on <html>).
  useEffect(() => {
    const session = stateRef.current.session;
    api.getSettings()
      .then((s) => {
        dispatch({ type: "settings", settings: s, session });
        // Side effects only while the answer still belongs to this session.
        if (stateRef.current.session === session) {
          initI18n(s.language);
          applyTheme(s.theme);
        }
      })
      .catch(() => initI18n("en"));
    api.status()
      .then((s) => dispatch({ type: "status", configured: s.configured, unlocked: s.unlocked, session }))
      .catch(() => dispatch({ type: "status", configured: false, unlocked: false, session }));
    api.templates()
      .then((kinds) => dispatch({ type: "kinds", kinds, session }))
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
    const session = stateRef.current.session;
    try {
      await api.unlock(password);
      setPassword("");
      const items = await api.listItems();
      dispatch({ type: "unlocked", items, session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const doLock = useCallback(async () => {
    dispatch({ type: "locked" });
    try {
      await api.lock();
    } catch {
      /* already locked */
    }
  }, [dispatch]);

  const doCopy = async (id: string, field: string) => {
    const session = stateRef.current.session;
    try {
      const value = await api.copyItem(id, field);
      // Late-answer guard (Part L1): when the unlock session ended (lock or
      // auto-lock timeout) or the selected item changed while the IPC
      // roundtrip was in flight, the answer is stale — it must not be
      // written to the clipboard and must not restart the countdown.
      const cur = stateRef.current;
      if (!cur.unlocked || cur.session !== session || cur.selectedId !== id) return;
      await navigator.clipboard.writeText(value);
      dispatch({ type: "copied", itemId: id, value, field, session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const doReveal = async (id: string, field: string) => {
    const session = stateRef.current.session;
    dispatch({ type: "revealRequest", itemId: id, field, session });
    try {
      const value = await api.revealItem(id, field);
      dispatch({ type: "revealed", itemId: id, field, value, session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const openItem = async (id: string) => {
    const session = stateRef.current.session;
    try {
      const view = await api.itemView(id);
      dispatch({ type: "select", id, view, session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const saveItem = async (input: api.ItemInput) => {
    const session = stateRef.current.session;
    try {
      if (state.selectedId && state.screen === "editor" && state.itemView) {
        await api.updateItem(state.selectedId, input);
      } else {
        await api.addItem(input);
      }
      const items = await api.listItems();
      dispatch({ type: "items", items, session });
      dispatch({ type: "navigate", screen: "vault", session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const doDelete = async () => {
    if (!state.selectedId) return;
    if (!window.confirm(t("detail.deleteConfirm"))) return;
    const session = stateRef.current.session;
    try {
      await api.deleteItem(state.selectedId);
      const items = await api.listItems();
      dispatch({ type: "items", items, session });
      dispatch({ type: "navigate", screen: "vault", session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const openHealth = async () => {
    const session = stateRef.current.session;
    dispatch({ type: "navigate", screen: "health" });
    dispatch({ type: "health", view: null, loading: true, session });
    try {
      const view = await api.healthReport();
      dispatch({ type: "health", view, loading: false, session });
    } catch (e) {
      dispatch({ type: "health", view: null, loading: false, session });
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const openShare = async () => {
    const session = stateRef.current.session;
    try {
      dispatch({ type: "shareOverview", overview: await api.shareOverview(), session });
      dispatch({ type: "navigate", screen: "share", session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const openDevices = async () => {
    const session = stateRef.current.session;
    try {
      dispatch({ type: "devices", devices: await api.listDevices(), session });
      dispatch({ type: "navigate", screen: "devices", session });
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const saveSettings = async (s: api.Settings) => {
    const session = stateRef.current.session;
    try {
      await api.setSettings(s);
      dispatch({ type: "settings", settings: s, session });
      // Side effects only while the answer still belongs to this session.
      if (stateRef.current.session === session) {
        applyTheme(s.theme);
        const language = resolveLanguage(s.language);
        if (language !== i18n.language) setLanguage(language);
      }
    } catch (e) {
      dispatch({ type: "error", message: String(e), session });
    }
  };

  const onVaultKeyDown = (e: React.KeyboardEvent) => {
    // Same row split as the VaultList renders (hero card excluded).
    const { rows } = vaultRows(state.items, state.query);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      dispatch({ type: "activeIndex", index: Math.min(state.activeIndex + 1, rows.length - 1) });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      dispatch({ type: "activeIndex", index: Math.max(state.activeIndex - 1, 0) });
    } else if (e.key === "Enter" && rows[state.activeIndex]) {
      void openItem(rows[state.activeIndex].id);
    }
  };

  const logo = (
    <h1 className="sd-logo">
      <img className="sd-logo-light" src={logoLightUrl} alt="" />
      <img className="sd-logo-dark" src={logoDarkUrl} alt="" />
      <span className="sd-visually-hidden">{t("app.name")}</span>
    </h1>
  );

  // Locked: onboarding / unlock stay a calm centred column, no frame.
  // Part L1 (2027-01-01b): the form shown depends only on `configured`, never
  // on `screen` — even if a late answer ever slipped past the reducer guard,
  // the unlock form is always there while the vault is locked and configured.
  if (!state.unlocked) {
    return (
      <main className="sd-page sd-shell">
        <header className="sd-page-header">{logo}</header>
        {state.error && <Banner variant="critical" title={state.error} />}
        {!state.configured ? (
          <Onboarding
            onDone={() =>
              dispatch({
                type: "status",
                configured: true,
                unlocked: false,
                session: stateRef.current.session,
              })
            }
          />
        ) : (
          <Unlock password={password} setPassword={setPassword} onUnlock={doUnlock} />
        )}
      </main>
    );
  }

  // Unlocked: the desktop frame — side menu, middle column, details column.
  const go = (screen: "vault" | "generator" | "import" | "recovery" | "settings") => () =>
    dispatch({ type: "navigate", screen });
  const sections = [
    { id: "vault", icon: Vault, open: go("vault") },
    { id: "generator", icon: WandSparkles, open: go("generator") },
    { id: "health", icon: HeartPulse, open: () => void openHealth() },
    { id: "devices", icon: MonitorSmartphone, open: () => void openDevices() },
    { id: "share", icon: Users, open: () => void openShare() },
    { id: "recovery", icon: LifeBuoy, open: go("recovery") },
    { id: "import", icon: Download, open: go("import") },
    { id: "settings", icon: SettingsIcon, open: go("settings") },
  ];
  const vaultActive = state.screen === "vault" || state.screen === "detail";
  const vaultCurrent =
    state.screen === "vault" || state.screen === "detail" || state.screen === "editor";
  const detailOpen = state.screen === "detail" && state.itemView != null;

  const sideMenu = (
    <SideMenu
      logo={logo}
      label={t("nav.label")}
      items={sections.map(({ id, icon: Icon, open }) => ({
        id,
        label: t(`nav.${id}`),
        icon: <Icon size={20} />,
        onClick: open,
        current: id === "vault" ? vaultCurrent : state.screen === id,
      }))}
      footer={
        <Button size="sm" onClick={() => void doLock()}>
          <Lock size={16} aria-hidden="true" /> {t("common.lock")}
        </Button>
      }
    />
  );

  const errorBanner = state.error ? <Banner variant="critical" title={state.error} /> : null;

  let main: React.ReactNode;
  let detail: React.ReactNode | undefined;
  if (vaultActive) {
    main = (
      <>
        {errorBanner}
        <LockoutGuardBanner />
        <VaultList
          items={state.items}
          query={state.query}
          activeIndex={state.activeIndex}
          selectedId={state.selectedId}
          onQuery={(q) => dispatch({ type: "query", query: q })}
          onActiveIndex={(i) => dispatch({ type: "activeIndex", index: i })}
          onSelect={(id) => void openItem(id)}
          onAdd={() => dispatch({ type: "editor", itemId: null })}
          onKeyDown={onVaultKeyDown}
          clipboardSecondsLeft={state.clipboard?.secondsLeft ?? null}
          clipboardField={state.clipboard?.field ?? null}
          clipboardTotal={state.settings.clipboard_seconds}
        />
      </>
    );
    detail =
      detailOpen && state.itemView ? (
        <ItemDetail
          item={state.itemView}
          revealed={state.revealed}
          totp={state.totp}
          onReveal={(field) => {
            const view = state.itemView!;
            const r = state.revealed;
            // Part L2: the eye button toggles — a revealed field can be
            // hidden again; any other field starts a new reveal request.
            if (r && r.itemId === view.id && r.field === field) {
              dispatch({ type: "hideRevealed" });
            } else {
              void doReveal(view.id, field);
            }
          }}
          onCopy={(field) => void doCopy(state.itemView!.id, field)}
          onTotp={async () => {
            const id = state.itemView!.id;
            const session = stateRef.current.session;
            try {
              const code = await api.totpCode(id);
              dispatch({ type: "totp", itemId: id, value: code, session });
            } catch (e) {
              dispatch({ type: "error", message: String(e), session });
            }
          }}
          onEdit={() => dispatch({ type: "editor", itemId: state.itemView!.id })}
          onDelete={() => void doDelete()}
          onBack={() => dispatch({ type: "navigate", screen: "vault" })}
        />
      ) : (
        <p className="sd-muted">{t("vault.selectItem")}</p>
      );
  } else {
    main = (
      <>
        {errorBanner}
        {state.screen === "editor" && (
          <ItemEditor
            kinds={state.kinds}
            existing={state.selectedId ? state.itemView : null}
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
              const session = stateRef.current.session;
              const result = await api.importItems(format, content);
              dispatch({ type: "importResult", result, session });
              const items = await api.listItems();
              dispatch({ type: "items", items, session });
              return result;
            }}
          />
        )}
        {state.screen === "devices" && <Devices devices={state.devices} />}
        {state.screen === "settings" && <Settings settings={state.settings} onSave={(s) => void saveSettings(s)} />}
        {state.screen === "share" && state.shareOverview && (
          <Share
            overview={state.shareOverview}
            // The session of the render that mounted this screen: an answer
            // from a share operation that outlives a lock carries the old
            // session and is ignored by the reducer.
            onChanged={(o) => dispatch({ type: "shareOverview", overview: o, session: state.session })}
            onError={(message) => dispatch({ type: "error", message, session: state.session })}
          />
        )}
        {state.screen === "recovery" && (
          <Recovery onError={(message) => dispatch({ type: "error", message, session: state.session })} />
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
      </>
    );
  }

  return (
    <AppFrame
      side={sideMenu}
      main={main}
      detail={detail}
      detailOpen={detailOpen}
      mainLabel={
        vaultActive
          ? t("vault.title")
          : state.screen === "editor"
            ? undefined
            : t(`nav.${state.screen}`)
      }
      detailLabel={t("detail.paneLabel")}
    />
  );
}
