import { useCallback, useEffect, useMemo, useState } from "react";
import browser from "webextension-polyfill";
import {
  Badge,
  Banner,
  Button,
  CopyButton,
  EmptyState,
  Field,
  HeroCard,
  Input,
  MonogramAvatar,
  PasswordField,
  SelectField,
  VaultListRow,
} from "@studge/design";
import { Globe, KeyRound, Lock, Plus, Search, Settings as SettingsIcon, ShieldCheck, Users } from "lucide-react";
import PasskeyPicker from "./PasskeyPicker";
import { HealthPanel } from "./Health";
import { SharePanel } from "./Share";

// All vault access goes through the background worker via runtime messages;
// the popup never loads the wasm module and never receives the submitted
// password (the save flow is committed by the worker, THREAT_MODEL R-0802).

// S3 C5 (2027-01-02): secret copies go through the background, which owns
// the clipboard write and the countdown clear — closing the popup no longer
// strands the secret on the OS clipboard (a popup-owned countdown died with
// the popup). The value travels over in-memory messaging only, never to
// storage; the background keeps only a keyed hash in memory.
const COPY_SECONDS = 30;

async function copySecretViaBackground(value: string): Promise<void> {
  const res = (await browser.runtime.sendMessage({
    type: "copy-secret",
    value,
    seconds: COPY_SECONDS,
  })) as { type?: string; error?: string } | undefined;
  if (!res || res.type === "error") throw new Error(res?.error ?? "copy refused");
}

interface Status {
  configured: boolean;
  unlocked: boolean;
  account_id: string | null;
  item_count: number;
}

interface ItemSummary {
  id: string;
  kind: string;
  title: string;
  username: string;
  favourite: boolean;
  has_totp: boolean;
  urls: string[];
}

interface Matches {
  host: string;
  items: ItemSummary[];
}

interface PendingSave {
  origin: string;
  username: string;
  url: string;
}

async function call<T = Record<string, unknown>>(msg: Record<string, unknown>): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

export default function App() {
  // The background opens popup.html?picker=1 as a standalone window for
  // WebAuthn user approval (Phase 9); render only the picker there.
  if (new URLSearchParams(location.search).get("picker") === "1") {
    return <PasskeyPicker />;
  }
  return <MainApp />;
}

interface RecoveryStatus {
  guardian_set_armed: boolean;
  recovery_epoch: number;
  emergency_grants: number;
  lockout_ways: number;
  lockout_warn: boolean;
}

// Phase 12 banner strings (the popup has no i18n framework).
const RECOVERY_STRINGS = {
  lockoutWarn: "Only one way to unlock remains. Save a recovery kit or arm guardians in the desktop app.",
  armed: "Guardian recovery is armed (epoch {epoch}). {ways} way(s) to unlock.",
} as const;

// E3f (2026-12-30): labels passed into the shared components come from the
// app's own text, not from fixed strings inside the components.
const POPUP_STRINGS = {
  fill: "Fill",
  pinned: "Pinned",
  passwordHidden: "Password hidden",
} as const;

// E3e: hidden-password dots only on items that have a password (logins);
// never on notes, cards, passkeys or identity items.
const hasPassword = (kind: string): boolean => kind === "login";

function MainApp() {
  const [status, setStatus] = useState<Status | null>(null);
  const [recovery, setRecovery] = useState<RecoveryStatus | null>(null);
  const [context, setContext] = useState<{
    tab: { tabId: number; url: string; origin: string } | null;
    matches: Matches | null;
    pendingSave: PendingSave | null;
  } | null>(null);
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [selected, setSelected] = useState<ItemSummary | null>(null);
  const [revealed, setRevealed] = useState<{ field: string; value: string } | null>(null);
  const [totp, setTotp] = useState<{ code: string; remaining_seconds: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [screen, setScreen] = useState<"vault" | "generator" | "settings" | "health" | "share">("vault");

  const refresh = useCallback(async () => {
    const st = await call<{ status: Status }>({ type: "popup-ready" });
    setStatus(st.status);
    if (!st.status.unlocked) return;
    const ctx = await call<{
      tab: { tabId: number; url: string; origin: string } | null;
      matches: Matches;
      pendingSave: PendingSave | null;
    }>({ type: "get-context" });
    setContext({ tab: ctx.tab, matches: ctx.matches, pendingSave: ctx.pendingSave });
    const list = await call<{ items: ItemSummary[] }>({ type: "list" });
    setItems(list.items);
    try {
      const r = await call<{ status: RecoveryStatus }>({ type: "recovery-status" });
      setRecovery(r.status);
    } catch {
      /* older worker without the recovery export: no banner */
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const visible = useMemo(() => {
    if (!query) return items;
    return items.filter((i) =>
      `${i.title} ${i.username} ${i.urls.join(" ")}`.toLowerCase().includes(query.toLowerCase()),
    );
  }, [items, query]);

  if (!status) return null;

  if (!status.configured) return <Onboarding onDone={() => void refresh()} />;
  if (!status.unlocked) return <Unlock onDone={() => void refresh()} />;

  const fill = async (item: ItemSummary) => {
    setError(null);
    const res = await call<{ ok: boolean; error?: string }>({
      type: "fill",
      itemId: item.id,
      tabId: context?.tab?.tabId,
      frameId: 0,
    });
    if (!res.ok) setError(res.error ?? "fill failed");
    else window.close();
  };

  return (
    <div className="sd-stack" style={{ padding: 12, gap: 12 }}>
      <header className="sd-row" style={{ justifyContent: "space-between" }}>
        <strong>Studge Pass</strong>
        <div className="sd-row" style={{ gap: 4 }}>
          <Button size="sm" variant="ghost" onClick={() => setScreen("generator")} aria-label="Password generator">
            <Plus size={16} aria-hidden="true" />
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setScreen("health")} aria-label="Health">
            <ShieldCheck size={16} aria-hidden="true" />
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setScreen("share")} aria-label="Share">
            <Users size={16} aria-hidden="true" />
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setScreen("settings")} aria-label="Settings">
            <SettingsIcon size={16} aria-hidden="true" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={async () => {
              await call({ type: "lock-now" });
              void refresh();
            }}
            aria-label="Lock now"
          >
            <Lock size={16} aria-hidden="true" />
          </Button>
        </div>
      </header>

      {screen === "generator" && <Generator onBack={() => setScreen("vault")} />}
      {screen === "settings" && <Settings onBack={() => setScreen("vault")} />}
      {screen === "health" && <HealthPanel onBack={() => setScreen("vault")} />}
      {screen === "share" && <SharePanel onBack={() => setScreen("vault")} />}

      {screen === "vault" && (
        <>
          {context?.pendingSave && (
            <Banner variant="info" title={`Save login for ${context.pendingSave.username || "this site"}?`}>
              <div className="sd-row" style={{ gap: 8, marginTop: 8 }}>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={async () => {
                    await call({ type: "save-pending-confirm" });
                    void refresh();
                  }}
                >
                  Save
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    await call({ type: "dismiss-pending" });
                    void refresh();
                  }}
                >
                  Not now
                </Button>
              </div>
            </Banner>
          )}

          {context?.matches && context.matches.items.length > 0 && (
            <section aria-label="Matches for this site" className="sd-stack" style={{ gap: 8 }}>
              <div className="sd-row" style={{ gap: 6 }}>
                <Globe size={14} className="sd-muted" aria-hidden="true" />
                {/* Full ASCII origin shown, never a favicon (SPEC §12.3). */}
                <span className="sd-muted" style={{ fontSize: 13 }}>
                  {context.matches.host}
                </span>
              </div>
              {context.matches.items.map((m, i) =>
                i === 0 ? (
                  <HeroCard
                    key={m.id}
                    title={m.title}
                    username={m.username}
                    favourite={m.favourite}
                    dots={hasPassword(m.kind)}
                    dotsLabel={POPUP_STRINGS.passwordHidden}
                    fillLabel={POPUP_STRINGS.fill}
                    pinnedLabel={POPUP_STRINGS.pinned}
                    onOpen={() => setSelected(m)}
                    onFill={() => void fill(m)}
                  />
                ) : (
                  <VaultListRow
                    key={m.id}
                    title={m.title}
                    subtitle={m.username}
                    dots={hasPassword(m.kind)}
                    dotsLabel={POPUP_STRINGS.passwordHidden}
                    trailing={
                      <Button size="sm" variant="primary" onClick={() => void fill(m)}>
                        {POPUP_STRINGS.fill}
                      </Button>
                    }
                    onClick={() => setSelected(m)}
                  />
                ),
              )}
            </section>
          )}

          <div className="sd-row" style={{ gap: 8 }}>
            <Search size={16} className="sd-muted" aria-hidden="true" />
            <Input
              aria-label="Search vault"
              placeholder="Search…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          {error && <Banner variant="critical" title={error} />}

          {recovery?.lockout_warn && (
            <Banner variant="warning" title={RECOVERY_STRINGS.lockoutWarn} />
          )}
          {recovery && !recovery.lockout_warn && recovery.guardian_set_armed && (
            <Banner variant="info"
              title={RECOVERY_STRINGS.armed
                .replace("{epoch}", String(recovery.recovery_epoch))
                .replace("{ways}", String(recovery.lockout_ways))}
            />
          )}

          {selected ? (
            <ItemDetail
              item={selected}
              revealed={revealed}
              totp={totp}
              onReveal={async (field) => {
                const r = await call<{ value: string }>({ type: "reveal", id: selected.id, field });
                setRevealed({ field, value: r.value });
              }}
              onClearRevealed={() => setRevealed(null)}
              onTotp={async () => {
                const r = await call<{ totp: { code: string; remaining_seconds: number } }>({
                  type: "totp",
                  id: selected.id,
                });
                setTotp(r.totp);
              }}
              onClose={() => {
                setSelected(null);
                setRevealed(null);
                setTotp(null);
              }}
              onFill={() => void fill(selected)}
            />
          ) : visible.length === 0 ? (
            <EmptyState
              icon={<KeyRound size={24} aria-hidden="true" />}
              title="No items yet"
              text="Add your first login from the desktop app or import an export."
            />
          ) : (
            <div role="list" aria-label="Vault" className="sd-list">
              {visible.map((m) => (
                <div key={m.id} role="listitem">
                  <VaultListRow
                    title={m.title}
                    subtitle={m.username || m.urls[0] || m.kind}
                    dots={hasPassword(m.kind)}
                    dotsLabel={POPUP_STRINGS.passwordHidden}
                    trailing={
                      <>
                        {m.favourite && <Badge tone="accent">{POPUP_STRINGS.pinned}</Badge>}
                        {m.has_totp ? <Badge tone="accent">TOTP</Badge> : undefined}
                      </>
                    }
                    onClick={() => setSelected(m)}
                  />
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function Onboarding({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="sd-stack" style={{ padding: 16, gap: 12 }}>
      <h1 className="sd-page-title">Create your vault</h1>
      <p className="sd-muted">
        Choose a master password. Your Secret Key is shown once — keep it in the recovery kit.
      </p>
      <Field label="Master password">
        <PasswordField
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          showStrength
        />
      </Field>
      <Field label="Repeat password">
        <PasswordField
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
        />
      </Field>
      {error && <Banner variant="critical" title={error} />}
      <Button
        variant="primary"
        disabled={busy || password.length < 8 || password !== confirm}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await call({ type: "init", password });
            onDone();
          } catch (e) {
            setError(String(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        Create vault
      </Button>
    </div>
  );
}

function Unlock({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="sd-stack" style={{ padding: 16, gap: 12 }}>
      <h1 className="sd-page-title">Unlock</h1>
      <Field label="Master password">
        <PasswordField
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          autoFocus
        />
      </Field>
      {error && <Banner variant="critical" title={error} />}
      <Button
        variant="primary"
        disabled={busy || password.length === 0}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            const r = await call<{ error?: string }>({ type: "unlock", password });
            if (r.error) setError(r.error);
            else onDone();
          } catch (e) {
            setError(String(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        Unlock
      </Button>
    </div>
  );
}

function ItemDetail({
  item,
  revealed,
  totp,
  onReveal,
  onClearRevealed,
  onTotp,
  onClose,
  onFill,
}: {
  item: ItemSummary;
  revealed: { field: string; value: string } | null;
  totp: { code: string; remaining_seconds: number } | null;
  onReveal: (field: string) => void;
  onClearRevealed: () => void;
  onTotp: () => void;
  onClose: () => void;
  onFill: () => void;
}) {
  return (
    <section className="sd-stack" style={{ gap: 8 }} aria-label={item.title}>
      <div className="sd-row" style={{ gap: 8 }}>
        <MonogramAvatar name={item.title} />
        <div>
          <div style={{ fontWeight: 600 }}>{item.title}</div>
          <div className="sd-muted" style={{ fontSize: 13 }}>
            {item.username || item.kind}
          </div>
        </div>
      </div>
      {item.urls[0] && (
        <div className="sd-muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
          {item.urls[0]}
        </div>
      )}
      <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Button size="sm" variant="primary" onClick={onFill}>
          Fill
        </Button>
        <Button size="sm" variant="secondary" onClick={() => onReveal("username")}>
          Show username
        </Button>
        {revealed?.field === "password" ? (
          // S3 C5: the copy goes through the background (copyValue), which
          // owns the clipboard write and the compare-then-clear at countdown
          // end and on lock — surviving the popup closing. onExpire only
          // wipes this popup's own copy of the secret.
          <CopyButton
            value={revealed.value}
            label="Copy password"
            copyValue={copySecretViaBackground}
            onExpire={onClearRevealed}
          />
        ) : (
          <Button size="sm" variant="secondary" onClick={() => onReveal("password")}>
            Reveal password
          </Button>
        )}
        {item.has_totp && (
          <Button size="sm" variant="secondary" onClick={onTotp}>
            TOTP
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={onClose}>
          Back
        </Button>
      </div>
      {revealed && <Banner variant="info" title={`${revealed.field}: ${revealed.value}`} />}
      {/* TOTP code computed in Rust core; only the 6-digit code + TTL arrive
          here (R-0804). Rendered as text, never as HTML. */}
      {totp && (
        <div className="sd-row" style={{ gap: 8 }} aria-live="polite">
          <code className="sd-totp-code">{totp.code}</code>
          <span className="sd-muted">{totp.remaining_seconds}s</span>
        </div>
      )}
    </section>
  );
}

function Generator({ onBack }: { onBack: () => void }) {
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="sd-stack" style={{ gap: 12 }}>
      <h2 className="sd-page-title" style={{ fontSize: 18 }}>
        Password generator
      </h2>
      <label className="sd-row" style={{ gap: 8 }}>
        <input
          type="range"
          min={8}
          max={64}
          value={length}
          onChange={(e) => setLength(Number(e.target.value))}
          aria-label="Length"
        />
        <span>{length}</span>
      </label>
      <label className="sd-row" style={{ gap: 8 }}>
        <input
          type="checkbox"
          checked={symbols}
          onChange={(e) => setSymbols(e.target.checked)}
          aria-label="Include symbols"
        />
        Include symbols
      </label>
      <div className="sd-row" style={{ gap: 8 }}>
        <Button
          variant="primary"
          size="sm"
          onClick={async () => {
            setError(null);
            try {
              const r = await call<{ value: string }>({ type: "generate", length, symbols });
              setValue(r.value);
            } catch (e) {
              setError(String(e));
            }
          }}
        >
          Generate
        </Button>
        <Button size="sm" variant="ghost" onClick={onBack}>
          Back
        </Button>
      </div>
      {value && (
        <div className="sd-row" style={{ gap: 8 }}>
          <code style={{ wordBreak: "break-all" }}>{value}</code>
          {/* S3 C5: like the password copy — the background owns the write
              and the countdown clear (copyValue); onExpire wipes the local
              copy of the generated password. */}
          <CopyButton value={value} label="Copy" copyValue={copySecretViaBackground} onExpire={() => setValue(null)} />
        </div>
      )}
      {error && <Banner variant="critical" title={error} />}
    </div>
  );
}

function Settings({ onBack }: { onBack: () => void }) {
  const [settings, setSettings] = useState<{
    autoLockMinutes: number;
    rememberKeys: boolean;
    theme: string;
    hibpEnabled: boolean;
  } | null>(null);
  const [hibpDenied, setHibpDenied] = useState(false);
  useEffect(() => {
    void call<{
      settings: { autoLockMinutes: number; rememberKeys: boolean; theme: string; hibpEnabled: boolean };
    }>({
      type: "get-settings",
    }).then((r) => setSettings(r.settings));
  }, []);
  if (!settings) return null;
  return (
    <div className="sd-stack" style={{ gap: 12 }}>
      <h2 className="sd-page-title" style={{ fontSize: 18 }}>
        Settings
      </h2>
      <Field label="Auto-lock after (minutes, 0 = never)">
        <Input
          type="number"
          min={0}
          max={1440}
          value={settings.autoLockMinutes}
          onChange={(e) => setSettings({ ...settings, autoLockMinutes: Number(e.target.value) })}
        />
      </Field>
      <label className="sd-row" style={{ gap: 8 }}>
        <input
          type="checkbox"
          checked={settings.rememberKeys}
          onChange={(e) => setSettings({ ...settings, rememberKeys: e.target.checked })}
        />
        Remember Secret Key on this device
      </label>
      <label className="sd-row" style={{ gap: 8, alignItems: "flex-start" }}>
        <input
          type="checkbox"
          checked={settings.hibpEnabled}
          onChange={async (e) => {
            const on = e.target.checked;
            // Request the optional host permission from this user gesture;
            // the background worker only fetches when it is granted.
            if (on) {
              const ok = await browser.permissions.request({
                origins: ["https://api.pwnedpasswords.com/*"],
              });
              setHibpDenied(!ok);
              if (!ok) return;
            }
            setSettings({ ...settings, hibpEnabled: on });
          }}
        />
        <span>
          Check my passwords against known breaches (Have I Been Pwned)
          <br />
          <small style={{ opacity: 0.75 }}>
            Off by default. Only the first 5 characters of a SHA-1 hash leave this device (k-anonymity); results are
            cached encrypted for 7 days and wiped when you turn this off.
            {hibpDenied ? " Permission was not granted — the check stays off." : ""}
          </small>
        </span>
      </label>
      <SelectField
        label="Theme"
        value={settings.theme}
        onValueChange={(theme) => setSettings({ ...settings, theme })}
        options={[
          { value: "system", label: "System" },
          { value: "light", label: "Light" },
          { value: "dark", label: "Dark" },
        ]}
      />
      <div className="sd-form-actions">
        <Button
          variant="primary"
          onClick={async () => {
            await call({ type: "set-settings", settings });
            onBack();
          }}
        >
          Save
        </Button>
        <div className="sd-row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Button
          size="sm"
          variant="ghost"
          onClick={async () => {
            // CXF export is HPKE-sealed to this account's key (D-0905); the
            // file is ciphertext only.
            const res = await call<{ envelope: string }>({ type: "export-cxf" });
            const blob = new Blob([res.envelope], { type: "application/octet-stream" });
            const a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = "studge-pass-export.cxf";
            a.click();
            URL.revokeObjectURL(a.href);
          }}
        >
          Export CXF
        </Button>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => document.getElementById("cxf-import-input")?.click()}
        >
          Import CXF
        </Button>
        <input
          id="cxf-import-input"
          type="file"
          accept=".cxf,.txt,application/octet-stream"
          style={{ display: "none" }}
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            const text = await f.text();
            const res = await call<{ report: { imported: number; skipped: number } }>({
              type: "import-cxf",
              envelope: text.trim(),
            });
            onBack();
            void res;
          }}
        />
        <Button size="sm" variant="ghost" onClick={onBack}>
          Back
        </Button>
        </div>
      </div>
    </div>
  );
}
