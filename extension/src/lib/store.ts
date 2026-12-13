// chrome.storage.local persistence. Two kinds of keys:
//   studge.store       — the encrypted vault snapshot (ciphertext + non-secret
//                        meta only; produced by core's export_store)
//   studge.keys        — { accountId, secretKey?, deviceSeed? } — the Secret
//                        Key and device seed live here only when the user left
//                        "remember on this device" on; this is the browser's
//                        extension-storage trust boundary (same class as the
//                        desktop's OS keyring, THREAT_MODEL R-0803).
//   studge.settings    — non-secret UI prefs (auto-lock minutes, theme).
import browser from "webextension-polyfill";

const STORE_KEY = "studge.store";
const KEYS_KEY = "studge.keys";
const SETTINGS_KEY = "studge.settings";

export interface StoredKeys {
  accountId: string;
  secretKey?: string;
  deviceSeed?: string;
}

export interface Settings {
  autoLockMinutes: number;
  rememberKeys: boolean;
  theme: "light" | "dark" | "system";
  /// Opt-in HIBP Pwned Passwords check (SPEC §8.3, D-1001). OFF by
  /// default; when off, no network request is ever made and the encrypted
  /// cache is cleared.
  hibpEnabled: boolean;
}

export const DEFAULT_SETTINGS: Settings = {
  autoLockMinutes: 5,
  rememberKeys: true,
  theme: "system",
  hibpEnabled: false,
};

export async function loadStoreSnapshot(): Promise<string | null> {
  const got = await browser.storage.local.get(STORE_KEY);
  return (got[STORE_KEY] as string | undefined) ?? null;
}

export async function saveStoreSnapshot(json: string): Promise<void> {
  await browser.storage.local.set({ [STORE_KEY]: json });
}

export async function loadKeys(): Promise<StoredKeys | null> {
  const got = await browser.storage.local.get(KEYS_KEY);
  return (got[KEYS_KEY] as StoredKeys | undefined) ?? null;
}

export async function saveKeys(keys: StoredKeys): Promise<void> {
  await browser.storage.local.set({ [KEYS_KEY]: keys });
}

export async function clearKeys(): Promise<void> {
  await browser.storage.local.remove(KEYS_KEY);
}

export async function loadSettings(): Promise<Settings> {
  const got = await browser.storage.local.get(SETTINGS_KEY);
  const raw = got[SETTINGS_KEY] as Partial<Settings> | undefined;
  return { ...DEFAULT_SETTINGS, ...(raw ?? {}) };
}

export async function saveSettings(settings: Settings): Promise<void> {
  await browser.storage.local.set({ [SETTINGS_KEY]: settings });
}
