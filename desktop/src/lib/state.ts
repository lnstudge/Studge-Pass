// Pure UI state machine — unit-tested with vitest, no Tauri needed.
//
// Secret-handling rule: revealed/copied field values live in `clipboard`
// only with a countdown; `clearSecrets` wipes them (called on lock and when
// the countdown hits zero). TOTP codes and generated passwords are treated
// the same way via `revealed`.

import type { DeviceView, HealthView, ItemSummary, ItemView, KindView, Settings, ShareOverview } from "./api";

export interface UiState {
  screen: "onboarding" | "unlock" | "vault" | "detail" | "editor" | "generator" | "import" | "devices" | "settings" | "health" | "share" | "recovery";
  unlocked: boolean;
  configured: boolean;
  items: ItemSummary[];
  selectedId: string | null;
  itemView: ItemView | null;
  kinds: KindView[];
  devices: DeviceView[];
  shareOverview: ShareOverview | null;
  settings: Settings;
  query: string;
  activeIndex: number;
  revealed: string | null;
  totp: string | null;
  clipboard: { value: string; field: string; secondsLeft: number } | null;
  importResult: { imported: number; skipped: number } | null;
  health: HealthView | null;
  healthLoading: boolean;
  error: string | null;
}

export const initialState: UiState = {
  screen: "unlock",
  unlocked: false,
  configured: false,
  items: [],
  selectedId: null,
  itemView: null,
  kinds: [],
  devices: [],
  shareOverview: null,
  settings: { auto_lock_minutes: 10, clipboard_seconds: 30, theme: "system", language: "en", hibp_enabled: false },
  query: "",
  activeIndex: 0,
  revealed: null,
  totp: null,
  clipboard: null,
  importResult: null,
  health: null,
  healthLoading: false,
  error: null,
};

export const CLIPBOARD_SECONDS = 30;

/// Items matching the search query (title, kind via summaries).
export function filterItems(items: ItemSummary[], query: string): ItemSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return items;
  return items.filter(
    (item) =>
      item.title.toLowerCase().includes(q) || item.kind.toLowerCase().includes(q),
  );
}

/**
 * Vault screen split (desktop layout, figma VaultList__vault): the first
 * favourite matching the query renders as the lime hero card and is NOT
 * repeated in the list below; every other match is a list row. Both the app
 * keyboard handler and the VaultList component must use this same split so
 * arrow-key indices line up with the rendered rows.
 */
export function vaultRows(items: ItemSummary[], query: string): { featured: ItemSummary | null; rows: ItemSummary[] } {
  const visible = filterItems(items, query);
  const featured = visible.find((item) => item.favourite) ?? null;
  return {
    featured,
    rows: featured ? visible.filter((item) => item.id !== featured.id) : visible,
  };
}

export type Action =
  | { type: "status"; configured: boolean; unlocked: boolean }
  | { type: "unlocked"; items: UiState["items"] }
  | { type: "locked" }
  | { type: "items"; items: UiState["items"] }
  | { type: "select"; id: string; view: ItemView }
  | { type: "revealed"; value: string }
  | { type: "totp"; value: string | null }
  | { type: "copied"; value: string; field: string }
  | { type: "tick" }
  | { type: "error"; message: string }
  | { type: "clearSecrets" }
  | { type: "navigate"; screen: UiState["screen"] }
  | { type: "query"; query: string }
  | { type: "activeIndex"; index: number }
  | { type: "editor"; itemId: string | null }
  | { type: "kinds"; kinds: KindView[] }
  | { type: "devices"; devices: DeviceView[] }
  | { type: "settings"; settings: Settings }
  | { type: "importResult"; result: { imported: number; skipped: number } | null }
  | { type: "health"; view: HealthView | null; loading?: boolean }
  | { type: "shareOverview"; overview: ShareOverview };

export function reducer(state: UiState, action: Action): UiState {
  switch (action.type) {
    case "status":
      return {
        ...state,
        configured: action.configured,
        unlocked: action.unlocked,
        screen: action.unlocked ? "vault" : action.configured ? "unlock" : "onboarding",
      };
    case "unlocked":
      return { ...state, unlocked: true, screen: "vault", items: action.items, error: null };
    case "locked":
      // Lock wipes every secret from React state.
      return {
        ...state,
        unlocked: false,
        screen: "unlock",
        revealed: null,
        totp: null,
        clipboard: null,
        items: [],
        itemView: null,
        selectedId: null,
      };
    case "items":
      return { ...state, items: action.items };
    case "select":
      return {
        ...state,
        selectedId: action.id,
        itemView: action.view,
        screen: "detail",
        revealed: null,
        totp: null,
      };
    case "revealed":
      return { ...state, revealed: action.value };
    case "totp":
      return { ...state, totp: action.value };
    case "copied":
      return {
        ...state,
        clipboard: {
          value: action.value,
          field: action.field,
          secondsLeft: state.settings.clipboard_seconds || CLIPBOARD_SECONDS,
        },
      };
    case "tick": {
      if (!state.clipboard) return state;
      const secondsLeft = state.clipboard.secondsLeft - 1;
      // Countdown reached zero: clear the clipboard value from state.
      return secondsLeft <= 0
        ? { ...state, clipboard: null }
        : { ...state, clipboard: { ...state.clipboard, secondsLeft } };
    }
    case "error":
      return { ...state, error: action.message };
    case "clearSecrets":
      return { ...state, revealed: null, totp: null, clipboard: null };
    case "navigate":
      // Leaving a screen drops any revealed secret: revealed values and TOTP
      // codes are only ever shown on the details column, so they must not
      // survive navigation (defence in depth on top of lock/item-change).
      return { ...state, screen: action.screen, error: null, importResult: null, revealed: null, totp: null };
    case "query":
      return { ...state, query: action.query, activeIndex: 0 };
    case "activeIndex":
      return { ...state, activeIndex: action.index };
    case "editor":
      return { ...state, screen: "editor", selectedId: action.itemId, error: null };
    case "kinds":
      return { ...state, kinds: action.kinds };
    case "devices":
      return { ...state, devices: action.devices };
    case "settings":
      return { ...state, settings: action.settings };
    case "importResult":
      return { ...state, importResult: action.result };
    case "health":
      return { ...state, health: action.view, healthLoading: action.loading ?? false };
    case "shareOverview":
      return { ...state, shareOverview: action.overview };
  }
}
