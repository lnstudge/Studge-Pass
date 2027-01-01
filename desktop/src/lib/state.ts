// Pure UI state machine — unit-tested with vitest, no Tauri needed.
//
// Secret-handling rules:
//  - Revealed/copied field values live in `revealed` / `clipboard` only;
//    `clearSecrets` wipes them (called on lock and when the countdown hits
//    zero). TOTP codes are treated the same way via `totp`.
//  - Every async answer (reveal, copy, one-time code, select, list, status,
//    unlock) carries the unlock `session` it was requested in — plus the item
//    id and, for field answers, the field. The reducer IGNORES an answer when
//    the session, the selected item or the pending field no longer matches
//    (Part L1, PROMPT-2026-12-30c): a late answer can never put a secret back
//    after a lock, show item A's secret under item B, or leave the lock
//    screen. The App double-checks the session before side effects (the
//    clipboard write).
//  - `revealed` stores the field with the value (Part L2): a card's number,
//    CVV and PIN are independent — revealing one shows it only in that field,
//    and the user can hide it again. Switching items, locking, navigating and
//    the auto-lock timeout clear it.

import type { DeviceView, HealthView, ItemSummary, ItemView, KindView, Settings, ShareOverview } from "./api";

/** One revealed secret, tied to its item and field (Part L2). */
export interface RevealedValue {
  itemId: string;
  field: string;
  value: string;
}

/** The reveal request an answer must match to be applied (Part L1). */
export interface RevealRequest {
  itemId: string;
  field: string;
  session: number;
}

export interface UiState {
  screen: "onboarding" | "unlock" | "vault" | "detail" | "editor" | "generator" | "import" | "devices" | "settings" | "health" | "share" | "recovery";
  unlocked: boolean;
  configured: boolean;
  /** Unlock session counter. Every unlock and every lock increments it, so
   *  any answer requested under an older session is stale and ignored. */
  session: number;
  items: ItemSummary[];
  selectedId: string | null;
  itemView: ItemView | null;
  kinds: KindView[];
  devices: DeviceView[];
  shareOverview: ShareOverview | null;
  settings: Settings;
  query: string;
  activeIndex: number;
  revealed: RevealedValue | null;
  revealPending: RevealRequest | null;
  totp: string | null;
  clipboard: { value: string; field: string; itemId: string; secondsLeft: number } | null;
  importResult: { imported: number; skipped: number } | null;
  health: HealthView | null;
  healthLoading: boolean;
  error: string | null;
}

export const initialState: UiState = {
  screen: "unlock",
  unlocked: false,
  configured: false,
  session: 0,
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
  revealPending: null,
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
  | { type: "status"; configured: boolean; unlocked: boolean; session: number }
  | { type: "unlocked"; items: UiState["items"]; session: number }
  | { type: "locked" }
  | { type: "items"; items: UiState["items"]; session: number }
  | { type: "select"; id: string; view: ItemView; session: number }
  | { type: "revealRequest"; itemId: string; field: string; session: number }
  | { type: "revealed"; itemId: string; field: string; value: string; session: number }
  | { type: "hideRevealed" }
  | { type: "totp"; itemId: string; value: string | null; session: number }
  | { type: "copied"; itemId: string; value: string; field: string; session: number }
  | { type: "tick" }
  | { type: "error"; message: string; session: number }
  | { type: "clearSecrets" }
  | { type: "navigate"; screen: UiState["screen"]; session?: number }
  | { type: "query"; query: string }
  | { type: "activeIndex"; index: number }
  | { type: "editor"; itemId: string | null }
  | { type: "kinds"; kinds: KindView[]; session: number }
  | { type: "devices"; devices: DeviceView[]; session: number }
  | { type: "settings"; settings: Settings; session: number }
  | { type: "importResult"; result: { imported: number; skipped: number } | null; session: number }
  | { type: "health"; view: HealthView | null; loading?: boolean; session: number }
  | { type: "shareOverview"; overview: ShareOverview; session: number };

/** True when an async answer still belongs to the current unlock session. */
function sessionCurrent(state: UiState, session: number): boolean {
  return state.unlocked && state.session === session;
}

function reduceInner(state: UiState, action: Action): UiState {
  switch (action.type) {
    case "status":
      // A status answer captured before an unlock/lock is stale: applying it
      // could move the screen backwards (e.g. kick a freshly unlocked user
      // back to the lock screen).
      if (action.session !== state.session) return state;
      return {
        ...state,
        configured: action.configured,
        unlocked: action.unlocked,
        // A transition into the unlocked state starts a new session.
        session: action.unlocked && !state.unlocked ? state.session + 1 : state.session,
        screen: action.unlocked ? "vault" : action.configured ? "unlock" : "onboarding",
      };
    case "unlocked":
      // The unlock answer itself is tied to the session it was requested in.
      if (action.session !== state.session) return state;
      return {
        ...state,
        unlocked: true,
        session: state.session + 1,
        screen: "vault",
        items: action.items,
        error: null,
      };
    case "locked":
      // Lock wipes every secret from React state and ends the session, so
      // every in-flight answer becomes stale. Screens that can hold private
      // data (share, devices, health, import) and the search query are
      // cleared too — they must not survive into the next session.
      return {
        ...state,
        unlocked: false,
        session: state.session + 1,
        screen: "unlock",
        revealed: null,
        revealPending: null,
        totp: null,
        clipboard: null,
        items: [],
        itemView: null,
        selectedId: null,
        shareOverview: null,
        devices: [],
        health: null,
        healthLoading: false,
        importResult: null,
        query: "",
        activeIndex: 0,
      };
    case "items":
      // A late list answer must not refill the list after a lock.
      if (!sessionCurrent(state, action.session)) return state;
      return { ...state, items: action.items };
    case "select":
      // A late select answer must not leave the lock screen or open an item
      // the user has already moved away from.
      if (!sessionCurrent(state, action.session)) return state;
      return {
        ...state,
        selectedId: action.id,
        itemView: action.view,
        screen: "detail",
        revealed: null,
        revealPending: null,
        totp: null,
      };
    case "revealRequest":
      // Records which field the user asked to reveal; the answer is applied
      // only if it matches this request (latest intent wins).
      if (!sessionCurrent(state, action.session) || state.selectedId !== action.itemId) return state;
      return {
        ...state,
        revealPending: { itemId: action.itemId, field: action.field, session: action.session },
      };
    case "revealed": {
      const pending = state.revealPending;
      if (
        !sessionCurrent(state, action.session) ||
        state.selectedId !== action.itemId ||
        pending === null ||
        pending.itemId !== action.itemId ||
        pending.field !== action.field ||
        pending.session !== action.session
      ) {
        return state;
      }
      return {
        ...state,
        revealed: { itemId: action.itemId, field: action.field, value: action.value },
        revealPending: null,
      };
    }
    case "hideRevealed":
      // Sync user action; only ever removes data.
      return { ...state, revealed: null, revealPending: null };
    case "totp":
      if (!sessionCurrent(state, action.session) || state.selectedId !== action.itemId) return state;
      return { ...state, totp: action.value };
    case "copied":
      if (!sessionCurrent(state, action.session) || state.selectedId !== action.itemId) return state;
      return {
        ...state,
        clipboard: {
          value: action.value,
          field: action.field,
          itemId: action.itemId,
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
      // Tied to the unlock session: a late failure from before a lock must
      // not show an error on the lock screen. An error with the current
      // session (e.g. a wrong master password) still shows while locked.
      if (action.session !== state.session) return state;
      return { ...state, error: action.message };
    case "clearSecrets":
      return { ...state, revealed: null, revealPending: null, totp: null, clipboard: null };
    case "navigate": {
      // Async flows pass the session they started in; a stale one is ignored
      // entirely (it must not move the screen or wipe a fresh error). Sync
      // menu clicks carry no session.
      if (action.session !== undefined && action.session !== state.session) return state;
      // Leaving a screen drops any revealed secret: revealed values and TOTP
      // codes are only ever shown on the details column, so they must not
      // survive navigation (defence in depth on top of lock/item-change).
      return {
        ...state,
        screen: action.screen,
        error: null,
        importResult: null,
        revealed: null,
        revealPending: null,
        totp: null,
      };
    }
    case "query":
      return { ...state, query: action.query, activeIndex: 0 };
    case "activeIndex":
      return { ...state, activeIndex: action.index };
    case "editor":
      return { ...state, screen: "editor", selectedId: action.itemId, error: null };
    case "kinds":
      // Not private data (item kind schemas) and needed while locked, so the
      // check is the session match, not sessionCurrent — but a stale answer
      // from before a lock is still ignored.
      if (action.session !== state.session) return state;
      return { ...state, kinds: action.kinds };
    case "devices":
      // Vault data: never applied while locked.
      if (!sessionCurrent(state, action.session)) return state;
      return { ...state, devices: action.devices };
    case "settings":
      // Not private data and needed while locked (theme, language), so the
      // check is the session match; a stale answer is ignored.
      if (action.session !== state.session) return state;
      return { ...state, settings: action.settings };
    case "importResult":
      if (!sessionCurrent(state, action.session)) return state;
      return { ...state, importResult: action.result };
    case "health":
      if (!sessionCurrent(state, action.session)) return state;
      return { ...state, health: action.view, healthLoading: action.loading ?? false };
    case "shareOverview":
      if (!sessionCurrent(state, action.session)) return state;
      return { ...state, shareOverview: action.overview };
  }
}

/**
 * Part L1 (PROMPT-2027-01-01b): one place that keeps the lock screen up.
 * While the vault is locked, only the onboarding and unlock screens may
 * show — no action, whatever it carries, can move the app away from the
 * lock screen (a late answer used to leave a blank page with only the logo).
 */
export function reducer(state: UiState, action: Action): UiState {
  const next = reduceInner(state, action);
  if (!next.unlocked) {
    const screen = next.configured ? "unlock" : "onboarding";
    if (next.screen !== screen) return { ...next, screen };
  }
  return next;
}
