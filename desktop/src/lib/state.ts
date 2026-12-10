// Pure UI state machine — unit-tested with vitest, no Tauri needed.
//
// Secret-handling rule: revealed/copied field values live in `clipboard`
// only with a countdown; `clearSecrets` wipes them (called on lock and when
// the countdown hits zero).

export interface UiState {
  screen: "onboarding" | "unlock" | "vault" | "detail";
  unlocked: boolean;
  configured: boolean;
  items: { id: string; kind: string; title: string }[];
  selectedId: string | null;
  revealed: string | null;
  clipboard: { value: string; field: string; secondsLeft: number } | null;
  error: string | null;
}

export const initialState: UiState = {
  screen: "unlock",
  unlocked: false,
  configured: false,
  items: [],
  selectedId: null,
  revealed: null,
  clipboard: null,
  error: null,
};

export const CLIPBOARD_SECONDS = 30;

export type Action =
  | { type: "status"; configured: boolean; unlocked: boolean }
  | { type: "unlocked"; items: UiState["items"] }
  | { type: "locked" }
  | { type: "items"; items: UiState["items"] }
  | { type: "select"; id: string }
  | { type: "revealed"; value: string }
  | { type: "copied"; value: string; field: string }
  | { type: "tick" }
  | { type: "error"; message: string }
  | { type: "clearSecrets" };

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
      return { ...state, unlocked: false, screen: "unlock", revealed: null, clipboard: null, items: [] };
    case "items":
      return { ...state, items: action.items };
    case "select":
      return { ...state, selectedId: action.id, screen: "detail", revealed: null };
    case "revealed":
      return { ...state, revealed: action.value };
    case "copied":
      return { ...state, clipboard: { value: action.value, field: action.field, secondsLeft: CLIPBOARD_SECONDS } };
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
      return { ...state, revealed: null, clipboard: null };
  }
}
