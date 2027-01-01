import { describe, expect, it } from "vitest";
import { filterItems, initialState, reducer, vaultRows, CLIPBOARD_SECONDS, type UiState } from "../src/lib/state";
import type { ItemView } from "../src/lib/api";

const viewA: ItemView = {
  id: "aa".repeat(16),
  kind: "login",
  title: "A",
  favourite: false,
  tags: [],
  fields: [],
  urls: [],
  custom: [],
  has_totp: true,
};
const viewB: ItemView = { ...viewA, id: "bb".repeat(16), title: "B" };

/** Unlocked (session 1) with item A selected — the state every detail-pane
 *  interaction starts from. */
function unlockedWithA(): UiState {
  let s = reducer(initialState, { type: "unlocked", items: [], session: 0 });
  expect(s.session).toBe(1);
  s = reducer(s, { type: "select", id: viewA.id, view: viewA, session: 1 });
  return s;
}

/** Configured and unlocked (session 1) — the state every real flow starts
from: a vault can only be unlocked when an account is configured. */
function unlockedConfigured(): UiState {
  let s = reducer(initialState, { type: "status", configured: true, unlocked: false, session: 0 });
  s = reducer(s, { type: "unlocked", items: [], session: 0 });
  expect(s.session).toBe(1);
  expect(s.unlocked).toBe(true);
  expect(s.configured).toBe(true);
  return s;
}

/** Ask to reveal a field, the way App.tsx does (request, then answer). */
function reveal(s: UiState, itemId: string, field: string, value: string, session = 1): UiState {
  s = reducer(s, { type: "revealRequest", itemId, field, session });
  return reducer(s, { type: "revealed", itemId, field, value, session });
}

describe("ui state machine", () => {
  it("starts locked and unconfigured", () => {
    expect(initialState.unlocked).toBe(false);
    expect(initialState.configured).toBe(false);
    expect(initialState.session).toBe(0);
  });

  it("unlock moves to the vault screen with items and starts a new session", () => {
    const s = reducer(initialState, {
      type: "unlocked",
      items: [{ id: "ab".repeat(16), kind: "login", title: "Example", favourite: false, username: null }],
      session: 0,
    });
    expect(s.unlocked).toBe(true);
    expect(s.screen).toBe("vault");
    expect(s.items).toHaveLength(1);
    expect(s.session).toBe(1);
  });

  it("lock wipes revealed values and the clipboard and ends the session", () => {
    let s = unlockedWithA();
    s = reveal(s, viewA.id, "password", "hunter2");
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "hunter2", field: "password", session: 1 });
    expect(s.revealed?.value).toBe("hunter2");
    expect(s.clipboard?.value).toBe("hunter2");
    s = reducer(s, { type: "locked" });
    expect(s.unlocked).toBe(false);
    expect(s.session).toBe(2);
    expect(s.revealed).toBeNull();
    expect(s.clipboard).toBeNull();
  });

  it("clipboard countdown clears the value at zero", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "secret", field: "password", session: 1 });
    expect(s.clipboard?.secondsLeft).toBe(CLIPBOARD_SECONDS);
    for (let i = 0; i < CLIPBOARD_SECONDS; i++) s = reducer(s, { type: "tick" });
    expect(s.clipboard).toBeNull();
  });

  it("clearSecrets drops revealed and clipboard values", () => {
    let s = unlockedWithA();
    s = reveal(s, viewA.id, "pin", "x");
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "x", field: "pin", session: 1 });
    s = reducer(s, { type: "clearSecrets" });
    expect(s.revealed).toBeNull();
    expect(s.revealPending).toBeNull();
    expect(s.clipboard).toBeNull();
  });
});

describe("phase 7 flows", () => {
  it("filterItems matches title and kind, case-insensitively", () => {
    const items = [
      { id: "ab".repeat(16), kind: "login", title: "Demo Bank", favourite: false, username: null },
      { id: "cd".repeat(16), kind: "note", title: "PAN card", favourite: false, username: null },
    ];
    expect(filterItems(items, "demo")).toHaveLength(1);
    expect(filterItems(items, "NOTE")).toHaveLength(1);
    expect(filterItems(items, "")).toHaveLength(2);
    expect(filterItems(items, "zzz")).toHaveLength(0);
  });

  it("navigate switches screens and clears error/importResult", () => {
    // Unlocked and configured: while locked the one-place guard (Part L1,
    // PROMPT-2027-01-01b) allows only the onboarding and unlock screens.
    let s: UiState = unlockedConfigured();
    s = reducer(s, { type: "error", message: "boom", session: 1 });
    s = reducer(s, { type: "importResult", result: { imported: 2, skipped: 0 }, session: 1 });
    s = reducer(s, { type: "navigate", screen: "settings" });
    expect(s.screen).toBe("settings");
    expect(s.error).toBeNull();
    expect(s.importResult).toBeNull();
  });

  it("lock also wipes totp and itemView", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "totp", itemId: viewA.id, value: "123456", session: 1 });
    s = reducer(s, { type: "locked" });
    expect(s.totp).toBeNull();
    expect(s.itemView).toBeNull();
    expect(s.selectedId).toBeNull();
  });

  it("copied uses the configured clipboard seconds", () => {
    const withSettings = reducer(initialState, {
      type: "settings",
      session: 0,
      settings: { auto_lock_minutes: 5, clipboard_seconds: 10, theme: "system", language: "en", hibp_enabled: false },
    });
    let s = reducer(withSettings, { type: "unlocked", items: [], session: 0 });
    s = reducer(s, { type: "select", id: viewA.id, view: viewA, session: 1 });
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "v", field: "password", session: 1 });
    expect(s.clipboard?.secondsLeft).toBe(10);
  });

  // Changing the item clears the details column at once — a revealed
  // secret or TOTP code of item A must never show for item B.
  it("changing the item clears revealed secrets and the TOTP code at once", () => {
    let s = unlockedWithA();
    s = reveal(s, viewA.id, "password", "hunter2");
    s = reducer(s, { type: "totp", itemId: viewA.id, value: "123456", session: 1 });
    expect(s.revealed?.value).toBe("hunter2");
    s = reducer(s, { type: "select", id: viewB.id, view: viewB, session: 1 });
    expect(s.selectedId).toBe(viewB.id);
    expect(s.itemView?.id).toBe(viewB.id);
    expect(s.revealed).toBeNull();
    expect(s.totp).toBeNull();
  });

  // Defence in depth: navigating away also drops revealed secrets.
  it("navigate clears revealed secrets and the TOTP code", () => {
    let s = unlockedWithA();
    s = reveal(s, viewA.id, "password", "hunter2");
    s = reducer(s, { type: "totp", itemId: viewA.id, value: "123456", session: 1 });
    s = reducer(s, { type: "navigate", screen: "settings" });
    expect(s.revealed).toBeNull();
    expect(s.totp).toBeNull();
  });

  // Desktop layout: the first favourite becomes the hero card and is not
  // repeated in the list; keyboard indices must line up with these rows.
  it("vaultRows splits the first favourite into the hero card", () => {
    const items = [
      { id: "1", kind: "login", title: "GitHub", favourite: true, username: null },
      { id: "2", kind: "login", title: "Google", favourite: false, username: null },
      { id: "3", kind: "note", title: "Wifi words", favourite: false, username: null },
      { id: "4", kind: "login", title: "Figma", favourite: true, username: null },
    ];
    const { featured, rows } = vaultRows(items, "");
    expect(featured?.id).toBe("1");
    expect(rows.map((r) => r.id)).toEqual(["2", "3", "4"]);
    // A query that excludes the favourite leaves every match in the list.
    const filtered = vaultRows(items, "wifi");
    expect(filtered.featured).toBeNull();
    expect(filtered.rows.map((r) => r.id)).toEqual(["3"]);
    // No favourites at all: everything is a row.
    const none = vaultRows(items.map((i) => ({ ...i, favourite: false })), "");
    expect(none.featured).toBeNull();
    expect(none.rows).toHaveLength(4);
  });
});

// Part L1 (PROMPT-2026-12-30c): every async answer (reveal, copy, one-time
// code, select, list, status, unlock) is tied to the item id, the field and
// the unlock session, and ignored when any of them changed. Each test below
// failed against the pre-fix reducer (evidence in the commit message).
describe("Part L1 — late answers are tied to item, field and session", () => {
  it("a late reveal answer for item A is ignored under item B", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "revealRequest", itemId: viewA.id, field: "password", session: 1 });
    // The user switches to B while A's reveal answer is in flight.
    s = reducer(s, { type: "select", id: viewB.id, view: viewB, session: 1 });
    s = reducer(s, { type: "revealed", itemId: viewA.id, field: "password", value: "hunter2", session: 1 });
    expect(s.revealed).toBeNull();
    expect(s.selectedId).toBe(viewB.id);
  });

  it("a late reveal answer after lock is ignored", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "revealRequest", itemId: viewA.id, field: "password", session: 1 });
    s = reducer(s, { type: "locked" });
    s = reducer(s, { type: "revealed", itemId: viewA.id, field: "password", value: "hunter2", session: 1 });
    expect(s.revealed).toBeNull();
    expect(s.unlocked).toBe(false);
  });

  it("a reveal answer that no longer matches the pending field is ignored (latest intent wins)", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "revealRequest", itemId: viewA.id, field: "password", session: 1 });
    s = reducer(s, { type: "revealRequest", itemId: viewA.id, field: "cvv", session: 1 });
    // The password answer arrives after the user already asked for the CVV.
    s = reducer(s, { type: "revealed", itemId: viewA.id, field: "password", value: "hunter2", session: 1 });
    expect(s.revealed).toBeNull();
    // The CVV answer still matches and is applied.
    s = reducer(s, { type: "revealed", itemId: viewA.id, field: "cvv", value: "123", session: 1 });
    expect(s.revealed).toEqual({ itemId: viewA.id, field: "cvv", value: "123" });
  });

  it("a reveal answer without a matching request is ignored", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "revealed", itemId: viewA.id, field: "password", value: "hunter2", session: 1 });
    expect(s.revealed).toBeNull();
  });

  it("a late copy answer after lock is ignored", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "locked" });
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "hunter2", field: "password", session: 1 });
    expect(s.clipboard).toBeNull();
  });

  it("a late copy answer for item A is ignored under item B", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "select", id: viewB.id, view: viewB, session: 1 });
    s = reducer(s, { type: "copied", itemId: viewA.id, value: "hunter2", field: "password", session: 1 });
    expect(s.clipboard).toBeNull();
  });

  it("a late select answer after lock does not leave the lock screen", () => {
    let s = reducer(initialState, { type: "status", configured: true, unlocked: false, session: 0 });
    s = reducer(s, { type: "unlocked", items: [], session: 0 });
    s = reducer(s, { type: "locked" });
    s = reducer(s, { type: "select", id: viewA.id, view: viewA, session: 1 });
    expect(s.screen).toBe("unlock");
    expect(s.selectedId).toBeNull();
    expect(s.itemView).toBeNull();
  });

  it("a select answer from an older unlock session is ignored", () => {
    let s = unlockedWithA(); // session 1
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "unlocked", items: [], session: 2 }); // session 3
    s = reducer(s, { type: "select", id: viewA.id, view: viewA, session: 1 });
    expect(s.selectedId).toBeNull();
    expect(s.screen).toBe("vault");
  });

  it("a late list answer after lock does not refill the item list", () => {
    let s = reducer(initialState, { type: "unlocked", items: [], session: 0 });
    s = reducer(s, { type: "locked" });
    s = reducer(s, {
      type: "items",
      items: [{ id: "1", kind: "login", title: "GitHub", favourite: false, username: null }],
      session: 1,
    });
    expect(s.items).toHaveLength(0);
  });

  it("a late one-time-code answer for item A is ignored under item B", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "select", id: viewB.id, view: viewB, session: 1 });
    s = reducer(s, { type: "totp", itemId: viewA.id, value: "123456", session: 1 });
    expect(s.totp).toBeNull();
  });

  it("a late one-time-code answer after lock is ignored", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "locked" });
    s = reducer(s, { type: "totp", itemId: viewA.id, value: "123456", session: 1 });
    expect(s.totp).toBeNull();
  });

  it("a late status answer cannot move the screen backwards after an unlock", () => {
    let s = reducer(initialState, { type: "unlocked", items: [], session: 0 }); // session 1
    s = reducer(s, { type: "status", configured: true, unlocked: false, session: 0 });
    expect(s.unlocked).toBe(true);
    expect(s.screen).toBe("vault");
  });

  it("a duplicate unlock answer from the same request session is ignored", () => {
    let s = reducer(initialState, { type: "unlocked", items: [], session: 0 }); // session 1
    s = reducer(s, { type: "unlocked", items: [], session: 0 });
    expect(s.session).toBe(1);
  });
});

// Part L2: "revealed" is stored per field (a card's number, CVV and PIN are
// independent), shown only in that field, hideable again, and cleared by
// switching items, locking, navigating and the auto-lock timeout.
describe("Part L2 — revealed secrets are per field", () => {
  it("stores the item id and field with the value", () => {
    const s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    expect(s.revealed).toEqual({ itemId: viewA.id, field: "number", value: "4111 1111" });
  });

  it("revealing a second field replaces the first (one slot, latest wins)", () => {
    let s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    s = reveal(s, viewA.id, "cvv", "123");
    expect(s.revealed).toEqual({ itemId: viewA.id, field: "cvv", value: "123" });
  });

  it("hideRevealed clears the revealed value and any pending request", () => {
    let s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    s = reducer(s, { type: "revealRequest", itemId: viewA.id, field: "cvv", session: 1 });
    s = reducer(s, { type: "hideRevealed" });
    expect(s.revealed).toBeNull();
    expect(s.revealPending).toBeNull();
  });

  it("switching items clears the revealed field", () => {
    let s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    s = reducer(s, { type: "select", id: viewB.id, view: viewB, session: 1 });
    expect(s.revealed).toBeNull();
  });

  it("locking clears the revealed field (the auto-lock timeout locks)", () => {
    let s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    s = reducer(s, { type: "locked" });
    expect(s.revealed).toBeNull();
  });

  it("navigating away clears the revealed field", () => {
    let s = reveal(unlockedWithA(), viewA.id, "number", "4111 1111");
    s = reducer(s, { type: "navigate", screen: "vault" });
    expect(s.revealed).toBeNull();
  });

  it("a reveal request for a different item than the selected one is ignored", () => {
    let s = unlockedWithA();
    s = reducer(s, { type: "revealRequest", itemId: viewB.id, field: "password", session: 1 });
    expect(s.revealPending).toBeNull();
  });
});

// Part L1 (PROMPT-2027-01-01b): the lock screen could go blank because the
// late "navigate" and "shareOverview" answers were not tied to the unlock
// session. Every answer below failed against the pre-fix reducer (evidence
// in the commit message): late answers moved the screen away from the lock
// screen, refilled private data after a lock, or showed an error on it.
describe("Part L1 (2027-01-01b) — the lock screen cannot go blank", () => {
  const overview = {
    key_epoch: 1,
    members: [{ account_id: "canary-account", role: "owner", key_fingerprint: "fp" }],
  };
  const devices = [{ id: "devcanary", created_at: "2027-01-01T00:00:00Z", revoked: false, current: true }];
  const health = {
    report: { score: 1, empty: false, items: [], actions: [], roots: [], counts: {} },
    hibp: "off",
  };
  const darkSettings = {
    auto_lock_minutes: 5,
    clipboard_seconds: 10,
    theme: "dark",
    language: "en",
    hibp_enabled: false,
  };
  const kinds = [{ kind: "login", fields: [], urls: true, custom: false }];

  it("while locked, no action can move the app off the unlock screen", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "locked" }); // session 2
    const screens = [
      "vault", "detail", "editor", "generator", "import",
      "devices", "settings", "health", "share", "recovery",
    ] as const;
    for (const screen of screens) {
      expect(reducer(s, { type: "navigate", screen }).screen).toBe("unlock");
    }
    // Not even an answer carrying the current session may move it.
    expect(reducer(s, { type: "shareOverview", overview, session: 2 }).screen).toBe("unlock");
    // Unconfigured: only the onboarding screen is allowed.
    const fresh = reducer(initialState, { type: "navigate", screen: "settings" });
    expect(fresh.screen).toBe("onboarding");
  });

  it("lock clears shareOverview, devices, health, importResult, query and the editor selection", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "shareOverview", overview, session: 1 });
    s = reducer(s, { type: "devices", devices, session: 1 });
    s = reducer(s, { type: "health", view: null, loading: true, session: 1 });
    s = reducer(s, { type: "health", view: health, session: 1 });
    s = reducer(s, { type: "importResult", result: { imported: 2, skipped: 0 }, session: 1 });
    s = reducer(s, { type: "query", query: "github" });
    s = reducer(s, { type: "activeIndex", index: 3 });
    s = reducer(s, { type: "select", id: viewA.id, view: viewA, session: 1 });
    s = reducer(s, { type: "locked" });
    expect(s.shareOverview).toBeNull();
    expect(s.devices).toEqual([]);
    expect(s.health).toBeNull();
    expect(s.healthLoading).toBe(false);
    expect(s.importResult).toBeNull();
    expect(s.query).toBe("");
    expect(s.activeIndex).toBe(0);
    expect(s.itemView).toBeNull();
    expect(s.selectedId).toBeNull();
  });

  it("a late shareOverview answer after lock is ignored, even with the current session", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "shareOverview", overview, session: 1 });
    expect(s.shareOverview).toBeNull();
    // Vault data never enters the state while locked, whatever the session.
    s = reducer(s, { type: "shareOverview", overview, session: 2 });
    expect(s.shareOverview).toBeNull();
    expect(s.screen).toBe("unlock");
  });

  it("late devices, health and importResult answers after lock are ignored", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "devices", devices, session: 1 });
    s = reducer(s, { type: "health", view: health, session: 1 });
    s = reducer(s, { type: "importResult", result: { imported: 1, skipped: 0 }, session: 1 });
    expect(s.devices).toEqual([]);
    expect(s.health).toBeNull();
    expect(s.importResult).toBeNull();
  });

  it("a late settings or kinds answer after lock is ignored; a current-session one still applies while locked (bootstrap)", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "settings", settings: darkSettings, session: 1 });
    expect(s.settings.theme).not.toBe("dark");
    s = reducer(s, { type: "kinds", kinds, session: 1 });
    expect(s.kinds).toEqual([]);
    // Bootstrap fetched settings before any lock: its answer carries the
    // session that was current then and must still apply (theme on the lock
    // screen), but it cannot move the screen.
    s = reducer(s, { type: "settings", settings: darkSettings, session: 2 });
    expect(s.settings.theme).toBe("dark");
    expect(s.screen).toBe("unlock");
    s = reducer(s, { type: "kinds", kinds, session: 2 });
    expect(s.kinds).toHaveLength(1);
    expect(s.screen).toBe("unlock");
  });

  it("a late error after lock is ignored; a current-session error (wrong password) still shows", () => {
    let s = unlockedConfigured();
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "error", message: "late failure", session: 1 });
    expect(s.error).toBeNull();
    s = reducer(s, { type: "error", message: "wrong password", session: 2 });
    expect(s.error).toBe("wrong password");
    expect(s.screen).toBe("unlock");
  });

  it("a late navigate with a stale session is ignored after a re-unlock", () => {
    let s = unlockedConfigured(); // session 1
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "unlocked", items: [], session: 2 }); // session 3
    s = reducer(s, { type: "navigate", screen: "share", session: 1 });
    expect(s.screen).toBe("vault");
    // Sync menu clicks carry no session and still work while unlocked.
    s = reducer(s, { type: "navigate", screen: "settings" });
    expect(s.screen).toBe("settings");
  });

  it("a stale navigate cannot wipe a fresh error", () => {
    let s = unlockedConfigured(); // session 1
    s = reducer(s, { type: "locked" }); // session 2
    s = reducer(s, { type: "unlocked", items: [], session: 2 }); // session 3
    s = reducer(s, { type: "error", message: "fresh", session: 3 });
    s = reducer(s, { type: "navigate", screen: "vault", session: 1 });
    expect(s.error).toBe("fresh");
    expect(s.screen).toBe("vault");
  });
});
