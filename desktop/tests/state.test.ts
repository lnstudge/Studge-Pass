import { describe, expect, it } from "vitest";
import { filterItems, initialState, reducer, vaultRows, CLIPBOARD_SECONDS, type UiState } from "../src/lib/state";

describe("ui state machine", () => {
  it("starts locked and unconfigured", () => {
    expect(initialState.unlocked).toBe(false);
    expect(initialState.configured).toBe(false);
  });

  it("unlock moves to the vault screen with items", () => {
    const s = reducer(initialState, {
      type: "unlocked",
      items: [{ id: "ab".repeat(16), kind: "login", title: "Example", favourite: false }],
    });
    expect(s.unlocked).toBe(true);
    expect(s.screen).toBe("vault");
    expect(s.items).toHaveLength(1);
  });

  it("lock wipes revealed values and the clipboard", () => {
    let s: UiState = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "revealed", value: "hunter2" });
    s = reducer(s, { type: "copied", value: "hunter2", field: "password" });
    expect(s.revealed).toBe("hunter2");
    expect(s.clipboard?.value).toBe("hunter2");
    s = reducer(s, { type: "locked" });
    expect(s.unlocked).toBe(false);
    expect(s.revealed).toBeNull();
    expect(s.clipboard).toBeNull();
  });

  it("clipboard countdown clears the value at zero", () => {
    let s: UiState = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "copied", value: "secret", field: "password" });
    expect(s.clipboard?.secondsLeft).toBe(CLIPBOARD_SECONDS);
    for (let i = 0; i < CLIPBOARD_SECONDS; i++) s = reducer(s, { type: "tick" });
    expect(s.clipboard).toBeNull();
  });

  it("clearSecrets drops revealed and clipboard values", () => {
    let s: UiState = reducer(initialState, { type: "revealed", value: "x" });
    s = reducer(s, { type: "copied", value: "x", field: "pin" });
    s = reducer(s, { type: "clearSecrets" });
    expect(s.revealed).toBeNull();
    expect(s.clipboard).toBeNull();
  });
});

describe("phase 7 flows", () => {
  it("filterItems matches title and kind, case-insensitively", () => {
    const items = [
      { id: "ab".repeat(16), kind: "login", title: "Demo Bank", favourite: false },
      { id: "cd".repeat(16), kind: "note", title: "PAN card", favourite: false },
    ];
    expect(filterItems(items, "demo")).toHaveLength(1);
    expect(filterItems(items, "NOTE")).toHaveLength(1);
    expect(filterItems(items, "")).toHaveLength(2);
    expect(filterItems(items, "zzz")).toHaveLength(0);
  });

  it("navigate switches screens and clears error/importResult", () => {
    let s: UiState = reducer(initialState, { type: "error", message: "boom" });
    s = reducer(s, { type: "importResult", result: { imported: 2, skipped: 0 } });
    s = reducer(s, { type: "navigate", screen: "settings" });
    expect(s.screen).toBe("settings");
    expect(s.error).toBeNull();
    expect(s.importResult).toBeNull();
  });

  it("lock also wipes totp and itemView", () => {
    let s: UiState = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "totp", value: "123456" });
    s = reducer(s, {
      type: "select",
      id: "ab".repeat(16),
      view: { id: "ab".repeat(16), kind: "login", title: "x", favourite: false, tags: [], fields: [], urls: [], custom: [], has_totp: true },
    });
    s = reducer(s, { type: "locked" });
    expect(s.totp).toBeNull();
    expect(s.itemView).toBeNull();
    expect(s.selectedId).toBeNull();
  });

  it("copied uses the configured clipboard seconds", () => {
    const withSettings = reducer(initialState, {
      type: "settings",
      settings: { auto_lock_minutes: 5, clipboard_seconds: 10, theme: "system", language: "en", hibp_enabled: false },
    });
    const s = reducer(withSettings, { type: "copied", value: "v", field: "password" });
    expect(s.clipboard?.secondsLeft).toBe(10);
  });

  // L4: changing the item clears the details column at once — a revealed
  // secret or TOTP code of item A must never show for item B.
  it("changing the item clears revealed secrets and the TOTP code at once", () => {
    const viewA = { id: "aa".repeat(16), kind: "login", title: "A", favourite: false, tags: [], fields: [], urls: [], custom: [], has_totp: true };
    const viewB = { id: "bb".repeat(16), kind: "login", title: "B", favourite: false, tags: [], fields: [], urls: [], custom: [], has_totp: false };
    let s: UiState = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "select", id: viewA.id, view: viewA });
    s = reducer(s, { type: "revealed", value: "hunter2" });
    s = reducer(s, { type: "totp", value: "123456" });
    expect(s.revealed).toBe("hunter2");
    s = reducer(s, { type: "select", id: viewB.id, view: viewB });
    expect(s.selectedId).toBe(viewB.id);
    expect(s.itemView?.id).toBe(viewB.id);
    expect(s.revealed).toBeNull();
    expect(s.totp).toBeNull();
  });

  // L4 defence in depth: navigating away also drops revealed secrets.
  it("navigate clears revealed secrets and the TOTP code", () => {
    let s: UiState = reducer(initialState, { type: "unlocked", items: [] });
    s = reducer(s, { type: "revealed", value: "hunter2" });
    s = reducer(s, { type: "totp", value: "123456" });
    s = reducer(s, { type: "navigate", screen: "settings" });
    expect(s.revealed).toBeNull();
    expect(s.totp).toBeNull();
  });

  // Desktop layout: the first favourite becomes the hero card and is not
  // repeated in the list; keyboard indices must line up with these rows.
  it("vaultRows splits the first favourite into the hero card", () => {
    const items = [
      { id: "1", kind: "login", title: "GitHub", favourite: true },
      { id: "2", kind: "login", title: "Google", favourite: false },
      { id: "3", kind: "note", title: "Wifi words", favourite: false },
      { id: "4", kind: "login", title: "Figma", favourite: true },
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
