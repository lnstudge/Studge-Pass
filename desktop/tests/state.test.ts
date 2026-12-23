import { describe, expect, it } from "vitest";
import { filterItems, initialState, reducer, CLIPBOARD_SECONDS, type UiState } from "../src/lib/state";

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
});
