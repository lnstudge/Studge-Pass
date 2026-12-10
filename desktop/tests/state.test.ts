import { describe, expect, it } from "vitest";
import { initialState, reducer, CLIPBOARD_SECONDS, type UiState } from "../src/lib/state";

describe("ui state machine", () => {
  it("starts locked and unconfigured", () => {
    expect(initialState.unlocked).toBe(false);
    expect(initialState.configured).toBe(false);
  });

  it("unlock moves to the vault screen with items", () => {
    const s = reducer(initialState, {
      type: "unlocked",
      items: [{ id: "ab".repeat(16), kind: "login", title: "Example" }],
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
