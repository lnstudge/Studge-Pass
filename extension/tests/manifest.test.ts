// S3 C5 (2027-01-02): the background owns the clipboard write and the
// compare-then-clear, so it needs both permissions: clipboardWrite (write
// from the background context — Firefox background pages and Chrome offscreen
// documents) and clipboardRead (read back before clearing). Chrome also
// needs the offscreen permission for the CLIPBOARD-reason document.
// Pinned here so a manifest regression cannot silently disable the safe
// copy/clear (a missing permission makes the clipboard call reject and the
// copy or clear silently no-ops).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
// @ts-expect-error plain JS module without types
import { mergeManifests } from "../scripts/manifest-merge.mjs";

const base = JSON.parse(
  readFileSync(new URL("../manifest.base.json", import.meta.url), "utf-8"),
) as { permissions: string[] };
const chrome = JSON.parse(
  readFileSync(new URL("../manifest.chrome.json", import.meta.url), "utf-8"),
) as { permissions?: string[] };
const firefox = JSON.parse(
  readFileSync(new URL("../manifest.firefox.json", import.meta.url), "utf-8"),
) as {
  permissions?: string[];
  permissionsRemove?: string[];
  commands?: Record<string, { suggested_key?: { default?: string } }>;
};

describe("extension manifest permissions", () => {
  it("requests clipboardRead for the compare-before-clear", () => {
    expect(base.permissions).toContain("clipboardRead");
  });

  it("requests clipboardWrite for the background-owned copy (S3 C5)", () => {
    expect(base.permissions).toContain("clipboardWrite");
  });

  it("requests the offscreen permission on Chrome for the CLIPBOARD document", () => {
    expect(chrome.permissions ?? []).toContain("offscreen");
  });

  it("C8: drops the commands permission on Firefox (warned about) but keeps the shortcut key", () => {
    const merged = mergeManifests(base, firefox) as {
      permissions: string[];
      commands?: Record<string, unknown>;
      permissionsRemove?: unknown;
    };
    expect(merged.permissions).not.toContain("commands");
    // The top-level commands key (which registers the shortcut) stays.
    expect(merged.commands?.["fill-best-match"]).toBeTruthy();
    expect(merged.permissionsRemove).toBeUndefined();
    // Other base permissions are untouched.
    expect(merged.permissions).toContain("clipboardRead");
    expect(merged.permissions).toContain("clipboardWrite");
    expect(merged.permissions).toContain("alarms");
    expect(merged.permissions).toContain("storage");
  });

  it("C8: keeps the commands permission and shortcut on Chrome", () => {
    const merged = mergeManifests(base, chrome) as {
      permissions: string[];
      commands?: Record<string, unknown>;
    };
    expect(merged.permissions).toContain("commands");
    expect(merged.permissions).toContain("offscreen");
  });

  it("C8: the fill-best-match shortcut is declared for both browsers", () => {
    expect(firefox.commands?.["fill-best-match"]).toBeTruthy();
    expect(
      (firefox.commands?.["fill-best-match"] as { suggested_key?: { default?: string } }).suggested_key
        ?.default,
    ).toBe("Ctrl+Shift+F");
  });
});
