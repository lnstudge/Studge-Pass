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

const base = JSON.parse(
  readFileSync(new URL("../manifest.base.json", import.meta.url), "utf-8"),
) as { permissions: string[] };
const chrome = JSON.parse(
  readFileSync(new URL("../manifest.chrome.json", import.meta.url), "utf-8"),
) as { permissions?: string[] };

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
});
