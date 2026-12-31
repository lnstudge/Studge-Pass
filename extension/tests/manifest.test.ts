// S3 C3: the popup's compare-then-clear reads the clipboard back before
// wiping it, which requires the clipboardRead permission. Pin it here so a
// manifest regression cannot silently disable the safe clear (a missing
// permission makes readText reject and the clear silently no-ops).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(
  readFileSync(new URL("../manifest.base.json", import.meta.url), "utf-8"),
) as { permissions: string[] };

describe("extension manifest permissions", () => {
  it("requests clipboardRead for the compare-then-clear", () => {
    expect(manifest.permissions).toContain("clipboardRead");
  });

  it("does not request clipboardWrite (writes need no permission in a focused popup)", () => {
    expect(manifest.permissions).not.toContain("clipboardWrite");
  });
});
