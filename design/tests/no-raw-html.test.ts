// XSS gate: no component may inject raw HTML. React escapes text by default;
// dangerouslySetInnerHTML / innerHTML / insertAdjacentHTML must never appear
// in the design system or the app (R-0701).
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const designRoot = join(here, "..");
const repoRoot = join(designRoot, "..");

function* sources(dir: string): Generator<string> {
  for (const entry of readdirSync(dir)) {
    if (["node_modules", "storybook-static", "dist", ".git", "src-tauri", "src", "generated"].includes(entry) && dir !== join(designRoot, "src")) {
      if (entry === "generated" || entry === "src-tauri") continue;
    }
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      if (["node_modules", "storybook-static", "dist", ".git"].includes(entry)) continue;
      yield* sources(path);
    } else if (/\.(tsx?|jsx?)$/.test(entry)) {
      yield path;
    }
  }
}

const banned = ["dangerouslySetInnerHTML", ".innerHTML", "insertAdjacentHTML", "document.write"];

describe("no raw HTML injection", () => {
  const files = [...sources(join(designRoot, "src")), ...sources(join(repoRoot, "desktop", "src"))];
  it("scans component sources", () => {
    expect(files.length).toBeGreaterThan(0);
  });
  for (const file of files) {
    it(`${file.split(/[\\/]/).slice(-2).join("/")} has no raw HTML sink`, () => {
      const text = readFileSync(file, "utf8");
      for (const pattern of banned) {
        expect(text.includes(pattern), `${file} contains ${pattern}`).toBe(false);
      }
    });
  }
});
