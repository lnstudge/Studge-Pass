// Builds the extension bundles (background, content, injected, popup, and
// on Chrome the offscreen clipboard document) with Vite.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..");
const mode = process.argv[2] === "firefox" ? "firefox" : "chrome";

// S3 C5: the offscreen clipboard document exists only on Chrome (Firefox
// background pages use navigator.clipboard directly).
const entries = ["background", "content", "injected", "popup"];
if (mode === "chrome") entries.push("offscreen");

for (const entry of entries) {
  execFileSync(
    process.execPath,
    [join(ext, "node_modules", "vite", "bin", "vite.js"), "build", "--mode", mode],
    {
      cwd: ext,
      stdio: "inherit",
      env: { ...process.env, BUILD_ENTRY: entry },
    },
  );
}
console.log(`built background/content/popup into dist/${mode}/`);
