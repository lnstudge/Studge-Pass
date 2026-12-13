// Builds the three extension bundles (background, content, popup) with Vite.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..");
const mode = process.argv[2] === "firefox" ? "firefox" : "chrome";

for (const entry of ["background", "content", "injected", "popup"]) {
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
