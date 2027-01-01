// Merges manifest.base.json with the browser-specific manifest into
// dist/<browser>/manifest.json and copies the icons.
import { mkdirSync, readFileSync, writeFileSync, cpSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..");
const browser = process.argv[2];
if (browser !== "chrome" && browser !== "firefox") {
  throw new Error("usage: node scripts/copy-manifest.mjs <chrome|firefox>");
}

const base = JSON.parse(readFileSync(join(ext, "manifest.base.json"), "utf8"));
const specific = JSON.parse(readFileSync(join(ext, `manifest.${browser}.json`), "utf8"));
// Shallow merge, but permissions arrays are unioned: a browser-specific
// manifest may add permissions (Chrome adds "offscreen" for the S3 C5
// clipboard document) without replacing the base set.
const manifest = {
  ...base,
  ...specific,
  permissions: [...new Set([...(base.permissions ?? []), ...(specific.permissions ?? [])])],
};

const dist = join(ext, "dist", browser);
mkdirSync(join(dist, "icons"), { recursive: true });
mkdirSync(join(dist, "assets"), { recursive: true });
// The wasm binary is not a Vite asset reference in the IIFE lib build; copy it
// where background.js expects it (chrome.runtime.getURL("assets/...")).
cpSync(
  join(ext, "src", "wasm", "studge_core_wasm_bg.wasm"),
  join(dist, "assets", "studge_core_wasm_bg.wasm"),
);
writeFileSync(join(dist, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
cpSync(join(ext, "icons"), join(dist, "icons"), { recursive: true });
// Vite keeps the input's relative path; the manifest expects popup.html at
// the root.
let html = readFileSync(join(dist, "src", "popup", "index.html"), "utf8");
// Vite adds `crossorigin` to module scripts; on chrome-extension:// pages
// that makes Chromium fail the load with "Invalid base URL", so strip it.
html = html.replaceAll(" crossorigin", "");
writeFileSync(join(dist, "popup.html"), html);
rmSync(join(dist, "src"), { recursive: true, force: true });
// S3 C5: the Chrome offscreen clipboard document (reason CLIPBOARD) — a
// static page loading the IIFE offscreen.js bundle. Firefox does not build
// or reference it (its background page uses navigator.clipboard directly).
if (browser === "chrome") {
  cpSync(join(ext, "src", "offscreen.html"), join(dist, "offscreen.html"));
}
console.log(`manifest + icons + popup.html copied to dist/${browser}/`);
