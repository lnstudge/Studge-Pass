#!/usr/bin/env node
/**
 * Part L6 proof: the Tauri mock IPC (@tauri-apps/api/mocks) and the demo
 * data must NOT be in the release bundle.
 *
 * Two-sided check:
 *  1. Builds the PRODUCTION bundle (default mode) into a temp dir and scans
 *     every emitted file for demo/mocks markers — any hit fails the check.
 *  2. Builds the PREVIEW bundle (--mode preview) into another temp dir and
 *     asserts the markers ARE found there — proving the scan can actually
 *     detect them (a scan that finds nothing everywhere would prove nothing).
 *
 * Run: pnpm run verify:no-mocks   (exits non-zero on any violation)
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(fileURLToPath(new URL(".", import.meta.url)), "..");
const viteBin = join(here, "node_modules", "vite", "bin", "vite.js");

const MARKERS = [
  "STUDGE-DEMO-PREVIEW", // demoIpc.ts marker constant
  "@alexchen", // demo data user name
  "demo-only-password", // demo secret value
  "demo-only-generated",
  "842 619", // demo TOTP code
  "devPreview", // module directory name
  "preview.html", // the preview entry file name
];

function build(args, outDir) {
  const res = spawnSync(process.execPath, [viteBin, "build", ...args, "--outDir", outDir, "--emptyOutDir"], {
    cwd: here,
    encoding: "utf-8",
  });
  if (res.status !== 0) {
    console.error(`build failed (${args.join(" ")}):\n${res.stdout}\n${res.stderr}`);
    process.exit(1);
  }
}

function* walk(dir) {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) yield* walk(p);
    else yield p;
  }
}

function scan(dir) {
  const hits = [];
  const files = [...walk(dir)];
  for (const file of files) {
    const content = readFileSync(file, "utf-8");
    for (const marker of MARKERS) {
      if (content.includes(marker)) hits.push({ file, marker });
    }
  }
  return { files, hits };
}

// --- 1. production build must be clean -----------------------------------
const prodDir = mkdtempSync(join(tmpdir(), "studge-release-"));
build([], prodDir);
const prod = scan(prodDir);
let failed = false;
if (!existsSync(join(prodDir, "index.html"))) {
  console.error("FAIL: production build has no index.html");
  failed = true;
}
if (existsSync(join(prodDir, "preview.html"))) {
  console.error("FAIL: preview.html was emitted into the production build");
  failed = true;
}
for (const { file, marker } of prod.hits) {
  console.error(`FAIL: marker ${JSON.stringify(marker)} found in release output: ${file}`);
  failed = true;
}

// --- 2. preview build must contain the markers (scan sanity) --------------
const previewDir = mkdtempSync(join(tmpdir(), "studge-preview-"));
build(["--mode", "preview"], previewDir);
const preview = scan(previewDir);
const foundMarkers = new Set(preview.hits.map((h) => h.marker));
// Only string literals survive minification — module path names do not, so
// the sanity markers are the demo string constants.
for (const required of ["STUDGE-DEMO-PREVIEW", "@alexchen", "demo-only-password"]) {
  if (!foundMarkers.has(required)) {
    console.error(`FAIL: preview build does not contain ${JSON.stringify(required)} — scan is not meaningful`);
    failed = true;
  }
}

rmSync(prodDir, { recursive: true, force: true });
rmSync(previewDir, { recursive: true, force: true });

if (failed) {
  console.error("verify:no-mocks FAILED");
  process.exit(1);
}
console.log(
  `PASS: release bundle clean (${prod.files.length} files scanned, no demo/mocks markers); ` +
    `preview bundle contains the markers (${preview.hits.length} hits) — scan is meaningful.`,
);
