// Builds studge-core-wasm and runs wasm-bindgen into src/wasm/ (gitignored).
// Requires: rustup target wasm32-unknown-unknown and wasm-bindgen-cli matching
// the wasm-bindgen crate version in the workspace (0.2.130).
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const outDir = join(here, "..", "src", "wasm");

const cargo = process.env.CARGO || "cargo";
// On the founder's Windows machine the default MSVC toolchain cannot link
// helper binaries (Smart App Control blocks the unsigned MSVC linker), so
// prefer the windows-gnu toolchain there when it is installed. CI uses the
// plain stable toolchain.
function defaultToolchain() {
  if (process.env.CARGO_TOOLCHAIN) return process.env.CARGO_TOOLCHAIN;
  if (process.platform === "win32") {
    try {
      const list = execFileSync("rustup", ["toolchain", "list"], { encoding: "utf8" });
      if (list.includes("stable-x86_64-pc-windows-gnu")) return "stable-x86_64-pc-windows-gnu";
    } catch {
      /* fall through */
    }
  }
  return "stable";
}
const toolchain = [`+${defaultToolchain()}`];
const wasmTarget = "wasm32-unknown-unknown";

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

execFileSync(
  cargo,
  [...toolchain, "build", "-p", "studge-core-wasm", "--target", wasmTarget, "--release"],
  { cwd: root, stdio: "inherit" },
);

const wasmBindgen = process.env.WASM_BINDGEN || "wasm-bindgen";
const wasmInput = join(
  root,
  "target",
  wasmTarget,
  "release",
  "studge_core_wasm.wasm",
);
execFileSync(wasmBindgen, ["--target", "web", "--out-dir", outDir, wasmInput], {
  stdio: "inherit",
});
console.log("wasm bindings written to src/wasm/");
