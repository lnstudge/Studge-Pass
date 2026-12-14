// R-0711 regression test: the isolation hook must allow exactly the commands
// registered in src-tauri/src/lib.rs — including the Phase 11 share commands —
// and throw on everything else.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = join(here, "..");

function loadHook(): (payload: unknown) => unknown {
  const source = readFileSync(join(desktopRoot, "isolation", "isolation.js"), "utf8");
  const sandbox: Record<string, unknown> = {};
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  const hook = (sandbox as { window: { __TAURI_ISOLATION_HOOK__?: unknown } }).window.__TAURI_ISOLATION_HOOK__;
  if (typeof hook !== "function") throw new Error("isolation hook not installed");
  return hook as (payload: unknown) => unknown;
}

function rustCommands(): string[] {
  const libRs = readFileSync(join(desktopRoot, "src-tauri", "src", "lib.rs"), "utf8");
  const names = [...libRs.matchAll(/commands::([a-z_]+)/g)].map((m) => m[1]);
  return [...new Set(names)].sort();
}

describe("tauri isolation hook (R-0711)", () => {
  it("allows exactly the Rust-registered commands", () => {
    const hook = loadHook();
    const rust = rustCommands();
    // Sanity: the Phase 11 share commands are registered on the Rust side.
    for (const name of [
      "share_kt_entry",
      "share_invite_create",
      "share_build_acceptance",
      "share_verify_acceptance",
      "share_safety_code",
      "share_overview",
      "share_add_member",
      "share_remove_member",
    ]) {
      expect(rust).toContain(name);
    }
    for (const cmd of rust) {
      expect(hook({ cmd }), `${cmd} must be allowed`).toEqual({ cmd });
    }
  });

  it("throws on non-allowlisted commands and malformed payloads", () => {
    const hook = loadHook();
    for (const payload of [
      { cmd: "plugin:shell|execute" },
      { cmd: "read_file" },
      { cmd: "share_overview_extra" },
      { cmd: "SHARE_OVERVIEW" },
      { cmd: 42 },
      {},
      null,
    ]) {
      expect(() => hook(payload), `payload ${JSON.stringify(payload)} must throw`).toThrow(
        "not allowed",
      );
    }
  });

  it("allowlist matches the Rust invoke_handler one-to-one", () => {
    const source = readFileSync(join(desktopRoot, "isolation", "isolation.js"), "utf8");
    const block = source.match(/ALLOWED_COMMANDS = \[([\s\S]*?)\];/);
    expect(block, "ALLOWED_COMMANDS block found").not.toBeNull();
    const js = [...(block?.[1].matchAll(/"([a-z_]+)"/g) ?? [])].map((m) => m[1]).sort();
    expect(js).toEqual(rustCommands());
  });
});
