// Loads the wasm-bindgen build of studge-core (built by scripts/build-wasm.mjs
// into src/wasm/). The .wasm asset path is resolved via chrome.runtime.getURL
// so it works identically in the module service worker, the popup and the
// IIFE content bundle (import.meta.url is unreliable in non-module bundles).
import init, * as core from "../wasm/studge_core_wasm.js";

let ready: Promise<typeof core> | undefined;

export function loadCore(): Promise<typeof core> {
  ready ??= init(chrome.runtime.getURL("assets/studge_core_wasm_bg.wasm")).then(() => core);
  return ready;
}

export type Core = typeof core;
