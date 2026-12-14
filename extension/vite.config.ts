import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));

// One bundle per entry point. BUILD_ENTRY selects the entry:
//   background | content -> IIFE single file (content scripts are classic
//                           scripts, the MV3 service worker must be one file)
//   popup                -> the popup.html page (ES module is fine here)
// Mode "chrome" -> dist/chrome, "firefox" -> dist/firefox.
export default defineConfig(({ mode }) => {
  const browser = mode === "firefox" ? "firefox" : "chrome";
  const entry = process.env.BUILD_ENTRY ?? "popup";
  const outDir = `dist/${browser}`;
  const common = {
    outDir,
    emptyOutDir: entry === "background",
    target: "es2022",
    minify: true,
    assetsInlineLimit: 0,
  };
  if (entry === "popup") {
    return {
      plugins: [react()],
      build: {
        ...common,
        rollupOptions: {
          input: { popup: resolve(here, "src/popup/index.html") },
          output: {
            entryFileNames: "popup.js",
            chunkFileNames: "chunks/[name].js",
            assetFileNames: "assets/[name][extname]",
          },
        },
      },
      test: {
        environment: "node",
        include: ["tests/**/*.test.{ts,tsx}"],
      },
    };
  }
  return {
    plugins: [react()],
    build: {
      ...common,
      lib: {
        entry: resolve(here, `src/${entry}.ts`),
        formats: ["iife"],
        name: entry,
        fileName: () => `${entry}.js`,
      },
      rollupOptions: {
        output: {
          assetFileNames: "assets/[name][extname]",
        },
      },
    },
    test: {
      environment: "node",
      include: ["tests/**/*.test.{ts,tsx}"],
    },
  };
});
