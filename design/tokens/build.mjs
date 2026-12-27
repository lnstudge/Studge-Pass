// Generates the design tokens from tokens/*.json (the single source of truth):
//   src/styles/tokens.css   CSS variables — :root (light), [data-theme="dark"]
//                           and a prefers-color-scheme media fallback
//                           (CSS via Style Dictionary's css/variables format)
//   src/generated/tokens.ts TypeScript constants (light/base + dark)
//   compose/Colors*.kt, compose/Type.kt   Jetpack Compose (Android, later phases)
// Run: pnpm --filter @studge/design build:tokens
import StyleDictionary from "style-dictionary";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

// --- tiny JSON token helpers (for the TS/KT outputs) -------------------------

function loadTokens(...files) {
  const merged = {};
  for (const file of files) {
    const json = JSON.parse(readFileSync(file, "utf8"));
    delete json.$name;
    deepMerge(merged, json);
  }
  return merged;
}

function deepMerge(into, from) {
  for (const [key, value] of Object.entries(from)) {
    // Guard against prototype pollution from token file keys (CodeQL alert).
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (value && typeof value === "object" && !("$value" in value)) {
      into[key] = deepMerge(into[key] ?? {}, value);
    } else {
      into[key] = value;
    }
  }
  return into;
}

function resolveRefs(node, root) {
  if (typeof node === "string" && node.startsWith("{") && node.endsWith("}")) {
    const path = node.slice(1, -1).split(".");
    let value = root;
    for (const key of path) value = value?.[key];
    return value?.$value ?? value;
  }
  if (Array.isArray(node)) return node.map((v) => resolveRefs(v, root));
  if (node && typeof node === "object") {
    if ("$value" in node) return resolveRefs(node.$value, root);
    const out = {};
    for (const [k, v] of Object.entries(node)) out[k] = resolveRefs(v, root);
    return out;
  }
  return node;
}

// --- Style Dictionary: CSS variables ------------------------------------------

async function css(source, selector, destination, filter) {
  const sd = new StyleDictionary({
    source,
    platforms: {
      css: {
        transformGroup: "css",
        ...(filter ? { filter } : {}),
        buildPath: join(root, ".build/"),
        files: [
          {
            destination,
            format: "css/variables",
            options: { selector, outputReferences: false },
          },
        ],
      },
    },
  });
  await sd.buildAllPlatforms();
}

mkdirSync(join(root, "src/generated"), { recursive: true });
mkdirSync(join(root, "src/styles"), { recursive: true });
mkdirSync(join(root, "compose"), { recursive: true });

// Light + base → :root.
await css([join(here, "base.json"), join(here, "light.json")], ":root", "tokens-light.css");
// Dark → explicit attribute selector (base.json is in source so {brand.*}
// references resolve; the filter keeps only the themed color.* tokens).
await css(
  [join(here, "base.json"), join(here, "dark.json")],
  '[data-theme="dark"]',
  "tokens-dark-attr.css",
  (token) => token.path[0] === "color",
);

// Assemble tokens.css: light at :root, dark under [data-theme="dark"] and,
// when no explicit theme is set, under prefers-color-scheme.
const bodyOf = (cssText, onlyColor = false) => {
  const start = cssText.indexOf("{");
  const end = cssText.lastIndexOf("}");
  return cssText
    .slice(start + 1, end)
    .split("\n")
    .filter((line) => line.trim().startsWith("--"))
    .filter((line) => !onlyColor || line.trim().startsWith("--color-"))
    .join("\n")
    .trimEnd();
};
const lightBody = bodyOf(readFileSync(join(root, ".build/tokens-light.css"), "utf8"));
const darkBody = bodyOf(readFileSync(join(root, ".build/tokens-dark-attr.css"), "utf8"), true);
const indent = (text, pad) =>
  text
    .split("\n")
    .map((line) => (line.trim() ? pad + line : line))
    .join("\n");
writeFileSync(
  join(root, "src/styles/tokens.css"),
  `/* Generated from tokens/base.json + tokens/light.json + tokens/dark.json by\n   tokens/build.mjs (Style Dictionary). Do not edit by hand. */\n\n:root {\n${lightBody}\n}\n\n/* Dark theme: designed separately in tokens/dark.json, not an inversion. */\n[data-theme="dark"] {\n${darkBody}\n}\n\n@media (prefers-color-scheme: dark) {\n  :root:not([data-theme="light"]) {\n${indent(darkBody, "    ")}\n  }\n}\n`,
);

// --- TypeScript constants ------------------------------------------------------

const all = loadTokens(join(here, "base.json"), join(here, "light.json"), join(here, "dark.json"));
const resolved = resolveRefs(all, all);
const light = loadTokens(join(here, "base.json"), join(here, "light.json"));
const dark = loadTokens(join(here, "base.json"), join(here, "dark.json"));
const tsOut =
  `// Generated from tokens/*.json by tokens/build.mjs — do not edit by hand.\n` +
  `export const tokens = ${JSON.stringify(resolveRefs(light, light), null, 2)} as const;\n\n` +
  `export const darkColor = ${JSON.stringify(resolveRefs(dark, dark).color, null, 2)} as const;\n`;
writeFileSync(join(root, "src/generated/tokens.ts"), tsOut);

// --- Jetpack Compose -----------------------------------------------------------

const argb = (hex) => {
  const h = String(hex).replace("#", "");
  // 8-digit hex carries alpha as the LAST byte (CSS #RRGGBBAA); Compose
  // Color(Long) is 0xAARRGGBB, so the alpha byte moves to the front.
  // 6-digit hex is opaque (0xFF alpha).
  if (h.length === 8) {
    return `0x${(h.slice(6, 8) + h.slice(0, 6)).toUpperCase()}`;
  }
  return `0xFF${h.slice(0, 6).toUpperCase()}`;
};
const camel = (path) =>
  path
    .map((p, i) => (i === 0 ? p : p.replace(/(^|-)(\w)/g, (_, __, c) => c.toUpperCase())))
    .join("")
    .replace(/^\d/, (d) => `n${d}`);

function ktColors(tokens, objectName, header) {
  const lines = [];
  let needsColor = false;
  let needsDp = false;
  let needsSp = false;
  const walk = (node, path) => {
    for (const [key, value] of Object.entries(node)) {
      // Skip token metadata keys ($type, $value, $name) — they are not tokens.
      if (key.startsWith("$")) continue;
      if (value && typeof value === "object") walk(value, [...path, key]);
      else if (typeof value === "string" && value.startsWith("#")) {
        needsColor = true;
        lines.push(`    val ${camel([...path, key])} = Color(${argb(value)})`);
      } else if (typeof value === "string" && /^\d+(?:\.\d+)?px$/.test(value)) {
        // Dimensions: font sizes are sp (scaled for accessibility), everything
        // else (space, radius, breakpoints) is dp.
        const num = value.replace(/px$/, "");
        if (path[0] === "font" && path[1] === "size") {
          needsSp = true;
          lines.push(`    val ${camel([...path, key])} = ${num}.sp`);
        } else {
          needsDp = true;
          lines.push(`    val ${camel([...path, key])} = ${num}.dp`);
        }
      } else if (typeof value === "string" && /^\d+$/.test(value)) {
        lines.push(`    val ${camel([...path, key])} = ${value}`);
      } else if (typeof value === "string" && /^\d+\.\d+$/.test(value)) {
        lines.push(`    val ${camel([...path, key])} = ${value}`);
      } else if (typeof value === "string") {
        lines.push(`    val ${camel([...path, key])} = ${JSON.stringify(value)}`);
      }
    }
  };
  walk(tokens, []);
  const imports = [];
  if (needsColor) imports.push("import androidx.compose.ui.graphics.Color");
  if (needsDp) imports.push("import androidx.compose.ui.unit.dp");
  if (needsSp) imports.push("import androidx.compose.ui.unit.sp");
  return `${header}\npackage com.studge.pass.design\n\n${imports.join("\n")}\n\nobject ${objectName} {\n${lines.join("\n")}\n}\n`;
}

writeFileSync(
  join(root, "compose/Colors.kt"),
  ktColors(resolveRefs(light, light), "StudgeColors", "// Generated from tokens/base.json + tokens/light.json — do not edit."),
);
writeFileSync(
  join(root, "compose/ColorsDark.kt"),
  ktColors(resolveRefs(dark, dark), "StudgeColorsDark", "// Generated from tokens/dark.json — do not edit."),
);
writeFileSync(
  join(root, "compose/Type.kt"),
  ktColors({ font: resolved.font }, "StudgeType", "// Generated from tokens/base.json — do not edit."),
);

console.log("tokens built: src/styles/tokens.css, src/generated/tokens.ts, compose/Colors.kt, compose/ColorsDark.kt, compose/Type.kt");
