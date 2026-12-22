// WCAG 2.2 contrast checks for every light/dark foreground/background pair in
// the token source. Body text aims for AAA (>= 7:1), UI text for AA (>= 4.5:1).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const load = (file: string) => JSON.parse(readFileSync(join(here, "..", "tokens", file), "utf8"));
const base = load("base.json");
const light = load("light.json");
const dark = load("dark.json");

function resolveAll(node: unknown, root: unknown): unknown {
  if (typeof node === "string" && node.startsWith("{") && node.endsWith("}")) {
    let value: unknown = root;
    for (const key of node.slice(1, -1).split(".")) value = (value as Record<string, unknown>)?.[key];
    return (value as { $value?: unknown })?.$value ?? value;
  }
  if (Array.isArray(node)) return node.map((v) => resolveAll(v, root));
  if (node && typeof node === "object") {
    if ("$value" in node) return resolveAll((node as { $value: unknown }).$value, root);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) out[k] = resolveAll(v, root);
    return out;
  }
  return node;
}

const lightAll = resolveAll({ ...base, ...light }, { ...base, ...light }) as {
  color: Record<string, string>;
};
const darkAll = resolveAll({ ...base, ...dark }, { ...base, ...dark }) as {
  color: Record<string, string>;
};

function luminance(hex: string): number {
  const h = hex.replace("#", "");
  const channel = (i: number) => {
    const c = parseInt(h.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4);
}

function contrast(a: string, b: string): number {
  const [l1, l2] = [luminance(a), luminance(b)];
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const pairs: [string, string, string, number][] = [
  // [label, fg token, bg token, minimum ratio]
  ["body text", "fg", "bg", 7],
  ["body text on raised", "fg", "bgRaised", 7],
  ["muted text", "fgMuted", "bg", 4.5],
  ["muted text on raised", "fgMuted", "bgRaised", 4.5],
  ["accent button label", "accentFg", "accent", 4.5],
  ["good badge label", "goodFg", "good", 4.5],
  ["warning badge label", "warningFg", "warning", 4.5],
  ["critical banner label", "criticalFg", "critical", 4.5],
  ["muted text on sunken", "fgMuted", "bgSunken", 4.5],
  ["muted text on a selected row", "fgMuted", "accentSubtle", 4.5],
  ["body text on a selected row", "fg", "accentSubtle", 7],
  ["primary hover label", "accentFg", "accentHover", 4.5],
  ["info label", "infoFg", "info", 4.5],
  ...(["accentText", "info", "good", "warning", "critical"] as const).flatMap((fg): [string, string, string, number][] => [
    [`${fg} as text`, fg, "bg", 4.5],
    [`${fg} as text on raised`, fg, "bgRaised", 4.5],
  ]),
  ["avatar initials and selected outline", "accentText", "accentSubtle", 4.5],
  ["border is visible", "border", "bg", 3],
  ["border is visible on raised", "border", "bgRaised", 3],
  ["focus ring", "focusRing", "bg", 3],
  ["focus ring on raised", "focusRing", "bgRaised", 3],
];

describe.each([
  ["light", lightAll.color],
  ["dark", darkAll.color],
])("%s theme contrast", (_name, colors) => {
  for (const [label, fgKey, bgKey, min] of pairs) {
    it(`${label} (${fgKey} on ${bgKey}) >= ${min}:1`, () => {
      const ratio = contrast(colors[fgKey], colors[bgKey]);
      expect(ratio, `${fgKey} ${colors[fgKey]} on ${bgKey} ${colors[bgKey]} = ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(min);
    });
  }
});
