// Builds the animated project-status card shown in README.md.
//
//   1. Edit docs/status/progress.json (percentages, date, areas).
//   2. Run: node tools/build-progress.mjs
//
// Output: four SVGs in docs/status/ (light and dark, wide and compact) and the
// block between the progress markers in README.md. `--check` writes nothing and
// fails if any of those are out of date. No dependencies, no network access.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const path = (p) => fileURLToPath(new URL(p, root));
const read = (p) => readFileSync(path(p), "utf8").replaceAll("\r\n", "\n");

const STATES = ["built", "active", "designed", "todo"];
const data = JSON.parse(read("docs/status/progress.json"));
for (const key of ["beta", "full"]) {
  if (!Number.isInteger(data[key]) || data[key] < 0 || data[key] > 100) {
    throw new Error(`progress.json: "${key}" must be a whole number from 0 to 100`);
  }
}
if (!/^\d{4}-\d{2}-\d{2}$/.test(data.updated) || Number.isNaN(Date.parse(data.updated))) {
  throw new Error('progress.json: "updated" must be a date like 2026-12-24');
}
for (const a of data.areas) {
  if (!STATES.includes(a.state)) {
    throw new Error(`progress.json: "${a.name}" has state "${a.state}"; use ${STATES.join(", ")}`);
  }
}
const updated = new Intl.DateTimeFormat("en-GB", {
  day: "numeric", month: "long", year: "numeric", timeZone: "UTC",
}).format(new Date(data.updated));

// Colours come from the design tokens, so the card follows the apps.
const css = read("design/src/styles/tokens.css");
const token = (name) => {
  const m = css.match(new RegExp(`--brand-${name}: (#[0-9a-f]{6});`));
  if (!m) throw new Error(`design token --brand-${name} not found`);
  return m[1];
};
const themes = {
  dark: {
    bg: token("base"), bow: token("lift"), blank: token("lift"), line: token("line"),
    fg: token("white"), muted: token("ash"), accent: token("lime"), onAccent: token("ink"),
    sheen: token("pure"), sheenOpacity: 0.75, groove: 0.16,
  },
  light: {
    bg: token("paper"), bow: token("ink"), blank: token("edge"), line: token("edge"),
    fg: token("ink"), muted: token("slate"), accent: token("green"), onAccent: token("pure"),
    sheen: token("lime"), sheenOpacity: 0.7, groove: 0.3,
  },
};

const font = readFileSync(path("design/fonts/Geist-Variable-Latin.woff2")).toString("base64");
const logo = read("design/brand/monochrome/logo-dark.svg").match(/<circle cx="36".*?(?=<\/g>)/s)[0];

const esc = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const n = (v) => Number(v.toFixed(2));

/** The blade of a key: straight lower edge, bitting cut into the upper edge. */
function bladePath(x, y, w, h, scale, cuts) {
  const depths = [11, 19, 7, 15, 21, 9, 17, 6, 20, 12];
  const pitch = 40 * scale;
  const tip = h / 2;
  let d = `M${x} ${y}`;
  if (cuts) {
    for (let i = 0; ; i++) {
      const c = x + pitch * (i + 0.9);
      if (c + pitch / 2 > x + w - tip) break;
      const depth = depths[i % depths.length] * scale;
      const flat = 5 * scale;
      d += `L${n(c - flat - depth * 0.6)} ${y}L${n(c - flat)} ${n(y + depth)}L${n(c + flat)} ${n(y + depth)}L${n(c + flat + depth * 0.6)} ${y}`;
    }
  }
  return `${d}L${n(x + w - tip)} ${y}Q${n(x + w - tip * 0.4)} ${y} ${x + w} ${n(y + h * 0.5)}Q${n(x + w - tip * 0.4)} ${y + h} ${n(x + w - tip)} ${y + h}L${x} ${y + h}Z`;
}

/** 0%, 1%, ... value%, stacked so that sliding the stack counts up. */
function counter(id, value, x, y, size, anchor, fill) {
  const step = Math.ceil(size * 1.3);
  const rows = Array.from({ length: value + 1 }, (_, i) =>
    `<text y="${(i - value) * step}">${i}%</text>`).join("");
  const top = y - size;
  return {
    css: `@keyframes ${id}{from{transform:translateY(${value * step}px)}}.${id}{animation:${id} var(--grow)}`,
    svg: `<clipPath id="${id}-w"><rect x="${anchor === "end" ? x - size * 3 : x}" y="${n(top)}" width="${size * 3}" height="${step}"/></clipPath>` +
      `<g clip-path="url(#${id}-w)"><g transform="translate(${x} ${y})" font-size="${size}" font-weight="600" letter-spacing="-.03em" text-anchor="${anchor}" fill="${fill}"><g class="${id}">${rows}</g></g></g>`,
  };
}

function glyph(state, x, y, t) {
  if (state === "built") {
    return `<circle cx="${x}" cy="${y}" r="8" fill="${t.accent}"/><path d="M${x - 3.6} ${y + 0.2}l2.5 2.6l4.8-5.2" fill="none" stroke="${t.onAccent}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>`;
  }
  if (state === "active") {
    return `<circle cx="${x}" cy="${y}" r="7.1" fill="none" stroke="${t.accent}" stroke-width="1.8"/><circle class="live" cx="${x}" cy="${y}" r="3.6" fill="${t.accent}"/>`;
  }
  const dash = state === "designed" ? ' stroke-dasharray="2.6 2.98"' : "";
  return `<circle cx="${x}" cy="${y}" r="7.1" fill="none" stroke="${t.muted}" stroke-width="1.6"${dash}/>`;
}

const summary = `Studge Pass progress, estimated on ${updated}: ${data.beta}% of the way to the free beta and ${data.full}% of the full product.`;

function card(theme, compact) {
  const t = themes[theme];
  const g = compact
    ? { w: 400, pad: 20, r: 20, bow: 72, bowY: 92, bladeH: 40, scale: 0.8, num: 24 }
    : { w: 880, pad: 32, r: 26, bow: 104, bowY: 84, bladeH: 56, scale: 1.12, num: 32 };
  const right = g.w - g.pad;
  const bladeX = g.pad + g.bow - 6;
  const bladeW = right - bladeX;
  const bladeY = g.bowY + (g.bow - g.bladeH) / 2;
  const textX = g.pad + g.bow + (compact ? 12 : 18);
  // Progress is measured on the visible blade, from the bow to the tip.
  const visX = g.pad + g.bow;
  const fill = n(((right - visX) * data.beta) / 100);
  const inside = data.beta > (compact ? 70 : 84);
  const numX = visX + fill + (inside ? -14 : 14);
  const numY = bladeY + g.bladeH / 2 + g.num * 0.36;
  const beta = counter("beta", data.beta, numX, n(numY), g.num, inside ? "end" : "start", inside ? t.onAccent : t.fg);

  const fullY = g.bowY + g.bow + (compact ? 34 : 26);
  const barX = compact ? g.pad : textX + 104;
  const barY = compact ? fullY + 14 : fullY - 9;
  const barW = (compact ? right : right - 62) - barX;
  const full = counter("full", data.full, right, fullY, compact ? 17 : 20, "end", t.fg);

  const top = compact ? barY + 42 : fullY + 34;
  const rowH = compact ? 50 : 42;
  const cols = compact ? 1 : 2;
  const gap = 40;
  const colW = (g.w - 2 * g.pad - gap * (cols - 1)) / cols;
  const perCol = Math.ceil(data.areas.length / cols);
  const rows = data.areas.map((a, i) => {
    const x = g.pad + Math.floor(i / perCol) * (colW + gap);
    const y = top + (i % perCol) * rowH;
    const mid = y + rowH / 2;
    const rule = `<path d="M${x} ${y}h${colW}" stroke="${t.line}"/>`;
    const name = `font-size="15" font-weight="500" fill="${t.fg}"`;
    const note = `font-size="13" fill="${t.muted}"`;
    return rule + glyph(a.state, x + 9, mid, t) + (compact
      ? `<text x="${x + 30}" y="${mid - 3}" ${name}>${esc(a.name)}</text><text x="${x + 30}" y="${mid + 15}" ${note}>${esc(a.note)}</text>`
      : `<text x="${x + 30}" y="${mid + 5}" ${name}>${esc(a.name)}</text><text x="${x + colW}" y="${mid + 5}" text-anchor="end" ${note}>${esc(a.note)}</text>`);
  }).join("\n");
  const h = top + perCol * rowH + (compact ? 12 : 18);

  const sheenW = compact ? 60 : 110;
  const logoS = (g.bow * 0.68) / 256;
  const logoOff = (g.bow - 256 * logoS) / 2;
  const estimate = `Estimates, updated ${updated}`;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${g.w}" height="${h}" viewBox="0 0 ${g.w} ${h}" role="img" aria-label="${esc(summary)}">
<title>${esc(summary)}</title>
<!-- Generated by tools/build-progress.mjs from docs/status/progress.json. Do not edit by hand. Geist font: SIL OFL 1.1, see design/fonts/OFL-Geist.txt. -->
<style>
@font-face{font-family:Geist;src:url(data:font/woff2;base64,${font}) format("woff2");font-weight:100 900}
svg{--grow:2.4s cubic-bezier(.22,1,.36,1) .3s backwards}
text{font-family:Geist,ui-sans-serif,system-ui,sans-serif;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
@keyframes grow{from{transform:scaleX(0)}}
@keyframes ride{from{transform:translateX(${-fill}px)}}
@keyframes sheen{0%,8%{transform:translateX(0)}42%,100%{transform:translateX(${n(fill + sheenW * 2)}px)}}
@keyframes live{50%{opacity:.3}}
.grow{animation:grow var(--grow)}
.ride{animation:ride var(--grow)}
.sheen{animation:sheen 5s ease-in-out 2.4s infinite}
.live{animation:live 2.4s ease-in-out infinite}
${beta.css}
${full.css}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style>
<defs>
<clipPath id="done"><rect x="0" y="0" width="${fill}" height="${h}" class="grow"/></clipPath>
<clipPath id="blade"><path d="${bladePath(bladeX, bladeY, bladeW, g.bladeH, g.scale, true)}"/></clipPath>
<linearGradient id="shine"><stop offset="0" stop-color="${t.sheen}" stop-opacity="0"/><stop offset=".5" stop-color="${t.sheen}" stop-opacity="${t.sheenOpacity}"/><stop offset="1" stop-color="${t.sheen}" stop-opacity="0"/></linearGradient>
</defs>
<rect x=".5" y=".5" width="${g.w - 1}" height="${h - 1}" rx="${g.r}" fill="${t.bg}" stroke="${t.line}"/>
<text x="${g.pad}" y="${compact ? 40 : 48}" font-size="${compact ? 20 : 22}" font-weight="600" style="letter-spacing:-.03em" fill="${t.fg}">Building Studge Pass</text>
<text x="${compact ? g.pad : right}" y="${compact ? 62 : 48}" ${compact ? "" : 'text-anchor="end" '}font-size="13" fill="${t.muted}">${estimate}</text>
<path d="${bladePath(bladeX, bladeY, bladeW, g.bladeH, g.scale, false)}" fill="${t.blank}"/>
<g transform="translate(${visX} 0)"><g clip-path="url(#done)"><g transform="translate(${-visX} 0)">
<rect x="${visX}" y="${bladeY - 1}" width="${bladeW}" height="${g.bladeH + 2}" fill="${t.bg}"/>
<g clip-path="url(#blade)">
<rect x="${bladeX}" y="${bladeY}" width="${bladeW}" height="${g.bladeH}" fill="${t.accent}"/>
<rect x="${bladeX}" y="${n(bladeY + g.bladeH * 0.68)}" width="${bladeW}" height="${compact ? 3 : 4}" fill="${t.onAccent}" opacity="${t.groove}"/>
<g class="sheen"><rect x="${visX - sheenW * 1.5}" y="${bladeY}" width="${sheenW}" height="${g.bladeH}" fill="url(#shine)" transform="translate(${n(bladeY * 0.36)} 0) skewX(-20)"/></g>
</g></g></g></g>
<rect x="${g.pad}" y="${g.bowY}" width="${g.bow}" height="${g.bow}" rx="${compact ? 20 : 28}" fill="${t.bow}"/>
<g transform="translate(${n(g.pad + logoOff)} ${n(g.bowY + logoOff)}) scale(${n(logoS * 1000) / 1000})" fill="${token("white")}">${logo}</g>
<text x="${textX}" y="${n(bladeY - (compact ? 8 : 10))}" font-size="${compact ? 14 : 15}" font-weight="500" fill="${t.fg}">Free beta</text>
<g class="ride">${beta.svg}</g>
<text x="${compact ? g.pad : textX}" y="${fullY}" font-size="${compact ? 14 : 15}" font-weight="500" fill="${t.fg}">Full product</text>
<rect x="${barX}" y="${barY}" width="${barW}" height="8" rx="4" fill="${t.blank}"/>
<g transform="translate(${barX} ${barY})"><rect width="${n((barW * data.full) / 100)}" height="8" rx="4" fill="${t.accent}" class="grow"/></g>
${full.svg}
${rows}
</svg>
`;
}

const START = "<!-- progress:start (generated by tools/build-progress.mjs) -->";
const END = "<!-- progress:end -->";
const words = { built: "Built", active: "In progress", designed: "Designed", todo: "Not started" };
const block = `${START}
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/status/progress-compact-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/status/progress-compact-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/status/progress-dark.svg">
  <img src="docs/status/progress-light.svg" width="880" alt="${esc(summary)}">
</picture>

<details>
<summary>Status by area, as text</summary>

| Area | Stage | Details |
| --- | --- | --- |
${data.areas.map((a) => `| ${a.name} | ${words[a.state]} | ${a.note} |`).join("\n")}

</details>
${END}`;

const readme = read("README.md");
const [from, to] = [readme.indexOf(START), readme.indexOf(END)];
if (from < 0 || to < from) throw new Error("README.md: progress markers not found");

const outputs = {
  "README.md": readme.slice(0, from) + block + readme.slice(to + END.length),
  "docs/status/progress-dark.svg": card("dark", false),
  "docs/status/progress-light.svg": card("light", false),
  "docs/status/progress-compact-dark.svg": card("dark", true),
  "docs/status/progress-compact-light.svg": card("light", true),
};

if (process.argv.includes("--check")) {
  const stale = Object.keys(outputs).filter((p) => {
    try { return read(p) !== outputs[p]; } catch { return true; }
  });
  if (stale.length) {
    console.error(`Out of date: ${stale.join(", ")}\nRun: node tools/build-progress.mjs`);
    process.exit(1);
  }
  console.log("Progress card is up to date.");
} else {
  for (const [p, body] of Object.entries(outputs)) writeFileSync(path(p), body);
  console.log(`Wrote ${Object.keys(outputs).join(", ")}`);
}
