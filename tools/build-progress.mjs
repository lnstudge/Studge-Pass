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
const c = {
  ink: token("ink"), lift: token("lift"), line: token("line"), ash: token("ash"),
  white: token("white"), lime: token("lime"), green: token("green"),
};
// The lime panel and the dial look the same in both themes; the board changes.
const themes = {
  dark: { bg: token("base"), line: token("line"), fg: c.white, muted: c.ash, tile: token("lift"), accent: c.lime },
  light: { bg: token("paper"), line: token("edge"), fg: c.ink, muted: token("slate"), tile: token("pure"), accent: c.green },
};

const font = readFileSync(path("design/fonts/Geist-Variable-Latin.woff2")).toString("base64");
const logo = read("design/brand/monochrome/logo-dark.svg").match(/<circle cx="36".*?(?=<\/g>)/s)[0];

// 24 px line icons, drawn for this card.
const icons = {
  shield: '<path d="M12 3l7 2.6v5.6c0 4.6-2.9 8-7 9.8c-4.1-1.8-7-5.2-7-9.8V5.6z"/><path d="M9 11.8l2.2 2.2l4-4.3"/>',
  import: '<path d="M12 3.5v11"/><path d="M7.7 10.5l4.3 4.3l4.3-4.3"/><path d="M4.5 16.5v2a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2"/>',
  share: '<circle cx="9" cy="8.5" r="3.5"/><path d="M3 19.5c.5-3.5 2.8-5.5 6-5.5s5.5 2 6 5.5"/><path d="M15.5 5.3a3.5 3.5 0 0 1 0 6.4"/><path d="M17.5 14.5c2 .7 3.2 2.4 3.5 5"/>',
  monitor: '<rect x="3" y="4.5" width="18" height="12" rx="2.5"/><path d="M12 16.5v3.5M8.5 20h7"/>',
  puzzle: '<path d="M5 8h4.2a2.3 2.3 0 1 1 4.6 0H18v4.2a2.3 2.3 0 1 1 0 4.6V20.5H5z"/>',
  phone: '<rect x="6.5" y="3" width="11" height="18" rx="2.5"/><path d="M10.5 17.8h3"/>',
  sync: '<path d="M4.5 11a7.6 7.6 0 0 1 13.4-3.7L20 9.5"/><path d="M20 4.8v4.7h-4.7"/><path d="M19.5 13a7.6 7.6 0 0 1-13.4 3.7L4 14.5"/><path d="M4 19.2v-4.7h4.7"/>',
  device: '<path d="M12.5 20H8.5a2.5 2.5 0 0 1-2.5-2.5v-12A2.5 2.5 0 0 1 8.5 3h6A2.5 2.5 0 0 1 17 5.5V11"/><path d="M18 15v6M15 18h6"/>',
  key: '<circle cx="8" cy="15.5" r="4.2"/><path d="M11 12.5l8.5-8.5M16 7.5l3 3"/>',
  apple: '<rect x="6.5" y="3" width="11" height="18" rx="3"/><path d="M10.5 5.9h3"/>',
};
for (const a of data.areas) {
  if (!icons[a.icon]) throw new Error(`progress.json: "${a.name}" has an unknown icon "${a.icon}"; use ${Object.keys(icons).join(", ")}`);
}

const esc = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const n = (v) => Number(v.toFixed(2));

/** 0%, 1%, ... value%, stacked so that sliding the stack counts up. */
function counter(id, value, x, y, size, fill, extra = "") {
  const step = Math.ceil(size * 1.2);
  const rows = Array.from({ length: value + 1 }, (_, i) => `<text y="${(i - value) * step}">${i}%</text>`).join("");
  return {
    css: `@keyframes ${id}{from{transform:translateY(${value * step}px)}}.${id}{animation:${id} var(--intro)}`,
    svg: `<clipPath id="${id}-w"><rect x="${x - size}" y="${n(y - size * 0.79)}" width="${size * 4}" height="${n(size * 0.84)}"/></clipPath>` +
      `<g clip-path="url(#${id}-w)"><g transform="translate(${x} ${y})" font-size="${size}" font-weight="600" fill="${fill}" ${extra}><g class="${id}">${rows}</g></g></g>`,
  };
}

/** A safe dial with 100 ticks. The lit ticks are the progress to the beta. */
function dial(cx, cy, r, value) {
  const intro = 2.4;
  let ticks = "";
  let css = "";
  for (let i = 0; i < 100; i++) {
    const big = i % 10 === 0;
    const len = r * (big ? 0.17 : 0.115);
    const lit = i < value;
    const line = `<path class="${lit ? `t t${i}` : ""}" d="M0 ${n(-r * 0.93)}v${n(len)}" stroke="${lit ? c.lime : c.white}" stroke-width="${n(r * (lit ? 0.027 : 0.014))}"${lit ? "" : ' opacity=".3"'}/>`;
    ticks += `<g transform="rotate(${n(i * 3.6)})">${line.replace(' class=""', "")}</g>`;
    if (lit) {
      // Light each tick at the moment the counter passes it (ease-out cubic).
      const at = 0.3 + intro * (1 - Math.cbrt(1 - i / value));
      css += `.t${i}{animation-delay:${n(at)}s,${n(3.4 + i * 0.022)}s}`;
    }
  }
  const labels = Array.from({ length: 10 }, (_, i) => {
    const a = (i * 36 * Math.PI) / 180;
    const rr = r * 0.655;
    return `<text x="${n(Math.sin(a) * rr)}" y="${n(-Math.cos(a) * rr + r * 0.035)}" text-anchor="middle" fill="${i * 10 < value ? c.white : c.ash}">${i * 10}</text>`;
  }).join("");
  const knob = r * 0.45;
  const grips = Array.from({ length: 36 }, (_, i) => `<path transform="rotate(${i * 10})" d="M0 ${n(-knob)}v${n(knob * 0.1)}"/>`).join("");
  const s = (knob * 1.12) / 256;
  return {
    css: `@keyframes light{from{opacity:.14}}@keyframes wave{0%,9%,100%{transform:none}4%{transform:scaleY(1.09)}}@keyframes spin{from{transform:rotate(-241deg)}}@keyframes ring{0%{transform:scale(1);opacity:.5}60%,100%{transform:scale(1.16);opacity:0}}
.t{animation:light .35s ease-out backwards,wave 6s ease-in-out infinite}.knob{animation:spin var(--intro)}.ring{animation:ring 6s ease-out 3.4s infinite backwards}${css}`,
    svg: `<g transform="translate(${cx} ${cy})">
<circle class="ring" r="${r}" fill="none" stroke="${c.ink}" stroke-width="2" opacity="0"/>
<circle r="${r}" fill="${c.ink}"/><circle r="${n(r * 0.975)}" fill="none" stroke="${c.line}"/>
${ticks}
<g font-size="${n(r * 0.1)}" font-weight="500">${labels}</g>
<g class="knob"><circle r="${n(knob)}" fill="${c.lift}"/><g stroke="${c.ash}" stroke-width="1.5" stroke-linecap="round" opacity=".55">${grips}</g><circle r="${n(knob * 0.8)}" fill="${c.ink}"/></g>
<g transform="translate(${n(-128 * s)} ${n(-128 * s)}) scale(${s.toFixed(4)})" fill="${c.white}">${logo}</g>
</g>`,
  };
}

const groups = [
  { title: "Built", states: ["built"] },
  { title: "In progress", states: ["active"] },
  { title: "Up next", states: ["designed", "todo"] },
].map((g) => ({ ...g, areas: data.areas.filter((a) => g.states.includes(a.state)) }));

function area(a, x, y, t) {
  const size = 38;
  const color = a.state === "built" ? c.ink : a.state === "active" ? t.accent : t.muted;
  const box = (extra) => `<rect x="${x + 0.75}" y="${y + 0.75}" width="${size - 1.5}" height="${size - 1.5}" rx="12" ${extra}/>`;
  const tile = a.state === "built"
    ? box(`fill="${c.lime}"`)
    : a.state === "active"
      ? box(`fill="${t.tile}" stroke="${t.line}" stroke-width="1.5"`) + box(`class="run" pathLength="100" fill="none" stroke="${t.accent}" stroke-width="2" stroke-linecap="round" stroke-dasharray="26 74"`)
      : box(`fill="none" stroke="${t.muted}" stroke-opacity=".55" stroke-width="1.5" stroke-dasharray="3.5 3.5"`);
  return `${tile}<g transform="translate(${x + 9} ${y + 9}) scale(.8333)" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${icons[a.icon]}</g>` +
    `<text x="${x + 50}" y="${y + 16}" font-size="15" font-weight="500" fill="${t.fg}">${esc(a.name)}</text><text x="${x + 50}" y="${y + 34}" font-size="13" fill="${t.muted}">${esc(a.note)}</text>`;
}

const summary = `Studge Pass progress, estimated on ${updated}: ${data.beta}% of the way to the free beta and ${data.full}% of the full product.`;

function card(theme, compact) {
  const t = themes[theme];
  const w = compact ? 400 : 880;
  const pad = compact ? 24 : 36;
  const hero = compact ? 548 : 336;
  const big = compact ? 104 : 132;
  const bigY = compact ? 152 : 180;
  const d = compact ? dial(200, 412, 112, data.beta) : dial(692, 168, 136, data.beta);
  const beta = counter("beta", data.beta, pad - (compact ? 5 : 7), bigY, big, c.ink, 'style="letter-spacing:-.055em"');
  const barW = compact ? w - 2 * pad : 420;
  const barY = compact ? 246 : 284;
  const full = counter("full", data.full, pad, barY - 14, 16, c.ink);
  const rowH = 56;

  let y = hero + (compact ? 36 : 42);
  let board = "";
  const colW = (w - 2 * pad - 2 * 22) / 3;
  const title = (g, x, yy) => `<text x="${x}" y="${yy}" font-size="17" font-weight="600" fill="${t.fg}">${g.title}</text>`;
  if (compact) {
    for (const g of groups) {
      board += title(g, pad, y) + g.areas.map((a, i) => area(a, pad, y + 18 + i * rowH, t)).join("\n");
      y += 18 + g.areas.length * rowH + 30;
    }
    y -= 14;
  } else {
    groups.forEach((g, k) => {
      const x = n(pad + k * (colW + 22));
      board += title(g, x, y) + g.areas.map((a, i) => area(a, x, y + 20 + i * rowH, t)).join("\n");
    });
    y += 20 + Math.max(...groups.map((g) => g.areas.length)) * rowH + 22;
  }
  const h = y + (compact ? 24 : 22);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${esc(summary)}">
<title>${esc(summary)}</title>
<!-- Generated by tools/build-progress.mjs from docs/status/progress.json. Do not edit by hand. Geist font: SIL OFL 1.1, see design/fonts/OFL-Geist.txt. -->
<style>
@font-face{font-family:Geist;src:url(data:font/woff2;base64,${font}) format("woff2");font-weight:100 900}
svg{--intro:2.4s cubic-bezier(.215,.61,.355,1) .3s backwards}
text{font-family:Geist,ui-sans-serif,system-ui,sans-serif;letter-spacing:-.012em;font-variant-numeric:tabular-nums}
[style] text{letter-spacing:inherit}
@keyframes grow{from{transform:scaleX(0)}}
@keyframes run{to{stroke-dashoffset:-100}}
.grow{animation:grow var(--intro)}
.run{animation:run 4s linear infinite}
${d.css}
${beta.css}
${full.css}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style>
<clipPath id="card"><rect width="${w}" height="${h}" rx="${compact ? 26 : 32}"/></clipPath>
<g clip-path="url(#card)"><rect width="${w}" height="${h}" fill="${t.bg}"/><rect width="${w}" height="${hero}" fill="${c.lime}"/></g>
<rect x=".5" y=".5" width="${w - 1}" height="${h - 1}" rx="${compact ? 25.5 : 31.5}" fill="none" stroke="${t.line}"/>
<text x="${pad}" y="${compact ? 44 : 54}" font-size="${compact ? 18 : 20}" font-weight="600" fill="${c.ink}">Building Studge Pass</text>
${beta.svg}
<text x="${pad}" y="${bigY + (compact ? 30 : 34)}" font-size="${compact ? 17 : 20}" font-weight="500" fill="${c.ink}">of the way to the free beta</text>
${full.svg}<text x="${pad + 38}" y="${barY - 14}" font-size="16" font-weight="500" fill="${c.ink}">of the full product</text>
<rect x="${pad}" y="${barY}" width="${barW}" height="10" rx="5" fill="${c.ink}" opacity=".16"/>
<g transform="translate(${pad} ${barY})"><rect class="grow" width="${n((barW * data.full) / 100)}" height="10" rx="5" fill="${c.ink}"/></g>
${d.svg}
${board}
<text x="${pad}" y="${h - 24}" font-size="13" fill="${t.muted}">Percentages are estimates, updated ${updated}.</text>
</svg>
`;
}

const START = "<!-- progress:start (generated by tools/build-progress.mjs) -->";
const END = "<!-- progress:end -->";
const block = `${START}
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/status/progress-compact-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/status/progress-compact-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/status/progress-dark.svg">
  <img src="docs/status/progress-light.svg" width="880" alt="${esc(summary)}">
</picture>

<details>
<summary>Status by area, as text</summary>

| Area | Status |
| --- | --- |
${data.areas.map((a) => `| ${a.name} | ${a.note} |`).join("\n")}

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
