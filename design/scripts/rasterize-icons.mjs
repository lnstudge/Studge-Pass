// Renders the unaltered monochrome app icon (brand/monochrome/app-icon-dark.svg)
// to the PNG and ICO files the extension and the desktop app ship.
// Run: pnpm --filter @studge/design icons
import { chromium } from "@playwright/test";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const svg = readFileSync(join(root, "design/brand/monochrome/app-icon-dark.svg"));
const src = `data:image/svg+xml;base64,${svg.toString("base64")}`;

const browser = await chromium.launch();
const page = await browser.newPage();
async function png(size) {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<style>body{margin:0}img{display:block}</style><img src="${src}" width="${size}" height="${size}">`);
  return page.screenshot({ omitBackground: true });
}

for (const size of [16, 48, 128]) {
  writeFileSync(join(root, `extension/icons/icon-${size}.png`), await png(size));
}
writeFileSync(join(root, "desktop/src-tauri/icons/icon.png"), await png(512));

// ICO container with PNG entries: 6-byte header, 16 bytes per entry, then data.
const sizes = [16, 32, 48, 256];
const images = [];
for (const size of sizes) images.push(await png(size));
const head = Buffer.alloc(6 + 16 * sizes.length);
head.writeUInt16LE(1, 2);
head.writeUInt16LE(sizes.length, 4);
let offset = head.length;
sizes.forEach((size, i) => {
  const at = 6 + 16 * i;
  head[at] = size % 256; // 0 means 256
  head[at + 1] = size % 256;
  head.writeUInt16LE(1, at + 4);
  head.writeUInt16LE(32, at + 6);
  head.writeUInt32LE(images[i].length, at + 8);
  head.writeUInt32LE(offset, at + 12);
  offset += images[i].length;
});
writeFileSync(join(root, "desktop/src-tauri/icons/icon.ico"), Buffer.concat([head, ...images]));

await browser.close();
console.log("icons written");
