// Generates simple brand icons (deep-teal rounded square with an "S" bar)
// as PNGs without any dependency, so the extension package has no binary in git.
import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const icons = join(here, "..", "icons");
mkdirSync(icons, { recursive: true });

function crc32(buf) {
  let table = crc32.table;
  if (!table) {
    table = crc32.table = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      table[n] = c;
    }
  }
  let c = -1;
  for (const b of buf) c = (c >>> 8) ^ table[(c ^ b) & 0xff];
  return (c ^ -1) >>> 0;
}

function chunk(type, data) {
  const out = Buffer.alloc(8 + data.length + 4);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "ascii");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

function makePng(size) {
  // RGBA pixels: deep teal (#0f766e) rounded square, white "S"-ish bar.
  const px = Buffer.alloc(size * size * 4);
  const teal = [15, 118, 110, 255];
  const white = [255, 255, 255, 255];
  const r = size * 0.22;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const i = (y * size + x) * 4;
      const inX = x >= r && x < size - r;
      const inY = y >= r && y < size - r;
      const corner = (dx, dy) => (x - dx) ** 2 + (y - dy) ** 2 <= r * r;
      const inside =
        (inX && inY) ||
        (x >= r && x < size - r && y >= 0 && y < size) ||
        corner(r, r) || corner(size - r - 1, r) || corner(r, size - r - 1) || corner(size - r - 1, size - r - 1);
      // white keyhole bar in the middle
      const bar = x > size * 0.3 && x < size * 0.7 && y > size * 0.42 && y < size * 0.58;
      const c = inside ? (bar ? white : teal) : [0, 0, 0, 0];
      px[i] = c[0]; px[i + 1] = c[1]; px[i + 2] = c[2]; px[i + 3] = c[3];
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc(size * (1 + size * 4));
  for (let y = 0; y < size; y++) {
    raw[y * (1 + size * 4)] = 0;
    px.copy(raw, y * (1 + size * 4) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

for (const size of [16, 48, 128]) {
  writeFileSync(join(icons, `icon-${size}.png`), makePng(size));
}
console.log("icons written");
