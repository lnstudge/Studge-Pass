// Builds the signed site-capability dataset for Phase 10 (SPEC §8).
//
//   node tools/build-sites.mjs genkey
//       Prints a fresh Ed25519 keypair. Store the seed line privately
//       (STUDGE_SITES_SIGNING_KEY) — never commit it. The public key hex is
//       embedded in core/src/health/sites.rs as SITES_SIGNING_PUBLIC_KEY.
//
//   STUDGE_SITES_SIGNING_KEY=<64 hex> node tools/build-sites.mjs build \
//       --from <path-to-twofactorauth-checkout> --expect-sha <git sha> \
//       [--out core/data/sites-v1.json]
//       Compiles entries/*/*.json into the compact dataset, signs the canonical
//       JSON with the project key and writes the signed dataset.
//
// The canonical form must byte-match core/src/health/sites.rs
// `canonical_sites_json`: compact JSON, sites sorted by domain, each site's
// fields in declaration order (passkey, twofa, change_password_url omitted
// when null).
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as cryptoSign, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..");
const DEFAULT_OUT = join(repoRoot, "core", "data", "sites-v1.json");

// PKCS#8 DER prefix for a raw 32-byte Ed25519 seed; SPKI DER prefix for a raw
// 32-byte Ed25519 public key. Node can rebuild key objects from raw bytes with
// these wrappers.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function rawSeedFromKeyObject(keyObject) {
  const der = keyObject.export({ format: "der", type: "pkcs8" });
  if (der.length !== 48 || !der.subarray(0, 16).equals(PKCS8_PREFIX)) {
    throw new Error("unexpected PKCS#8 layout");
  }
  return der.subarray(16);
}

function rawPublicFromKeyObject(keyObject) {
  const der = keyObject.export({ format: "der", type: "spki" });
  if (der.length !== 44 || !der.subarray(0, 12).equals(SPKI_PREFIX)) {
    throw new Error("unexpected SPKI layout");
  }
  return der.subarray(12);
}

function privateKeyFromSeedHex(seedHex) {
  if (!/^[0-9a-fA-F]{64}$/.test(seedHex)) throw new Error("STUDGE_SITES_SIGNING_KEY must be 64 hex chars (32-byte seed)");
  const seed = Buffer.from(seedHex, "hex");
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
}

function cmdGenkey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const seedHex = rawSeedFromKeyObject(privateKey).toString("hex");
  const pubHex = rawPublicFromKeyObject(publicKey).toString("hex");
  console.log("Run the build step with this env var (store it in your password manager, never in the repo):");
  console.log(`  STUDGE_SITES_SIGNING_KEY=${seedHex}`);
  console.log("");
  console.log("Embed this public key in core/src/health/sites.rs as SITES_SIGNING_PUBLIC_KEY:");
  console.log(`  ${pubHex}`);
}

// 2factorauth schema (entries/<letter>/<domain>.json):
//   { "<Name>": { "domain": "example.com", "tfa": ["totp", ...], ... } }
// There is no passkey or change-password field in the upstream schema; the
// passkey flag is the documented heuristic "tfa includes u2f" (security-key
// support; such sites overwhelmingly also serve WebAuthn). See DECISIONS.md
// D-1002.
function compileSites(fromDir) {
  const entriesDir = join(fromDir, "entries");
  if (!existsSync(entriesDir)) throw new Error(`no entries/ under ${fromDir}`);
  const sites = new Map();
  for (const letter of readdirSync(entriesDir).sort()) {
    const letterDir = join(entriesDir, letter);
    if (!statSync(letterDir).isDirectory()) continue;
    for (const file of readdirSync(letterDir).sort()) {
      if (!file.endsWith(".json")) continue;
      const doc = JSON.parse(readFileSync(join(letterDir, file), "utf8"));
      const entry = Object.values(doc)[0];
      // `tfa` is absent for sites with no known 2FA — that means an empty list.
      if (!entry || typeof entry.domain !== "string" || (entry.tfa != null && !Array.isArray(entry.tfa))) {
        throw new Error(`unexpected schema in ${join(letter, file)}`);
      }
      const domain = entry.domain.toLowerCase();
      // ASCII-only keeps JS sort order == UTF-8 byte order == Rust BTreeMap
      // order, which the signature covers.
      if (!/^[a-z0-9.-]+$/.test(domain) || domain.includes("..")) {
        throw new Error(`non-ASCII or malformed domain in ${join(letter, file)}: ${entry.domain}`);
      }
      if (sites.has(domain)) throw new Error(`duplicate domain ${domain}`);
      const twofa = (entry.tfa ?? []).filter((m) => typeof m === "string").map((m) => m.toLowerCase());
      sites.set(domain, {
        passkey: twofa.includes("u2f") || twofa.includes("webauthn"),
        twofa,
        // upstream has no change-password URL field; omitted (null) for v1
        change_password_url: null,
      });
    }
  }
  if (sites.size < 2000) throw new Error(`suspiciously small dataset: ${sites.size} sites`);
  return sites;
}

// Must byte-match serde_json output of core's Signable struct: compact JSON,
// BTreeMap => sorted domain keys, site fields in declaration order, null
// change_password_url omitted.
function canonicalJson(version, sites) {
  const sortedDomains = [...sites.keys()].sort();
  const parts = sortedDomains.map((domain) => {
    const s = sites.get(domain);
    let site = `"passkey":${s.passkey},"twofa":${JSON.stringify(s.twofa)}`;
    if (s.change_password_url != null) site += `,"change_password_url":${JSON.stringify(s.change_password_url)}`;
    return `${JSON.stringify(domain)}:{${site}}`;
  });
  return `{"version":${version},"sites":{${parts.join(",")}}}`;
}

function cmdBuild(args) {
  const fromIdx = args.indexOf("--from");
  const shaIdx = args.indexOf("--expect-sha");
  const outIdx = args.indexOf("--out");
  if (fromIdx < 0 || shaIdx < 0) {
    throw new Error("usage: build --from <twofactorauth checkout> --expect-sha <git sha> [--out <file>]");
  }
  const fromDir = args[fromIdx + 1];
  const expectSha = args[shaIdx + 1];
  const out = outIdx >= 0 ? args[outIdx + 1] : DEFAULT_OUT;
  const seedHex = process.env.STUDGE_SITES_SIGNING_KEY;
  if (!seedHex) throw new Error("STUDGE_SITES_SIGNING_KEY is not set (see: node tools/build-sites.mjs genkey)");

  const head = execFileSync("git", ["-C", fromDir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  if (head !== expectSha) {
    throw new Error(`checkout SHA ${head} != pinned --expect-sha ${expectSha}; update DECISIONS.md D-1002 deliberately`);
  }

  const sites = compileSites(fromDir);
  const canonical = canonicalJson(1, sites);
  const signature = cryptoSign(null, Buffer.from(canonical, "utf8"), privateKeyFromSeedHex(seedHex)).toString("hex");
  const signed = JSON.stringify({ version: 1, sites: Object.fromEntries([...sites.entries()].sort(([a], [b]) => (a < b ? -1 : 1))), signature });
  // The signed file's own layout need not be canonical (core re-derives the
  // canonical form from the parsed map), but keep it compact and sorted.
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, signed);
  const bytes = statSync(out).size;
  const sha256 = createHash("sha256").update(signed).digest("hex");
  console.log(`wrote ${out}`);
  console.log(`sites: ${sites.size}, bytes: ${bytes}, sha256: ${sha256}`);
  console.log(`source: 2factorauth/twofactorauth @ ${head} (MIT)`);
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === "genkey") cmdGenkey();
else if (cmd === "build") cmdBuild(rest);
else {
  console.error("usage: node tools/build-sites.mjs <genkey|build> ...");
  process.exit(2);
}
