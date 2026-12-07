// SPDX-License-Identifier: AGPL-3.0-or-later
// The pinned browser Zephyr wallet library (W-1): loki-notfound/myzephyr-ts
// release v2.3.0-sec.2-ts.2, MIT (a port of monero-ts) around the
// BSD-3-Clause Zephyr C++ core compiled to WebAssembly.
//
// The release tarball is never committed. The build reads it from
// `--zephyr-ts <tgz>`, `PARNOTE_ZEPHYR_TS_TGZ` or the cache path
// `build/zephyr-ts/<file>` (filled by `node scripts/zephyr-ts.mjs fetch`),
// checks its size and SHA-256 before it parses a single byte, extracts only
// the files below and checks each of them against its own pin. Any mismatch
// stops the build (fail closed).
//
//   node scripts/zephyr-ts.mjs fetch    download into build/zephyr-ts/ and verify
//   node scripts/zephyr-ts.mjs verify   verify the cached tarball and its files

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

export const ZEPHYR_TS = Object.freeze({
  repository: "https://github.com/loki-notfound/myzephyr-ts",
  tag: "v2.3.0-sec.2-ts.2",
  name: "@loki-notfound/zephyr-ts",
  version: "2.3.0-sec.2-ts.2",
  license: "MIT",
  file: "loki-notfound-zephyr-ts-2.3.0-sec.2-ts.2.tgz",
  url: "https://github.com/loki-notfound/myzephyr-ts/releases/download/v2.3.0-sec.2-ts.2/loki-notfound-zephyr-ts-2.3.0-sec.2-ts.2.tgz",
  bytes: 3155250,
  sha256: "7b4ca3d56e78dccb4af7368c7c7e3276395072dc6ec713e7d67a0a66b5e557b8",
});

/** The tarball members the wallet ships, with their pins and their served
 *  path under `dist/`. The browser entry module (imported by the wallet
 *  Worker), the library's own worker script (started by the library as a
 *  child of the wallet Worker; it owns the Zephyr wallet) and the
 *  WebAssembly module are the runtime; the rest are license notices. */
export const ZEPHYR_TS_FILES = Object.freeze([
  { member: "package/dist/zephyr-ts.browser.mjs", out: "zephyr/zephyr-ts.browser.mjs", bytes: 1834702, sha256: "38bf314d49d5c8f3d560fdefebe46f8fa561ea531f5e30bc0c7b1de7da7d51a8" },
  { member: "package/dist/zephyr.worker.js", out: "zephyr/zephyr.worker.js", bytes: 656527, sha256: "8c24065537fc40f5eff572340b6ada6c51e4cd86f493f443d3cd746797b244d3" },
  { member: "package/dist/zephyr.wasm", out: "zephyr/zephyr.wasm", bytes: 5728159, sha256: "4e1146921481f99f01b676bff3a7d07a06e0c612f8a9b99c7e78d4675a209a8d" },
  { member: "package/LICENSE.txt", out: "zephyr/LICENSE.txt", bytes: 1058, sha256: "1ff271e3025cb8284c3ae3091ba19ee1dd1610cd984fddb98b582776de960127" },
  { member: "package/dist/zephyr.worker.js.LICENSE.txt", out: "zephyr/THIRD-PARTY-NOTICES.txt", bytes: 587, sha256: "fc8c47d32c4234d505b96445c4cd642e8df937c1ffc1c0ad766eafc0f2bae471" },
  { member: "package/package.json", out: null, bytes: 3057, sha256: "58d01aaca58cc9afc3368a18183f1f8dbcd7207e60d465d813cc09e68f85de0b" },
]);

/** The BSD-3-Clause license of the Zephyr core at the commit the release
 *  pins (zephyr v2.3.0-sec.2, 8c6a120256b4bd887d6e7167d929d76e3507e0e5),
 *  committed under third_party/ because the tarball carries only the MIT text. */
export const ZEPHYR_CORE_LICENSE = Object.freeze({
  path: "third_party/zephyr-ts/LICENSE-zephyr-core.txt",
  out: "zephyr/LICENSE-zephyr-core.txt",
  sha256: "b64bf58187d7e41a97b279930f1ce8d3b1f76fbe6acd2e59179f8f5e0db6c34a",
});

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const DEFAULT_TGZ = join(root, "build/zephyr-ts", ZEPHYR_TS.file);

export const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");

/** Fails closed unless `bytes` has exactly the pinned length and SHA-256. */
export function verifyPinned(bytes, pin, label) {
  if (!(bytes instanceof Uint8Array)) throw new Error(`ZEPHYR_TS: ${label} is not a byte array`);
  if (bytes.length !== pin.bytes) throw new Error(`ZEPHYR_TS: ${label} is ${bytes.length} bytes, the pin is ${pin.bytes}`);
  const got = sha256Hex(bytes);
  if (got !== pin.sha256) throw new Error(`ZEPHYR_TS: ${label} SHA-256 ${got} does not match the pin ${pin.sha256}`);
  return bytes;
}

function tarString(buf, off, len) {
  const s = buf.subarray(off, off + len);
  const end = s.indexOf(0);
  return Buffer.from(end < 0 ? s : s.subarray(0, end)).toString("utf8");
}

/** A minimal ustar reader for the verified tarball: regular files only,
 *  every other entry type refused. Returns Map(name -> bytes). */
export function untar(tar) {
  const out = new Map();
  let off = 0;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    const name = tarString(h, 0, 100);
    const prefix = tarString(h, 345, 155);
    const full = prefix ? `${prefix}/${name}` : name;
    const size = Number.parseInt(tarString(h, 124, 12).trim() || "0", 8);
    const type = String.fromCharCode(h[156] || 48);
    if (!Number.isSafeInteger(size) || size < 0) throw new Error(`ZEPHYR_TS: bad tar size for ${full}`);
    if (type !== "0") throw new Error(`ZEPHYR_TS: unexpected tar entry type ${JSON.stringify(type)} for ${full}`);
    if (full.includes("..") || full.startsWith("/")) throw new Error(`ZEPHYR_TS: unsafe tar path ${full}`);
    if (out.has(full)) throw new Error(`ZEPHYR_TS: duplicate tar entry ${full}`);
    const start = off + 512;
    if (start + size > tar.length) throw new Error(`ZEPHYR_TS: truncated tar entry ${full}`);
    out.set(full, new Uint8Array(tar.subarray(start, start + size)));
    off = start + Math.ceil(size / 512) * 512;
  }
  return out;
}

/** Verifies the tarball (size and SHA-256 first, nothing parsed before),
 *  extracts the pinned members, verifies each and the package metadata.
 *  Returns Map(out path -> bytes) of the files to ship. */
export function extractPinned(tgzBytes) {
  verifyPinned(new Uint8Array(tgzBytes), ZEPHYR_TS, ZEPHYR_TS.file);
  const entries = untar(new Uint8Array(gunzipSync(tgzBytes)));
  const ship = new Map();
  for (const f of ZEPHYR_TS_FILES) {
    const b = entries.get(f.member);
    if (!b) throw new Error(`ZEPHYR_TS: ${f.member} is missing from the tarball`);
    verifyPinned(b, f, f.member);
    if (f.member === "package/package.json") {
      const meta = JSON.parse(Buffer.from(b).toString("utf8"));
      if (meta.name !== ZEPHYR_TS.name || meta.version !== ZEPHYR_TS.version || meta.license !== ZEPHYR_TS.license) {
        throw new Error("ZEPHYR_TS: package.json name, version or license differs from the pin");
      }
    }
    if (f.out) ship.set(f.out, b);
  }
  // The library checks the WebAssembly module against the digest it embeds;
  // that digest must be our pin too.
  const browser = Buffer.from(ship.get("zephyr/zephyr-ts.browser.mjs")).toString("utf8");
  const wasmPin = ZEPHYR_TS_FILES.find((f) => f.out === "zephyr/zephyr.wasm").sha256;
  if (!browser.includes(`"${wasmPin}"`)) throw new Error("ZEPHYR_TS: the browser module does not embed the pinned zephyr.wasm digest");
  const core = readFileSync(join(root, ZEPHYR_CORE_LICENSE.path));
  if (sha256Hex(core) !== ZEPHYR_CORE_LICENSE.sha256) throw new Error(`ZEPHYR_TS: ${ZEPHYR_CORE_LICENSE.path} does not match its pin`);
  ship.set(ZEPHYR_CORE_LICENSE.out, new Uint8Array(core));
  return ship;
}

/** The tarball path: an explicit argument, then `PARNOTE_ZEPHYR_TS_TGZ`,
 *  then the build cache. */
export function tarballPath(explicit) {
  return explicit || process.env.PARNOTE_ZEPHYR_TS_TGZ || DEFAULT_TGZ;
}

async function fetchTarball() {
  mkdirSync(dirname(DEFAULT_TGZ), { recursive: true });
  const r = await fetch(ZEPHYR_TS.url, { redirect: "follow" });
  if (!r.ok) throw new Error(`ZEPHYR_TS: download answered ${r.status}`);
  const bytes = new Uint8Array(await r.arrayBuffer());
  extractPinned(bytes); // verified before it is kept
  const tmp = `${DEFAULT_TGZ}.part`;
  writeFileSync(tmp, bytes);
  renameSync(tmp, DEFAULT_TGZ);
  return DEFAULT_TGZ;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const cmd = process.argv[2];
  if (cmd === "fetch") {
    const p = existsSync(DEFAULT_TGZ) ? DEFAULT_TGZ : await fetchTarball();
    extractPinned(readFileSync(p));
    console.log(`zephyr-ts: ${p} verified (${ZEPHYR_TS.sha256})`);
  } else if (cmd === "verify") {
    const p = tarballPath(process.argv[3]);
    const files = extractPinned(readFileSync(p));
    console.log(`zephyr-ts: ${p} verified; ${files.size} files to ship`);
  } else {
    console.error("usage: node scripts/zephyr-ts.mjs fetch | verify [tgz]");
    process.exit(2);
  }
}
