// SPDX-License-Identifier: AGPL-3.0-or-later
// License gate for the npm side of the web wallet (license-checker
// equivalent, offline). The published page ships zero npm packages: every
// runtime byte is our own JavaScript, the wasm-bindgen output of
// parnote-sdk-wasm (gated by `cargo deny` in sdk/parnote-sdk-wasm), the
// circuit, the proving key, IBM Plex (OFL-1.1) and one pinned release
// artifact that is not an npm dependency: the browser Zephyr wallet library
// myzephyr-ts (MIT, around the BSD-3-Clause Zephyr core), fetched by
// SHA-256 (scripts/zephyr-ts.mjs). This check covers the lock file
// (dev-only test tooling), refuses any runtime dependency or any license
// outside the allow-list, and verifies the myzephyr-ts pin, its license
// notices and the digests recorded in README.md.
import { existsSync, readFileSync } from "node:fs";
import { ZEPHYR_CORE_LICENSE, ZEPHYR_TS, ZEPHYR_TS_FILES, extractPinned, sha256Hex, tarballPath } from "./zephyr-ts.mjs";

const ALLOWED = new Set(["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD"]);
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url)));
const problems = [];
if (pkg.dependencies && Object.keys(pkg.dependencies).length) problems.push("runtime npm dependencies are not allowed");
for (const [path, e] of Object.entries(lock.packages || {})) {
  if (!path) continue;
  if (!e.dev) problems.push(`${path}: not a dev dependency`);
  const lic = e.license || "UNKNOWN";
  if (!ALLOWED.has(lic)) problems.push(`${path}: license ${lic}`);
  if (e.resolved && !e.resolved.startsWith("https://registry.npmjs.org/")) problems.push(`${path}: non-registry source`);
  if (!e.integrity || !e.integrity.startsWith("sha512-")) problems.push(`${path}: no sha512 integrity`);
  if (path.includes("zephyr-ts")) problems.push(`${path}: myzephyr-ts is a pinned release artifact, never an npm package`);
}
for (const f of ["../src/fonts/OFL-1.1.txt"]) readFileSync(new URL(f, import.meta.url));

// myzephyr-ts: MIT wrapper, BSD-3-Clause core notice, README records every pin.
if (!ALLOWED.has(ZEPHYR_TS.license)) problems.push(`myzephyr-ts: license ${ZEPHYR_TS.license}`);
const core = readFileSync(new URL(`../${ZEPHYR_CORE_LICENSE.path}`, import.meta.url));
if (sha256Hex(core) !== ZEPHYR_CORE_LICENSE.sha256) problems.push(`${ZEPHYR_CORE_LICENSE.path}: does not match its pin`);
if (!/Redistribution and use in source and binary forms[\s\S]*Neither the name of the copyright holder/.test(core.toString())) {
  problems.push(`${ZEPHYR_CORE_LICENSE.path}: not the BSD-3-Clause text`);
}
const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
for (const d of [ZEPHYR_TS.sha256, ...ZEPHYR_TS_FILES.filter((f) => f.out).map((f) => f.sha256), ZEPHYR_CORE_LICENSE.sha256]) {
  if (!readme.includes(d)) problems.push(`README.md: the pinned digest ${d} is not recorded`);
}
let zephyrNote = "tarball not cached (pins and notices checked; run `node scripts/zephyr-ts.mjs fetch` to verify its contents)";
const tgz = tarballPath();
if (existsSync(tgz)) {
  try {
    const files = extractPinned(readFileSync(tgz));
    if (!/^MIT License/.test(Buffer.from(files.get("zephyr/LICENSE.txt")).toString())) problems.push("myzephyr-ts: LICENSE.txt is not the MIT text");
    zephyrNote = `${ZEPHYR_TS.file} verified (${files.size} files)`;
  } catch (e) {
    problems.push(String(e.message || e));
  }
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`license-check: ${Object.keys(lock.packages).length - 1} dev packages, all allowed; 0 runtime npm packages; myzephyr-ts ${ZEPHYR_TS.version} (MIT, BSD-3-Clause core): ${zephyrNote}`);
