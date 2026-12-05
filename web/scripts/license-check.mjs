// SPDX-License-Identifier: AGPL-3.0-or-later
// License gate for the npm side of the web wallet (license-checker
// equivalent, offline). The published page ships zero npm packages: every
// runtime byte is our own JavaScript, the wasm-bindgen output of
// parnote-sdk-wasm (gated by `cargo deny` in sdk/parnote-sdk-wasm), the
// circuit, the proving key and IBM Plex (OFL-1.1). This check covers the
// lock file (dev-only test tooling) and refuses any runtime dependency or
// any license outside the allow-list.
import { readFileSync } from "node:fs";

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
}
for (const f of ["../src/fonts/OFL-1.1.txt"]) readFileSync(new URL(f, import.meta.url));
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`license-check: ${Object.keys(lock.packages).length - 1} dev packages, all allowed; 0 runtime npm packages`);
