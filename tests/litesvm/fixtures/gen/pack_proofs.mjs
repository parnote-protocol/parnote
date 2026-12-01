// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Packs <dir>/<name>_meta.json and <dir>/<name>_proof.json (128-byte compressed
// (-A, B, C) proofs, PROTOCOL_POOL.md Section 7.2) of every name in
// <dir>/manifest.json into ../proofs.json.
//
// Usage: node pack_proofs.mjs <dir> <proofs.json>
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [dir, out] = process.argv.slice(2).map((p) => resolve(p));
const read = (f) => JSON.parse(readFileSync(join(dir, f), "utf8"));
const proofs = read("manifest.json").map((name) => {
  const meta = read(`${name}_meta.json`);
  const proof = read(`${name}_proof.json`).proof_128_hex;
  if (!/^[0-9a-f]{256}$/.test(proof)) throw new Error(`${name}: malformed proof`);
  return { ...meta, proof_128_hex: proof };
});
const doc = {
  description: "Gate 2 LiteSVM and fuzzing fixtures: real DEVNET_TEST_ONLY transact.circom Groth16 proofs (see README.md)",
  proofs,
};
writeFileSync(out, JSON.stringify(doc, null, 1) + "\n");
console.log(`${proofs.length} proofs packed into ${out}`);
