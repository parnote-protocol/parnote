#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Hard constraint-budget gate for transact.circom (PROTOCOL_POOL.md Sections
// 7.3 and 13; MASTER Section 3.1 item 5). Run after scripts/build.sh.
//
// Fails unless:
//   1. the R1CS field is BN254 (r = R_BN254);
//   2. num_constraints < 32,768 (2^15);
//   3. num_constraints + public inputs + 1 <= 2^15, so the snarkjs Groth16
//      setup domain (which appends one constraint per public input plus one)
//      still fits a 2^15 powers-of-tau file;
//   4. there are exactly 7 public inputs, 0 public outputs, and wires 1 to 7
//      are main.root, main.nf_0, main.nf_1, main.cm_0, main.cm_1,
//      main.packed_amounts, main.ext_hash in that order;
//   5. every public input wire occurs in at least one constraint with a
//      coefficient that is non-zero modulo r, and ext_hash has its quadratic
//      pin: a constraint (c_a * ext_hash) * (c_b * ext_hash) = c_c * s with s
//      a private wire and all three coefficients non-zero modulo r;
//   6. no linear combination names the same wire twice (a cancelling pair
//      such as (w, 1) + (w, r - 1) would otherwise count as a use of w) and
//      every coefficient is canonical (< r).
//
// Prints the per-template breakdown from the harness builds and writes it to
// build/constraints.json.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readR1cs, readSym } from "./lib/r1cs.mjs";
import { R_BN254 } from "./lib/poseidon.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const BUDGET = 32768;
const PUBLIC = ["root", "nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"];

const failures = [];
const check = (ok, msg) => {
  console.log(`${ok ? "PASS" : "FAIL"}: ${msg}`);
  if (!ok) failures.push(msg);
};

const r1csPath = join(root, "build", "transact.r1cs");
if (!existsSync(r1csPath)) {
  console.error("FAIL: build/transact.r1cs missing; run scripts/build.sh first");
  process.exit(1);
}
const r1cs = readR1cs(r1csPath);
const sym = readSym(join(root, "build", "transact.sym"));
const { header } = r1cs;

check(header.prime === R_BN254, "R1CS prime is R_BN254");
check(header.nConstraints < BUDGET, `num_constraints ${header.nConstraints} < ${BUDGET} (2^15)`);
const domain = header.nConstraints + header.nPubIn + header.nPubOut + 1;
check(domain <= BUDGET, `Groth16 setup domain ${domain} (constraints + public + 1) <= ${BUDGET}`);
check(header.nPubIn === 7, `public inputs = ${header.nPubIn} (expected 7)`);
check(header.nPubOut === 0, `public outputs = ${header.nPubOut} (expected 0)`);

PUBLIC.forEach((name, i) => {
  const got = sym.byWire.get(i + 1);
  check(got === `main.${name}`, `wire ${i + 1} is main.${name} (found ${got})`);
});

// Public inputs follow the public outputs in the wire order.
const firstPublic = header.nPubOut + 1;
const lastPublic = header.nPubOut + header.nPubIn;
const usage = new Map(PUBLIC.map((_, i) => [firstPublic + i, { any: 0, a: 0, b: 0, c: 0, quadratic: 0, pin: 0 }]));
const nonZero = (k) => k % R_BN254 !== 0n;
// The wire of a one-term linear combination with a non-zero coefficient.
const single = (lc) => (lc.length === 1 && nonZero(lc[0][1]) ? lc[0][0] : null);
let duplicateWires = 0;
let nonCanonical = 0;
for (const [a, b, c] of r1cs.constraints) {
  for (const lc of [a, b, c]) {
    if (new Set(lc.map(([w]) => w)).size !== lc.length) duplicateWires++;
    nonCanonical += lc.filter(([, k]) => k >= R_BN254).length;
  }
  const inA = new Set(a.filter(([, k]) => nonZero(k)).map(([w]) => w));
  const inB = new Set(b.filter(([, k]) => nonZero(k)).map(([w]) => w));
  const inC = new Set(c.filter(([, k]) => nonZero(k)).map(([w]) => w));
  const square = single(c);
  for (const [w, u] of usage) {
    const sides = [inA.has(w), inB.has(w), inC.has(w)];
    if (sides.some(Boolean)) u.any++;
    if (sides[0]) u.a++;
    if (sides[1]) u.b++;
    if (sides[2]) u.c++;
    if (sides[0] && sides[1]) u.quadratic++;
    if (single(a) === w && single(b) === w && square !== null && square > lastPublic) u.pin++;
  }
}
check(duplicateWires === 0, `no linear combination names a wire twice (${duplicateWires} found)`);
check(nonCanonical === 0, `every coefficient is canonical, below r (${nonCanonical} not)`);
for (const [w, u] of usage) {
  check(u.any > 0, `public input ${PUBLIC[w - firstPublic]} occurs in ${u.any} constraint(s) (A ${u.a}, B ${u.b}, C ${u.c})`);
}
const ext = usage.get(lastPublic);
check(
  ext.pin > 0,
  `ext_hash has an exact quadratic-pin constraint (c_a * ext_hash) * (c_b * ext_hash) = c_c * private wire (${ext.pin} found; ${ext.quadratic} with ext_hash on both A and B)`,
);

// Per-template breakdown from the harness builds.
const harnesses = [
  ["Poseidon(2)", "poseidon2"],
  ["Poseidon(4)", "poseidon4"],
  ["MerkleRoot(32)", "merkle32"],
  ["AmountsAndConservation", "amounts_and_conservation"],
  ["InputNoteAndNullifier(32)", "input_note_and_nullifier"],
  ["DistinctNullifiers", "distinct_nullifiers"],
  ["OutputsOrTerminalExit", "outputs_or_terminal_exit"],
  ["ExtHashQuadraticPin", "ext_hash_quadratic_pin"],
];
const breakdown = [];
for (const [label, file] of harnesses) {
  const p = join(root, "build", "harness", `${file}.r1cs`);
  if (!existsSync(p)) {
    check(false, `harness build/harness/${file}.r1cs present`);
    continue;
  }
  breakdown.push({ template: label, constraints: readR1cs(p, { constraints: false }).header.nConstraints });
}
console.log("\nPer-template constraints (standalone harness builds):");
for (const { template, constraints } of breakdown) {
  console.log(`  ${template.padEnd(28)} ${String(constraints).padStart(6)}`);
}
console.log(`  ${"Transact(32) (main)".padEnd(28)} ${String(header.nConstraints).padStart(6)}`);
console.log(`  headroom to 2^15: ${BUDGET - header.nConstraints}`);

const sha256 = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const report = {
  circuit: "transact.circom",
  budget: BUDGET,
  constraints: header.nConstraints,
  headroom: BUDGET - header.nConstraints,
  wires: header.nWires,
  public_inputs: header.nPubIn,
  private_inputs: header.nPrvIn,
  labels: header.nLabels,
  groth16_domain: domain,
  r1cs_sha256: sha256(r1csPath),
  public_input_usage: Object.fromEntries([...usage].map(([w, u]) => [PUBLIC[w - firstPublic], u])),
  breakdown,
};
writeFileSync(join(root, "build", "constraints.json"), JSON.stringify(report, null, 2) + "\n");

if (failures.length) {
  console.error(`\nFAIL: ${failures.length} constraint-budget check(s) failed`);
  process.exit(1);
}
console.log("\nOK: constraint budget gate passed");
