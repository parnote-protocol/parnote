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
//   5. every public input wire occurs in at least one constraint, and ext_hash
//      occurs in both the A and the B side of one constraint (quadratic pin).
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

const usage = new Map(PUBLIC.map((_, i) => [i + 1, { any: 0, a: 0, b: 0, c: 0, quadratic: 0 }]));
for (const [a, b, c] of r1cs.constraints) {
  const inA = new Set(a.filter(([, k]) => k !== 0n).map(([w]) => w));
  const inB = new Set(b.filter(([, k]) => k !== 0n).map(([w]) => w));
  const inC = new Set(c.filter(([, k]) => k !== 0n).map(([w]) => w));
  for (const [w, u] of usage) {
    const sides = [inA.has(w), inB.has(w), inC.has(w)];
    if (sides.some(Boolean)) u.any++;
    if (sides[0]) u.a++;
    if (sides[1]) u.b++;
    if (sides[2]) u.c++;
    if (sides[0] && sides[1]) u.quadratic++;
  }
}
for (const [w, u] of usage) {
  check(u.any > 0, `public input ${PUBLIC[w - 1]} occurs in ${u.any} constraint(s) (A ${u.a}, B ${u.b}, C ${u.c})`);
}
check(usage.get(7).quadratic > 0, "ext_hash occurs on both A and B of a constraint (extHashSquare pin)");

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
  public_input_usage: Object.fromEntries([...usage].map(([w, u]) => [PUBLIC[w - 1], u])),
  breakdown,
};
writeFileSync(join(root, "build", "constraints.json"), JSON.stringify(report, null, 2) + "\n");

if (failures.length) {
  console.error(`\nFAIL: ${failures.length} constraint-budget check(s) failed`);
  process.exit(1);
}
console.log("\nOK: constraint budget gate passed");
