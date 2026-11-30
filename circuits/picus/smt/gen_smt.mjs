#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Generates the direct SMT obligations of the Picus gate from circom --O0
// R1CS and symbol files (dependency-free). Every obligation is written as a
// pair of SMT-LIB files:
//
//   <name>.goal.smt2    must be UNSAT (the property holds), and
//   <name>.sanity.smt2  the same constraint system without the negated goal,
//                       which must be SAT (the system is not vacuous).
//
// Theories:
//   QF_FF   (cvc5)        algebraic facts over F_r (booleanity, nf_0 != nf_1)
//   QF_UFLIA (cvc5 and z3) reverse (statement -> witness) uniqueness and
//                         statement wiring, with each Poseidon instance
//                         abstracted as an injective uninterpreted function
//                         (handoff precondition (a))
//   QF_LIA  (cvc5 and z3) integer facts: ranges, packing and conservation
//                         over Z, with every R1CS row read modulo r
//
// The number of obligations is pinned (EXPECTED_OBLIGATIONS below, and again
// in run_smt.mjs together with the number of solver checks), so an obligation
// that silently disappears fails the gate.
//
// Usage: node gen_smt.mjs <r1cs-dir> <out-dir> [--quick]
// <r1cs-dir> must contain <harness>.r1cs and <harness>.sym for the harnesses
// named below, compiled with --O0 (the run_picus.sh driver does this).

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readR1cs, readSym } from "../../scripts/lib/r1cs.mjs";

const [r1csDir, outDir, ...flagArgs] = process.argv.slice(2);
// --quick omits the 256 Transact(32) Merkle inductive steps (the same
// per-level argument is still checked on InputNoteAndNullifier(32)).
const QUICK = flagArgs.includes("--quick");
if (!r1csDir || !outDir) {
  console.error("usage: node gen_smt.mjs <r1cs-dir> <out-dir> [--quick]");
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
const manifest = [];
// Exact number of obligations of the full and the --quick gate. Update both
// here and in run_smt.mjs when an obligation is added or removed on purpose.
const EXPECTED_OBLIGATIONS = QUICK ? 71 : 327;

// A failed structural self-check aborts only the obligation being built; it
// is recorded in the manifest (run_smt.mjs reports it as a failure) and the
// remaining obligations are still generated.
class GenError extends Error {}
const fail = (msg) => {
  throw new GenError(msg);
};
const genErrors = [];
function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    if (!(e instanceof GenError)) throw e;
    console.error(`FAIL: ${name}: ${e.message}`);
    genErrors.push(name);
    manifest.push({ name, solvers: [], note: "generator self-check failed", error: e.message });
  }
}

// ---------------------------------------------------------------------------
// Loading and naming.

function load(harness) {
  const r1cs = readR1cs(join(r1csDir, `${harness}.r1cs`));
  const sym = readSym(join(r1csDir, `${harness}.sym`));
  const p = r1cs.header.prime;
  const wire = (name) => {
    const w = sym.byName.get(name);
    if (w === undefined || w < 0) fail(`${harness}: signal ${name} not found in symbol file`);
    return w;
  };
  return { harness, r1cs, sym, p, wire };
}

const mod = (x, p) => ((x % p) + p) % p;

// ---------------------------------------------------------------------------
// Finite-field rendering (cvc5).

function ffPrelude(p, logic) {
  return [`(set-logic ${logic})`, `(define-sort F () (_ FiniteField ${p}))`];
}
const ffConst = (c) => `(as ff${c} F)`;
const ffVar = (prefix, w) => (w === 0 ? ffConst(1n) : `${prefix}${w}`);

function ffLc(lc, prefix) {
  if (lc.length === 0) return ffConst(0n);
  const terms = lc.map(([w, c]) => (c === 1n ? ffVar(prefix, w) : `(ff.mul ${ffConst(c)} ${ffVar(prefix, w)})`));
  return terms.length === 1 ? terms[0] : `(ff.add ${terms.join(" ")})`;
}

function ffConstraint([a, b, c], prefix) {
  if (a.length === 0 || b.length === 0) return `(assert (= ${ffConst(0n)} ${ffLc(c, prefix)}))`;
  return `(assert (= (ff.mul ${ffLc(a, prefix)} ${ffLc(b, prefix)}) ${ffLc(c, prefix)}))`;
}

// ---------------------------------------------------------------------------
// Integer rendering (QF_LIA, cvc5 and z3).

// Classifies an R1CS row for the integer encoding:
//   { kind: "linear", lc }      A or B is constant: the row is sum(lc) = 0 mod r
//   { kind: "boolean", wire }   the row is alpha * (w^2 - w) = 0, alpha != 0
// Anything else is rejected: the integer encoding is only used on harnesses
// whose rows are all linear or boolean.
function classify([a, b, c], p) {
  const isConst = (lc) => lc.every(([w]) => w === 0);
  const constOf = (lc) => lc.reduce((s, [, k]) => s + k, 0n);
  if (a.length === 0 || b.length === 0) return { kind: "linear", lc: c.map(([w, k]) => [w, mod(-k, p)]) };
  if (isConst(a) || isConst(b)) {
    const [k, other] = isConst(a) ? [constOf(a), b] : [constOf(b), a];
    const acc = new Map();
    for (const [w, x] of other) acc.set(w, mod((acc.get(w) ?? 0n) + k * x, p));
    for (const [w, x] of c) acc.set(w, mod((acc.get(w) ?? 0n) - x, p));
    return { kind: "linear", lc: [...acc].filter(([, x]) => x !== 0n) };
  }
  const wires = new Set([...a, ...b, ...c].map(([w]) => w).filter((w) => w !== 0));
  if (wires.size === 1) {
    const [w] = wires;
    const part = (lc) => {
      let k0 = 0n;
      let k1 = 0n;
      for (const [x, k] of lc) {
        if (x === 0) k0 += k;
        else k1 += k;
      }
      return [mod(k0, p), mod(k1, p)];
    };
    const [a0, a1] = part(a);
    const [b0, b1] = part(b);
    const [c0, c1] = part(c);
    const sq = mod(a1 * b1, p);
    const lin = mod(a1 * b0 + a0 * b1 - c1, p);
    const cst = mod(a0 * b0 - c0, p);
    if (sq !== 0n && lin === mod(-sq, p) && cst === 0n) return { kind: "boolean", wire: w };
  }
  return null;
}

// Each wire is an integer in [0, r); a boolean row becomes 0 <= w <= 1 (S1);
// a linear row sum(c_i * w_i) = 0 mod r becomes sum(c_i * w_i) = r * k with a
// fresh integer k. Coefficients are taken in the symmetric range
// (-r/2, r/2], so r - 1 is written as -1 and r - 2^i as -2^i; this is the
// same residue class and keeps the integer problem small.
const symc = (c, p) => (c > p / 2n ? c - p : c);
const lit = (c) => (c < 0n ? `(- ${-c})` : `${c}`);

function liaSystem(model, prefix = "w") {
  const { r1cs, p, harness } = model;
  const n = r1cs.header.nWires;
  const rows = r1cs.constraints.map((row, i) => {
    const cls = classify(row, p);
    if (!cls) fail(`${harness}: constraint ${i} is neither linear nor boolean; QF_LIA encoding unsupported`);
    return cls;
  });
  const boolWires = new Set(rows.filter((r) => r.kind === "boolean").map((r) => r.wire));
  const lines = [];
  for (let w = 1; w < n; w++) {
    lines.push(`(declare-const ${prefix}${w} Int)`);
    const hi = boolWires.has(w) ? "1" : `${p - 1n}`;
    lines.push(`(assert (and (<= 0 ${prefix}${w}) (<= ${prefix}${w} ${hi})))`);
  }
  let k = 0;
  let linears = 0;
  for (const cls of rows) {
    if (cls.kind !== "linear") continue;
    linears++;
    const terms = cls.lc.map(([w, c]) => (w === 0 ? lit(symc(c, p)) : `(* ${lit(symc(c, p))} ${prefix}${w})`));
    lines.push(`(declare-const k${k} Int)`);
    lines.push(`(assert (= (+ 0 ${terms.join(" ")}) (* ${p} k${k})))`);
    k++;
  }
  return { lines, booleans: rows.length - linears, linears };
}

// ---------------------------------------------------------------------------
// Output.

// `sanityOf` names another obligation whose sanity file covers this one (an
// inductive step adds only a hypothesis x_w = y_w, which the identical-copy
// model of the base sanity check already satisfies). `sanityBody` replaces
// the body in the sanity file: for a two-copy query it is the single copy x,
// which is satisfiable exactly when the two-copy system is (take y = x). A
// caller that adds assumptions (the cross-flag obligations S5d to S5f) passes
// a `sanityBody` that contains them, so the sanity twin also shows that the
// assumptions are consistent with the system.
function emit(
  name,
  solvers,
  prelude,
  body,
  goal,
  note,
  { hypotheses = [], hypothesisLabel = "inductive hypothesis", sanityOf = null, sanityBody = null } = {},
) {
  const hyp = hypotheses.length ? [`; ${hypothesisLabel}`, ...hypotheses.map((h) => `(assert ${h})`)] : [];
  const goalText = [...prelude, ...body, ...hyp, "; goal (negated property)", `(assert ${goal})`, "(check-sat)", ""].join("\n");
  writeFileSync(join(outDir, `${name}.goal.smt2`), goalText);
  if (sanityOf === null) {
    writeFileSync(join(outDir, `${name}.sanity.smt2`), [...prelude, ...(sanityBody ?? body), "(check-sat)", ""].join("\n"));
  }
  manifest.push({ name, solvers, note, sanity: sanityOf ?? name });
}

// ---------------------------------------------------------------------------
// S1. Booleanity lemma (QF_FF): x * (x - 1) = 0 implies x in {0, 1} over F_r.
// This justifies reading every boolean R1CS row as (x = 0 or x = 1) in the
// integer encoding below.
guard("s1_booleanity_lemma", () => {
  const p = load("num2bits64").p;
  emit(
    "s1_booleanity_lemma",
    ["cvc5"],
    ffPrelude(p, "QF_FF"),
    ["(declare-const x F)", `(assert (= (ff.mul x (ff.add x ${ffConst(mod(-1n, p))})) ${ffConst(0n)}))`],
    `(and (not (= x ${ffConst(0n)})) (not (= x ${ffConst(1n)})))`,
    "x * (x - 1) = 0 over F_r implies x in {0, 1}",
  );
});

// ---------------------------------------------------------------------------
// S2. Range and integer semantics of AmountsAndConservation (QF_LIA).
guard("s2_amounts", () => {
  const m = load("amounts_and_conservation_io");
  const sys = liaSystem(m);
  if (sys.booleans !== 7 * 64) fail(`amounts: expected 448 boolean rows, found ${sys.booleans}`);
  const v = (name) => `w${m.wire(`main.amounts.${name}`)}`;
  const amounts = ["in_0", "in_1", "out_0", "out_1", "public_in", "public_out", "fee"];
  const prelude = ["(set-logic QF_LIA)"];
  const two64 = 1n << 64n;
  emit(
    "s2a_amounts_range_u64",
    ["cvc5", "z3"],
    prelude,
    sys.lines,
    `(or ${amounts.map((a) => `(>= ${v(a)} ${two64})`).join(" ")})`,
    "all 7 amounts satisfy 0 <= amt < 2^64 as integers",
  );
  emit(
    "s2b_packing_exact_over_z",
    ["cvc5", "z3"],
    prelude,
    sys.lines,
    `(not (= ${v("packed_amounts")} (+ ${v("public_in")} (* ${two64} ${v("public_out")}) (* ${1n << 128n} ${v("fee")}))))`,
    "packed_amounts = public_in + public_out * 2^64 + fee * 2^128 exactly over Z (bijection, no wrap)",
  );
  emit(
    "s2c_conservation_over_z",
    ["cvc5", "z3"],
    prelude,
    sys.lines,
    `(not (= (+ ${v("in_0")} ${v("in_1")} ${v("public_in")}) (+ ${v("out_0")} ${v("out_1")} ${v("public_out")} ${v("fee")})))`,
    "in_0 + in_1 + public_in = out_0 + out_1 + public_out + fee exactly over Z (no modular inflation)",
  );
});

// S3. Leaf-index range from Num2Bits(32) (QF_LIA).
guard("s3_leaf_index_range_u32", () => {
  const m = load("num2bits32");
  const sys = liaSystem(m);
  if (sys.booleans !== 32) fail(`num2bits32: expected 32 boolean rows, found ${sys.booleans}`);
  emit(
    "s3_leaf_index_range_u32",
    ["cvc5", "z3"],
    ["(set-logic QF_LIA)"],
    sys.lines,
    `(>= w${m.wire("main.in")} ${1n << 32n})`,
    "Num2Bits(32) forces 0 <= leaf_index < 2^32 as an integer",
  );
});

// ---------------------------------------------------------------------------
// S4. Distinct nullifiers (QF_FF): the DistinctNullifiers row with nf_0 = nf_1
// is unsatisfiable.
guard("s4_distinct_nullifiers", () => {
  const m = load("distinct_nullifiers");
  const n = m.r1cs.header.nWires;
  const body = [];
  for (let w = 1; w < n; w++) body.push(`(declare-const x${w} F)`);
  for (const row of m.r1cs.constraints) body.push(ffConstraint(row, "x"));
  emit(
    "s4_distinct_nullifiers",
    ["cvc5"],
    ffPrelude(m.p, "QF_FF"),
    body,
    `(= x${m.wire("main.nf_0")} x${m.wire("main.nf_1")})`,
    "(nf_0 - nf_1) * inv_nf_diff = 1 is unsatisfiable when nf_0 = nf_1",
  );
});

// ---------------------------------------------------------------------------
// S5. Reverse (statement -> witness) uniqueness with Poseidon as an injective
// uninterpreted function (QF_UFLIA, cvc5 and z3).
//
// Two copies x and y of the abstracted R1CS share the public statement and
// the case flags; the goal asserts that some witness target differs. UNSAT
// means the statement determines the targets. Abstraction rules, all sound
// for a uniqueness query (dropping rows only enlarges the solution set; the
// added axioms are discharged elsewhere):
//   * Poseidon(n) instance: every row that touches an internal wire is
//     dropped and replaced by out = P_n(inputs) plus inverse axioms
//     I_n_k(P_n(inputs)) = inputs[k], which make P_n injective across both
//     copies. Functionality is the Picus result on poseidon2 / poseidon4;
//     injectivity is precondition (a). The number of dropped rows must equal
//     the standalone Poseidon row count.
//   * Num2Bits(n) instance: the recomposition row is dropped, the n boolean
//     rows are kept, and out[k] = B_n_k(in) is added (functionality is the
//     Picus result on num2bits32 / num2bits64; the kept booleanity is the
//     MerkleRoot precondition (b)).
//   * AmountsAndConservation range checks: all their rows and the packing
//     row are dropped and (public_in, public_out, fee) = U_k(packed_amounts)
//     is added (functionality is the Picus result on amounts_unpack_io).
//   * Every kept row is encoded exactly over the integers: each wire lies in
//     [0, r) (in [0, 1] if it has a boolean row, by S1); a linear row is
//     sum = r * k; a row A * B = C with A (or B) affine in one boolean wire b
//     becomes (b = 0 and a0 * B - C = r * k0) or (b = 1 and
//     (a0 + a1) * B - C = r * k1). Any other row is dropped, and only rows on
//     the explicitly allowed signals may be dropped this way (inv_nf_diff and
//     extHashSquare, which Picus covers directly).

function poseidonInstances(m) {
  const out = [];
  for (const name of m.sym.byName.keys()) {
    const hit = name.match(/^(.*)\.fullSq\[0\]\[0\]$/);
    if (!hit) continue;
    const prefix = hit[1];
    let nInputs = 0;
    while (m.sym.byName.has(`${prefix}.inputs[${nInputs}]`)) nInputs++;
    out.push({ prefix, nInputs });
  }
  return out;
}

function num2bitsInstances(m) {
  const out = [];
  for (const name of m.sym.byName.keys()) {
    const hit = name.match(/^(.*)\.out\[0\]$/);
    if (!hit || !m.sym.byName.has(`${hit[1]}.in`)) continue;
    const prefix = hit[1];
    if (m.sym.byName.has(`${prefix}.inputs[0]`)) continue;
    let n = 0;
    while (m.sym.byName.has(`${prefix}.out[${n}]`)) n++;
    out.push({ prefix, n });
  }
  return out;
}

// sum(entries) = 0 mod r over integer wires, as an exact QF_LIA formula. The
// interval of the sum follows from the wire bounds ([0, 1] for boolean wires,
// [0, r - 1] otherwise); the multiple k of r is bounded accordingly, and when
// k = 0 is the only possibility the row is emitted as a plain equation.
function modEq(entries, p, pre, boolWires, fresh) {
  const acc = new Map();
  for (const [w, c] of entries) acc.set(w, mod((acc.get(w) ?? 0n) + c, p));
  const parts = [];
  let lo = 0n;
  let hi = 0n;
  for (const [w, c] of acc) {
    const v = symc(c, p);
    if (v === 0n) continue;
    if (w === 0) {
      parts.push(lit(v));
      lo += v;
      hi += v;
      continue;
    }
    parts.push(`(* ${lit(v)} ${pre}${w})`);
    const top = boolWires.has(w) ? 1n : p - 1n;
    if (v > 0n) hi += v * top;
    else lo += v * top;
  }
  const sum = parts.length === 0 ? "0" : parts.length === 1 ? parts[0] : `(+ ${parts.join(" ")})`;
  const floorDiv = (a, b) => (a >= 0n ? a / b : -((-a + b - 1n) / b));
  const kMin = -floorDiv(-lo, p);
  const kMax = floorDiv(hi, p);
  if (kMin > kMax) return { decls: [], text: "false" };
  if (kMin === 0n && kMax === 0n) return { decls: [], text: `(= ${sum} 0)` };
  const k = fresh();
  return {
    decls: [`(declare-const ${k} Int)`, `(assert (and (<= ${lit(kMin)} ${k}) (<= ${k} ${lit(kMax)})))`],
    text: `(= ${sum} (* ${p} ${k}))`,
  };
}

// Integer encoding of one kept row for copy `pre`; returns null if the row is
// neither linear, boolean, nor affine in a single boolean wire.
function liaRow(row, p, pre, boolWires, fresh) {
  const eqMod = (entries) => modEq(entries, p, pre, boolWires, fresh);
  const cls = classify(row, p);
  if (cls && cls.kind === "boolean") return { decls: [], text: null };
  if (cls && cls.kind === "linear") {
    return eqMod(cls.lc);
  }
  const [a, b, c] = row;
  for (const [f, g] of [
    [a, b],
    [b, a],
  ]) {
    const ws = [...new Set(f.map(([w]) => w).filter((w) => w !== 0))];
    if (ws.length !== 1 || !boolWires.has(ws[0])) continue;
    const bw = ws[0];
    let f0 = 0n;
    let f1 = 0n;
    for (const [w, k] of f) {
      if (w === 0) f0 += k;
      else f1 += k;
    }
    const branch = (s) => eqMod([...g.map(([w, k]) => [w, s * k]), ...c.map(([w, k]) => [w, -k])]);
    const e0 = branch(f0);
    const e1 = branch(f0 + f1);
    return {
      decls: [...e0.decls, ...e1.decls],
      text: `(or (and (= ${pre}${bw} 0) ${e0.text}) (and (= ${pre}${bw} 1) ${e1.text}))`,
    };
  }
  return null;
}

function reverseQuery(spec) {
  guard(spec.name, () => reverseQueryImpl(spec));
}

function reverseQueryImpl(spec) {
  const m = load(spec.harness);
  const { r1cs, sym, p } = m;
  const n = r1cs.header.nWires;
  const nameOf = (w) => sym.byWire.get(w) ?? `wire${w}`;
  const under = (w, prefix) => nameOf(w).startsWith(`${prefix}.`);

  const posIn = poseidonInstances(m);
  const bitIn = num2bitsInstances(m);
  const rangePrefix = spec.amountsPrefix ? `${spec.amountsPrefix}.range[` : null;

  const poseidonInternal = new Map();
  for (const inst of posIn) {
    const io = new Set([`${inst.prefix}.out`]);
    for (let k = 0; k < inst.nInputs; k++) io.add(`${inst.prefix}.inputs[${k}]`);
    for (let w = 1; w < n; w++) {
      if (under(w, inst.prefix) && !io.has(nameOf(w))) poseidonInternal.set(w, inst.prefix);
    }
  }
  const rangeWire = (w) => rangePrefix !== null && nameOf(w).startsWith(rangePrefix);
  const bitPrefixes = bitIn.filter((b) => !(rangePrefix && b.prefix.startsWith(rangePrefix)));
  if (rangePrefix && bitIn.length - bitPrefixes.length !== 7) fail(`${spec.harness}: expected 7 amount range checks`);

  const dropped = new Map();
  const kept = [];
  let droppedRecomp = 0;
  r1cs.constraints.forEach((row) => {
    const wires = [...row[0], ...row[1], ...row[2]].map(([w]) => w);
    const owner = wires.map((w) => poseidonInternal.get(w)).find((x) => x !== undefined);
    if (owner !== undefined) {
      dropped.set(owner, (dropped.get(owner) ?? 0) + 1);
      return;
    }
    if (wires.some(rangeWire)) return;
    const cls = classify(row, p);
    const isRecomp = bitPrefixes.some(
      (b) => wires.includes(m.wire(`${b.prefix}.in`)) && wires.includes(m.wire(`${b.prefix}.out[0]`)),
    );
    if (isRecomp && cls && cls.kind === "linear") {
      droppedRecomp++;
      if (!spec.keepRecomp) return;
    }
    kept.push(row);
  });

  for (const inst of posIn) {
    const expect = spec.poseidonRows[inst.nInputs];
    const got = dropped.get(inst.prefix) ?? 0;
    if (got !== expect) fail(`${spec.harness}: ${inst.prefix} dropped ${got} rows, standalone Poseidon(${inst.nInputs}) has ${expect}`);
  }
  if (droppedRecomp !== bitPrefixes.length) fail(`${spec.harness}: dropped ${droppedRecomp} recompositions for ${bitPrefixes.length} Num2Bits`);

  // Boolean wires: those with a boolean row, closed under linear equality
  // rows w1 = w2 (both lie in [0, r), so the bound is implied, not assumed).
  const boolWires = new Set();
  const equalities = [];
  for (const row of kept) {
    const cls = classify(row, p);
    if (cls && cls.kind === "boolean") boolWires.add(cls.wire);
    if (cls && cls.kind === "linear" && cls.lc.length === 2 && cls.lc.every(([w]) => w !== 0)) {
      const [[w1, c1], [w2, c2]] = cls.lc;
      if (mod(c1 + c2, p) === 0n) equalities.push([w1, w2]);
    }
  }
  for (let grew = true; grew; ) {
    grew = false;
    for (const [w1, w2] of equalities) {
      if (boolWires.has(w1) !== boolWires.has(w2)) {
        boolWires.add(w1);
        boolWires.add(w2);
        grew = true;
      }
    }
  }

  const body = [];
  const arities = [...new Set(posIn.map((x) => x.nInputs))];
  for (const a of arities) {
    body.push(`(declare-fun P${a} (${Array(a).fill("Int").join(" ")}) Int)`);
    for (let k = 0; k < a; k++) body.push(`(declare-fun I${a}_${k} (Int) Int)`);
  }
  // One function per Num2Bits width: all instances of a template compute the
  // same function.
  for (const width of new Set(bitPrefixes.map((b) => b.n))) {
    for (let k = 0; k < width; k++) body.push(`(declare-fun B${width}_${k} (Int) Int)`);
  }
  if (rangePrefix) for (let k = 0; k < 3; k++) body.push(`(declare-fun U${k} (Int) Int)`);

  const copies = spec.copies ?? ["x", "y"];
  const allowed = new Set((spec.allowDrop ?? []).map((s) => m.wire(s)));
  const encodedRows = Object.fromEntries(copies.map((c) => [c, []]));
  const droppedRows = [];
  for (const pre of copies) {
    let kc = 0;
    const fresh = () => `${pre}k${kc++}`;
    for (const row of kept) {
      const enc = liaRow(row, p, pre, boolWires, fresh);
      if (enc === null) {
        if (pre === copies[0]) droppedRows.push(row);
        continue;
      }
      encodedRows[pre].push(enc);
    }
  }
  for (const row of droppedRows) {
    const ws = [...row[0], ...row[1], ...row[2]].map(([w]) => w).filter((w) => w !== 0);
    if (!ws.some((w) => allowed.has(w))) {
      fail(`${spec.harness}: non-encodable row on ${ws.map(nameOf).join(", ")} is not in the allowed drop list`);
    }
  }

  const live = new Set();
  const liveRows = kept.filter((row) => !droppedRows.includes(row));
  for (const row of liveRows) for (const lc of row) for (const [w] of lc) if (w !== 0) live.add(w);
  for (const inst of posIn) {
    live.add(m.wire(`${inst.prefix}.out`));
    for (let k = 0; k < inst.nInputs; k++) live.add(m.wire(`${inst.prefix}.inputs[${k}]`));
  }
  const shared = spec.shared.map((s) => m.wire(s));
  const flags = Object.entries(spec.flags).map(([s, v]) => [m.wire(s), BigInt(v)]);
  const targets = (spec.targets ?? []).map((s) => m.wire(s));
  const extra = (spec.extraWires ?? []).map((s) => m.wire(s));
  for (const w of [...shared, ...flags.map(([w]) => w), ...targets, ...extra]) live.add(w);

  let copyXEnd = body.length;
  for (const pre of copies) {
    body.push(`; ---- copy ${pre}`);
    for (const w of [...live].sort((a, b) => a - b)) {
      const hi = boolWires.has(w) ? 1n : p - 1n;
      body.push(`(declare-const ${pre}${w} Int) ; ${nameOf(w)}`);
      body.push(`(assert (and (<= 0 ${pre}${w}) (<= ${pre}${w} ${hi})))`);
    }
    for (const enc of encodedRows[pre]) {
      body.push(...enc.decls);
      if (enc.text) body.push(`(assert ${enc.text})`);
    }
    for (const inst of posIn) {
      const args = [];
      for (let k = 0; k < inst.nInputs; k++) args.push(`${pre}${m.wire(`${inst.prefix}.inputs[${k}]`)}`);
      const app = `(P${inst.nInputs} ${args.join(" ")})`;
      body.push(`(assert (= ${pre}${m.wire(`${inst.prefix}.out`)} ${app}))`);
      args.forEach((arg, k) => body.push(`(assert (= (I${inst.nInputs}_${k} ${app}) ${arg}))`));
    }
    for (const b of bitPrefixes) {
      const inp = `${pre}${m.wire(`${b.prefix}.in`)}`;
      for (let k = 0; k < b.n; k++) {
        body.push(`(assert (= ${pre}${m.wire(`${b.prefix}.out[${k}]`)} (B${b.n}_${k} ${inp})))`);
      }
    }
    if (rangePrefix) {
      const packed = `${pre}${m.wire(`${spec.amountsPrefix}.packed_amounts`)}`;
      ["public_in", "public_out", "fee"].forEach((s, k) => {
        body.push(`(assert (= ${pre}${m.wire(`${spec.amountsPrefix}.${s}`)} (U${k} ${packed})))`);
      });
    }
    for (const [w, v] of flags) body.push(`(assert (= ${pre}${w} ${v}))`);
    if (pre === copies[0]) copyXEnd = body.length;
  }
  const singleCopy = body.slice(0, copyXEnd);
  if (spec.goalFn) {
    // Single-copy statement obligation: no solution of the abstracted system
    // violates the property. Dropping rows only enlarges the solution set,
    // so UNSAT here implies the property for the real R1CS.
    const v = (name) => `x${m.wire(name)}`;
    emit(spec.name, ["cvc5", "z3"], ["(set-logic QF_UFLIA)"], body, spec.goalFn(v), spec.note);
    return;
  }
  body.push("; ---- shared public statement");
  for (const w of shared) body.push(`(assert (= x${w} y${w}))`);

  if (spec.crossFn) {
    // Cross-flag obligation: the two copies share the public statement and
    // the flags are free in both. Under the stated ground assumptions on the
    // Poseidon applications that occur in the two copies, the copies cannot
    // disagree on a flag. `app(copy, prefix)` is the uninterpreted
    // application P_n(inputs) of one Poseidon instance in one copy.
    const v = (copy, name) => `${copy}${m.wire(name)}`;
    const app = (copy, prefix) => {
      const inst = posIn.find((x) => x.prefix === prefix) ?? fail(`${spec.harness}: no Poseidon instance ${prefix}`);
      const args = range(inst.nInputs).map((k) => `${copy}${m.wire(`${prefix}.inputs[${k}]`)}`);
      return `(P${inst.nInputs} ${args.join(" ")})`;
    };
    const { assumptions, goal } = spec.crossFn(v, app);
    emit(spec.name, ["cvc5", "z3"], ["(set-logic QF_UFLIA)"], body, goal, spec.note, {
      hypotheses: assumptions,
      hypothesisLabel: "cryptographic assumptions on ground Poseidon applications",
      sanityBody: [...body, ...assumptions.map((h) => `(assert ${h})`)],
    });
    return;
  }

  const differs = (ws) => `(or ${ws.map((w) => `(not (= x${w} y${w}))`).join(" ")})`;
  const prelude = ["(set-logic QF_UFLIA)"];
  // Base obligation: every non-path target plus each Merkle root.
  const merkles = spec.merkles ?? [];
  const pathSet = new Set(merkles.flatMap((mk) => mk.pathTargets.map((t) => m.wire(t))));
  const base = targets.filter((w) => !pathSet.has(w));
  for (const mk of merkles) base.push(m.wire(`${mk.prefix}.node[${mk.depth}]`));
  emit(spec.name, ["cvc5", "z3"], prelude, body, differs(base), spec.note, { sanityBody: singleCopy });
  // Inductive steps, root to leaf: node[k + 1] equal implies node[k] and
  // path_elements[k] equal. With the base case (node[depth] = root) this
  // covers the full path.
  for (const mk of spec.skipSteps ? [] : merkles) {
    for (let k = mk.depth - 1; k >= 0; k--) {
      const above = m.wire(`${mk.prefix}.node[${k + 1}]`);
      emit(
        `${spec.name}_${mk.tag}_level${String(k).padStart(2, "0")}`,
        ["cvc5", "z3"],
        prelude,
        body,
        differs([m.wire(`${mk.prefix}.node[${k}]`), m.wire(mk.pathTargets[k])]),
        `${spec.note}; Merkle step ${mk.tag} level ${k}: node[${k + 1}] equal implies node[${k}] and path_elements[${k}] equal`,
        { hypotheses: [`(= x${above} y${above})`], sanityOf: spec.name },
      );
    }
  }
}

// Standalone O0 row counts of Poseidon(2) / Poseidon(4); every abstracted
// instance must drop exactly this many rows.
const POSEIDON_ROWS_O0 = {
  2: load("poseidon2").r1cs.header.nConstraints,
  4: load("poseidon4").r1cs.header.nConstraints,
};

const DEPTH = 32;
const range = (k) => [...Array(k).keys()];

// S5a. OutputsOrTerminalExit: (cm_0, cm_1, is_terminal_exit) -> outputs.
for (const t of [0, 1]) {
  const targets = ["main.out_0", "main.out_1"];
  if (t === 0) targets.push("main.pk_out_0", "main.pk_out_1", "main.blind_out_0", "main.blind_out_1");
  reverseQuery({
    name: `s5a_outputs_reverse_terminal${t}`,
    harness: "outputs_or_terminal_exit",
    poseidonRows: POSEIDON_ROWS_O0,
    shared: ["main.cm_0", "main.cm_1"],
    flags: { "main.is_terminal_exit": t },
    targets,
    note:
      t === 1
        ? "terminal exit: (cm_0, cm_1) = (0, 0) and is_terminal_exit = 1 force out_0 = out_1 = 0"
        : "no terminal exit: cm_j determines (out_j, pk_out_j, blind_out_j) under injective Poseidon(4)",
  });
}

// S5b. InputNoteAndNullifier(32): (root, nf, is_dummy) -> note witness.
for (const d of [0, 1]) {
  const targets = ["main.amount"];
  const merkles = [];
  if (d === 0) {
    const pathTargets = range(DEPTH).map((k) => `main.path_elements[${k}]`);
    targets.push("main.sk", "main.blind_in", "main.leaf_index", ...pathTargets);
    merkles.push({ tag: "path", prefix: "main.merkle", depth: DEPTH, pathTargets });
  } else {
    targets.push("main.dummy_nonce");
  }
  reverseQuery({
    name: `s5b_input_note_reverse_dummy${d}`,
    harness: "input_note_and_nullifier",
    poseidonRows: POSEIDON_ROWS_O0,
    shared: ["main.root", "main.nf"],
    flags: { "main.is_dummy": d },
    targets,
    merkles,
    note:
      d === 1
        ? "dummy input: nf determines dummy_nonce and amount = 0"
        : "real input: (root, nf) determine amount, sk, blind_in, leaf_index and the full Merkle path",
  });
}

// S5c. Transact(32): the 7 public inputs plus the three flags determine the
// witness that the statement is about, in all 8 flag cases.
const PUBLIC = ["root", "nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"].map((s) => `main.${s}`);
for (const d0 of [0, 1]) {
  for (const d1 of [0, 1]) {
    for (const t of [0, 1]) {
      const targets = ["in_0", "in_1", "out_0", "out_1", "public_in", "public_out", "fee"].map((s) => `main.${s}`);
      const merkles = [];
      [d0, d1].forEach((d, i) => {
        if (d === 0) {
          const pathTargets = range(DEPTH).map((k) => `main.path_elements_${i}[${k}]`);
          targets.push(`main.sk_${i}`, `main.blind_in_${i}`, `main.leaf_index_${i}`, ...pathTargets);
          merkles.push({ tag: `note${i}`, prefix: `main.note${i}.merkle`, depth: DEPTH, pathTargets });
        } else {
          targets.push(`main.dummy_nonce_${i}`);
        }
      });
      if (t === 0) targets.push("main.pk_out_0", "main.pk_out_1", "main.blind_out_0", "main.blind_out_1");
      reverseQuery({
        name: `s5c_transact_reverse_d${d0}${d1}_t${t}`,
        harness: "transact",
        poseidonRows: POSEIDON_ROWS_O0,
        amountsPrefix: "main.amounts",
        allowDrop: ["main.distinct.inv_nf_diff", "main.pin.extHashSquare"],
        skipSteps: QUICK,
        shared: PUBLIC,
        flags: { "main.is_dummy_0": d0, "main.is_dummy_1": d1, "main.is_terminal_exit": t },
        targets,
        merkles,
        note: `Transact(32), is_dummy = (${d0}, ${d1}), is_terminal_exit = ${t}: public inputs determine the statement witness`,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// S6. Statement properties (single copy, QF_UFLIA, cvc5 and z3).
const TRANSACT_DROP = ["main.distinct.inv_nf_diff", "main.pin.extHashSquare"];
reverseQuery({
  name: "s6a_terminal_exit_zeroes_outputs",
  harness: "outputs_or_terminal_exit",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: { "main.is_terminal_exit": 1 },
  extraWires: ["main.out_0", "main.out_1", "main.cm_0", "main.cm_1"],
  goalFn: (v) =>
    `(or ${["out_0", "out_1", "cm_0", "cm_1"].map((s) => `(not (= ${v(`main.${s}`)} 0))`).join(" ")})`,
  note: "is_terminal_exit = 1 forces out_0 = out_1 = 0 and cm_0 = cm_1 = 0",
});
reverseQuery({
  name: "s6b_no_exit_commitments_are_poseidon",
  harness: "outputs_or_terminal_exit",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: { "main.is_terminal_exit": 0 },
  extraWires: ["main.cm_0", "main.cm_1"],
  goalFn: (v) =>
    `(or ${[0, 1]
      .flatMap((j) => [
        `(not (= ${v(`main.cm_${j}`)} ${v(`main.raw${j}.out`)}))`,
        `(not (= ${v(`main.raw${j}.inputs[1]`)} ${v(`main.out_${j}`)}))`,
        `(not (= ${v(`main.raw${j}.inputs[2]`)} ${v(`main.pk_out_${j}`)}))`,
        `(not (= ${v(`main.raw${j}.inputs[3]`)} ${v(`main.blind_out_${j}`)}))`,
      ])
      .join(" ")})`,
  note: "is_terminal_exit = 0: cm_j = Poseidon(4)([DOMAIN_CM, out_j, pk_out_j, blind_out_j])",
});
reverseQuery({
  name: "s6c_dummy_input_zero_amount_dummy_nf",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: { "main.is_dummy": 1 },
  extraWires: ["main.amount", "main.nf", "main.dummy_nonce"],
  goalFn: (v) =>
    `(or (not (= ${v("main.amount")} 0)) (not (= ${v("main.nf")} ${v("main.nfDummy.out")})) (not (= ${v("main.nfDummy.inputs[1]")} ${v("main.dummy_nonce")})))`,
  note: "is_dummy = 1 forces amount = 0 and nf = Poseidon(2)([DOMAIN_DUMMY_NF, dummy_nonce])",
});
reverseQuery({
  name: "s6d_real_input_membership_real_nf",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: { "main.is_dummy": 0 },
  extraWires: ["main.root", "main.nf", "main.sk", "main.leaf_index"],
  goalFn: (v) =>
    `(or (not (= ${v("main.merkle.root")} ${v("main.root")})) (not (= ${v("main.merkle.node[0]")} ${v("main.cmIn.out")})) (not (= ${v("main.nf")} ${v("main.nfReal.out")})) (not (= ${v("main.nfReal.inputs[1]")} ${v("main.sk")})) (not (= ${v("main.nfReal.inputs[2]")} ${v("main.cmIn.out")})) (not (= ${v("main.nfReal.inputs[3]")} ${v("main.leaf_index")})))`,
  note: "is_dummy = 0 forces MerkleRoot(cm_in, path) = root and nf = Poseidon(4)([DOMAIN_REAL_NF, sk, cm_in, leaf_index])",
});
reverseQuery({
  name: "s6e_transact_terminal_exit",
  harness: "transact",
  poseidonRows: POSEIDON_ROWS_O0,
  amountsPrefix: "main.amounts",
  allowDrop: TRANSACT_DROP,
  copies: ["x"],
  shared: [],
  flags: { "main.is_terminal_exit": 1 },
  extraWires: ["main.cm_0", "main.cm_1", "main.out_0", "main.out_1"],
  goalFn: (v) =>
    `(or ${["out_0", "out_1", "cm_0", "cm_1"].map((s) => `(not (= ${v(`main.${s}`)} 0))`).join(" ")})`,
  note: "Transact(32): is_terminal_exit = 1 forces public cm_0 = cm_1 = 0 and out_0 = out_1 = 0",
});

// S3b/S3c. Leaf-index range inside the composed templates (single copy,
// QF_UFLIA): the Num2Bits(32) recomposition row is kept for these.
reverseQuery({
  name: "s3b_input_note_leaf_index_range_u32",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: {},
  keepRecomp: true,
  extraWires: ["main.leaf_index"],
  goalFn: (v) => `(>= ${v("main.leaf_index")} ${1n << 32n})`,
  note: "InputNoteAndNullifier(32) forces 0 <= leaf_index < 2^32 (no 2^32 aliasing of the nullifier input)",
});
reverseQuery({
  name: "s3c_transact_leaf_index_range_u32",
  harness: "transact",
  poseidonRows: POSEIDON_ROWS_O0,
  amountsPrefix: "main.amounts",
  allowDrop: TRANSACT_DROP,
  copies: ["x"],
  shared: [],
  flags: {},
  keepRecomp: true,
  extraWires: ["main.leaf_index_0", "main.leaf_index_1"],
  goalFn: (v) => `(or (>= ${v("main.leaf_index_0")} ${1n << 32n}) (>= ${v("main.leaf_index_1")} ${1n << 32n}))`,
  note: "Transact(32) forces 0 <= leaf_index_i < 2^32 for both inputs",
});

// S8. Merkle child order (PROTOCOL_POOL.md Section 9) at every level of the
// MerkleRoot inside InputNoteAndNullifier(32), whose path bits come from
// Num2Bits(32): bit 0 keeps the running node on the left, bit 1 moves it
// right.
reverseQuery({
  name: "s8_merkle_child_order",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: {},
  extraWires: range(DEPTH).flatMap((k) => [`main.merkle.path_bits[${k}]`, `main.merkle.path_elements[${k}]`]),
  goalFn: (v) =>
    `(or ${range(DEPTH)
      .map((k) => {
        const b = v(`main.merkle.path_bits[${k}]`);
        const node = v(`main.merkle.node[${k}]`);
        const sib = v(`main.merkle.path_elements[${k}]`);
        const l = v(`main.merkle.hashers[${k}].inputs[0]`);
        const r = v(`main.merkle.hashers[${k}].inputs[1]`);
        return `(and (= ${b} 0) (or (not (= ${l} ${node})) (not (= ${r} ${sib})))) (and (= ${b} 1) (or (not (= ${l} ${sib})) (not (= ${r} ${node})))) (not (= ${v(`main.merkle.node[${k + 1}]`)} ${v(`main.merkle.hashers[${k}].out`)}))`;
      })
      .join(" ")} (not (= ${v("main.merkle.root")} ${v(`main.merkle.node[${DEPTH}]`)})))`,
  note: "MerkleRoot(32): at every level (left, right) = (node, sibling) if bit = 0 and (sibling, node) if bit = 1",
});

// ---------------------------------------------------------------------------
// S5d to S5f. Cross-flag reverse uniqueness (two copies, QF_UFLIA). S5a to
// S5c fix the same flag values in both copies, so they show that the public
// statement determines the witness within one flag case. These obligations
// show that it also determines the flag case: two witnesses for the same
// public statement cannot disagree on is_dummy or is_terminal_exit. That
// needs two cryptographic assumptions beyond single-arity injectivity, which
// are asserted only on the ground Poseidon applications of the two copies:
//   * cross-arity claw-freeness: a real nullifier Poseidon(4)(...) never
//     equals a dummy nullifier Poseidon(2)(...);
//   * zero-preimage resistance: an output commitment Poseidon(4)(...) is
//     never 0 (the terminal-exit value of cm_j).
// The sanity twin keeps the assumptions, so it shows they are consistent.
const clawFree = (app, real, dummy) =>
  ["x", "y"].flatMap((a) => ["x", "y"].filter((b) => b !== a).map((b) => `(not (= ${app(a, real)} ${app(b, dummy)}))`));
const nonZero = (app, prefixes) => ["x", "y"].flatMap((c) => prefixes.map((q) => `(not (= ${app(c, q)} 0))`));
const flagsDiffer = (v, flags) => `(or ${flags.map((f) => `(not (= ${v("x", f)} ${v("y", f)}))`).join(" ")})`;

reverseQuery({
  name: "s5d_outputs_exit_flag_determined",
  harness: "outputs_or_terminal_exit",
  poseidonRows: POSEIDON_ROWS_O0,
  shared: ["main.cm_0", "main.cm_1"],
  flags: {},
  extraWires: ["main.is_terminal_exit"],
  crossFn: (v, app) => ({
    assumptions: nonZero(app, ["main.raw0", "main.raw1"]),
    goal: flagsDiffer(v, ["main.is_terminal_exit"]),
  }),
  note: "(cm_0, cm_1) determine is_terminal_exit, assuming Poseidon(4)([DOMAIN_CM, ...]) != 0",
});
reverseQuery({
  name: "s5e_input_note_dummy_flag_determined",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  shared: ["main.root", "main.nf"],
  flags: {},
  extraWires: ["main.is_dummy"],
  crossFn: (v, app) => ({
    assumptions: clawFree(app, "main.nfReal", "main.nfDummy"),
    goal: flagsDiffer(v, ["main.is_dummy"]),
  }),
  note: "(root, nf) determine is_dummy, assuming Poseidon(4) real nullifier != Poseidon(2) dummy nullifier",
});
const TRANSACT_FLAGS = ["main.is_dummy_0", "main.is_dummy_1", "main.is_terminal_exit"];
reverseQuery({
  name: "s5f_transact_flags_determined",
  harness: "transact",
  poseidonRows: POSEIDON_ROWS_O0,
  amountsPrefix: "main.amounts",
  allowDrop: TRANSACT_DROP,
  shared: PUBLIC,
  flags: {},
  extraWires: TRANSACT_FLAGS,
  crossFn: (v, app) => ({
    assumptions: [
      ...clawFree(app, "main.note0.nfReal", "main.note0.nfDummy"),
      ...clawFree(app, "main.note1.nfReal", "main.note1.nfDummy"),
      ...nonZero(app, ["main.outputs.raw0", "main.outputs.raw1"]),
    ],
    goal: flagsDiffer(v, TRANSACT_FLAGS),
  }),
  note: "Transact(32): the 7 public inputs determine (is_dummy_0, is_dummy_1, is_terminal_exit), assuming cross-arity claw-freeness and non-zero commitments",
});

// ---------------------------------------------------------------------------
// S9. Statement completeness (single copy, QF_UFLIA, cvc5 and z3): every
// Poseidon input slot and every composition wire carries exactly the signal
// that PROTOCOL_POOL.md Section 13 names. Each goal is a disjunction of
// negated equalities over wiring and constant rows, so the queries are linear.
// `pairs` lists [signal, signal-or-constant]; constants are field elements.
function wiringQuery(spec, pairs) {
  const names = pairs.flatMap(([a, b]) => (typeof b === "bigint" ? [a] : [a, b]));
  reverseQuery({
    poseidonRows: POSEIDON_ROWS_O0,
    copies: ["x"],
    shared: [],
    flags: {},
    ...spec,
    extraWires: [...new Set(names)],
    goalFn: (v) => `(or ${pairs.map(([a, b]) => `(not (= ${v(a)} ${typeof b === "bigint" ? b : v(b)}))`).join(" ")})`,
  });
}

// Domain constants of src/domains.circom (PROTOCOL_POOL.md Section 2.1),
// repeated here on purpose: the R1CS must carry exactly these values.
const DOMAIN = {
  PK: 0x0a26de9b0583d82a014c735ac7749ad55efd13175617104535a1d8864aa07b6dn,
  CM: 0x197494764bb6f3160153a280eab1a7c17a3cf5f06e0b9a735bf161144fc3a4bfn,
  REAL_NF: 0x0caf0f897f6c46be77eb478c21a99eb44f7a91e8fe922f57bd2e56cb19c63b0dn,
  DUMMY_NF: 0x115667e0bcf0d5ece134783825d31c2778e99be37bf8aa19366f0caf8f0ca047n,
};
// Note opening of one InputNoteAndNullifier instance `n`.
const openingPairs = (n) => [
  [`${n}.ownerPk.inputs[0]`, DOMAIN.PK],
  [`${n}.ownerPk.inputs[1]`, `${n}.sk`],
  [`${n}.cmIn.inputs[0]`, DOMAIN.CM],
  [`${n}.cmIn.inputs[1]`, `${n}.amount`],
  [`${n}.cmIn.inputs[2]`, `${n}.ownerPk.out`],
  [`${n}.cmIn.inputs[3]`, `${n}.blind_in`],
];
const nullifierDomainPairs = (n) => [
  [`${n}.nfReal.inputs[0]`, DOMAIN.REAL_NF],
  [`${n}.nfDummy.inputs[0]`, DOMAIN.DUMMY_NF],
];
const outputDomainPairs = (o) => [
  [`${o}.raw0.inputs[0]`, DOMAIN.CM],
  [`${o}.raw1.inputs[0]`, DOMAIN.CM],
];

wiringQuery(
  {
    name: "s9a_input_note_opening",
    harness: "input_note_and_nullifier",
    note: "owner_pk = Poseidon(2)([DOMAIN_PK, sk]) and cm_in = Poseidon(4)([DOMAIN_CM, amount, owner_pk, blind_in]): every input slot is wired to that signal",
  },
  openingPairs("main"),
);
wiringQuery(
  {
    name: "s9b_input_note_nullifier_domains",
    harness: "input_note_and_nullifier",
    note: "nfReal.inputs[0] = DOMAIN_REAL_NF and nfDummy.inputs[0] = DOMAIN_DUMMY_NF",
  },
  nullifierDomainPairs("main"),
);
wiringQuery(
  {
    name: "s9c_outputs_commitment_domains",
    harness: "outputs_or_terminal_exit",
    note: "raw0.inputs[0] = raw1.inputs[0] = DOMAIN_CM",
  },
  outputDomainPairs("main"),
);
// Leaf-index recomposition: the Num2Bits(32) recomposition row is kept.
reverseQuery({
  name: "s9d_input_note_leaf_index_recomposition",
  harness: "input_note_and_nullifier",
  poseidonRows: POSEIDON_ROWS_O0,
  copies: ["x"],
  shared: [],
  flags: {},
  keepRecomp: true,
  extraWires: ["main.leaf_index", ...range(DEPTH).map((k) => `main.merkle.path_bits[${k}]`)],
  goalFn: (v) =>
    `(not (= ${v("main.leaf_index")} (+ ${range(DEPTH)
      .map((k) => `(* ${1n << BigInt(k)} ${v(`main.merkle.path_bits[${k}]`)})`)
      .join(" ")})))`,
  note: "leaf_index = sum_k 2^k * merkle.path_bits[k] exactly over Z (the Merkle path bits are the bits of the nullifier leaf index)",
});
// Transact(32) composition wiring: every sub-template port carries the
// top-level signal of the same role, and the public nullifiers and
// commitments are the sub-template outputs.
const compositionPairs = [
  ...["in_0", "in_1", "out_0", "out_1", "public_in", "public_out", "fee", "packed_amounts"].map((s) => [`main.amounts.${s}`, `main.${s}`]),
  ...[0, 1].flatMap((i) => [
    [`main.note${i}.root`, "main.root"],
    [`main.note${i}.amount`, `main.in_${i}`],
    [`main.note${i}.sk`, `main.sk_${i}`],
    [`main.note${i}.blind_in`, `main.blind_in_${i}`],
    [`main.note${i}.leaf_index`, `main.leaf_index_${i}`],
    [`main.note${i}.is_dummy`, `main.is_dummy_${i}`],
    [`main.note${i}.dummy_nonce`, `main.dummy_nonce_${i}`],
    [`main.note${i}.nf`, `main.nf_${i}`],
    [`main.note${i}.cmIn.inputs[1]`, `main.in_${i}`],
    [`main.distinct.nf_${i}`, `main.nf_${i}`],
    [`main.outputs.out_${i}`, `main.out_${i}`],
    [`main.outputs.pk_out_${i}`, `main.pk_out_${i}`],
    [`main.outputs.blind_out_${i}`, `main.blind_out_${i}`],
    [`main.outputs.cm_${i}`, `main.cm_${i}`],
    [`main.outputs.raw${i}.inputs[1]`, `main.out_${i}`],
    ...range(DEPTH).map((k) => [`main.note${i}.path_elements[${k}]`, `main.path_elements_${i}[${k}]`]),
  ]),
  ["main.outputs.is_terminal_exit", "main.is_terminal_exit"],
  ["main.pin.ext_hash", "main.ext_hash"],
];
wiringQuery(
  {
    name: "s9e_transact_composition_wiring",
    harness: "transact",
    amountsPrefix: "main.amounts",
    allowDrop: TRANSACT_DROP,
    note: `Transact(32) composition: ${compositionPairs.length} wiring equalities (note_i amount, sk, root, nf_i, outputs and raw_j amounts, cm_j, amounts ports, pin)`,
  },
  compositionPairs,
);
wiringQuery(
  {
    name: "s9f_transact_openings_and_domains",
    harness: "transact",
    amountsPrefix: "main.amounts",
    allowDrop: TRANSACT_DROP,
    note: "Transact(32): both note openings and every DOMAIN_* first input (ownerPk, cmIn, nfReal, nfDummy, raw0, raw1) inside the composition",
  },
  [...[0, 1].flatMap((i) => [...openingPairs(`main.note${i}`), ...nullifierDomainPairs(`main.note${i}`)]), ...outputDomainPairs("main.outputs")],
);
// Note-amount ranges at composition: the AmountsAndConservation range rows
// are kept here (no unpack contract), with their recomposition rows.
const NOTE_AMOUNTS = [
  "main.in_0",
  "main.in_1",
  "main.out_0",
  "main.out_1",
  "main.note0.cmIn.inputs[1]",
  "main.note1.cmIn.inputs[1]",
  "main.outputs.raw0.inputs[1]",
  "main.outputs.raw1.inputs[1]",
];
reverseQuery({
  name: "s9g_transact_note_amount_range_u64",
  harness: "transact",
  poseidonRows: POSEIDON_ROWS_O0,
  allowDrop: TRANSACT_DROP,
  copies: ["x"],
  shared: [],
  flags: {},
  keepRecomp: true,
  extraWires: NOTE_AMOUNTS,
  goalFn: (v) => `(or ${NOTE_AMOUNTS.map((s) => `(>= ${v(s)} ${1n << 64n})`).join(" ")})`,
  note: "Transact(32): in_0, in_1, out_0, out_1 and the amount slots of all four note commitments lie in [0, 2^64) at composition",
});

// ---------------------------------------------------------------------------
// S7. Flag booleanity (QF_FF, cvc5): the R1CS alone forces each flag into
// {0, 1}. Only the rows that touch the flag (closed under wiring equalities)
// are kept; dropping the others is sound for an UNSAT result.
function flagBoolean(name, harness, flag) {
  guard(name, () => flagBooleanImpl(name, harness, flag));
}

function flagBooleanImpl(name, harness, flag) {
  const m = load(harness);
  const { r1cs, p } = m;
  const f = m.wire(flag);
  const closure = new Set([f]);
  for (let grew = true; grew; ) {
    grew = false;
    for (const row of r1cs.constraints) {
      const cls = classify(row, p);
      if (!cls || cls.kind !== "linear" || cls.lc.length !== 2 || cls.lc.some(([w]) => w === 0)) continue;
      const [[w1, c1], [w2, c2]] = cls.lc;
      if (mod(c1 + c2, p) !== 0n) continue;
      if (closure.has(w1) !== closure.has(w2)) {
        closure.add(w1);
        closure.add(w2);
        grew = true;
      }
    }
  }
  const rows = r1cs.constraints.filter((row) => row.some((lc) => lc.some(([w]) => closure.has(w))));
  const wires = new Set();
  for (const row of rows) for (const lc of row) for (const [w] of lc) if (w !== 0) wires.add(w);
  const body = [...wires].sort((a, b) => a - b).map((w) => `(declare-const x${w} F)`);
  for (const row of rows) body.push(ffConstraint(row, "x"));
  emit(
    name,
    ["cvc5"],
    ffPrelude(p, "QF_FF"),
    body,
    `(and (not (= x${f} ${ffConst(0n)})) (not (= x${f} ${ffConst(1n)})))`,
    `${flag} is forced into {0, 1} by the R1CS (${rows.length} rows touch it)`,
  );
}
flagBoolean("s7a_is_dummy_0_boolean", "transact", "main.is_dummy_0");
flagBoolean("s7b_is_dummy_1_boolean", "transact", "main.is_dummy_1");
flagBoolean("s7c_is_terminal_exit_boolean", "transact", "main.is_terminal_exit");

writeFileSync(join(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
const sanity = manifest.filter((x) => x.sanity === x.name).length;
if (genErrors.length) {
  console.log(`FAIL: ${genErrors.length} obligation(s) failed their structural self-check: ${genErrors.join(", ")}`);
  process.exit(1);
}
if (manifest.length !== EXPECTED_OBLIGATIONS) {
  console.log(`FAIL: generated ${manifest.length} obligations, expected exactly ${EXPECTED_OBLIGATIONS}${QUICK ? " (--quick)" : ""}`);
  process.exit(1);
}
console.log(`OK: wrote ${manifest.length} obligations (${manifest.length} goal + ${sanity} sanity SMT files) to ${outDir}`);
