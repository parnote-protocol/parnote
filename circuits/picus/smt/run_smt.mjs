#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Runs the SMT obligations written by gen_smt.mjs. Every goal file must be
// UNSAT on each solver listed for it in manifest.json, and every sanity file
// must be SAT on the first listed solver (cvc5): one SAT answer is enough to
// show that the constraint system is not vacuous, and z3 model construction
// for the large UF sanity files does not finish in reasonable time. Writes
// <smt-dir>/results.tsv and exits non-zero on any unexpected or missing
// answer. The number of obligations and of solver checks is pinned (EXPECTED
// below), so a manifest that silently lost an obligation, a solver or a
// sanity twin fails the gate.
//
// Usage: node run_smt.mjs <smt-dir> [--quick] [--jobs N] [--timeout SECONDS]
// --quick must match the flag given to gen_smt.mjs.
// Solvers: $CVC5_BIN (default: cvc5 on PATH) and $Z3_BIN (default: z3).
// With SOLVER_SCOPE_OK=1 and SOLVER_MEM_MAX set (run_picus.sh does both), every
// solver call runs in its own `systemd-run --user --scope` with that
// MemoryMax (and SOLVER_SWAP_MAX), so a runaway call only kills itself.

import { spawn } from "node:child_process";
import { availableParallelism } from "node:os";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const dir = args[0];
const opt = (flag, dflt) => {
  const i = args.indexOf(flag);
  return i >= 0 ? Number(args[i + 1]) : dflt;
};
const jobs = opt("--jobs", Math.max(1, Math.min(8, availableParallelism() - 1)));
const timeout = opt("--timeout", 600);
// Exact size of the full and the --quick gate: obligations in the manifest
// and solver checks (one per goal and listed solver, plus one cvc5 sanity
// check per obligation that owns a sanity twin). Keep in step with
// EXPECTED_OBLIGATIONS in gen_smt.mjs.
const QUICK = args.includes("--quick");
const EXPECTED = QUICK ? { obligations: 71, checks: 176 } : { obligations: 327, checks: 688 };
const BIN = { cvc5: process.env.CVC5_BIN ?? "cvc5", z3: process.env.Z3_BIN ?? "z3" };

const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const tasks = [];
const genFailures = manifest.filter((ob) => ob.error);
for (const ob of genFailures) console.log(`FAIL gen  ${ob.name}: ${ob.error}`);
for (const ob of manifest.filter((x) => !x.error)) {
  for (const solver of ob.solvers) tasks.push({ name: ob.name, kind: "goal", solver, expect: "unsat" });
  if (ob.sanity === ob.name) tasks.push({ name: ob.name, kind: "sanity", solver: ob.solvers[0], expect: "sat" });
}

function run(t) {
  const file = join(dir, `${t.name}.${t.kind}.smt2`);
  const argv = t.solver === "cvc5" ? [`--tlimit=${timeout * 1000}`, file] : [`-T:${timeout}`, file];
  const start = process.hrtime.bigint();
  return new Promise((resolve) => {
    const cap = process.env.SOLVER_SCOPE_OK === "1" && process.env.SOLVER_MEM_MAX;
    const [cmd, cmdArgs] = cap
      ? [
          "systemd-run",
          [
            "--user",
            "--scope",
            "--quiet",
            "-p",
            `MemoryMax=${process.env.SOLVER_MEM_MAX}`,
            "-p",
            `MemorySwapMax=${process.env.SOLVER_SWAP_MAX ?? "2G"}`,
            "--",
            BIN[t.solver],
            ...argv,
          ],
        ]
      : [BIN[t.solver], argv];
    const p = spawn(cmd, cmdArgs, { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (out += d));
    p.on("error", (e) => resolve({ ...t, got: `error: ${e.message}`, secs: 0 }));
    p.on("close", (code) => {
      const secs = Number(process.hrtime.bigint() - start) / 1e9;
      const first = out.split("\n").find((l) => l.trim()) ?? "";
      let got = /^(sat|unsat|unknown)$/.test(first.trim()) ? first.trim() : `other: ${first.trim().slice(0, 80)}`;
      if (code === 137 && !/^(sat|unsat)$/.test(got)) got = "killed (memory cap)";
      resolve({ ...t, got, secs });
    });
  });
}

const results = [];
let next = 0;
async function worker() {
  while (next < tasks.length) {
    const t = tasks[next++];
    const r = await run(t);
    results.push(r);
    const ok = r.got === r.expect;
    if (!ok || r.kind === "sanity" || !/_level\d\d$/.test(r.name)) {
      console.log(`${ok ? "PASS" : "FAIL"} ${r.solver.padEnd(4)} ${r.kind.padEnd(6)} ${r.name}: ${r.got} (expected ${r.expect}, ${r.secs.toFixed(2)}s)`);
    }
  }
}
await Promise.all(Array.from({ length: jobs }, worker));

results.sort((a, b) => (a.name + a.kind + a.solver).localeCompare(b.name + b.kind + b.solver));
writeFileSync(
  join(dir, "results.tsv"),
  ["obligation\tkind\tsolver\texpected\tresult\tseconds", ...results.map((r) => `${r.name}\t${r.kind}\t${r.solver}\t${r.expect}\t${r.got}\t${r.secs.toFixed(3)}`)].join("\n") + "\n",
);
const bad = results.filter((r) => r.got !== r.expect);
// Fail closed on a short manifest or task list. A generator self-check
// failure already fails the run and legitimately changes the counts.
let countFailure = false;
if (genFailures.length === 0 && (manifest.length !== EXPECTED.obligations || results.length !== EXPECTED.checks)) {
  countFailure = true;
  console.log(
    `FAIL: ran ${results.length} checks for ${manifest.length} obligations, expected exactly ${EXPECTED.checks} checks for ${EXPECTED.obligations} obligations${QUICK ? " (--quick)" : ""}`,
  );
}
const steps = results.filter((r) => /_level\d\d$/.test(r.name));
const maxStep = steps.reduce((m, r) => Math.max(m, r.secs), 0);
console.log(`Merkle inductive steps: ${steps.length - steps.filter((r) => r.got !== r.expect).length} of ${steps.length} UNSAT (slowest ${maxStep.toFixed(2)}s)`);
const total = results.reduce((s, r) => s + r.secs, 0);
if (bad.length || genFailures.length || countFailure) {
  console.log(`FAIL: ${bad.length} of ${results.length} SMT checks gave an unexpected answer; ${genFailures.length} obligation(s) failed generation`);
  process.exit(1);
}
console.log(`OK: ${results.length} SMT checks as expected (${manifest.length} obligations, ${total.toFixed(1)}s solver time)`);
