#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Circomspect gate. Runs circomspect at INFO level over transact.circom and
// every src/*.circom file (circomspect analyzes only templates defined in the
// files it is given, so the entry point alone is not enough), reads the SARIF
// report and fails on:
//   * any error-level result;
//   * any warning that is not listed in circomspect_reviewed.tsv;
//   * any reviewed entry that no longer occurs (stale review);
//   * any INFO note whose rule is not in INFO_RULES.
// circomspect's own exit status is not used: it is non-zero for INFO notes
// and zero for warnings, so it cannot gate anything.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
// CS0003 field-element comparison and CS0004 field-element arithmetic flag
// every loop counter and every linear expression; reviewed as a class in
// PICUS_VERIFICATION_REPORT.md (range-relevant arithmetic is covered by the
// Num2Bits range checks and SMT obligations s2a to s2c).
const INFO_RULES = new Set(["CS0003", "CS0004"]);

const files = ["transact.circom", ...readdirSync(join(root, "src")).filter((f) => f.endsWith(".circom")).sort().map((f) => `src/${f}`)];
const work = mkdtempSync(join(tmpdir(), "circomspect-"));
const sarif = join(work, "report.sarif");
try {
  execFileSync("circomspect", ["-l", "INFO", "-s", sarif, ...files], { cwd: root, stdio: "ignore" });
} catch {
  // Non-zero exit only means findings were reported; the SARIF is authoritative.
}
let report;
try {
  report = JSON.parse(readFileSync(sarif, "utf8"));
} catch (e) {
  console.error(`FAIL: circomspect produced no SARIF report (${e.message})`);
  process.exit(1);
} finally {
  rmSync(work, { recursive: true, force: true });
}

const reviewed = readFileSync(join(root, "picus", "circomspect_reviewed.tsv"), "utf8")
  .split("\n")
  .filter((l) => l && !l.startsWith("#"))
  .map((l) => {
    const [rule, file, line, why] = l.split("\t");
    return { key: `${rule} ${file}:${line}`, why, seen: false };
  });

const failures = [];
const counts = new Map();
for (const r of report.runs.flatMap((run) => run.results ?? [])) {
  const loc = r.locations?.[0]?.physicalLocation;
  const file = relative(root, fileURLToPath(loc.artifactLocation.uri));
  const key = `${r.ruleId} ${file}:${loc.region.startLine}`;
  // SARIF: a result without `level` is a warning (the default level).
  const level = r.level ?? "warning";
  counts.set(`${level} ${r.ruleId}`, (counts.get(`${level} ${r.ruleId}`) ?? 0) + 1);
  if (level === "error") {
    failures.push(`error ${key}: ${r.message.text}`);
  } else if (level === "warning") {
    // One review entry covers one finding: a second finding of the same rule
    // on the same line needs its own entry.
    const hit = reviewed.find((x) => !x.seen && x.key === key);
    if (hit) {
      hit.seen = true;
      console.log(`REVIEWED warning ${key}`);
    } else {
      failures.push(`unreviewed warning ${key}: ${r.message.text}`);
    }
  } else if (!INFO_RULES.has(r.ruleId)) {
    failures.push(`unreviewed ${level} rule ${key}: ${r.message.text}`);
  }
}
for (const x of reviewed.filter((x) => !x.seen)) failures.push(`stale review entry (finding no longer reported): ${x.key}`);

console.log(`circomspect files: ${files.length}; results: ${[...counts].map(([k, v]) => `${k} x${v}`).join(", ") || "none"}`);
for (const f of failures) console.log(`FAIL: ${f}`);
if (failures.length) process.exit(1);
console.log(`OK: circomspect 0 errors, ${reviewed.length} reviewed warnings, 0 unreviewed`);
