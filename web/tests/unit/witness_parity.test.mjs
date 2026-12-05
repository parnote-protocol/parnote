// SPDX-License-Identifier: AGPL-3.0-or-later
// C7 witness parity: the web wallet's circom ABI runtime reproduces the
// Gate 1b reference witness byte for byte (node --test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { TransactWitness, fnv1a64 } from "../../src/lib/witness.js";

const ART = process.env.PARNOTE_PROVER_ARTIFACTS;
const CIRCUIT = new URL("../../../circuits/build/transact_js/transact.wasm", import.meta.url);

test("fnv1a64 matches the circom runtime hash", () => {
  assert.equal(fnv1a64("").toString(16), "cbf29ce484222325");
  assert.equal(fnv1a64("main.root").toString(16).length > 0, true);
});

test("C7: transact.wasm witness equals the Gate 1b reference .wtns", { skip: !ART && "PARNOTE_PROVER_ARTIFACTS unset" }, async () => {
  const input = JSON.parse(readFileSync(`${ART}/transact_input.json`, "utf8"));
  const reference = readFileSync(`${ART}/transact_reference.wtns`);
  const mod = await WebAssembly.compile(readFileSync(CIRCUIT));
  const w = await TransactWitness.create(mod);
  const got = w.wtns(input);
  assert.equal(got.length, reference.length);
  const h = (b) => createHash("sha256").update(b).digest("hex");
  assert.equal(h(got), h(reference));
  // A second witness from the same instance is identical (re-init works).
  assert.equal(h(w.wtns(input)), h(reference));
});

test("witness refuses unknown signals and wrong arity", { skip: !existsSync(CIRCUIT) && "no circuit" }, async () => {
  const mod = await WebAssembly.compile(readFileSync(CIRCUIT));
  const w = await TransactWitness.create(mod);
  assert.throws(() => w.wtns({ nope: "1" }), /unknown input signal/);
  if (ART) {
    const input = JSON.parse(readFileSync(`${ART}/transact_input.json`, "utf8"));
    input.path_elements_0 = input.path_elements_0.slice(1);
    assert.throws(() => w.wtns(input), /needs 32 values/);
  }
});
