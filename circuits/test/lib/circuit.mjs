// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Loads a circom build (wasm witness calculator, R1CS, symbols) and offers:
//   witness(input)        -> full witness (circom asserts run with sanity checks)
//   reject(input)         -> the witness calculator's error message, or null
//   unsatisfied(witness)  -> indices of violated R1CS constraints
//   wire(name)            -> witness index of a named signal
// Requires scripts/build.sh to have run.

import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readR1cs, readSym, unsatisfiedConstraints } from "../../scripts/lib/r1cs.mjs";

const require = createRequire(import.meta.url);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

const toInput = (obj) =>
  Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, Array.isArray(v) ? v.map((x) => BigInt(x)) : BigInt(v)]),
  );

export class Circuit {
  static async load(name, { harness = false, constraints = true } = {}) {
    const dir = harness ? join(ROOT, "build", "harness") : join(ROOT, "build");
    const wasm = join(dir, `${name}_js`, `${name}.wasm`);
    if (!existsSync(wasm)) throw new Error(`${wasm} missing; run scripts/build.sh first`);
    const c = new Circuit();
    c.name = name;
    c.code = readFileSync(wasm);
    c.builder = require(join(dir, `${name}_js`, "witness_calculator.js"));
    c.r1cs = readR1cs(join(dir, `${name}.r1cs`), { constraints });
    c.sym = readSym(join(dir, `${name}.sym`));
    c.calc = await c.builder(c.code);
    return c;
  }

  async witness(input) {
    try {
      return await this.calc.calculateWitness(toInput(input), true);
    } catch (e) {
      // A failed assert can leave the instance in an undefined state.
      this.calc = await this.builder(this.code);
      throw e;
    }
  }

  async reject(input) {
    try {
      await this.witness(input);
      return null;
    } catch (e) {
      return String(e.message || e);
    }
  }

  unsatisfied(witness) {
    return unsatisfiedConstraints(this.r1cs, witness);
  }

  wire(name) {
    const w = this.sym.byName.get(name);
    if (w === undefined) throw new Error(`signal ${name} not in symbol table`);
    if (w < 0) throw new Error(`signal ${name} was optimised out`);
    return w;
  }

  // Public signals as laid out in the witness: outputs, then public inputs.
  publicSignals(witness) {
    const n = this.r1cs.header.nPubOut + this.r1cs.header.nPubIn;
    return witness.slice(1, 1 + n);
  }
}
