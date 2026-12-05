// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: witness generator for circom's `transact.wasm`.
//
// An independent implementation of the circom WebAssembly witness ABI
// (exports `getFieldNumLen32`, `getRawPrime`, `readSharedRWMemory`,
// `writeSharedRWMemory`, `init`, `getInputSignalSize`, `setInputSignal`,
// `getInputSize`, `getWitnessSize`, `getWitness`). It runs only inside the
// wallet Worker: its input carries spending secrets. The output is the binary
// `.wtns` file (version 2) that `parnote-sdk-core` parses and the prover
// length-checks against the proving key. Parity with the reference witness of
// Gate 1b (C7) is checked byte for byte by the unit and browser tests.

const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const MASK64 = (1n << 64n) - 1n;

/** FNV-1a 64 of the UTF-8 signal name, as the circom runtime hashes it. */
export function fnv1a64(name) {
  let h = FNV_OFFSET;
  for (const b of new TextEncoder().encode(name)) {
    h ^= BigInt(b);
    h = (h * FNV_PRIME) & MASK64;
  }
  return h;
}

const ERRORS = {
  1: "signal not found",
  2: "too many signals set",
  3: "signal already set",
  4: "assert failed",
  5: "not enough memory",
  6: "input signal array access exceeds the size",
};

function flatten(v, out) {
  if (Array.isArray(v)) {
    for (const x of v) flatten(x, out);
  } else if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") {
    out.push(BigInt(v));
  } else {
    throw new Error("witness input values must be decimal strings, numbers or arrays of them");
  }
  return out;
}

export class TransactWitness {
  /** @param {WebAssembly.Module} module compiled `transact.wasm` */
  static async create(module) {
    let instance;
    const fail = (code) => {
      throw new Error(`circuit witness: ${ERRORS[code] || "unknown error"}`);
    };
    const runtime = {
      exceptionHandler: fail,
      printErrorMessage: () => {},
      writeBufferMessage: () => {},
      showSharedRWMemory: () => {},
    };
    instance = await WebAssembly.instantiate(module, { runtime });
    return new TransactWitness(instance);
  }

  constructor(instance) {
    this.x = instance.exports;
    this.n32 = this.x.getFieldNumLen32();
    this.x.getRawPrime();
    this.primeWords = this.readWords();
    this.prime = this.wordsToBig(this.primeWords);
    this.witnessSize = this.x.getWitnessSize();
  }

  readWords() {
    const w = new Uint32Array(this.n32);
    for (let j = 0; j < this.n32; j++) w[j] = this.x.readSharedRWMemory(j);
    return w;
  }

  wordsToBig(w) {
    let v = 0n;
    for (let j = this.n32 - 1; j >= 0; j--) v = (v << 32n) | BigInt(w[j]);
    return v;
  }

  writeBig(v) {
    let r = ((v % this.prime) + this.prime) % this.prime;
    for (let j = 0; j < this.n32; j++) {
      this.x.writeSharedRWMemory(j, Number(r & 0xffffffffn));
      r >>= 32n;
    }
  }

  /** Sets every input signal; `input` is the circom input object. */
  load(input) {
    this.x.init(0);
    let count = 0;
    for (const name of Object.keys(input)) {
      const h = fnv1a64(name);
      const msb = Number(h >> 32n);
      const lsb = Number(h & 0xffffffffn);
      const values = flatten(input[name], []);
      const size = this.x.getInputSignalSize(msb, lsb);
      if (size <= 0) throw new Error(`circuit witness: unknown input signal ${name}`);
      if (values.length !== size) {
        throw new Error(`circuit witness: input ${name} needs ${size} values, got ${values.length}`);
      }
      for (let i = 0; i < values.length; i++) {
        this.writeBig(values[i]);
        this.x.setInputSignal(msb, lsb, i);
        count++;
      }
    }
    if (count < this.x.getInputSize()) {
      throw new Error(`circuit witness: ${count} of ${this.x.getInputSize()} inputs set`);
    }
  }

  /** The `.wtns` file (version 2, two sections) for `input`. */
  wtns(input) {
    this.load(input);
    const n8 = this.n32 * 4;
    const size = 4 + 4 + 4 + (4 + 8 + 4 + n8 + 4) + (4 + 8 + n8 * this.witnessSize);
    const out = new Uint8Array(size);
    const dv = new DataView(out.buffer);
    out.set([0x77, 0x74, 0x6e, 0x73], 0); // "wtns"
    let p = 4;
    const u32 = (v) => { dv.setUint32(p, v, true); p += 4; };
    const u64 = (v) => { dv.setUint32(p, v % 0x100000000, true); dv.setUint32(p + 4, Math.floor(v / 0x100000000), true); p += 8; };
    u32(2); // version
    u32(2); // sections
    u32(1); // header section
    u64(8 + n8);
    u32(n8);
    for (let j = 0; j < this.n32; j++) u32(this.primeWords[j]);
    u32(this.witnessSize);
    u32(2); // witness section
    u64(n8 * this.witnessSize);
    for (let i = 0; i < this.witnessSize; i++) {
      this.x.getWitness(i);
      for (let j = 0; j < this.n32; j++) u32(this.x.readSharedRWMemory(j));
    }
    return out;
  }
}
