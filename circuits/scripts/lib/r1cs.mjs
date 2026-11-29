// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Minimal reader for the iden3 binary R1CS format written by circom, plus a
// symbol-file reader and an exact constraint evaluator. Dependency-free.

import { readFileSync } from "node:fs";

function readLE(buf, offset, n8) {
  let v = 0n;
  for (let i = n8 - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[offset + i]);
  return v;
}

export function readR1cs(path, { constraints = true } = {}) {
  const buf = readFileSync(path);
  if (buf.toString("ascii", 0, 4) !== "r1cs") throw new Error(`${path}: not an r1cs file`);
  const version = buf.readUInt32LE(4);
  const nSections = buf.readUInt32LE(8);
  let off = 12;
  const sections = new Map();
  for (let i = 0; i < nSections; i++) {
    const type = buf.readUInt32LE(off);
    const size = Number(buf.readBigUInt64LE(off + 4));
    sections.set(type, { start: off + 12, size });
    off += 12 + size;
  }
  const h = sections.get(1);
  if (!h) throw new Error(`${path}: missing header section`);
  let p = h.start;
  const n8 = buf.readUInt32LE(p);
  p += 4;
  const prime = readLE(buf, p, n8);
  p += n8;
  const header = {
    version,
    n8,
    prime,
    nWires: buf.readUInt32LE(p),
    nPubOut: buf.readUInt32LE(p + 4),
    nPubIn: buf.readUInt32LE(p + 8),
    nPrvIn: buf.readUInt32LE(p + 12),
    nLabels: Number(buf.readBigUInt64LE(p + 16)),
    nConstraints: buf.readUInt32LE(p + 24),
  };
  const result = { header, constraints: null };
  if (!constraints) return result;

  const c = sections.get(2);
  if (!c) throw new Error(`${path}: missing constraints section`);
  p = c.start;
  const readLc = () => {
    const nTerms = buf.readUInt32LE(p);
    p += 4;
    const terms = new Array(nTerms);
    for (let t = 0; t < nTerms; t++) {
      const wire = buf.readUInt32LE(p);
      const coeff = readLE(buf, p + 4, n8);
      terms[t] = [wire, coeff];
      p += 4 + n8;
    }
    return terms;
  };
  result.constraints = new Array(header.nConstraints);
  for (let i = 0; i < header.nConstraints; i++) {
    result.constraints[i] = [readLc(), readLc(), readLc()];
  }
  return result;
}

// Symbol file: "labelIdx,wireIdx,componentIdx,name" per line; wireIdx is -1
// for signals removed by the optimiser.
export function readSym(path) {
  const byName = new Map();
  const byWire = new Map();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    if (!line) continue;
    const parts = line.split(",");
    const wire = Number(parts[1]);
    const name = parts.slice(3).join(",");
    byName.set(name, wire);
    if (wire >= 0 && !byWire.has(wire)) byWire.set(wire, name);
  }
  return { byName, byWire };
}

// Returns the indices of every constraint A * B != C over the given witness.
export function unsatisfiedConstraints(r1cs, witness) {
  const p = r1cs.header.prime;
  if (witness.length !== r1cs.header.nWires) {
    throw new Error(`witness has ${witness.length} wires, r1cs expects ${r1cs.header.nWires}`);
  }
  if (witness[0] !== 1n) throw new Error("witness wire 0 must be 1");
  const evalLc = (lc) => {
    let acc = 0n;
    for (const [wire, coeff] of lc) acc += coeff * witness[wire];
    return acc % p;
  };
  const bad = [];
  r1cs.constraints.forEach(([a, b, c], i) => {
    if ((evalLc(a) * evalLc(b) - evalLc(c)) % p !== 0n) bad.push(i);
  });
  return bad;
}
