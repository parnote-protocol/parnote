// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Negative witness tests for transact.circom, at two levels:
//
// A. Input level: a malicious prover input must make witness generation fail,
//    and the first failing assert must sit in the template that owns the
//    violated rule (so a rejection for an unrelated reason cannot pass the
//    test). Every attack input is otherwise internally consistent: public
//    nullifiers, commitments, packed_amounts and ext_hash are recomputed for
//    the attack values, so only the targeted rule is broken.
//
// B. R1CS level: a valid witness is tampered wire by wire and the exact
//    R1CS must reject it. This exercises the constraint system directly,
//    independent of the witness generator's own asserts.

import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { Circuit } from "./lib/circuit.mjs";
import {
  dummyNullifier,
  noteCommitment,
  packAmounts,
  R_BN254,
  realNullifier,
} from "./lib/protocol.mjs";
import { buildTransact, makeNote, treeWith } from "./lib/scenario.mjs";

let transact;
before(async () => {
  transact = await Circuit.load("transact");
});

// Asserts rejection and returns the innermost template that failed.
async function rejectAt(input, template) {
  const msg = await transact.reject(input);
  assert.ok(msg !== null, `expected rejection in ${template}, but the witness was generated`);
  assert.match(msg, /Assert Failed/, msg);
  const m = /Error in template (\w+?)_\d+ line/.exec(msg);
  assert.ok(m, `no template in error: ${msg}`);
  assert.equal(m[1], template, `failed in ${m[1]}, expected ${template}\n${msg}`);
}

const pkA = makeNote(0, 2001, 0).pk;
const pkB = makeNote(0, 2002, 0).pk;
const a = makeNote(1_000, 0xa1n, 0xa2n);
const b = makeNote(2_000, 0xb1n, 0xb2n);
const tree = treeWith([
  [8, a],
  [9, b],
]);
const realInputs = [
  { note: a, leafIndex: 8 },
  { note: b, leafIndex: 9 },
];

function transfer(overrides = {}) {
  return buildTransact({
    tree,
    inputs: realInputs,
    outputs: [
      { amount: 1_500, pk: pkA, blind: 1 },
      { amount: 1_490, pk: pkB, blind: 2 },
    ],
    fee: 10,
    ...overrides,
  });
}

function deposit(overrides = {}) {
  return buildTransact({
    inputs: [{ dummyNonce: 1 }, { dummyNonce: 2 }],
    outputs: [
      { amount: 60, pk: pkA, blind: 3 },
      { amount: 40, pk: pkB, blind: 4 },
    ],
    publicIn: 100,
    ...overrides,
  });
}

// Replace output j with a new amount and keep cm_j consistent with it.
function withOutput(s, j, amount) {
  const input = { ...s.input };
  input[`out_${j}`] = BigInt(amount);
  input[`cm_${j}`] = noteCommitment(BigInt(amount), input[`pk_out_${j}`], input[`blind_out_${j}`]);
  return input;
}

describe("baselines are valid", () => {
  it("transfer and deposit baselines produce satisfying witnesses", async () => {
    for (const s of [transfer(), deposit()]) {
      const w = await transact.witness(s.input);
      assert.deepEqual(transact.unsatisfied(w), []);
    }
  });
});

describe("A. inflation", () => {
  it("outputs exceed inputs by one lamport", async () => {
    await rejectAt(withOutput(transfer(), 0, 1_501), "AmountsAndConservation");
  });

  it("deposit outputs exceed public_in", async () => {
    await rejectAt(withOutput(deposit(), 1, 41), "AmountsAndConservation");
  });

  it("public_out raised without changing the notes", async () => {
    const s = transfer({ publicOut: 1 });
    await rejectAt(s.input, "AmountsAndConservation");
  });

  it("fee raised without changing the notes", async () => {
    const s = transfer({ fee: 11 });
    await rejectAt(s.input, "AmountsAndConservation");
  });

  it("packed_amounts claims a smaller public_out than the circuit amounts", async () => {
    const s = transfer({
      outputs: [
        { amount: 1_000, pk: pkA, blind: 1 },
        { amount: 990, pk: pkB, blind: 2 },
      ],
      publicOut: 1_000,
    });
    const input = { ...s.input, packed_amounts: packAmounts(0, 999, 10) };
    await rejectAt(input, "AmountsAndConservation");
  });
});

describe("A. 64-bit overflow and field wrap-around", () => {
  it("output amount r - 1 (that is, -1) balanced mod r by a larger second output", async () => {
    let input = withOutput(transfer(), 0, R_BN254 - 1n);
    input = withOutput({ input }, 1, 2_991n);
    // in = 3000, fee = 10: (r - 1) + 2991 + 10 = 3000 (mod r)
    await rejectAt(input, "Num2Bits");
  });

  it("output amount 2^64 balanced by a 2^64 input note", async () => {
    const big = makeNote(1n << 64n, 0xc1n, 0xc2n);
    const t = treeWith([
      [0, big],
      [1, a],
    ]);
    const s = buildTransact({
      tree: t,
      inputs: [
        { note: big, leafIndex: 0 },
        { note: a, leafIndex: 1 },
      ],
      outputs: [
        { amount: 1n << 64n, pk: pkA, blind: 5 },
        { amount: 1_000, pk: pkB, blind: 6 },
      ],
    });
    await rejectAt(s.input, "Num2Bits");
  });

  it("public_in = 2^64 (would alias public_out = 1 in packed_amounts)", async () => {
    const s = deposit({
      outputs: [
        { amount: 1n << 63n, pk: pkA, blind: 3 },
        { amount: 1n << 63n, pk: pkB, blind: 4 },
      ],
      publicIn: 1n << 64n,
      ext: { value: 1n },
    });
    assert.equal(s.input.packed_amounts, packAmounts(0, 1, 0));
    await rejectAt(s.input, "Num2Bits");
  });

  it("fee = 2^64 + 1 (would carry into the unused top limb)", async () => {
    const big = makeNote((1n << 64n) - 1n, 0xd1n, 0xd2n);
    const big2 = makeNote(2n, 0xd3n, 0xd4n);
    const t = treeWith([
      [2, big],
      [3, big2],
    ]);
    const s = buildTransact({
      tree: t,
      inputs: [
        { note: big, leafIndex: 2 },
        { note: big2, leafIndex: 3 },
      ],
      outputs: [
        { amount: 0, pk: pkA, blind: 7 },
        { amount: 0, pk: pkB, blind: 8 },
      ],
      fee: (1n << 64n) + 1n,
      ext: { value: 1n },
    });
    await rejectAt(s.input, "Num2Bits");
  });
});

describe("A. duplicate nullifiers", () => {
  it("two dummy inputs with the same nonce", async () => {
    const s = deposit({ inputs: [{ dummyNonce: 7 }, { dummyNonce: 7 }] });
    assert.equal(s.input.nf_0, s.input.nf_1);
    await rejectAt(s.input, "DistinctNullifiers");
  });

  it("the same real note spent in both slots", async () => {
    const s = buildTransact({
      tree,
      inputs: [
        { note: a, leafIndex: 8 },
        { note: a, leafIndex: 8 },
      ],
      outputs: [
        { amount: 2_000, pk: pkA, blind: 1 },
        { amount: 0, pk: pkB, blind: 2 },
      ],
    });
    assert.equal(s.input.nf_0, s.input.nf_1);
    await rejectAt(s.input, "DistinctNullifiers");
  });

  it("public nf_1 replaced by nf_0", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, nf_1: s.input.nf_0 }, "Transact");
  });
});

describe("A. partial zero commitments and terminal exit", () => {
  it("is_terminal_exit = 0 with cm_0 = 0 and cm_1 non-zero", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, cm_0: 0n }, "Transact");
  });

  it("is_terminal_exit = 0 with cm_1 = 0 and cm_0 non-zero", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, cm_1: 0n }, "Transact");
  });

  it("is_terminal_exit = 0 with both commitments zero", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, cm_0: 0n, cm_1: 0n }, "Transact");
  });

  it("is_terminal_exit = 1 with cm_1 still a real commitment", async () => {
    const s = transfer({
      terminal: true,
      outputs: [
        { amount: 0, pk: pkA, blind: 1 },
        { amount: 0, pk: pkB, blind: 2 },
      ],
      publicOut: 2_990,
    });
    const real = noteCommitment(0n, pkB, 2n);
    await rejectAt({ ...s.input, cm_1: real }, "Transact");
  });

  it("is_terminal_exit = 1 with a non-zero output amount", async () => {
    const s = transfer({
      terminal: true,
      outputs: [
        { amount: 5, pk: pkA, blind: 1 },
        { amount: 0, pk: pkB, blind: 2 },
      ],
      publicOut: 2_985,
    });
    await rejectAt(s.input, "OutputsOrTerminalExit");
  });

  it("is_terminal_exit = 1 with a non-zero second output amount", async () => {
    const s = transfer({
      terminal: true,
      outputs: [
        { amount: 0, pk: pkA, blind: 1 },
        { amount: 5, pk: pkB, blind: 2 },
      ],
      publicOut: 2_985,
    });
    await rejectAt(s.input, "OutputsOrTerminalExit");
  });
});

describe("A. wrong Merkle path", () => {
  it("one tampered sibling (level 17)", async () => {
    const s = transfer();
    const path = [...s.input.path_elements_0];
    path[17] += 1n;
    await rejectAt({ ...s.input, path_elements_0: path }, "InputNoteAndNullifier");
  });

  it("sibling tampered at level 0 of the second input", async () => {
    const s = transfer();
    const path = [...s.input.path_elements_1];
    path[0] += 1n;
    await rejectAt({ ...s.input, path_elements_1: path }, "InputNoteAndNullifier");
  });

  it("wrong leaf index with a consistently recomputed nullifier", async () => {
    const s = transfer();
    const input = { ...s.input, leaf_index_0: 10n, nf_0: realNullifier(a.sk, a.cm, 10n) };
    await rejectAt(input, "InputNoteAndNullifier");
  });

  it("public root not equal to the tree root", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, root: s.input.root + 1n }, "InputNoteAndNullifier");
  });

  it("note opening with a wrong blinding factor", async () => {
    const s = transfer();
    const forged = noteCommitment(a.amount, a.pk, a.blind + 1n);
    const input = {
      ...s.input,
      blind_in_0: a.blind + 1n,
      nf_0: realNullifier(a.sk, forged, 8n),
    };
    await rejectAt(input, "InputNoteAndNullifier");
  });

  it("leaf index 2^32 (outside the depth-32 tree)", async () => {
    const s = transfer();
    await rejectAt({ ...s.input, leaf_index_0: 1n << 32n }, "Num2Bits");
  });

  it("leaf index 8 + 2^32 aliasing leaf 8 with a fresh nullifier (double-spend attempt)", async () => {
    // The low 32 bits select the same Merkle path as leaf 8, so the root check
    // alone would pass; only the 32-bit range on leaf_index rejects it.
    const s = transfer();
    const alias = 8n + (1n << 32n);
    const input = { ...s.input, leaf_index_0: alias, nf_0: realNullifier(a.sk, a.cm, alias) };
    await rejectAt(input, "Num2Bits");
  });
});

// Non-boolean flags with every other constraint satisfied for the forged
// value, so only the boolean constraint itself can reject the witness.
describe("A. non-boolean flags, otherwise consistent", () => {
  const zero = makeNote(0, 0xf1n, 0xf2n);
  const ztree = treeWith([
    [12, zero],
    [13, b],
  ]);
  const mod = (x) => ((x % R_BN254) + R_BN254) % R_BN254;

  for (const [label, d] of [
    ["2", 2n],
    ["r - 1", R_BN254 - 1n],
  ]) {
    it(`is_dummy_0 = ${label} on a zero-value note with nf = nf_real + d * (nf_dummy - nf_real)`, async () => {
      const s = buildTransact({
        tree: ztree,
        inputs: [
          { note: zero, leafIndex: 12 },
          { note: b, leafIndex: 13 },
        ],
        outputs: [
          { amount: 2_000, pk: pkA, blind: 1 },
          { amount: 0, pk: pkB, blind: 2 },
        ],
      });
      const nfReal = realNullifier(zero.sk, zero.cm, 12n);
      const nfDummy = dummyNullifier(77n);
      const input = {
        ...s.input,
        is_dummy_0: d,
        dummy_nonce_0: 77n,
        nf_0: mod(nfReal + d * (nfDummy - nfReal)),
      };
      await rejectAt(input, "InputNoteAndNullifier");
    });

    it(`is_terminal_exit = ${label} with zero outputs and cm_j = (1 - d) * raw_j`, async () => {
      const s = transfer({
        outputs: [
          { amount: 0, pk: pkA, blind: 1 },
          { amount: 0, pk: pkB, blind: 2 },
        ],
        publicOut: 2_990,
      });
      const input = {
        ...s.input,
        is_terminal_exit: d,
        cm_0: mod((1n - d) * noteCommitment(0n, pkA, 1n)),
        cm_1: mod((1n - d) * noteCommitment(0n, pkB, 2n)),
      };
      await rejectAt(input, "OutputsOrTerminalExit");
    });
  }
});

describe("A. non-boolean flags", () => {
  for (const v of [2n, R_BN254 - 1n]) {
    it(`is_dummy_0 = ${v === 2n ? "2" : "r - 1"}`, async () => {
      const s = transfer();
      await rejectAt({ ...s.input, is_dummy_0: v }, "InputNoteAndNullifier");
    });

    it(`is_dummy_1 = ${v === 2n ? "2" : "r - 1"}`, async () => {
      const s = transfer();
      await rejectAt({ ...s.input, is_dummy_1: v }, "InputNoteAndNullifier");
    });

    it(`is_terminal_exit = ${v === 2n ? "2" : "r - 1"}`, async () => {
      const s = transfer();
      await rejectAt({ ...s.input, is_terminal_exit: v }, "OutputsOrTerminalExit");
    });
  }
});

describe("A. non-zero dummy input amount", () => {
  it("is_dummy_0 = 1 with in_0 = 5 and outputs balanced", async () => {
    const s = deposit({
      outputs: [
        { amount: 65, pk: pkA, blind: 3 },
        { amount: 40, pk: pkB, blind: 4 },
      ],
    });
    await rejectAt({ ...s.input, in_0: 5n }, "InputNoteAndNullifier");
  });

  it("dummy flag set on a real note to skip its Merkle check", async () => {
    // Note `ghost` is not in the tree; flagging it as a dummy would mint it.
    const ghost = makeNote(500, 0xe1n, 0xe2n);
    const s = buildTransact({
      tree,
      inputs: [{ dummyNonce: 3 }, { note: b, leafIndex: 9 }],
      outputs: [
        { amount: 2_500, pk: pkA, blind: 1 },
        { amount: 0, pk: pkB, blind: 2 },
      ],
    });
    const input = { ...s.input, in_0: ghost.amount, sk_0: ghost.sk, blind_in_0: ghost.blind };
    assert.equal(input.nf_0, dummyNullifier(3n));
    await rejectAt(input, "InputNoteAndNullifier");
  });
});

describe("B. R1CS-level tampering of a valid witness", () => {
  let base;
  let baseWitness;
  before(async () => {
    base = transfer();
    baseWitness = await transact.witness(base.input);
    assert.deepEqual(transact.unsatisfied(baseWitness), []);
  });

  const tamper = (edits) => {
    const w = [...baseWitness];
    for (const [name, f] of edits) {
      const i = transact.wire(name);
      w[i] = ((f(w[i]) % R_BN254) + R_BN254) % R_BN254;
    }
    return transact.unsatisfied(w);
  };

  it("wrong extHashSquare violates exactly the quadratic pin", () => {
    const bad = tamper([["main.pin.extHashSquare", (x) => x + 1n]]);
    assert.equal(bad.length, 1);
    const [aLc, bLc] = transact.r1cs.constraints[bad[0]];
    const extWire = transact.wire("main.ext_hash");
    assert.ok(aLc.some(([w]) => w === extWire) && bLc.some(([w]) => w === extWire));
  });

  it("ext_hash changed without its square violates exactly the quadratic pin", () => {
    assert.equal(tamper([["main.ext_hash", (x) => x + 1n]]).length, 1);
  });

  it("ext_hash and extHashSquare both replaced consistently is accepted (the pin binds, not authenticates)", () => {
    const e = 987654321n;
    assert.deepEqual(
      tamper([
        ["main.ext_hash", () => e],
        ["main.pin.extHashSquare", () => e * e],
      ]),
      [],
    );
  });

  for (const name of ["root", "nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"]) {
    it(`public input ${name} + 1 is rejected`, () => {
      assert.ok(tamper([[`main.${name}`, (x) => x + 1n]]).length > 0);
    });
  }

  it("inv_nf_diff tampered", () => {
    assert.equal(tamper([["main.distinct.inv_nf_diff", (x) => x + 1n]]).length, 1);
  });

  it("nf_1 forced equal to nf_0", () => {
    const nf0 = baseWitness[transact.wire("main.nf_0")];
    assert.ok(tamper([["main.nf_1", () => nf0]]).length > 0);
  });

  it("range-check bit of in_0 flipped", () => {
    assert.ok(tamper([["main.amounts.range[0].out[0]", (x) => 1n - x]]).length > 0);
  });

  it("range-check bit set to 2", () => {
    assert.ok(tamper([["main.amounts.range[0].out[3]", () => 2n]]).length > 0);
  });

  it("is_dummy_0 = 2 in the witness", () => {
    assert.ok(tamper([["main.is_dummy_0", () => 2n]]).length > 0);
  });

  it("is_terminal_exit = 2 in the witness", () => {
    assert.ok(tamper([["main.is_terminal_exit", () => 2n]]).length > 0);
  });

  it("is_terminal_exit = 1 in the witness without zeroing outputs", () => {
    assert.ok(tamper([["main.is_terminal_exit", () => 1n]]).length > 0);
  });

  it("computed Merkle root of input 0 tampered", () => {
    assert.ok(tamper([["main.note0.merkle.root", (x) => x + 1n]]).length > 0);
  });

  it("in_0 moved to out_0 (conservation-preserving value shift) is rejected by commitments", () => {
    assert.ok(
      tamper([
        ["main.in_0", (x) => x + 1n],
        ["main.out_0", (x) => x + 1n],
      ]).length > 0,
    );
  });
});
