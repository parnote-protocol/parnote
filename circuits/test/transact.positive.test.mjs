// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Positive witness tests for transact.circom. Every case:
//   1. generates the witness with circom sanity checks enabled,
//   2. checks every R1CS constraint over that witness,
//   3. checks that witness wires 1 to 7 equal the expected public inputs
//      (root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash) in that order,
// and adds case-specific assertions (frozen vector parity where available).

import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { Circuit } from "./lib/circuit.mjs";
import {
  bigIntToHex32 as hex,
  dummyNullifier,
  hexToBigInt,
  IncrementalPairTree,
  merkleZeros,
  noteCommitment,
  realNullifier,
  SparseMerkleTree,
  TREE_DEPTH,
  U64_MAX,
} from "./lib/protocol.mjs";
import { buildTransact, makeNote, PUBLIC_NAMES, treeWith } from "./lib/scenario.mjs";
import { byId, extParamsFromVector, family } from "./lib/vectors.mjs";

let transact;
before(async () => {
  transact = await Circuit.load("transact");
});

async function accept(scenario) {
  const w = await transact.witness(scenario.input);
  assert.deepEqual(transact.unsatisfied(w), [], "R1CS must be satisfied");
  const pub = transact.publicSignals(w);
  assert.equal(pub.length, 7);
  PUBLIC_NAMES.forEach((name, i) => assert.equal(pub[i], scenario.publicSignals[i], `public ${name}`));
  return pub;
}

const recipientA = makeNote(0, 1001, 0).pk;
const recipientB = makeNote(0, 1002, 0).pk;

describe("transact: deposits (two dummy inputs)", () => {
  it("2-dummy deposit of 1 SOL, frozen packed_amounts and ext_hash parity", async () => {
    const pv = byId("packed_amounts.deposit_1_sol");
    const ev = byId("ext_hash.deposit_flags00");
    const s = buildTransact({
      inputs: [{ dummyNonce: 11 }, { dummyNonce: 12 }],
      outputs: [
        { amount: 600_000_000, pk: recipientA, blind: 21 },
        { amount: 400_000_000, pk: recipientB, blind: 22 },
      ],
      publicIn: 1_000_000_000,
      ext: extParamsFromVector(ev),
    });
    const pub = await accept(s);
    assert.equal(hex(pub[5]), pv.expected.packed_be_hex);
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
    assert.equal(pub[1], dummyNullifier(11n));
    assert.equal(pub[2], dummyNullifier(12n));
    assert.equal(pub[3], noteCommitment(600_000_000n, recipientA, 21n));
  });

  it("deposit with a fee (public_in > 0 && fee > 0)", async () => {
    await accept(
      buildTransact({
        inputs: [{ dummyNonce: 13 }, { dummyNonce: 14 }],
        outputs: [
          { amount: 999_990_000, pk: recipientA, blind: 23 },
          { amount: 5_000, pk: recipientB, blind: 24 },
        ],
        publicIn: 1_000_000_000,
        fee: 5_000,
      }),
    );
  });

  it("adapter-bound deposit, frozen ext_hash flags10 parity", async () => {
    const ev = byId("ext_hash.flags10_deposit_with_adapter_data_hash");
    const pub = await accept(
      buildTransact({
        inputs: [{ dummyNonce: 15 }, { dummyNonce: 16 }],
        outputs: [
          { amount: 3_000_000_000, pk: recipientA, blind: 25 },
          { amount: 0, pk: recipientB, blind: 26 },
        ],
        publicIn: 3_000_000_000,
        ext: extParamsFromVector(ev),
      }),
    );
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
  });

  it("2-dummy deposit does not depend on root (the on-chain RootHistory lookup binds it)", async () => {
    for (const root of [merkleZeros()[TREE_DEPTH], 123456789n]) {
      await accept(
        buildTransact({
          root,
          inputs: [{ dummyNonce: 17 }, { dummyNonce: 18 }],
          outputs: [
            { amount: 1, pk: recipientA, blind: 27 },
            { amount: 1, pk: recipientB, blind: 28 },
          ],
          publicIn: 2,
        }),
      );
    }
  });
});

describe("transact: spends of real notes", () => {
  const a = makeNote(1_500_000_000, 0x1111n, 0x2222n);
  const b = makeNote(1_000_020_000, 0x3333n, 0x4444n);
  const tree = treeWith([
    [6, a],
    [7, b],
  ]);
  const both = [
    { note: a, leafIndex: 6 },
    { note: b, leafIndex: 7 },
  ];

  it("private transfer, bound fee and adapter, frozen ext_hash flags11 parity", async () => {
    const ev = byId("ext_hash.flags11_private_transfer_bound_fee_and_adapter");
    const pub = await accept(
      buildTransact({
        tree,
        inputs: both,
        outputs: [
          { amount: 2_000_000_000, pk: recipientA, blind: 31 },
          { amount: 500_005_000, pk: recipientB, blind: 32 },
        ],
        fee: 15_000,
        ext: extParamsFromVector(ev),
      }),
    );
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
    assert.equal(pub[1], realNullifier(a.sk, a.cm, 6n));
    assert.equal(pub[2], realNullifier(b.sk, b.cm, 7n));
  });

  it("private transfer with zero fee, frozen ext_hash parity", async () => {
    const ev = byId("ext_hash.private_transfer_flags00_zero_fee");
    const pub = await accept(
      buildTransact({
        tree,
        inputs: both,
        outputs: [
          { amount: 2_500_020_000, pk: recipientA, blind: 33 },
          { amount: 0, pk: recipientB, blind: 34 },
        ],
        ext: extParamsFromVector(ev),
      }),
    );
    assert.equal(hex(pub[5]), byId("packed_amounts.all_zero").expected.packed_be_hex);
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
  });

  it("public withdrawal (open bounty), frozen ext_hash flags00 parity", async () => {
    const ev = byId("ext_hash.flags00_public_withdrawal_open_bounty");
    const pub = await accept(
      buildTransact({
        tree,
        inputs: both,
        outputs: [
          { amount: 5_000, pk: recipientA, blind: 35 },
          { amount: 5_000, pk: recipientB, blind: 36 },
        ],
        publicOut: 2_500_000_000,
        fee: 10_000,
        ext: extParamsFromVector(ev),
      }),
    );
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
  });

  for (const id of [
    "ext_hash.flags01_public_withdrawal_bound_fee_recipient",
    "ext_hash.flags10_adapter_bound_withdrawal_recipient_must_sign",
    "ext_hash.flags11_adapter_bound_withdrawal_bound_fee_recipient_must_sign",
  ]) {
    it(`public withdrawal, frozen ${id} parity`, async () => {
      const ev = byId(id);
      const pub = await accept(
        buildTransact({
          tree,
          inputs: both,
          outputs: [
            { amount: 10_000, pk: recipientA, blind: 37 },
            { amount: 0, pk: recipientB, blind: 38 },
          ],
          publicOut: 2_500_000_000,
          fee: 10_000,
          ext: extParamsFromVector(ev),
        }),
      );
      assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
    });
  }

  it("KS1 Devnet composite parity: 1 SOL withdrawal with fee 5000 (packed and ext_hash)", async () => {
    const pv = byId("packed_amounts.ks1_withdraw_1_sol_fee_5000");
    const ev = byId("ext_hash.ks1_devnet_flags01_public_withdrawal");
    const c = makeNote(1_000_005_000, 0x5555n, 0x6666n);
    const d = makeNote(0, 0x7777n, 0x8888n);
    const t = treeWith([
      [0, c],
      [1, d],
    ]);
    const pub = await accept(
      buildTransact({
        tree: t,
        inputs: [
          { note: c, leafIndex: 0 },
          { note: d, leafIndex: 1 },
        ],
        outputs: [
          { amount: 0, pk: recipientA, blind: 39 },
          { amount: 0, pk: recipientB, blind: 40 },
        ],
        publicOut: 1_000_000_000,
        fee: 5_000,
        ext: extParamsFromVector(ev),
      }),
    );
    assert.equal(hex(pub[5]), pv.expected.packed_be_hex);
    assert.equal(hex(pub[6]), ev.expected.ext_hash_be_hex);
    assert.equal(hex(pub[6]), byId("truncate248.ks1_composite_ext").expected.truncated_be_hex);
  });

  it("real note of amount zero may be spent", async () => {
    const z = makeNote(0, 0x9999n, 0xaaaan);
    const t = treeWith([
      [2, z],
      [3, a],
    ]);
    await accept(
      buildTransact({
        tree: t,
        inputs: [
          { note: z, leafIndex: 2 },
          { note: a, leafIndex: 3 },
        ],
        outputs: [
          { amount: 1_500_000_000, pk: recipientA, blind: 41 },
          { amount: 0, pk: recipientB, blind: 42 },
        ],
      }),
    );
  });
});

describe("transact: one dummy input", () => {
  const a = makeNote(700, 0xbeefn, 0xcafen);
  const tree = treeWith([[4, a]]);

  it("real input in slot 0, dummy in slot 1", async () => {
    const pub = await accept(
      buildTransact({
        tree,
        inputs: [{ note: a, leafIndex: 4 }, { dummyNonce: 99 }],
        outputs: [
          { amount: 300, pk: recipientA, blind: 51 },
          { amount: 390, pk: recipientB, blind: 52 },
        ],
        fee: 10,
      }),
    );
    assert.equal(pub[2], dummyNullifier(99n));
  });

  it("dummy in slot 0, real input in slot 1, with a public withdrawal", async () => {
    await accept(
      buildTransact({
        tree,
        inputs: [{ dummyNonce: 98 }, { note: a, leafIndex: 4 }],
        outputs: [
          { amount: 100, pk: recipientA, blind: 53 },
          { amount: 0, pk: recipientB, blind: 54 },
        ],
        publicOut: 590,
        fee: 10,
      }),
    );
  });

  it("dummy plus a deposit top-up of a real note", async () => {
    await accept(
      buildTransact({
        tree,
        inputs: [{ note: a, leafIndex: 4 }, { dummyNonce: 97 }],
        outputs: [
          { amount: 1_000, pk: recipientA, blind: 55 },
          { amount: 0, pk: recipientB, blind: 56 },
        ],
        publicIn: 300,
      }),
    );
  });
});

describe("transact: terminal exit", () => {
  const a = makeNote(800, 0x1234n, 0x5678n);
  const b = makeNote(200, 0x9abcn, 0xdef0n);
  const tree = treeWith([
    [(1n << 32n) - 2n, a],
    [(1n << 32n) - 1n, b],
  ]);

  it("is_terminal_exit = 1 with two real inputs at the last leaves: cm_0 = cm_1 = 0", async () => {
    const pub = await accept(
      buildTransact({
        tree,
        terminal: true,
        inputs: [
          { note: a, leafIndex: (1n << 32n) - 2n },
          { note: b, leafIndex: (1n << 32n) - 1n },
        ],
        outputs: [
          { amount: 0, pk: 777, blind: 778 },
          { amount: 0, pk: 779, blind: 780 },
        ],
        publicOut: 990,
        fee: 10,
      }),
    );
    assert.equal(pub[3], 0n);
    assert.equal(pub[4], 0n);
  });

  it("is_terminal_exit = 1 with one dummy input", async () => {
    const pub = await accept(
      buildTransact({
        tree,
        terminal: true,
        inputs: [{ dummyNonce: 5 }, { note: b, leafIndex: (1n << 32n) - 1n }],
        outputs: [
          { amount: 0, pk: 0, blind: 0 },
          { amount: 0, pk: 0, blind: 0 },
        ],
        publicOut: 200,
      }),
    );
    assert.equal(pub[3], 0n);
    assert.equal(pub[4], 0n);
  });
});

describe("transact: Gate 0 vector trees and boundaries", () => {
  it("spends notes appended after the KS1 pair-insert sequence (frozen roots)", async () => {
    const v = byId("merkle.pair_insert_sequence");
    const inc = new IncrementalPairTree();
    const sparse = new SparseMerkleTree();
    for (const s of v.expected.steps) {
      const cm0 = hexToBigInt(s.cm_0_be_hex);
      const cm1 = hexToBigInt(s.cm_1_be_hex);
      inc.insertPair(cm0, cm1);
      sparse.set(BigInt(s.leaf_idx), cm0);
      sparse.set(BigInt(s.leaf_idx) + 1n, cm1);
    }
    const last = v.expected.steps.at(-1).new_root_be_hex;
    assert.equal(hex(inc.root), last);
    assert.equal(hex(sparse.root()), last);

    const a = makeNote(42, 0x4242n, 0x4343n);
    const b = makeNote(58, 0x4444n, 0x4545n);
    const { root } = inc.insertPair(a.cm, b.cm);
    sparse.set(6n, a.cm);
    sparse.set(7n, b.cm);
    assert.equal(sparse.root(), root);
    const pub = await accept(
      buildTransact({
        tree: sparse,
        inputs: [
          { note: a, leafIndex: 6 },
          { note: b, leafIndex: 7 },
        ],
        outputs: [
          { amount: 50, pk: recipientA, blind: 61 },
          { amount: 50, pk: recipientB, blind: 62 },
        ],
      }),
    );
    assert.equal(pub[0], root);
  });

  it("leaf indices 2^31 and 2^32 - 1 (high path bits)", async () => {
    const a = makeNote(5, 1n, 2n);
    const b = makeNote(6, 3n, 4n);
    const ia = 1n << 31n;
    const ib = (1n << 32n) - 1n;
    const tree = treeWith([
      [ia, a],
      [ib, b],
    ]);
    await accept(
      buildTransact({
        tree,
        inputs: [
          { note: a, leafIndex: ia },
          { note: b, leafIndex: ib },
        ],
        outputs: [
          { amount: 11, pk: recipientA, blind: 63 },
          { amount: 0, pk: recipientB, blind: 64 },
        ],
      }),
    );
  });

  it("u64::MAX boundary on input and output amounts", async () => {
    const a = makeNote(U64_MAX, 7n, 8n);
    const b = makeNote(U64_MAX, 9n, 10n);
    const tree = treeWith([
      [0, a],
      [1, b],
    ]);
    await accept(
      buildTransact({
        tree,
        inputs: [
          { note: a, leafIndex: 0 },
          { note: b, leafIndex: 1 },
        ],
        outputs: [
          { amount: U64_MAX, pk: recipientA, blind: 65 },
          { amount: U64_MAX, pk: recipientB, blind: 66 },
        ],
      }),
    );
  });

  // The circuit enforces packing and conservation; the one-sided amount rule
  // (!(public_in > 0 && public_out > 0)) is an on-chain check (Section 5.2.3
  // step 3), so `packed_amounts.all_max_packing_only` packs correctly here and
  // is rejected by parnote-pool, as its vector records.
  for (const v of family("packed_amounts")) {
    it(`packed_amounts parity in-circuit: ${v.id}`, async () => {
      const publicIn = BigInt(v.input.public_in);
      const publicOut = BigInt(v.input.public_out);
      const fee = BigInt(v.input.fee);
      // Fund the outflow with up to two u64 input notes; route any surplus
      // to the outputs.
      const need = publicOut + fee > publicIn ? publicOut + fee - publicIn : 0n;
      const in0 = need > U64_MAX ? U64_MAX : need;
      const in1 = need - in0;
      const surplus = publicIn + in0 + in1 - publicOut - fee;
      const out0 = surplus > U64_MAX ? U64_MAX : surplus;
      const out1 = surplus - out0;
      const a = makeNote(in0, 0x10n, 0x11n);
      const b = makeNote(in1, 0x12n, 0x13n);
      const tree = treeWith([
        [10, a],
        [11, b],
      ]);
      const pub = await accept(
        buildTransact({
          tree,
          inputs: [
            { note: a, leafIndex: 10 },
            { note: b, leafIndex: 11 },
          ],
          outputs: [
            { amount: out0, pk: recipientA, blind: 67 },
            { amount: out1, pk: recipientB, blind: 68 },
          ],
          publicIn,
          publicOut,
          fee,
        }),
      );
      assert.equal(hex(pub[5]), v.expected.packed_be_hex);
    });
  }

  it("ext_hash is bound as given (default scenario parameters)", async () => {
    const s = buildTransact({
      inputs: [{ dummyNonce: 71 }, { dummyNonce: 72 }],
      outputs: [
        { amount: 1, pk: recipientA, blind: 69 },
        { amount: 2, pk: recipientB, blind: 70 },
      ],
      publicIn: 3,
    });
    const pub = await accept(s);
    assert.ok(pub[6] < 1n << 248n);
    assert.equal(pub[6], s.input.ext_hash);
  });
});
