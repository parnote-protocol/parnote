// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Builds complete transact.circom inputs (and the expected seven public
// signals) from a high-level description of a transaction.

import {
  dummyNullifier,
  extHash,
  hexToBigInt,
  merkleZeros,
  noteCommitment,
  ownerPk,
  packAmounts,
  realNullifier,
  SparseMerkleTree,
  TREE_DEPTH,
} from "./protocol.mjs";

export const PUBLIC_NAMES = ["root", "nf_0", "nf_1", "cm_0", "cm_1", "packed_amounts", "ext_hash"];

export function makeNote(amount, sk, blind) {
  const pk = ownerPk(BigInt(sk));
  const a = BigInt(amount);
  const b = BigInt(blind);
  return { amount: a, sk: BigInt(sk), blind: b, pk, cm: noteCommitment(a, pk, b) };
}

// Inserts notes at the given leaf indices of a fresh sparse tree (or `tree`).
export function treeWith(placements, tree = new SparseMerkleTree()) {
  for (const [index, note] of placements) tree.set(BigInt(index), note.cm);
  return tree;
}

// Deterministic 89-byte ciphertext placeholder (the pool never parses it).
export function ciphertext(seed) {
  const b = Buffer.alloc(89);
  for (let i = 0; i < 89; i++) b[i] = (seed * 31 + i * 7) & 0xff;
  return b;
}

const key = (hex) => Buffer.from(hex, "hex");

// Default ext_hash parameters for a scenario (test keys only).
export function defaultExt({ publicIn, publicOut, fee, flags = 0 }) {
  return {
    programId: key("fcfaeed2eb20906e7611b63b4024cbd05b517827fb97fda2c798a532f8396a16"),
    flags,
    depositor: key("e42903570e994b5da37a976c591c59650f514f184cbf8e358cabca285ecd665f"),
    recipient: key("b35a138a4516ab2b84636f75128dfe9b5b96913ea8e7bf6b80f54f7621f3e632"),
    feeRecipient: key("ae593f137af1d0eda1f615db36e78f15cba59c4823481e68caebb6798bbdb2ce"),
    adapterDataHash: key("4d65aab5da84f8d2cec36a6eeb760b4602157812fd0b2dde92616cf3939c73e1"),
    publicIn,
    publicOut,
    fee,
    ct0: ciphertext(1),
    ct1: ciphertext(2),
  };
}

// spec:
//   tree:     SparseMerkleTree holding the real input notes (root taken from it)
//   inputs:   two entries, { note, leafIndex } or { dummyNonce }
//   outputs:  two entries { amount, pk, blind } (ignored values when terminal)
//   terminal: is_terminal_exit
//   publicIn, publicOut, fee
//   ext:      ext_hash parameters (defaults to defaultExt) or { value }
export function buildTransact(spec) {
  const tree = spec.tree ?? new SparseMerkleTree();
  const root = spec.root ?? tree.root();
  const publicIn = BigInt(spec.publicIn ?? 0);
  const publicOut = BigInt(spec.publicOut ?? 0);
  const fee = BigInt(spec.fee ?? 0);
  const terminal = spec.terminal ? 1n : 0n;

  const input = {
    root,
    public_in: publicIn,
    public_out: publicOut,
    fee,
    is_terminal_exit: terminal,
  };
  const nfs = [];
  spec.inputs.forEach((inp, i) => {
    if (inp.dummyNonce !== undefined) {
      input[`in_${i}`] = 0n;
      input[`sk_${i}`] = 0n;
      input[`blind_in_${i}`] = 0n;
      input[`leaf_index_${i}`] = 0n;
      input[`path_elements_${i}`] = merkleZeros().slice(0, TREE_DEPTH);
      input[`is_dummy_${i}`] = 1n;
      input[`dummy_nonce_${i}`] = BigInt(inp.dummyNonce);
      nfs.push(dummyNullifier(BigInt(inp.dummyNonce)));
    } else {
      const { note, leafIndex } = inp;
      input[`in_${i}`] = note.amount;
      input[`sk_${i}`] = note.sk;
      input[`blind_in_${i}`] = note.blind;
      input[`leaf_index_${i}`] = BigInt(leafIndex);
      input[`path_elements_${i}`] = tree.path(BigInt(leafIndex));
      input[`is_dummy_${i}`] = 0n;
      input[`dummy_nonce_${i}`] = 0n;
      nfs.push(realNullifier(note.sk, note.cm, BigInt(leafIndex)));
    }
  });
  const cms = [];
  spec.outputs.forEach((out, j) => {
    input[`out_${j}`] = BigInt(out.amount);
    input[`pk_out_${j}`] = BigInt(out.pk);
    input[`blind_out_${j}`] = BigInt(out.blind);
    cms.push(terminal ? 0n : noteCommitment(BigInt(out.amount), BigInt(out.pk), BigInt(out.blind)));
  });

  const ext =
    spec.ext && spec.ext.value !== undefined
      ? BigInt(spec.ext.value)
      : extHash(spec.ext ?? defaultExt({ publicIn, publicOut, fee })).value;

  input.nf_0 = nfs[0];
  input.nf_1 = nfs[1];
  input.cm_0 = cms[0];
  input.cm_1 = cms[1];
  input.packed_amounts = packAmounts(publicIn, publicOut, fee);
  input.ext_hash = ext;

  const publicSignals = PUBLIC_NAMES.map((n) => input[n]);
  return { input, publicSignals, tree };
}

export const fromHex = hexToBigInt;
