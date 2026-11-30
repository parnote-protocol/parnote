// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus target: MerkleRoot(32). (leaf, path_elements, path_bits) -> root.
// Uniqueness of root does not need boolean path bits (the selector is a
// polynomial in known values); booleanity is a binding precondition that
// InputNoteAndNullifier(32) discharges with Num2Bits(32).
pragma circom 2.2.3;

include "../../src/merkle.circom";

component main = MerkleRoot(32);
