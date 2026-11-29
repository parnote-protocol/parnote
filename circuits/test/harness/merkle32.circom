// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: depth-32 Merkle root, for zero-subtree and pair-insert vectors.
pragma circom 2.2.3;

include "../../src/merkle.circom";

component main = MerkleRoot(32);
