// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: one Merkle level, for the child-order vector.
pragma circom 2.2.3;

include "../../src/merkle.circom";

component main = MerkleRoot(1);
