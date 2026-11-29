// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Parnote v3 `circuits/transact.circom` (PROTOCOL_POOL.md Section 13):
// depth-32, 2-in-2-out BN254 Groth16 JoinSplit with exactly seven public
// inputs in the order of Section 7.1. The statement lives in
// src/transact.circom; this file only instantiates it as `main`.
pragma circom 2.2.3;

include "src/transact.circom";

component main {public [root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash]} = Transact(32);
