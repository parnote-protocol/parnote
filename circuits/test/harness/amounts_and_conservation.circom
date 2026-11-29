// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: AmountsAndConservation alone, for the constraint breakdown.
pragma circom 2.2.3;

include "../../src/amounts_and_conservation.circom";

component main {public [packed_amounts]} = AmountsAndConservation();
