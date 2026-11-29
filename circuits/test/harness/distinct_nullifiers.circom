// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: DistinctNullifiers alone, for the constraint breakdown.
pragma circom 2.2.3;

include "../../src/distinct_nullifiers.circom";

component main {public [nf_0, nf_1]} = DistinctNullifiers();
