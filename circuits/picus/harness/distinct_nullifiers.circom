// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus target: DistinctNullifiers (0 Circom outputs). Statement signals
// (nf_0, nf_1) are the Picus inputs. The only derived signal, inv_nf_diff, is
// internal, so this target MUST run in strong mode: weak mode would have an
// empty target set and be vacuously safe.
pragma circom 2.2.3;

include "../../src/distinct_nullifiers.circom";

component main {public [nf_0, nf_1]} = DistinctNullifiers();
