// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus target: Poseidon(2) (t = 3). Inputs -> out, strong mode covers all S-box wires.
pragma circom 2.2.3;

include "../../src/poseidon.circom";

component main = Poseidon(2);
