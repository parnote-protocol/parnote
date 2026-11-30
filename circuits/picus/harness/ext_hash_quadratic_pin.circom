// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus target: ExtHashQuadraticPin. ext_hash -> extHashSquare.
pragma circom 2.2.3;

include "../../src/ext_hash_quadratic_pin.circom";

component main {public [ext_hash]} = ExtHashQuadraticPin();
