// SPDX-License-Identifier: MIT OR Apache-2.0
//
// ExtHashQuadraticPin (PROTOCOL_POOL.md Section 13 item 5).
//
// ext_hash is computed outside the circuit (Section 6) and only bound as a
// public input. Without a constraint that mentions it, its column of the QAP
// would be zero and the proof would verify for any ext_hash. The quadratic
// pin extHashSquare <== ext_hash * ext_hash places it in a multiplicative
// constraint, so vk.ic for ext_hash is non-degenerate.
pragma circom 2.2.3;

template ExtHashQuadraticPin() {
    signal input ext_hash;
    signal output extHashSquare;

    extHashSquare <== ext_hash * ext_hash;
}
