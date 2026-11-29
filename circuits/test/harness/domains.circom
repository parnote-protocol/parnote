// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: exposes the four in-circuit domain constants as outputs so the
// differential tests can compare them with SHA-256 and the frozen vectors.
pragma circom 2.2.3;

include "../../src/domains.circom";

template DomainConstants() {
    signal output out[4];
    out[0] <== DOMAIN_PK();
    out[1] <== DOMAIN_CM();
    out[2] <== DOMAIN_REAL_NF();
    out[3] <== DOMAIN_DUMMY_NF();
}

component main = DomainConstants();
