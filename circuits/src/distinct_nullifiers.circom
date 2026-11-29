// SPDX-License-Identifier: MIT OR Apache-2.0
//
// DistinctNullifiers (PROTOCOL_POOL.md Section 13 item 3):
// (nf_0 - nf_1) * inv_nf_diff === 1, satisfiable iff nf_0 != nf_1, and then
// inv_nf_diff = (nf_0 - nf_1)^-1 is unique. The on-chain program repeats the
// check by byte equality (Section 5.2.3 step 7) and on the nullifier PDAs.
pragma circom 2.2.3;

template DistinctNullifiers() {
    signal input nf_0;
    signal input nf_1;
    signal inv_nf_diff;

    var diff = nf_0 - nf_1;
    inv_nf_diff <-- diff != 0 ? 1 / diff : 0;
    (nf_0 - nf_1) * inv_nf_diff === 1;
}
