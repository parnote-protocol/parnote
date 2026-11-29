// SPDX-License-Identifier: MIT OR Apache-2.0
//
// AmountsAndConservation (PROTOCOL_POOL.md Section 13 item 1, Section 7.1).
//
// 1. Num2Bits(64) on all seven amount signals, so each lies in [0, 2^64 - 1].
// 2. packed_amounts === public_in + public_out * 2^64 + fee * 2^128. With all
//    three terms range-checked the right side is at most 2^192 - 1 < r, so the
//    packing is a bijection (congruence mod r implies equality over Z).
// 3. in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee. Each side is
//    below 2^66 << r, so the equation holds over Z (no modular inflation).
pragma circom 2.2.3;

include "bits.circom";

template AmountsAndConservation() {
    signal input in_0;
    signal input in_1;
    signal input out_0;
    signal input out_1;
    signal input public_in;
    signal input public_out;
    signal input fee;
    signal input packed_amounts;

    component range[7];
    var amounts[7] = [in_0, in_1, out_0, out_1, public_in, public_out, fee];
    for (var i = 0; i < 7; i++) {
        range[i] = Num2Bits(64);
        range[i].in <== amounts[i];
        // Only the range check is needed; the bits themselves are discarded.
        _ <== range[i].out;
    }

    packed_amounts === public_in + public_out * (1 << 64) + fee * (1 << 128);

    in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee;
}
