// SPDX-License-Identifier: MIT OR Apache-2.0
//
// AmountsAndConservation (PROTOCOL_POOL.md Section 13 item 1, Section 7.1).
//
// 1. Num2Bits(64) on all seven amount signals, so each lies in [0, 2^64 - 1].
// 2. packed_amounts === public_in + public_out * 2^64 + fee * 2^128. With all
//    three terms range-checked the right side is at most 2^192 - 1 < r, so the
//    packing is a bijection (congruence mod r implies equality over Z). The
//    constraint is written directly over the 192 range-check bits of
//    (public_in, public_out, fee), i.e. as one little-endian basis-2
//    decomposition of packed_amounts. Since Num2Bits(64) already forces each
//    limb to equal its bit sum, this is the same relation; the explicit form
//    lets Picus (basis-2 lemma) derive the limbs from packed_amounts.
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
    }
    // For the four note amounts only the range check is needed; their bits
    // are discarded.
    for (var i = 0; i < 4; i++) {
        _ <== range[i].out;
    }

    // packed_amounts = public_in + public_out * 2^64 + fee * 2^128, expressed
    // over the bits of range[4] (public_in), range[5] (public_out) and
    // range[6] (fee): bit b of limb k has weight 2^(64 * k + b). Written in
    // the same orientation as Num2Bits (`lc === in`) so that the normalized
    // linear form has packed_amounts as its unit-coefficient term.
    var packed = 0;
    for (var k = 0; k < 3; k++) {
        for (var b = 0; b < 64; b++) {
            packed += range[4 + k].out[b] * (1 << (64 * k + b));
        }
    }
    packed === packed_amounts;

    in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee;
}
