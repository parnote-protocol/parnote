// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus I/O-polarity harness for AmountsAndConservation (0 Circom outputs).
//
// Picus inputs:  packed_amounts (public statement) and in_0, in_1, out_0.
// Picus outputs: public_in, public_out, fee (the packed limbs) and out_1.
//
// The outputs are fed into the template as ordinary inputs and are given
// only an unconstrained witness hint here, so every constraint on them comes
// from AmountsAndConservation. Uniqueness of (public_in, public_out, fee)
// holds only if the three Num2Bits(64) checks make the packing a bijection
// (no wrap mod r); uniqueness of out_1 follows from conservation. Strong
// mode additionally covers all 7 x 64 range-check bits.
pragma circom 2.2.3;

include "../../src/amounts_and_conservation.circom";

template AmountsAndConservationIO() {
    signal input packed_amounts;
    signal input in_0;
    signal input in_1;
    signal input out_0;
    signal output public_in;
    signal output public_out;
    signal output fee;
    signal output out_1;

    var mask = (1 << 64) - 1;
    public_in <-- packed_amounts & mask;
    public_out <-- (packed_amounts >> 64) & mask;
    fee <-- (packed_amounts >> 128) & mask;
    out_1 <-- in_0 + in_1 + public_in - out_0 - public_out - fee;

    component amounts = AmountsAndConservation();
    amounts.in_0 <== in_0;
    amounts.in_1 <== in_1;
    amounts.out_0 <== out_0;
    amounts.out_1 <== out_1;
    amounts.public_in <== public_in;
    amounts.public_out <== public_out;
    amounts.fee <== fee;
    amounts.packed_amounts <== packed_amounts;
}

component main {public [packed_amounts]} = AmountsAndConservationIO();
