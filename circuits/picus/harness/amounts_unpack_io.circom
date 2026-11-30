// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus I/O-polarity harness for AmountsAndConservation, unpacking only.
//
// Picus input:   packed_amounts (public statement) alone.
// Picus outputs: public_in, public_out, fee.
// The note amounts in_0, in_1, out_0, out_1 are intermediate signals with an
// unconstrained hint, so they are free and are not targets. SAFE means the
// three limbs are a function of packed_amounts alone (packing bijection).
// picus/smt uses this as the U_k(packed_amounts) contract in the Transact(32)
// reverse-uniqueness obligations.
pragma circom 2.2.3;

include "../../src/amounts_and_conservation.circom";

template AmountsUnpackIO() {
    signal input packed_amounts;
    signal output public_in;
    signal output public_out;
    signal output fee;
    signal in_0;
    signal in_1;
    signal out_0;
    signal out_1;

    var mask = (1 << 64) - 1;
    public_in <-- packed_amounts & mask;
    public_out <-- (packed_amounts >> 64) & mask;
    fee <-- (packed_amounts >> 128) & mask;
    in_0 <-- 0;
    in_1 <-- 0;
    out_0 <-- 0;
    out_1 <-- public_in - public_out - fee;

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

component main {public [packed_amounts]} = AmountsUnpackIO();
