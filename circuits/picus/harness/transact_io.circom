// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus I/O-polarity harness for Transact(32) (0 Circom outputs).
//
// Picus inputs:  the 7 public statement signals (root, nf_0, nf_1, cm_0,
//                cm_1, packed_amounts, ext_hash) plus the free private
//                witness (note openings, paths, flags, in_0, in_1, out_0).
// Picus outputs: public_in, public_out, fee and out_1, which the statement
//                must pin down from packed_amounts and conservation.
//
// The outputs only carry an unconstrained witness hint here; all constraints
// on them come from Transact(32). Strong mode covers every other wire of the
// composed circuit (range bits, path bits, Poseidon state, inv_nf_diff,
// extHashSquare). The reverse direction (public nf_i / cm_j -> in_i / out_j)
// needs Poseidon injectivity and is discharged by picus/smt (cvc5 QF_UFFF).
pragma circom 2.2.3;

include "../../src/transact.circom";

template TransactIO(depth) {
    signal input root;
    signal input nf_0;
    signal input nf_1;
    signal input cm_0;
    signal input cm_1;
    signal input packed_amounts;
    signal input ext_hash;

    signal input in_0;
    signal input in_1;
    signal input out_0;
    signal input sk_0;
    signal input sk_1;
    signal input blind_in_0;
    signal input blind_in_1;
    signal input leaf_index_0;
    signal input leaf_index_1;
    signal input path_elements_0[depth];
    signal input path_elements_1[depth];
    signal input is_dummy_0;
    signal input is_dummy_1;
    signal input dummy_nonce_0;
    signal input dummy_nonce_1;
    signal input pk_out_0;
    signal input pk_out_1;
    signal input blind_out_0;
    signal input blind_out_1;
    signal input is_terminal_exit;

    signal output public_in;
    signal output public_out;
    signal output fee;
    signal output out_1;

    var mask = (1 << 64) - 1;
    public_in <-- packed_amounts & mask;
    public_out <-- (packed_amounts >> 64) & mask;
    fee <-- (packed_amounts >> 128) & mask;
    out_1 <-- in_0 + in_1 + public_in - out_0 - public_out - fee;

    component t = Transact(depth);
    t.root <== root;
    t.nf_0 <== nf_0;
    t.nf_1 <== nf_1;
    t.cm_0 <== cm_0;
    t.cm_1 <== cm_1;
    t.packed_amounts <== packed_amounts;
    t.ext_hash <== ext_hash;
    t.in_0 <== in_0;
    t.in_1 <== in_1;
    t.out_0 <== out_0;
    t.out_1 <== out_1;
    t.public_in <== public_in;
    t.public_out <== public_out;
    t.fee <== fee;
    t.sk_0 <== sk_0;
    t.sk_1 <== sk_1;
    t.blind_in_0 <== blind_in_0;
    t.blind_in_1 <== blind_in_1;
    t.leaf_index_0 <== leaf_index_0;
    t.leaf_index_1 <== leaf_index_1;
    t.path_elements_0 <== path_elements_0;
    t.path_elements_1 <== path_elements_1;
    t.is_dummy_0 <== is_dummy_0;
    t.is_dummy_1 <== is_dummy_1;
    t.dummy_nonce_0 <== dummy_nonce_0;
    t.dummy_nonce_1 <== dummy_nonce_1;
    t.pk_out_0 <== pk_out_0;
    t.pk_out_1 <== pk_out_1;
    t.blind_out_0 <== blind_out_0;
    t.blind_out_1 <== blind_out_1;
    t.is_terminal_exit <== is_terminal_exit;
}

component main {public [root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash]} = TransactIO(32);
