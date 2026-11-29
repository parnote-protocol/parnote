// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Transact(depth): the Parnote v3 2-in-2-out JoinSplit statement of
// PROTOCOL_POOL.md Section 13, composed from the five modular templates.
//
// Public inputs (Section 7.1), declared first and in this exact order so they
// occupy witness wires 1 to 7:
//   root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash
// The template has no outputs, so wires 1 to 7 are exactly these inputs.
pragma circom 2.2.3;

include "amounts_and_conservation.circom";
include "distinct_nullifiers.circom";
include "ext_hash_quadratic_pin.circom";
include "input_note_and_nullifier.circom";
include "outputs_or_terminal_exit.circom";

template Transact(depth) {
    // Public.
    signal input root;
    signal input nf_0;
    signal input nf_1;
    signal input cm_0;
    signal input cm_1;
    signal input packed_amounts;
    signal input ext_hash;

    // Private: amounts.
    signal input in_0;
    signal input in_1;
    signal input out_0;
    signal input out_1;
    signal input public_in;
    signal input public_out;
    signal input fee;

    // Private: input notes.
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

    // Private: output notes.
    signal input pk_out_0;
    signal input pk_out_1;
    signal input blind_out_0;
    signal input blind_out_1;
    signal input is_terminal_exit;

    // 1. Amounts, packing bijection, conservation over Z.
    component amounts = AmountsAndConservation();
    amounts.in_0 <== in_0;
    amounts.in_1 <== in_1;
    amounts.out_0 <== out_0;
    amounts.out_1 <== out_1;
    amounts.public_in <== public_in;
    amounts.public_out <== public_out;
    amounts.fee <== fee;
    amounts.packed_amounts <== packed_amounts;

    // 2. Input notes and nullifiers.
    component note0 = InputNoteAndNullifier(depth);
    note0.root <== root;
    note0.amount <== in_0;
    note0.sk <== sk_0;
    note0.blind_in <== blind_in_0;
    note0.leaf_index <== leaf_index_0;
    note0.path_elements <== path_elements_0;
    note0.is_dummy <== is_dummy_0;
    note0.dummy_nonce <== dummy_nonce_0;
    nf_0 === note0.nf;

    component note1 = InputNoteAndNullifier(depth);
    note1.root <== root;
    note1.amount <== in_1;
    note1.sk <== sk_1;
    note1.blind_in <== blind_in_1;
    note1.leaf_index <== leaf_index_1;
    note1.path_elements <== path_elements_1;
    note1.is_dummy <== is_dummy_1;
    note1.dummy_nonce <== dummy_nonce_1;
    nf_1 === note1.nf;

    // 3. Distinct nullifiers.
    component distinct = DistinctNullifiers();
    distinct.nf_0 <== nf_0;
    distinct.nf_1 <== nf_1;

    // 4. Output commitments or terminal exit.
    component outputs = OutputsOrTerminalExit();
    outputs.out_0 <== out_0;
    outputs.out_1 <== out_1;
    outputs.pk_out_0 <== pk_out_0;
    outputs.pk_out_1 <== pk_out_1;
    outputs.blind_out_0 <== blind_out_0;
    outputs.blind_out_1 <== blind_out_1;
    outputs.is_terminal_exit <== is_terminal_exit;
    cm_0 === outputs.cm_0;
    cm_1 === outputs.cm_1;

    // 5. ext_hash quadratic pin.
    component pin = ExtHashQuadraticPin();
    pin.ext_hash <== ext_hash;
    // The square is only a pin; its value is not used further.
    _ <== pin.extHashSquare;
}
