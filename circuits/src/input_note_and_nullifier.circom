// SPDX-License-Identifier: MIT OR Apache-2.0
//
// InputNoteAndNullifier(depth) (PROTOCOL_POOL.md Section 13 item 2).
//
//   owner_pk = Poseidon(2)([DOMAIN_PK, sk])
//   cm_in    = Poseidon(4)([DOMAIN_CM, amount, owner_pk, blind_in])
//   is_dummy in {0, 1}
//   leaf_index = sum_k path_bit_k * 2^k, path bits boolean (Num2Bits(depth))
//   is_dummy == 0: MerkleRoot(cm_in, path) == root and
//                  nf = Poseidon(4)([DOMAIN_REAL_NF, sk, cm_in, leaf_index])
//   is_dummy == 1: amount == 0 and
//                  nf = Poseidon(2)([DOMAIN_DUMMY_NF, dummy_nonce])
//
// `amount` is range-checked by AmountsAndConservation. For a dummy input the
// remaining private inputs (sk, blind_in, leaf_index, path_elements) are free
// but still deterministically hashed, so every intermediate signal is a
// function of the template inputs.
pragma circom 2.2.3;

include "bits.circom";
include "domains.circom";
include "merkle.circom";
include "poseidon.circom";

template InputNoteAndNullifier(depth) {
    signal input root;
    signal input amount;
    signal input sk;
    signal input blind_in;
    signal input leaf_index;
    signal input path_elements[depth];
    signal input is_dummy;
    signal input dummy_nonce;
    signal output nf;

    // Note opening.
    component ownerPk = Poseidon(2);
    ownerPk.inputs[0] <== DOMAIN_PK();
    ownerPk.inputs[1] <== sk;

    component cmIn = Poseidon(4);
    cmIn.inputs[0] <== DOMAIN_CM();
    cmIn.inputs[1] <== amount;
    cmIn.inputs[2] <== ownerPk.out;
    cmIn.inputs[3] <== blind_in;

    // Dummy flag.
    is_dummy * (is_dummy - 1) === 0;
    is_dummy * amount === 0;

    // Merkle membership, enforced only for real inputs.
    component pathBits = Num2Bits(depth);
    pathBits.in <== leaf_index;

    component merkle = MerkleRoot(depth);
    merkle.leaf <== cmIn.out;
    for (var k = 0; k < depth; k++) {
        merkle.path_elements[k] <== path_elements[k];
        merkle.path_bits[k] <== pathBits.out[k];
    }
    (1 - is_dummy) * (merkle.root - root) === 0;

    // Domain-separated nullifiers.
    component nfReal = Poseidon(4);
    nfReal.inputs[0] <== DOMAIN_REAL_NF();
    nfReal.inputs[1] <== sk;
    nfReal.inputs[2] <== cmIn.out;
    nfReal.inputs[3] <== leaf_index;

    component nfDummy = Poseidon(2);
    nfDummy.inputs[0] <== DOMAIN_DUMMY_NF();
    nfDummy.inputs[1] <== dummy_nonce;

    nf <== nfReal.out + is_dummy * (nfDummy.out - nfReal.out);
}
