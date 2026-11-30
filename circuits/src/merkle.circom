// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Merkle root recomputation for the depth-32 Poseidon(2) tree of
// PROTOCOL_POOL.md Section 9. `path_bits[k]` is bit k of the leaf index
// (little-endian); at level k the running node is the left child when the bit
// is 0 and the right child when it is 1: parent = Poseidon(left, right).
//
// The caller MUST constrain every path bit to {0, 1} (InputNoteAndNullifier
// derives them with Num2Bits). R1CS cost per level: 1 selector constraint plus
// one Poseidon(2) (243).
pragma circom 2.2.3;

include "poseidon.circom";

template MerkleRoot(depth) {
    assert(depth > 0);
    signal input leaf;
    signal input path_elements[depth];
    signal input path_bits[depth];
    signal output root;

    component hashers[depth];
    signal left[depth];
    signal node[depth + 1];

    node[0] <== leaf;
    for (var k = 0; k < depth; k++) {
        // bit 0: (left, right) = (node, sibling); bit 1: (sibling, node)
        left[k] <== node[k] + path_bits[k] * (path_elements[k] - node[k]);
        hashers[k] = Poseidon(2);
        hashers[k].inputs[0] <== left[k];
        hashers[k].inputs[1] <== node[k] + path_elements[k] - left[k];
        node[k + 1] <== hashers[k].out;
    }
    root <== node[depth];
}
