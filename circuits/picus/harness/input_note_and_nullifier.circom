// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Picus target: InputNoteAndNullifier(32). All note inputs -> nf; strong
// mode also covers the Num2Bits(32) path bits that feed MerkleRoot(32).
pragma circom 2.2.3;

include "../../src/input_note_and_nullifier.circom";

component main {public [root]} = InputNoteAndNullifier(32);
