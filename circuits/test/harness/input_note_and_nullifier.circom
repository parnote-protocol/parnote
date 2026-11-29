// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test harness: InputNoteAndNullifier(32) alone, for the constraint breakdown.
pragma circom 2.2.3;

include "../../src/input_note_and_nullifier.circom";

component main {public [root]} = InputNoteAndNullifier(32);
