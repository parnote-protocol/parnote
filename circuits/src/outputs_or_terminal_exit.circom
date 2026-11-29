// SPDX-License-Identifier: MIT OR Apache-2.0
//
// OutputsOrTerminalExit (PROTOCOL_POOL.md Section 13 item 4, Section 9).
//
// A single boolean is_terminal_exit, no per-output zero flags:
//   is_terminal_exit == 1: out_0 == out_1 == 0 and cm_0 == cm_1 == 0
//   is_terminal_exit == 0: cm_j == Poseidon(4)([DOMAIN_CM, out_j, pk_out_j, blind_out_j])
// `pk_out_j` is the spec's `pk_j` (the recipient's owner public key).
// `out_j` is range-checked by AmountsAndConservation.
pragma circom 2.2.3;

include "domains.circom";
include "poseidon.circom";

template OutputsOrTerminalExit() {
    signal input out_0;
    signal input out_1;
    signal input pk_out_0;
    signal input pk_out_1;
    signal input blind_out_0;
    signal input blind_out_1;
    signal input is_terminal_exit;
    signal output cm_0;
    signal output cm_1;

    is_terminal_exit * (is_terminal_exit - 1) === 0;
    is_terminal_exit * out_0 === 0;
    is_terminal_exit * out_1 === 0;

    component raw0 = Poseidon(4);
    raw0.inputs[0] <== DOMAIN_CM();
    raw0.inputs[1] <== out_0;
    raw0.inputs[2] <== pk_out_0;
    raw0.inputs[3] <== blind_out_0;

    component raw1 = Poseidon(4);
    raw1.inputs[0] <== DOMAIN_CM();
    raw1.inputs[1] <== out_1;
    raw1.inputs[2] <== pk_out_1;
    raw1.inputs[3] <== blind_out_1;

    cm_0 <== (1 - is_terminal_exit) * raw0.out;
    cm_1 <== (1 - is_terminal_exit) * raw1.out;
}
