// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Poseidon over BN254 with the x^5 S-box, matching `sol_poseidon` /
// `solana_poseidon::hashv` with `Parameters::Bn254X5` (PROTOCOL_POOL.md
// Section 9). Written from the Poseidon paper; the constants come from
// poseidon_constants.circom (Grain LFSR regeneration).
//
// State layout: state[0] is the capacity element (initialised to 0),
// state[1..t-1] are the inputs. Each round: add round constants, apply the
// S-box (all elements in full rounds, state[0] only in partial rounds), then
// multiply by the MDS matrix. The output is state[0] after the last round.
//
// R1CS cost: 3 constraints per S-box, so 8 * t * 3 + R_P * 3:
// t = 3 (2 inputs): 243, t = 5 (4 inputs): 300. Linear layers are free.
pragma circom 2.2.3;

include "poseidon_constants.circom";

template Poseidon(nInputs) {
    signal input inputs[nInputs];
    signal output out;

    var t = nInputs + 1;
    var nRoundsF = 8;
    var nRoundsP = POSEIDON_NRP(t);
    var halfF = nRoundsF \ 2;
    var C[(nRoundsF + nRoundsP) * t] = POSEIDON_C(t);
    var M[t][t] = POSEIDON_M(t);

    signal fullSq[nRoundsF][t];
    signal fullQu[nRoundsF][t];
    signal fullSb[nRoundsF][t];
    signal partSq[nRoundsP];
    signal partQu[nRoundsP];
    signal partSb[nRoundsP];

    var state[t];
    state[0] = 0;
    for (var i = 1; i < t; i++) {
        state[i] = inputs[i - 1];
    }

    var f = 0;
    var p = 0;
    for (var r = 0; r < nRoundsF + nRoundsP; r++) {
        for (var i = 0; i < t; i++) {
            state[i] = state[i] + C[r * t + i];
        }
        if (r < halfF || r >= halfF + nRoundsP) {
            for (var i = 0; i < t; i++) {
                fullSq[f][i] <== state[i] * state[i];
                fullQu[f][i] <== fullSq[f][i] * fullSq[f][i];
                fullSb[f][i] <== fullQu[f][i] * state[i];
                state[i] = fullSb[f][i];
            }
            f++;
        } else {
            partSq[p] <== state[0] * state[0];
            partQu[p] <== partSq[p] * partSq[p];
            partSb[p] <== partQu[p] * state[0];
            state[0] = partSb[p];
            p++;
        }
        var mixed[t];
        for (var i = 0; i < t; i++) {
            mixed[i] = 0;
            for (var j = 0; j < t; j++) {
                mixed[i] += M[i][j] * state[j];
            }
        }
        for (var i = 0; i < t; i++) {
            state[i] = mixed[i];
        }
    }

    out <== state[0];
}
