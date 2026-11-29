// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Little-endian bit decomposition with range check: `in` must lie in
// [0, 2^n - 1]. Requires n < 253 so the recomposition cannot wrap mod r.
// R1CS cost: n boolean constraints plus one linear recomposition constraint.
pragma circom 2.2.3;

template Num2Bits(n) {
    assert(n > 0 && n < 253);
    signal input in;
    signal output out[n];

    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * e2;
        e2 = e2 + e2;
    }
    lc === in;
}
