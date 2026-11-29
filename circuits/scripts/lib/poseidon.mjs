// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Independent Poseidon (BN254, x^5) implementation for Parnote.
//
// The round constants and MDS matrices are regenerated from first principles
// with the Grain LFSR procedure of the Poseidon paper (Grassi, Khovratovich,
// Rechberger, Roy, Schofnegger, "Poseidon: A New Hash Function for
// Zero-Knowledge Proof Systems", Appendix F), parameterised exactly like the
// circomlib / `sol_poseidon` (`Parameters::Bn254X5`) instance:
//
//   field = prime (1), sbox = x^alpha (0), n = 254 bits, R_F = 8,
//   R_P = 57 for t = 3 and R_P = 60 for t = 5.
//
// No third-party code or constant table is copied. Bit-for-bit agreement with
// the frozen `spec/vectors/v3_test_vectors.json` Poseidon family (asserted on
// Solana Devnet in KS1) is checked by `test/vectors.test.mjs`.

export const R_BN254 =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const FIELD_BITS = 254;
const N_ROUNDS_F = 8;
const N_ROUNDS_P = { 3: 57, 5: 60 };

export function mod(a) {
  const x = a % R_BN254;
  return x >= 0n ? x : x + R_BN254;
}

function modPow(base, exp) {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % R_BN254;
    b = (b * b) % R_BN254;
    e >>= 1n;
  }
  return result;
}

export function inv(a) {
  if (mod(a) === 0n) throw new Error("inverse of zero");
  return modPow(a, R_BN254 - 2n);
}

function toBits(value, width) {
  const bits = [];
  for (let i = width - 1; i >= 0; i--) bits.push((value >> i) & 1);
  return bits;
}

// Grain LFSR in self-shrinking mode, seeded with the 80-bit parameter string.
function grainBitSource(t, rf, rp) {
  const state = [
    ...toBits(1, 2), // field: prime
    ...toBits(0, 4), // sbox: x^alpha
    ...toBits(FIELD_BITS, 12),
    ...toBits(t, 12),
    ...toBits(rf, 10),
    ...toBits(rp, 10),
    ...new Array(30).fill(1),
  ];
  if (state.length !== 80) throw new Error("grain seed must be 80 bits");
  const step = () => {
    const b = state[62] ^ state[51] ^ state[38] ^ state[23] ^ state[13] ^ state[0];
    state.shift();
    state.push(b);
    return b;
  };
  for (let i = 0; i < 160; i++) step();
  return () => {
    for (;;) {
      const select = step();
      const out = step();
      if (select === 1) return out;
    }
  };
}

function randomFieldBits(nextBit, n) {
  let v = 0n;
  for (let i = 0; i < n; i++) v = (v << 1n) | BigInt(nextBit());
  return v;
}

const paramCache = new Map();

// Returns { t, nRoundsF, nRoundsP, C, M } with C flat ((R_F + R_P) * t) and
// M[i][j] the Cauchy matrix 1 / (x_i + y_j). The permutation computes
// new_state[i] = sum_j M[i][j] * state[j].
export function poseidonParams(t) {
  if (paramCache.has(t)) return paramCache.get(t);
  const nRoundsP = N_ROUNDS_P[t];
  if (nRoundsP === undefined) throw new Error(`unsupported width t = ${t}`);
  const nextBit = grainBitSource(t, N_ROUNDS_F, nRoundsP);

  const C = [];
  const total = (N_ROUNDS_F + nRoundsP) * t;
  while (C.length < total) {
    const v = randomFieldBits(nextBit, FIELD_BITS);
    if (v < R_BN254) C.push(v); // rejection sampling
  }

  // Cauchy MDS: 2t field elements (reduced, no rejection), all distinct and
  // with x_i + y_j != 0. The instance used here satisfies both on the first
  // draw; the loop mirrors the reference procedure regardless.
  let M;
  for (;;) {
    const r = [];
    for (let i = 0; i < 2 * t; i++) r.push(mod(randomFieldBits(nextBit, FIELD_BITS)));
    if (new Set(r.map(String)).size !== r.length) continue;
    const xs = r.slice(0, t);
    const ys = r.slice(t);
    let ok = true;
    M = xs.map((x) =>
      ys.map((y) => {
        const s = mod(x + y);
        if (s === 0n) ok = false;
        return ok ? inv(s) : 0n;
      }),
    );
    if (ok) break;
  }

  const params = { t, nRoundsF: N_ROUNDS_F, nRoundsP, C, M };
  paramCache.set(t, params);
  return params;
}

function sbox(x) {
  const x2 = (x * x) % R_BN254;
  const x4 = (x2 * x2) % R_BN254;
  return (x4 * x) % R_BN254;
}

// Poseidon hash over `inputs.length` field elements (2 or 4), capacity
// element first and initialised to zero, output = state[0].
export function poseidon(inputs) {
  const t = inputs.length + 1;
  const { nRoundsF, nRoundsP, C, M } = poseidonParams(t);
  for (const x of inputs) {
    if (typeof x !== "bigint" || x < 0n || x >= R_BN254) {
      throw new Error("poseidon inputs must be canonical field elements");
    }
  }
  let state = [0n, ...inputs];
  const half = nRoundsF / 2;
  for (let r = 0; r < nRoundsF + nRoundsP; r++) {
    state = state.map((s, i) => (s + C[r * t + i]) % R_BN254);
    if (r < half || r >= half + nRoundsP) {
      state = state.map(sbox);
    } else {
      state[0] = sbox(state[0]);
    }
    state = M.map((row) => row.reduce((acc, m, j) => (acc + m * state[j]) % R_BN254, 0n));
  }
  return state[0];
}
