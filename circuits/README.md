# Parnote Circuits

The Parnote v3 `transact` circuit: a depth-32, `2-in-2-out` JoinSplit over BN254, proven with Groth16. It implements exactly the statement of [`spec/PROTOCOL_POOL.md`](../spec/PROTOCOL_POOL.md) Section 13 over the seven public inputs of Section 7.1.

- **License:** `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)); see [`../LICENSING.md`](../LICENSING.md).
- **Toolchain:** `circom 2.2.3` (pinned, checked by `scripts/build.sh`), Node.js `>= 20`, a Rust toolchain for `vk-check/`, and `circomspect 0.9.0`. There are no npm dependencies.
- **Size:** 18,663 R1CS constraints against a hard ceiling of `< 32,768` (`2^15`).

## 1. Layout

| Path | Contents |
| :--- | :--- |
| `transact.circom` | Entry point: `component main {public [root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash]} = Transact(32)` |
| `src/transact.circom` | `Transact(depth)`: composes the five modular templates |
| `src/amounts_and_conservation.circom` | `AmountsAndConservation`: `Num2Bits(64)` on all seven amounts, `packed_amounts` bijection, conservation over Z |
| `src/input_note_and_nullifier.circom` | `InputNoteAndNullifier(depth)`: note opening, `is_dummy` boolean, Merkle membership, domain-separated nullifiers |
| `src/distinct_nullifiers.circom` | `DistinctNullifiers`: `(nf_0 - nf_1) * inv_nf_diff === 1` |
| `src/outputs_or_terminal_exit.circom` | `OutputsOrTerminalExit`: single `is_terminal_exit` boolean, `Poseidon(4)` output commitments |
| `src/ext_hash_quadratic_pin.circom` | `ExtHashQuadraticPin`: `extHashSquare <== ext_hash * ext_hash` |
| `src/merkle.circom` | `MerkleRoot(depth)`: `Poseidon(2)` path recomputation, path bit 0 = left child |
| `src/poseidon.circom` | `Poseidon(n)` for `n = 2` (`t = 3`) and `n = 4` (`t = 5`), x^5 S-box |
| `src/poseidon_constants.circom` | Generated round constants and MDS matrices (do not edit) |
| `src/bits.circom` | `Num2Bits(n)` range check |
| `src/domains.circom` | `DOMAIN_PK`, `DOMAIN_CM`, `DOMAIN_REAL_NF`, `DOMAIN_DUMMY_NF` |
| `scripts/` | Build, constraint budget gate, constants generator, mutation smoke check, CI entry point |
| `test/` | Differential vector tests, positive and negative witness tests, harness circuits |
| `picus/` | Formal gate: Picus targets, R1CS-derived SMT obligations, Circomspect gate, mutation gate (see [`picus/README.md`](picus/README.md)) |
| `vk-check/` | Isolated Rust crate (`edition = "2024"`, Rust `>= 1.85`): verifying-key non-degeneracy (all 8 `IC` points), R1CS-level public-input usage and exact `ext_hash` quadratic pin, and R1CS budget gate |
| `keys/devnet_test_only/` | `DEVNET_TEST_ONLY` Groth16 verifying key and its provenance (not for mainnet) |

## 2. Statement

Public inputs, in this order (witness wires 1 to 7, big-endian `< r` on chain): `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`. The circuit has no public outputs.

1. **Amounts:** `in_0, in_1, out_0, out_1, public_in, public_out, fee` are each in `[0, 2^64 - 1]`; `packed_amounts === public_in + public_out * 2^64 + fee * 2^128`; `in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee`.
2. **Inputs `i = 0, 1`:** `owner_pk_i = Poseidon(2)([DOMAIN_PK, sk_i])`; `cm_in_i = Poseidon(4)([DOMAIN_CM, in_i, owner_pk_i, blind_in_i])`; `is_dummy_i` boolean; `leaf_index_i < 2^32` with its bits as the Merkle path selectors. If `is_dummy_i == 0`, the path from `cm_in_i` reaches `root` and `nf_i = Poseidon(4)([DOMAIN_REAL_NF, sk_i, cm_in_i, leaf_index_i])`. If `is_dummy_i == 1`, `in_i == 0` and `nf_i = Poseidon(2)([DOMAIN_DUMMY_NF, dummy_nonce_i])`.
3. **Distinct nullifiers:** `nf_0 != nf_1`.
4. **Outputs:** `is_terminal_exit` boolean. If `1`, `out_0 = out_1 = 0` and `cm_0 = cm_1 = 0`. If `0`, `cm_j = Poseidon(4)([DOMAIN_CM, out_j, pk_out_j, blind_out_j])` (`pk_out_j` is the spec's `pk_j`).
5. **`ext_hash`:** pinned by `extHashSquare <== ext_hash * ext_hash`. The value itself is computed outside the circuit (Section 6) and checked on chain.

These rules belong to `parnote-pool` and are **not** circuit constraints: the one-sided amount rule `!(public_in > 0 && public_out > 0)`, the `< r` canonical-input guard, the `RootHistory` lookup, the commitment-versus-capacity rule and the TVL cap (Section 5.2.3).

## 3. Poseidon Provenance

The Poseidon round constants and MDS matrices are **regenerated from first principles**. `scripts/lib/poseidon.mjs` implements the Grain LFSR procedure of the Poseidon paper (field = prime, S-box `x^5`, `n = 254`, `R_F = 8`, `R_P = 57` for `t = 3` and `60` for `t = 5`). No third-party circuit library or constant table is copied, which keeps this directory free of GPL code (circomlib and circomlibjs are GPL-3.0). `scripts/gen_poseidon_constants.mjs` writes `src/poseidon_constants.circom`, and CI fails if the committed file differs from a fresh regeneration.

Bit-for-bit agreement with `sol_poseidon` (`Parameters::Bn254X5`) is established by the frozen Gate 0 vectors, which KS1 asserted on Solana Devnet. Both the JavaScript reference and the compiled circom templates must reproduce every `poseidon.*`, `merkle.*` and `domain.*` vector exactly.

## 4. Constraint Budget

| Template (standalone harness build) | R1CS constraints |
| :--- | ---: |
| `Poseidon(2)` (capacity constant folded) | 240 |
| `Poseidon(4)` (capacity constant folded) | 297 |
| `MerkleRoot(32)` (32 x (240 + 1 selector)) | 7,712 |
| `AmountsAndConservation` | 448 |
| `InputNoteAndNullifier(32)` | 8,810 |
| `DistinctNullifiers` | 1 |
| `OutputsOrTerminalExit` | 593 |
| `ExtHashQuadraticPin` | 1 |
| **`Transact(32)` total** = 448 + 2 x 8,810 + 1 + 593 + 1 | **18,663** |

`vk-check/` repeats the budget checks on the committed verifying key: `num_constraints = 18,663 < 32,768` and Groth16 domain `18,671 <= 32,768`. It also requires `vk.ic[j] != G1::zero()` for all 8 `IC` points and, on the R1CS itself, that every public input occurs in a constraint and that `ext_hash` has its exact quadratic-pin constraint.

`scripts/check_constraints.mjs` fails the build unless `num_constraints < 32,768`, the Groth16 setup domain (`constraints + public inputs + 1`) fits `2^15`, wires 1 to 7 are the seven public inputs in order, every public input occurs in a constraint, and `ext_hash` occurs on both the A and the B side of a constraint.

## 5. Build and Test

```sh
npm run ci                  # everything below (except Picus), plus Circomspect, vk-check and hygiene
npm run build               # circom compile; any warning fails the build
npm run check:constraints   # hard < 2^15 budget gate
npm test                    # differential vectors, positive and negative witness tests
bash scripts/mutation_smoke.sh   # 15 circuit mutations, each must be killed
bash picus/run_picus.sh          # Picus + SMT formal gate (needs Racket, Picus, cvc5, z3)
bash picus/test_mutations.sh     # 16 mutations, each must fail its expected formal checks
```

Build outputs go to `build/` and `vk-check/target/`, and are never committed (see [`.gitignore`](.gitignore)).

| Suite | Scope |
| :--- | :--- |
| `test/vectors.test.mjs` | Frozen `spec/vectors/v3_test_vectors.json` (SHA-256 pinned): domain constants, Poseidon, Merkle zeros, child order and pair insert, `packed_amounts`, `ext_hash`, `Truncate248_MSB`, canonicality; JavaScript and circuit harnesses |
| `test/transact.positive.test.mjs` | Deposit, deposit with fee, private transfer, public withdrawal, 1-dummy, 2-dummy, terminal exit, KS1 composite parity, `u64::MAX` and leaf-index boundaries, `packed_amounts` parity in-circuit |
| `test/transact.negative.test.mjs` | Inflation, 64-bit overflow and field wrap, duplicate nullifiers, partial zero commitments, wrong Merkle path and leaf-index aliasing, non-boolean `is_dummy` / `is_terminal_exit`, non-zero dummy amount, wrong `ext_hash` square; input-level (failing template asserted) and R1CS-level tampering |

## 6. Security Contact

See [`../SECURITY.md`](../SECURITY.md) (`parnote-protocol@pm.me`).
