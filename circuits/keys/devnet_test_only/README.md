# DEVNET_TEST_ONLY Verifying Key

> **Not for mainnet.** This key comes from a local single-operator setup. Anyone who kept the toxic waste of either phase could forge proofs. It is approved for the Devnet and CI gates of Phases 1 to 4 only.

`verification_key.json` is the unmodified `snarkjs zkey export verificationkey` output for `circuits/transact.circom` (`Transact(32)`, 7 public inputs). The proving key and the powers-of-tau file are large and stay outside git, under `../.cache/ptau/` at the workspace root.

## 1. Provenance

| Item | Value |
| :--- | :--- |
| Source R1CS | `build/transact.r1cs` (`circom 2.2.3 --O2 --prime bn128`), SHA-256 `03de1703208956c8f7c1c742f5cb26fc4db743aba14e6faae6fd419acdc23412`, 18,663 constraints |
| Phase 1 | `snarkjs 0.7.6` `powersoftau new bn128 15`, one random contribution, beacon (`2^10` iterations), `prepare phase2`; `powersoftau verify` reports `Powers of Tau Ok!` |
| Phase 1 file | `pot15_final_DEVNET_TEST_ONLY.ptau`, SHA-256 `881eaf09a1b543224c9d1abb400467bd892c21c0666d6869b9b2b998f1aecbe2` |
| Phase 2 | `groth16 setup`, one random contribution, beacon (`2^10` iterations); `zkey verify` reports `ZKey Ok!` |
| Proving key | `transact_DEVNET_TEST_ONLY.zkey`, SHA-256 `99ba11ccb6d7af6952e03b739ca808543293bcad47b6e92c2f41b5be98eac332` |
| Verifying key | `verification_key.json`, SHA-256 `cc4863c2657524e7be32e412c33565bf336ff185c36b0998e1269d7d1d428f58` |

The public Hermez `powersOfTau28_hez_final_15.ptau` mirrors returned HTTP 403 when this key was made, so phase 1 is local as well. Replacing both phases with a public multi-party ceremony is a launch prerequisite.

## 2. Gate

`vk-check/` (`cargo run --locked --release`) checks this key against the R1CS:

- all 8 `IC` points (`ic[0]`, then `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`) are valid, distinct, non-identity BN254 G1 points;
- `alpha`, `beta`, `gamma` and `delta` are valid non-identity points;
- `delta != gamma`, which shows that a phase-2 contribution was applied;
- `vk_alphabeta_12 = e(alpha, beta)`;
- every public input occurs with a non-zero coefficient in a circuit constraint, and `ext_hash` has a constraint of the exact shape `(c_a * ext_hash) * (c_b * ext_hash) = c_c * s` with `s` a private wire (the quadratic pin survived `--O2`). Coefficients must be canonical and a linear combination may not name a wire twice. The `IC` check alone cannot show this, because `snarkjs groth16 setup` appends one padding row per public input, which keeps every `IC` point non-zero even for an unused input;
- `num_constraints = 18,663 < 32,768`;
- Groth16 domain `18,671 <= 32,768`;
- the R1CS SHA-256 matches the pinned source.

A circuit change makes this key stale and fails the gate until the key is regenerated.

## 3. Regeneration

```sh
cd circuits && bash scripts/build.sh
P=../../.cache/ptau
snarkjs groth16 setup build/transact.r1cs "$P/pot15_final_DEVNET_TEST_ONLY.ptau" "$P/transact_0000.zkey"
snarkjs zkey contribute "$P/transact_0000.zkey" "$P/transact_0001.zkey" --name="DEVNET_TEST_ONLY phase2 contribution 1" -e="$(head -c 64 /dev/urandom | xxd -p | tr -d '\n')"
snarkjs zkey beacon "$P/transact_0001.zkey" "$P/transact_DEVNET_TEST_ONLY.zkey" "$(head -c 32 /dev/urandom | xxd -p | tr -d '\n')" 10
snarkjs zkey verify build/transact.r1cs "$P/pot15_final_DEVNET_TEST_ONLY.ptau" "$P/transact_DEVNET_TEST_ONLY.zkey"
snarkjs zkey export verificationkey "$P/transact_DEVNET_TEST_ONLY.zkey" keys/devnet_test_only/verification_key.json
```

Then update `EXPECTED_R1CS_SHA256` in `vk-check/src/lib.rs` and the table above. `snarkjs` (GPL-3.0) is only an external command-line tool here. It is never a dependency of this package (`package.json` has none) or of `vk-check`.
