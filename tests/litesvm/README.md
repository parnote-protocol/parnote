# Gate 2 LiteSVM Adversarial BPF Suite

This crate executes the compiled SBPFv3 ELFs of `parnote-pool` and `parnote-escrow-ed25519` (the `0 bps`, `5 bps` and `200 bps` escrow builds) inside `LiteSVM` under adversarial conditions, with real `DEVNET_TEST_ONLY` Groth16 proofs. It is Task 1 of Gate 2 (Phase 2.4). Its library (`src/`) is also the harness of the differential fuzzer in [`../fuzz/`](../fuzz/README.md).

Everything in `src/` is written against the frozen specification in `spec/`, not against the production crates: instruction encoders, `ext_hash`, the sync accumulator, the `PoolState` and `EscrowState` layouts, the Ed25519 point and scalar rules and the Section 9 key derivation are independent re-implementations. A test that compares them with an ELF is therefore a genuine differential check.

## Running

```bash
# Build the devnet ELFs first (0 bps in target/deploy, 5 and 200 bps in target/escrow-fee-selftest)
CARGO_TOOLCHAIN=1.97.1 ../../chains/solana/scripts/check.sh

cargo test --release --locked
```

`PARNOTE_SOLANA_TARGET` overrides the location of `chains/solana/target`. The crate is its own Cargo workspace: `litesvm 0.18.1` pins `solana-address ~2.7` while the programs pin `=2.9.1`, so the ELFs are built by `chains/solana/` and only loaded here. `Cargo.lock` starts from the lock published with `litesvm 0.18.1`.

## Mainnet-Parity Runtime (`KS1-F10`)

`LiteSVM::new()` applies the library's built-in mainnet feature list (sourced on 2026-10-15). The KS1 snapshot of `mainnet-beta` in [`fixtures/mainnet_beta_features.json`](fixtures/mainnet_beta_features.json) (254 active features, captured on 2026-11-28) is newer and additionally activates `account_data_direct_mapping` (`CR3dVN2Y...`) and SIMD-0460 virtual address space adjustments (`7VgiehxN...`), both of which change the program input and memory model. Every runtime in this crate is therefore built from the snapshot itself: each active feature at its activation slot and nothing else.

| Property | Value on the parity runtime |
| :--- | :--- |
| SIMD-0449 direct account pointers (`ptr9umik...`, Devnet-only) | inactive |
| SIMD-0512 SHA512 syscall (Devnet-only) | inactive |
| `account_data_direct_mapping`, SIMD-0460 | active (missing from the LiteSVM 0.18.1 list) |
| SBPFv3, alt_bn128 (compression, SIMD-0129, SIMD-0334), Poseidon (SIMD-0359), curve25519 | active |
| `rent_min_0` | `650,240` lamports (SIMD-0194 and SIMD-0437-2: `5,080` lamports per byte) |
| Post-execution rent check | SIMD-0392 relaxation active |

`feature_parity.rs` checks every active and inactive feature of the snapshot against the runtime's feature-gate accounts and shows that both ELFs produce byte-identical results and compute under the LiteSVM built-in list and the parity runtime. An additional `solana-test-validator --clone-feature-set` smoke check needs access to a `mainnet-beta` RPC endpoint and is not part of this suite.

## Test Map

| File | Category | Spec references |
| :--- | :--- | :--- |
| `feature_parity.rs` | Mainnet-parity feature set; `nf + r` and every caller-supplied input `+ r` rejected before PDA, root and Groth16 work (`KS1-F1`); failing pairing returns `rc == 0` with a `0x00..00` buffer and the pool rejects it after the full pairing (`KS1-C3`); G2 sign bit in byte 32 fails decompression (`KS1-C2`) | `PROTOCOL_POOL.md` 5.2.3 steps 6 and 10, 7.2, 7.3 |
| `ripping.rs` | Instruction ripping (P0-1 regression): a top-level `transact` with `public_out > 0`, `flags & 0x02` and `recipient = escrow_vault_pda` reverts and spends nothing; a ripped `settle_to_pool` deposit reverts; `create_swap` then `fund_swap_from_pool` succeeds with the same proof; the `fund` window; `close_unfunded` reclaims rent and dust from `t0` | `PROTOCOL_POOL.md` 5.2.1 rule 4, P-14; `CPI_INTERFACE.md` 3; `ESCROW_ED25519.md` 5.4, E-9 |
| `points.rs` | All 42 frozen `ed25519_point_check` vectors (identity, the 7 `E[8]` points, mixed `s * G + T`, the 24 `y >= p` encodings, both `-0` encodings) plus every `S_a + T` in each of the four key positions of `open_swap_public` and `create_swap`; rogue keys `S_b == +-S_a`, `S_a + S_b == O`; the revealed-scalar matrix (`0`, `l`, `l + 1`, `2^256 - 1`, `s + l`, `l - s`, wrong secrets, the frozen `ed25519_scalar_check` vectors) on `claim` and `refund` | `ESCROW_ED25519.md` 4.1 to 4.3, E-5, E-6 |
| `griefing.rs` | 1-lamport pre-funding of `pool_state`, `pool_vault`, nullifier PDAs, `escrow_state_pda`, `escrow_vault_pda`; vault dust before opening, mid-swap, before and after settlement (Gate 2.2 F-1 option (c): post-settlement dust stays in the vault and `close_settled_state` takes exactly 3 accounts and 1 byte); `ForbiddenAlias` on `payer` and used accounts against accounts #0 to #4; pool `fee_recipient` equal to an escrow PDA rejected even with `fee == 0`; withdrawal to `tracked_tvl == 0`; settled vaults end at `0`; `[close, Transfer(dust -> escrow_state), close]` in one transaction reverts for `close_settled_state` and `close_unfunded` (a closed state cannot be revived); `[create_swap, fund_swap_from_pool]` and `[claim, settle_to_pool]` in one transaction on all three builds | `PROTOCOL_POOL.md` 4.4, 5.2.1, P-9, P-10; `ESCROW_ED25519.md` 5.4, 7.1, 7.4, 8.3, E-7, E-10 |
| `processor_guards.rs` | Every processor-level guard the reference model abstracts, with the exact `(instruction index, custom code)`: nullifier PDAs swapped, at a non-canonical bump, of another proof or repeated (top level and inside `fund_swap_from_pool`); wrong `pool_state`, `pool_vault`, `root_history` and System program; read-only mutable accounts; account counts including counts beyond the entrypoint cap; corrupt `PoolState`, `RootHistory`, `pool_vault` and nullifier accounts; the `pool_vault` PDA binding alone (a pool-owned zero-data non-canonical PDA, a spent nullifier PDA, `vault_bump + 1`); every `initialize` `RootHistory` rule (owner, length, rent exemption, zero bytes, `root_history == payer`) and occupied singleton PDAs; the escrow authority and signer matrix of every instruction (settlement from all four terminal states with unsigned winner, loser, third party and unsigned `fee_payer`; one-sided `cancel_mutual`; early `close_settled_state` without both signatures); another swap's vault; spoofed `parnote-pool` program IDs; corrupt full and settled `EscrowState` layouts; occupied state PDAs | `PROTOCOL_POOL.md` 4.3, 5.1, 5.2.1, 5.2.3 steps 1, 3 and 11; `ESCROW_ED25519.md` 5.3, 6.2, 7, 8, 12 |
| `ring_capacity.rs` | State surgery on `PoolState`: `root_head = 4094`, deposits in consecutive slots wrap the ring (`4094 -> 4095 -> 0`) and real withdrawal proofs verify against `RootHistory[4095]` and `RootHistory[0]`; `next_leaf_index = 2^32 - 2`, one insert fills the tree and a non-zero-commitment deposit is then rejected without any state change | `PROTOCOL_POOL.md` 4.2, 5.2.3 steps 8 and 9, 10 |
| `wire_size.rs` | Every row of `CPI_INTERFACE.md` Section 7 built as a real Tx v0 with the frozen address lookup table, serialized byte for byte, executed, and checked against the Section 7 derivation, its budget and its limit, without and with both `ComputeBudget` instructions; compute `<= 280,000 CU` for `transact`, `fund_swap_from_pool` and `settle_to_pool` | `CPI_INTERFACE.md` 7; `PROTOCOL_POOL.md` 16 |
| `sync_parity.rs` | An off-chain mirror that sees only signed transactions and their metadata (top-level instructions and `meta.innerInstructions`, legacy and Tx v0) reconstructs `PoolState.sync_accumulator` byte for byte across top-level `transact`, CPI `fund_swap_from_pool`, CPI `settle_to_pool`, two `transact` instructions in one transaction and failed transactions | `PROTOCOL_POOL.md` 11, P-12; `CPI_INTERFACE.md` 6 |
| `recovery.rs` | Seed-only phone-loss recovery: keys derived per Section 9.2 (checked against `ed25519_split.v3-nowrap`), `getProgramAccounts` discovery with `dataSize` 400 and `memcmp` at 40 or 72, `dataSize` 220 and `memcmp` at 24 or 56, the recovery tuple of both layouts (including `integrator_id`), the role and status dispatch and a verified sweep key | `ESCROW_ED25519.md` 8.2, 9, 11, E-8, E-11 |
| `fees.rs` | ADR-003 on the `0`, `5` and `200 bps` ELFs: exact `payout_amount` and `deployer_fee` on `Claimed`, no fee on `Refunded`, `Cancelled` and `Punished` (Bob receives `payout + fee`), recipient writable iff `deployer_fee > 0`, the sub-rent fallback at its exact boundary, `destination == DEPLOYER_FEE_RECIPIENT`, and `settle_to_pool` with real proofs | `ESCROW_ED25519.md` 3.1, 7.1 to 7.4 |
| `fixture_params.rs` | The proof fixtures still match the harness; the canonical prefix places every fixture root at its declared `RootHistory` index | |
| `integrator_id.rs` | The opaque `integrator_id` on both escrows: every value (`0`, `1`, `0x0001e240`, `u32::MAX`) opens a swap, changes `terms_hash` and the PDAs, is stored at offset 332 (ed25519 full) / 216 (ed25519 settled, `220 B`) and 408 / 296 (secp256k1 full / settled), byte for byte through settlement; a value swapped in instruction data is rejected; a real pool proof bound to one `integrator_id` cannot fund the same terms with another; worst-case legacy packets of `open_swap_public`, `create_swap`, `fund_swap_from_pool` and `settle_to_pool` with both `ComputeBudget` instructions and a separate fee payer stay `<= 1,232 B` | `ESCROW_ED25519.md` 3.2, 8.1, 8.2; `ESCROW_SECP256K1.md` 4, 5, `SECP-D16` |
| `sdk_e2e.rs` | SDK-to-SBPFv3 lifecycles: every instruction is built by `parnote-sdk-core` (`fixtures/sdk_pex_e2e.json`) and executed on the PEX ELFs; the instruction data and account order equal this crate's builders, every `EscrowState` equals the SDK prediction byte for byte, and every SDK-signed Taproot sweep (key path and CLTV script path) verifies with this crate's own BIP341 sighash and BIP340 code. Scenarios: pool-funded LTC and BTC claims settled into the pool, seed-only claim, cooperative timeout and secretless CLTV fallback, and the `parnote-bond` lifecycle with the `assets == 0` soft-pause. The written account bytes go to `fixtures/sdk_pex_e2e_observed.json`, which the SDK decodes strictly and recovers from | `ESCROW_SECP256K1.md` 5, 6, 8.2 to 8.7; `BOND.md` 5 to 7 |

Stack limits are covered by `chains/solana/scripts/check.sh` (no stack-frame errors in `cargo-build-sbf`); every successful path in this suite additionally executes the frames on the SBPF VM.

## Proof Fixtures

[`fixtures/proofs.json`](fixtures/proofs.json) holds 38 real `DEVNET_TEST_ONLY` `transact.circom` proofs (128-byte compressed `(-A, B, C)`, `PROTOCOL_POOL.md` Section 7.2) with their public inputs and calldata. They are designed so that valid proofs stay valid under arbitrary interleavings, which the fuzzer relies on:

- **Canonical prefix** `pre_1` to `pre_6`: six deposits from the depositor `D` with dummy inputs. Run in order, each in its own slot, they leave the root after `pre_j` at `RootHistory[j]`.
- **Withdrawals** spend the two notes of exactly one prefix deposit and prove against `RootHistory[j]`, so they are order-independent. Alternatives that spend the same notes (for example `fund0` versus `wd1` versus `wd1_full`) share their nullifiers and are mutually exclusive. They cover funding of each fixture swap (exact for `200 bps`, the excess being dust under `0` and `5 bps`), underfunded funding, a bound relayer fee, an adapter-bound withdrawal to a signing keypair, open and bound fees and zero-change withdrawals.
- **Deposits** use dummy inputs and prove against the empty root at `RootHistory[0]`. They cover top-level deposits (including one above the `100 SOL` launch cap) and the `settle_to_pool` deposit of every possible `winner_amount` of each fixture swap under each fee build; the variants of one swap share their dummy nullifiers.

`ext_hash` binds the placeholder pool program ID `parnote-pool-UNSET-PHASE5-DEPLOY`, which the circuit allows because `ext_hash` is a free public input bound only by its square.

### Regenerating

The `DEVNET_TEST_ONLY` proving key is not part of this repository; any Groth16 prover that holds it and emits the Section 7.2 layout can regenerate the proofs.

```bash
cargo test --release --test fixture_params write_params -- --ignored     # fixtures/params.json
node fixtures/gen/gen_inputs.mjs ../../circuits fixtures/params.json <work dir>
# prove <work dir>/<name>_input.json into <work dir>/<name>_proof.json for every name in manifest.json
node fixtures/gen/pack_proofs.mjs <work dir> fixtures/proofs.json
```

## License

`MIT OR Apache-2.0`.
