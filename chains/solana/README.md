# Parnote Solana Programs

The Parnote v3 on-chain programs: an isolated SBPF Cargo workspace (`edition = "2024"`, Pinocchio `0.12.0`, SBPFv3), kept separate from the host-side `sdk/` crates (arkworks `0.6`) and the host-only `spec/` crates.

- **License:** `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)); see [`../../LICENSING.md`](../../LICENSING.md).
- **Normative specification:** [`spec/PROTOCOL_POOL.md`](../../spec/PROTOCOL_POOL.md), [`spec/CPI_INTERFACE.md`](../../spec/CPI_INTERFACE.md) and [`spec/ESCROW_ED25519.md`](../../spec/ESCROW_ED25519.md) (frozen at Gate 0, ADR-003 fee cap at `7e94665`). This workspace never modifies `spec/`.
- **Toolchain:** `cargo-build-sbf 4.5.0` (platform-tools `v1.57`, Rust `1.95.0`), host Rust `>= 1.89`.

## 1. Layout

| Path | Crate | Role |
| :--- | :--- | :--- |
| `parnote-cpi/` | `parnote-cpi` (`rlib`, `no_std`) | `transact` wire format, `ext_hash`, packed amounts, return data, `invoke_transact` / `invoke_transact_signed` (`CPI_INTERFACE.md` Section 2) |
| `parnote-pool/` | `parnote-pool` (`rlib`) | The pool: pure state machine, account layouts, crypto, Groth16 verifier, verifying key, instruction processor |
| `parnote-pool/program/` | `parnote-pool-program` (`cdylib`) | The deployable SBPFv3 program: only the Pinocchio entrypoint, `no_allocator!` and the `no_std` panic handler |
| `parnote-escrow-ed25519/` | `parnote-escrow-ed25519` (`rlib`) | The `SOL` to Ed25519-chain swap adapter: pure state machine, layouts, curve rules, `SwapTermsV3`, `transact` CPI arguments, instruction processor |
| `parnote-escrow-ed25519/program/` | `parnote-escrow-ed25519-program` (`cdylib`) | The deployable SBPFv3 adapter: entrypoint (14 accounts visible, so a trailing account after the 13 of `settle_to_pool` is rejected), `no_allocator!`, `nostd_panic_handler!` |
| `scripts/` | | Gate runner, verifying-key generator and blocklist checks |

`CPI_INTERFACE.md` (frozen) names the crate path `programs/parnote-cpi`; the Phase 2 plan places the Solana crates under `chains/solana/`, and the former `programs/` placeholders were removed. The crate name and its contents are unchanged.

The program crate is a separate `cdylib` because a package with both `cdylib` and `rlib` targets loses link-time optimization in `cargo-build-sbf` (measured: 49,000 B ELF without LTO versus 42,840 B with fat LTO). The `rlib` crate is what the host tests, the differential tests and the Phase 2.3 Kani harnesses link.

### 1.1 `parnote-pool` Modules

| Module | Content | Syscalls |
| :--- | :--- | :--- |
| `math` | `< r` check, packing, TVL cap, step-12 solvency, root ring index | none |
| `state` | The state machine, 1-for-1 with `spec/ref-state-machine/src/pool.rs` (mapping table in the module docs) | none (trait-abstracted) |
| `layout` | Zero-copy `PoolState` (1,144 B, every offset asserted at compile time) and `RootHistory` (131,072 B) | none |
| `crypto`, `groth16`, `bn254` | `Poseidon(2)`, sync accumulator, alt_bn128 Groth16 with the full 32-byte pairing result check | SBPF; host uses the validator's reference implementations |
| `vk` | Embedded verifying key and the compile-time `DEVNET_TEST_ONLY` blocklist | none |
| `processor` | Account identity checks, System CPIs, `initialize` and `transact` glue | yes |

`state::validate_transact` performs `PROTOCOL_POOL.md` Section 5.2.3 steps 2 to 12 without side effects; `state::execute_lamport_flows` performs step 13 through a `LamportLedger` trait in exactly the mandated order; `state::commit_transact` performs the remaining state updates. The on-chain glue implements the traits with real accounts, the tests implement them with models.

### 1.2 `parnote-escrow-ed25519` Modules

| Module | Content | Syscalls |
| :--- | :--- | :--- |
| `constants` | Discriminators `0x00` to `0x0b`, exact account counts, windows, seeds, layout sizes | none |
| `config` | Compile-time `DEPLOYER_FEE_BPS` and `DEPLOYER_FEE_RECIPIENT` (Section 3 below) | none |
| `terms` | `SwapTermsV3` (304 B) codec and `terms_hash` | SHA-256 |
| `curve` | `y < p`, the `-0` rule, `1 <= s <= l - 1` as pure `const fn`s; `Ed25519Group` and its syscall implementation (`P != O`, `add(mul(l - 1, P), P) == O`) | curve25519 (host: the validator's `curve25519-dalek` code) |
| `state` | The state machine, 1-for-1 with `spec/ref-state-machine/src/escrow.rs` (mapping table in the module docs) | none (trait-abstracted) |
| `layout` | Full (400 B) and settled (216 B) `EscrowState`, strict decoding, every offset asserted at compile time | none |
| `pool_args` | The `transact` arguments of `fund_swap_from_pool` (`flags \| 0x02`, `terms_hash` appended, 526 B) and `settle_to_pool` (494 B) | none |
| `processor` | Account identity, signers and writability, System and `parnote-pool` CPIs, account closing | yes |

`state::validate_open` runs the window, key and amount guards of `ESCROW_ED25519.md` Sections 5.1 and 5.2; `state::EscrowState::settle_flows` performs the three settlement steps (winner, rent-payable deployer fee, sweep of the entire remaining vault balance to `fee_payer`) through a `SettleLedger` trait in exactly the mandated order. The processor implements the traits with real accounts; the tests implement them with models.

`close_settled_state` (`0x08`) takes exactly 3 accounts and 1 byte of data, makes no CPI and never touches the vault: settlement already leaves the vault at `0` lamports, and lamports sent to it afterwards are burned (`ESCROW_ED25519.md` Section 8.3 as amended by the Gate 2.2 F-1 decision, option (c)).

## 2. Verifying Key

| Build | Embedded key | Compile-time checks |
| :--- | :--- | :--- |
| `--features devnet-test-vk` | `DEVNET_TEST_ONLY` (`circuits/keys/devnet_test_only/verification_key.json`, SHA-256 `cc4863c2...8f58`) | structural soundness; the blocklist entries equal the embedded key |
| default (mainnet) | Phase 5 MPC key (`parnote-pool/src/vk/mainnet.rs`) | structural soundness; **rejects** a key whose `vk_delta_2` or canonical digest equals the `DEVNET_TEST_ONLY` key's |

Until the Phase 5 ceremony key is committed, a default build stops with a `compile_error!`, so no mainnet binary can be produced at all. `devnet-test-vk` is never a default feature. `parnote-pool/src/vk/devnet_test_only.rs` and `blocklist.rs` are generated by `scripts/gen_vk_rs.py`; `parnote-pool/tests/devnet_vk.rs` re-derives every byte from the JSON independently.

The deploy-tooling half of the blocklist is `scripts/check_elf_no_devnet_vk.py`, which fails if a compiled ELF contains the devnet `vk_delta_2`, the full 960-byte canonical devnet key (the exact `repr(C)` layout of `VerifyingKey`), or the placeholder program ID. The `IC` points alone are not searched for: a mainnet key from the same Phase 1 powers of tau shares them.

## 3. Program ID

| Build | `parnote_cpi::POOL_PROGRAM_ID` |
| :--- | :--- |
| `--features parnote-cpi/devnet-test-id` | `PARNOTE_POOL_PROGRAM_ID` (base58 or 64 hex characters, read at compile time) if set, otherwise the placeholder ASCII `parnote-pool-UNSET-PHASE5-DEPLOY` |
| default (mainnet) | the Phase 5 `--final` program ID; until it is committed in `parnote-cpi/src/program_id.rs`, the build stops with a `compile_error!` |

Every `devnet-test-id` binary that can reach `invoke_transact_signed` also carries `parnote_cpi::DEVNET_ID_SENTINEL` (the placeholder bytes, in `.rodata`), even when `PARNOTE_POOL_PROGRAM_ID` is set, so `scripts/check_elf_no_devnet_vk.py` refuses every Devnet adapter build for mainnet (Gate 2.2 audit P1-2; regression case in `scripts/check_escrow_fee_config.sh`).

`parnote-pool`'s `devnet-test-vk` feature is strictly decoupled from `parnote-cpi/devnet-test-id`, so enabling `devnet-test-vk` in workspace commands can never silently activate `parnote-cpi/devnet-test-id` in sibling crates. Devnet/test pool builds must pass both `--features devnet-test-vk,parnote-cpi/devnet-test-id`. Devnet adapters need no source patch:

```bash
PARNOTE_POOL_PROGRAM_ID=<pool program id> cargo-build-sbf --features parnote-cpi/devnet-test-id
```

The pool itself never reads `POOL_PROGRAM_ID`; it always uses the runtime program ID.

### 3.1 Deployer Fee (ADR-003)

| Build input (compile time) | Constant | Reference build |
| :--- | :--- | :--- |
| `PARNOTE_DEPLOYER_FEE_BPS` (decimal) | `parnote_escrow_ed25519::config::DEPLOYER_FEE_BPS` | `0` |
| `PARNOTE_DEPLOYER_FEE_RECIPIENT` (base58 or 64 hex characters) | `parnote_escrow_ed25519::config::DEPLOYER_FEE_RECIPIENT` | the System program |

The build fails at compile time for `DEPLOYER_FEE_BPS > 200`, unless a recipient other than the System program is set exactly when the fee is non-zero (a fee without a recipient, or a recipient with a zero fee), for denylisted known programs/sysvars, and for malformed values. A non-zero fee recipient should be a pre-funded, rent-exempt system-owned wallet (never an executable program or sysvar): under `ESCROW_ED25519.md` Section 7.3, if `DEPLOYER_FEE_RECIPIENT` is unpayable or `live_lamports + deployer_fee < rent_min`, the unpaid fee is swept to `fee_payer` and `Claimed` settlement still succeeds rather than reverting. Both variables are part of the build inputs and MUST be recorded with any verifiable build of a `--final` adapter deployment. With `0` bps the `deployer_fee_recipient` account of `settle_public` / `settle_to_pool` is the System program, passed read-only.

```bash
PARNOTE_DEPLOYER_FEE_BPS=5 PARNOTE_DEPLOYER_FEE_RECIPIENT=<recipient> \
  cargo-build-sbf --manifest-path parnote-escrow-ed25519/program/Cargo.toml --features devnet-test-id
```

## 4. Build and Test

```bash
# Full Phase 2 gate (spec integrity, rustfmt, clippy, tests, clean SBF builds, blocklists, escrow fee guards)
CARGO_TOOLCHAIN=1.97.1 scripts/check.sh

# Individually
cargo test -p parnote-cpi -p parnote-pool -p parnote-escrow-ed25519 \
  --features parnote-pool/devnet-test-vk,parnote-cpi/devnet-test-id,parnote-escrow-ed25519/devnet-test-id
cargo-build-sbf --manifest-path parnote-pool/program/Cargo.toml --features devnet-test-vk,parnote-cpi/devnet-test-id
cargo-build-sbf --manifest-path parnote-escrow-ed25519/program/Cargo.toml --features devnet-test-id
scripts/check_vk_blocklist.sh
scripts/check_escrow_fee_config.sh
python3 -I scripts/check_elf_no_devnet_vk.py --expect-devnet target/deploy/parnote_pool_program.so
```

Never run `cargo fmt --all` in this workspace: it also reformats the frozen path dependency `spec/ref-state-machine`. Pass explicit packages (`-p parnote-cpi -p parnote-pool -p parnote-pool-program -p parnote-escrow-ed25519 -p parnote-escrow-ed25519-program`), as `scripts/check.sh` does.

| Test | Coverage |
| :--- | :--- |
| `parnote-cpi/tests/vectors.rs` | `truncate248`, `packed_amounts`, all nine `ext_hash` vectors (preimage, digest, signer rule), return data, wire layout, strict `TransactArgs::decode`, account-meta privileges, program ID parsing |
| `parnote-pool/tests/vectors.rs` | `bn254_canonical`, `poseidon`, `domain_constant`, `merkle_zeros`, `merkle_order`, `merkle_insert`, `tvl_cap`, `tvl_cap_decision`, `sync_accumulator`, `pda`, `groth16_encoding` (with KS1 negatives) |
| `parnote-pool/tests/devnet_vk.rs` | Embedded key versus JSON, blocklist entries, a real `transact` proof and its mutations |
| `parnote-pool/tests/ref_parity.rs` | Differential test against `spec/ref-state-machine` over random operation sequences: results, every state field, all 4,096 roots, balances and nullifiers; every reference error variant is exercised |
| `parnote-pool/tests/state_machine.rs` | Signer and writability checks, check order (step 6 first), root lookup, terminal boundary, donations versus solvency |
| `parnote-escrow-ed25519/tests/vectors.rs` | `ed25519_point_check` (42), `ed25519_scalar_check` (7), `ed25519_split` (4, including `Z_uv` and `v`), `ed25519_rogue`, `pok` (5, with rebinding and the cofactored negative), `terms_hash` (2, PDAs, fees at `0/5/50/200` bps, the 526-byte `fund_swap_from_pool` CPI data and its `ext_hash`), `open_swap_guards` (9), `deployer_fee` (7) |
| `parnote-escrow-ed25519/tests/ref_parity.rs` | Differential test against `spec/ref-state-machine/src/escrow.rs` over 960,000 random operations: results, every state field, the settled record, all edge predicates at every boundary, all ledger balances, layout round trips; every reference error variant and every status is exercised |
| `parnote-escrow-ed25519/tests/state_machine.rs` | ADR-003 payout table at `0`, `5` and `200` bps, live-balance fee condition, settlement check order, `0`-lamport vault on every path under griefer dust, window disjointness, strict layouts, curve byte boundaries |
| `parnote-escrow-ed25519/tests/fee_config.rs` | The compiled `DEPLOYER_FEE_BPS` / `DEPLOYER_FEE_RECIPIENT` (run by `check_escrow_fee_config.sh` at `0`, `5` and `200` bps) |
| `parnote-pool/tests/tvl_cap_exhaustive.rs` | The TVL ramp on all 7,775,999 seconds of `0 < now - deploy_ts < 7,776,000` (exact formula, bounds, step monotonicity), completing the Kani harness `kani_tvl_ramp_unix_timestamp` |
| `parnote-escrow-ed25519/tests/deployer_fee_exhaustive.rs` | `deployer_fee` on all 4,020,000 pairs `bps in 0..=200`, `payout in 0..20_000`, plus exact Euclidean linearity, the `2%` bound, no truncation and monotonicity at the boundary quotients up to `u64::MAX`, completing the `deployer_fee` stub of Kani harness 8 |

### 4.1 Bounded Kani Proofs (Phase 2.3)

The 10 `AWS Kani` harnesses live in `parnote-pool/src/kani_proofs.rs` (6) and `parnote-escrow-ed25519/src/kani_proofs.rs` (4), compiled only under `cfg(kani)`: normal, `cargo test` and `cargo-build-sbf` builds never see them. They require `kani-verifier 0.68.0` (`cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup`).

```bash
# Both exhaustive tests, then all 10 harnesses one at a time (fails on any failed check, unsatisfied cover or vacuous assertion)
scripts/kani.sh
# Anti-vacuity gate: 32 injected bugs, each must fail its harness (or exhaustive test) on the intended check;
# a concrete playback test is
# printed when Kani's trace processing fits KANI_MEM_MAX (default 16G; see KANI_NO_PLAYBACK in the script)
scripts/kani_mutation.sh
```

Harnesses call the production functions of `math`, `state`, `curve` and `layout` on symbolic inputs; every `kani::assume` restates the success of a production guard (see the module documentation). Logs go to `target/kani-logs/`.

## 5. Deployment Notes

- `RootHistory` must be created by the deployer with a top-level `SystemProgram::CreateAccount` (131,072 bytes, owner `parnote-pool`, rent-exempt) before `initialize`; `initialize` rejects a non-rent-exempt account, which the runtime would otherwise purge.
- `initialize` takes exactly 5 accounts and `transact` exactly 10; trailing accounts are rejected (the entrypoint sees up to 11).
- Every escrow instruction takes an exact account count (`2` to `13`); trailing accounts are rejected (the entrypoint sees up to 14). The escrow and the pool are deployed `--final` independently; the escrow pins the pool through `parnote_cpi::POOL_PROGRAM_ID`.
- A `recipient` or `fee_recipient` that does not exist yet cannot receive less than the rent-exempt minimum (runtime rent-state rule); relayers should use an existing rent-exempt fee account.
