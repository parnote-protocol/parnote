# Phase 5 PEX Stateful Differential Fuzzers

Two `cargo-fuzz` / `libFuzzer` targets that run arbitrary action sequences on the **compiled SBPFv3 ELFs** of `parnote-bond` (`bond_differential`) and `parnote-escrow-secp256k1` (`secp_differential`) in `LiteSVM` (the KS1 mainnet-parity runtime of [`../../litesvm/`](../../litesvm/README.md), SIMD-0449 inactive, the live `sol_secp256k1_recover` syscall, real `parnote-pool` CPIs) and simultaneously on the draft reference state machines in [`spec/ref-state-machine-pex/`](../../../spec/ref-state-machine-pex/). The first disagreement panics.

This is a separate crate from the Gate 2 fuzzer in [`..`](../README.md). That fuzzer's engine does not compile on `main` since `spec/ref-state-machine` changed its `set_ready` and `SettleAccounts` API in commit `f4f726b` (recorded in the Phase 5 overnight report); keeping the PEX targets separate lets them build and run independently.

## What Is Compared

After every action:

- the transaction outcome: success, or the exact custom error code. Rejections by `parnote-pool` itself (an invalid or already-spent proof, a proof bound to another vault or adapter hash) carry pool error codes, so for them both sides must fail, without comparing the code. The engines decide them with a Groth16 oracle that accepts exactly the fixture proof with exactly its bound accounts, flags and unspent nullifiers;
- the decoded on-chain state against the model (the 168-byte `BondState`; the 448-byte full or 312-byte settled `EscrowState` including every Taproot recovery field);
- every lamport balance the model determines: the bond or escrow PDAs and vaults, the recipients and destinations, the escrow deployer fee recipient (non-zero secp builds), the pool vault, the relayer and the griefer. The pool `payer` and the settlement `fee_payer` are excluded because they also pay the nullifier rent inside `parnote-pool`, which the reference model does not track.

## Actions

| Target | Actions |
| :--- | :--- |
| `bond_differential` | `create_bond` (tier 0 to 4, hot key choices, zero onion, the `assets == 0` soft-pause, reserved asset bits), `fund_bond_from_pool` (valid, fee-bound, tampered-hash and wrong-bond proofs; caller flags with bit 0, bit 1 and a reserved bit; pool `fee_recipient` including the bond PDAs), `close_unfunded`, `update_descriptor` (hot, cold, other signers), `rotate_hot_key`, `request_unlock` / `cancel_unlock`, `withdraw_public` and `withdraw_to_pool` on the single zero-fee ELF (hot key in the cold slot, recipient aliasing, the full-bond deposit proofs with and without a pool relayer fee, `public_in` short by the v2.2 5 and 200 bps fees or off by one, flags), slot warps, griefer dust |
| `secp_differential` | `create_swap` / `open_swap_public`, `fund_swap_from_pool` (valid and wrong-vault proofs), `set_ready`, `claim` (`u_b`, `u_a`, `0`, `N`, `2^256 - 1`, input bytes), `refund` (33-byte with `u_a` or `u_b`, 1-byte secretless), `cancel_mutual`, `settle_public` (destinations including the escrow PDAs and the pool vault), `settle_to_pool` (every winner amount, the adapter flag), `close_settled_state` (0, 1, 2 signers), `close_unfunded`, clock warps to every window edge (`t0`, `t_ready_deadline`, `t_claim_deadline`, `t_target_refund + 3,600`, retention), cluster restarts (non-zero `LastRestartSlot`, which the program must ignore: a rolled-back `claim` stays re-claimable), griefer dust |

## Running

Build the PEX ELFs first (`chains/solana/scripts/check_pex.sh` writes the zero-fee `target/deploy-bond` and the `0`, `5` and `200` bps `target/deploy-secp-<bps>`) and the pool and `parnote-escrow-ed25519` devnet ELFs (the `LiteSVM` environment loads all of them).

```bash
cargo test --release --test pex_replay                 # seeds plus 1,500 random inputs per engine, every transition reached
cargo test --release --test pex_replay write_seed_corpus -- --ignored
cargo +nightly fuzz run --fuzz-dir . -O --sanitizer none bond_differential corpus/bond_differential seeds/bond_differential -- -max_total_time=60 -detect_leaks=0
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 cargo +nightly fuzz run --fuzz-dir . -O secp_differential corpus-asan/secp_differential seeds/secp_differential -- -max_total_time=60 -detect_leaks=0
```

LeakSanitizer cannot run on hosts with a restrictive `kernel.yama.ptrace_scope` and then aborts at exit after the run finishes; leak detection is therefore off, as in the Gate 2 campaign runner.

## License

`MIT OR Apache-2.0`.
