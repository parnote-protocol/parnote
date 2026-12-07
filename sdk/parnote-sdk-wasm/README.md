# `parnote-sdk-wasm`

Thin `wasm-bindgen` binding of the Parnote v3 client for the static browser wallet (`web/`), `MIT OR Apache-2.0`, Rust `edition = "2024"`. It plays the role `parnote-ffi-uniffi` and `parnote-ffi-frb` play on mobile: every protocol decision lives in `parnote-ffi-common` (the shared mobile client), `parnote-sdk-core` and `parnote-oracle-verify`. This crate converts types and supplies the browser host.

## Worker Confinement

The module is instantiated only inside one dedicated Worker. `WasmWallet` keeps the 64-byte root, the recovery phrase and every derived key in Rust memory; JavaScript holds an opaque handle. The page receives public data and signatures; the recovery phrase leaves the Worker only on an explicit export after password re-authentication.

- Secret inputs (passwords, phrases, passphrases) are owned `String`s wrapped in `Zeroizing` at once; the witness input and the `.wtns` bytes are `Zeroizing` in `ffi-common`. After `lock()` the handle holds no secret (`inner: None`) and every call fails closed with `LOCKED`.
- Amounts cross the boundary as decimal `u64` strings (`pure::parse_u64_amount`), never as JavaScript numbers (exact only up to `2^53`, about 9,007 ZPH in atomic units).
- External-wallet funding (`WasmClient::fundingMessage`, `submitFunding`) always pays the wallet's own derived main account; a broadcast that no endpoint acknowledged is an error.

## Host

`WasmClient` wraps `parnote_ffi_common::client::CommonClient` built without its `native` feature. Every callback is synchronous and implemented by the Worker:

| Callback (`ffi-common`) | Worker implementation |
| :--- | :--- |
| `HostHttpTransportCallback` | synchronous `XMLHttpRequest` (allowed in dedicated Workers), Bearer tokens as headers |
| `HostClockCallback` | `Date.now()`, `performance.now()` |
| `HostWalStorage`, `HostWalHeadStore` | OPFS `FileSystemSyncAccessHandle` (exclusive per file), flush and read-back on every sync |
| `HostBurnedKeysStore`, `HostKeyAllocatorStore` | OPFS sync access handles |
| `HostWitnessCallback` | circom `transact.wasm` through `web/src/lib/witness.js` (C7 parity with the Gate 1b reference witness) |

The router runs inline on the Worker thread (`ffi-common` `RouterActor` without `native`); the Worker schedules swap steps ahead of cooperative wallet-sync slices (`CommonClient::sync_wallet_sliced_*`). A resumed swap session adopts the recovered-party rules of `ESCROW_ED25519.md` Section 6.4 item 5, because a browser has no trusted anti-rollback anchor for the WAL head.

## Swap Session

`WasmSwapSession` (`src/swap.rs`) wraps `ffi-common`'s `CommonSwapSession` for the browser. `step(observation)` runs one engine step: the Solana side inside the call, the Zephyr side from a target-chain view the Worker gathered beforehand (tip, pause flag, lock verdict, sweep confirmation, the logged outcome of an earlier lock or sweep). Every Zephyr write comes back as a deferred request (`BuildAndRelayLock`, `SweepJoint`; public fields only): the engine has already written its WAL intent, and it never decides a second lock. The joint keys leave Rust once, through `takeSweepKeys`. `src/negotiate.rs` checks the maker API answers (quote, `/swap/init`) and builds the request bodies (integer-only JCS, Section 5.1 proof of work). `src/zephyr_view.rs` rebuilds `incoming_transfers` entries from the browser wallet's history and the daemon's transaction (output keys by view-key derivation) for `evaluate_lock_verdict{,_dual}`. Shielded swap legs are not offered (no pool-flow proof builder in the SDK).

## Pinned Devnet Profile

`src/profile.rs` compiles in the pool and escrow pins, the deployer fee recipient, the directory signer, the build-manifest signer and the default endpoints of the live Devnet. The oracle root comes from `parnote-oracle-verify` (`DEV_ROOT_PUBKEY`). The `e2e-local` feature permits loopback RPC legs for the local end-to-end suite and swaps the manifest signer for an ephemeral test key; `pure::verify_manifest` requires the manifest's `features` to be exactly `"none"` (published builds) or `"e2e-local"`, so neither build accepts the other's signed manifest. RPC URLs with any query string are refused (`#bearer=` tokens travel as headers).

## Own Workspace

This crate is its own Cargo workspace with its own `Cargo.lock` and `deny.toml`. It enables the `devnet` features of `parnote-sdk-core` and `parnote-ffi-common`; inside `sdk/`'s workspace, Cargo feature unification would compile them into the mobile production crates.

## Checks

```bash
cd sdk/parnote-sdk-wasm
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --target wasm32-unknown-unknown -- -D warnings
cargo test --locked
cargo deny check
```

`tests/gates.rs` holds the Phase 3.5 gate tests: Section 8.1 (divergent signatures, two valid randomized-nonce signatures refused as exactly `NON_DETERMINISTIC`, passphrase, network binding, off-chain envelope), single-RPC fail closed, query-string credentials, `ADR-005` negotiation and snapshot verification, adversarial Zephyr lock rejection, the funding message, zero-ack broadcasts, exact `u64` amounts, the `LOCKED` sentinel, proof of work, and the manifest signer and feature binding. `tests/fixtures/s81_nondeterministic_signer.json` (regenerate with `PARNOTE_WRITE_FIXTURES=1`) drives the browser test of the same refusal. Run the checks with and without `--features e2e-local`. The browser build is `web/scripts/build-wasm.sh`.

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE), at your option.
