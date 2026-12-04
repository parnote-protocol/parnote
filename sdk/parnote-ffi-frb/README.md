# `parnote-ffi-frb` (Flutter / Dart FFI)

Thin, zero-business-logic `flutter_rust_bridge` v2 crate (`MIT OR Apache-2.0`, 100% pure permissive dependency tree, zero `MPL-2.0`) exposing `parnote-ffi-common` and `parnote-sdk-core` to Flutter / Dart wallets.

## API Surface

`src/api.rs` and `src/session.rs` mirror `parnote-ffi-uniffi` with 100% behavioral parity through `parnote-ffi-common`:

- **`VerifiedPins`-gated construction:** `ParnoteClient::new_mainnet` (and `new_devnet` only when compiled with `--features devnet`) verify every pinned program (`--final`, ELF length, ELF SHA-256) on chain before returning.
- **Separated WAL `.head` anti-rollback storage:** `wal_path` plus **either** `head_path` (`FileWal::open_with_head_path`, excluded from device backups) **or** host-provided `FrbWalHeadStore` (mutually exclusive, never both; required in production builds). Only call `WalHeadStore::delete_head` after deleting the corresponding `.wal` file of a finalized/closed swap.
- **Durable `BurnedKeys` and `KeyIndexAllocator` persistence:** configure either file paths (`burned_keys_path`, `key_allocator_path`) or callbacks (`FrbBurnedKeysStore`, `FrbKeyAllocatorStore`), mutually exclusive per store and required in production builds. Never call `mark_swap_key_abandoned` while a WAL or an in-flight opening transaction still exists for that key.
- **Dual-daemon mobile lock verification:** `evaluate_lock_verdict_dual(...)` cross-checks two independent target-chain daemons (`get_transactions` + `get_block_header_by_height`); `evaluate_lock_verdict(...)` is strictly for single-trusted-daemon deployments.
- **Agreed-terms binding and external signing:** `check_agreed_terms(...)` validates terms and counterparty PoK proofs using router quorum clocks and returns `FfiCheckedTermsToken` (bound to a per-client ephemeral key; re-obtain via `check_agreed_terms` after a process restart before `open_swap_session`). `mark_signed_external` inspects static account keys only (no v0 Address Lookup Tables).
- **Native pure-Rust WSS + Bearer HTTP transport:** `ureq` + `tungstenite` + `rustls` (`ring`, zero OpenSSL), `.redirects(0)`, public-IP DNS-rebinding checks (supporting RFC 6052 `64:ff9b::/96` iOS DNS64 for public IPv4 destinations), per-endpoint `Authorization: Bearer` headers, automatic polling fallback, and custom signed registry URL verification.
- **Sleep-inclusive monotonic clock hook:** `SharedFfiClock` tracks Linux/Android `/proc/uptime` boot time by default (continuing across kernel suspend/Doze). On iOS and macOS, pass a fallible `FrbClockCallback` backed by `clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)` or `mach_continuous_time()` so timers keep advancing across sleep. **Never** use `CLOCK_UPTIME_RAW` (or `mach_absolute_time`), which pauses during iOS sleep.
- **Reusable Dart callback handles:** `ParnoteSwapSession::step(&self, wallet: &FrbWalletCallback, two_phase: Option<&FrbWalletTwoPhaseCallback>)` borrows opaque handles by reference so Dart callback objects remain reusable across ticks.
- **Shielded pool and Origin Receipts:** cooperative sliced mirror tail sync (`sync_wallet(..., max_signatures_per_slice)`, defaulting to `32`, never truncating the backlog before accumulator verification and yielding between slices to swap `step()`), shielded/public balances, `transact` deposit/transfer/withdraw, and `Verified::Head`-gated Read-Only Origin Receipt generation and quorum verification.

## Generating Dart Bindings in a Flutter Workspace (Condition `D4`)

This crate contains the Rust FRB v2 API surface and `flutter_rust_bridge.yaml` configuration; the generated Dart/Rust bridge files (`frb_generated.rs` / Dart bindings) are produced by `flutter_rust_bridge_codegen` matching `2.13.0` inside the consuming Flutter workspace or CI pipeline (offline Rust-only build environments without `flutter_rust_bridge_codegen` do not commit generated bridge artifacts).

Before clearing Flutter builds for Devnet or Mainnet (`D4`), run code generation in CI and execute a Dart integration test that drives `ParnoteSwapSession.step(...)` with async `DartFnFuture` callbacks, including a callback that throws a Dart exception:

```bash
cd sdk/parnote-ffi-frb
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
```
