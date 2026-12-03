# `parnote-ffi-frb` (Flutter / Dart FFI)

Thin, zero-business-logic `flutter_rust_bridge` v2 crate (`MIT OR Apache-2.0`, 100% pure permissive dependency tree) exposing `parnote-sdk-core` to Flutter / Dart wallets.

## API Surface

`src/api.rs` mirrors `parnote-ffi-uniffi`:

- **`VerifiedPins`-gated construction:** `ParnoteClient::new_mainnet` (and `new_devnet` only when compiled with `--features devnet`) verify every pinned program (`--final`, ELF length, ELF SHA-256) on chain before returning.
- **Separated WAL `.head` anti-rollback storage:** `wal_path` + optional `head_path` (`FileWal::open_with_head_path`) and/or host-provided `WalHeadStore`.
- **Native pure-Rust WSS + Bearer HTTP transport:** `ureq` + `tungstenite` + `rustls` (`ring`, zero OpenSSL), per-endpoint `Authorization: Bearer` headers, automatic polling fallback, and custom signed registry URL verification.
- **Boot-time monotonic clock hook:** `SystemClock` (`/proc/uptime` on Linux/Android) by default, or optional host `MonotonicClockCallback` for iOS/macOS.
- **`CryptoNoteChainWalletCallback`:** 7 core target-chain methods plus optional `CryptoNoteChainWalletTwoPhaseCallback` (`get_tx_metadata`/`relay_tx`, own-history, sweep confirmation, and `R3-C-I-1` Bob seed-only recovery candidate lookup).
- **Shielded pool and Origin Receipts:** mirror tail sync, shielded/public balances, `transact` deposit/transfer/withdraw, and Read-Only Origin Receipt generation and quorum verification.

## Generating Dart Bindings in a Flutter Workspace

Install `flutter_rust_bridge_codegen` matching `2.13.0` and run:

```bash
cd sdk/parnote-ffi-frb
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
```
