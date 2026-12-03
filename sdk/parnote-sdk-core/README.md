# `parnote-sdk-core`

Platform-agnostic client core of Parnote v3 (`MIT OR Apache-2.0`, Rust `edition = "2024"`). It lives in its own host Cargo workspace (`sdk/`), independent of the SBPF programs in `chains/solana/`.

## Modules

| Module | Content | Specification |
| :--- | :--- | :--- |
| `crypto` | BN254 helpers, Poseidon (circomlib `x5`), Merkle tree and `RootHistory` replay, Ed25519 point and scalar rules, `H_s`, swap scalars, View-ECDH, 255-byte Schnorr PoK | `PROTOCOL_POOL.md` 2, 9, 10; `ESCROW_ED25519.md` 4, 9 |
| `pool` | `transact` encoding (494 / 526 B), `ext_hash`, account list and aliasing rules, `PoolState`, sync accumulator, TVL cap, SIMD-0392 payee guards | `PROTOCOL_POOL.md` 4 to 12; `CPI_INTERFACE.md` |
| `adapters::escrow_ed25519` | the `parnote-escrow-ed25519` adapter namespace (re-exported at the crate root as `escrow`, `swap`, `wallet`), its asset table and reserved key roles; a future adapter (for example `adapters::escrow_secp256k1`) lives beside it | `ESCROW_ED25519.md` |
| `escrow` | `SwapTermsV3`, `terms_hash`, PDAs, window guards, profile floors, the 12 instruction encoders, 400 B / 216 B `EscrowState` decoders, fee disclosure | `ESCROW_ED25519.md` 3, 5, 7, 8, 12 |
| `note` | commitments and nullifiers, `89 B` note encryption, shielded addresses, note scanning, burned key indices, Read-Only Origin Receipt | `MIRROR_AND_REGISTRY.md` 7, 9 |
| `keys` | BIP-39 / SLIP-0010 derivation, view accounts (personas), external-wallet root (network- and pool-bound, scrypt passphrase) | `MIRROR_AND_REGISTRY.md` 8 |
| `solana` | addresses and PDAs, legacy and v0 message compilation with lookup tables, signing and strict external signatures, legacy / v0 / v1 wire decoders, compute budget with deadline-aware fees, rent rules | |
| `rpc` | capability-aware multi-operator router with a safety route and fan-out broadcast, largest-agreeing-subset quorum views, quorum block height and landed signatures, maker circuit breaker | `MIRROR_AND_REGISTRY.md` 5.4, 5.5; `ESCROW_ED25519.md` 6.4 item 2 |
| `mirror` | chunks, tail parser (top-level and inner `transact`), accumulator verification, root selection, registry, maker announcements | `MIRROR_AND_REGISTRY.md` 2 to 6 |
| `swap` | WAL-backed swap engine, Section 6.4 rule predicates, negotiation checks, seed-only recovery | `ESCROW_ED25519.md` 6.4, 10, 11 |
| `wal` | adapter-independent encrypted, hash-chained WAL framing with a MAC-ed head commitment, generic over the adapter's record schema | |
| `wallet` | the 7-method `CryptoNoteChainWallet` trait with conservative provided extensions (two-phase lock, own outgoing history, sweep confirmation), reorg-safe lock predicate, `tx_extra` parser, `wallet2`-backed implementation, wallet selector | `ESCROW_ED25519.md` 9.5, 10 |
| `prover` | Groth16 prover (Gate 1b architecture), 128-byte encoding, pluggable witness generator | `PROTOCOL_POOL.md` 7, 13 |
| `pins` | pinned deployments, `ProgramData` parsing, multi-RPC `--final` and ELF-hash check | `MIRROR_AND_REGISTRY.md` 5.1 |
| `platform` | the I/O boundary: clock, WAL storage, HTTP and WebSocket transports, randomness | |

## Feature Flags

| Feature | Default | Content |
| :--- | :--- | :--- |
| `native` | yes | file WAL (`fsync`), system clocks, OS randomness, blocking HTTPS transport (`ureq` with `rustls`), multi-threaded prover |
| `wasm` | no | the protocol core and the prover for `wasm32-unknown-unknown`; the embedder supplies transport, storage, clock, randomness and the witness generator |
| `prover` | via `native` / `wasm` | `ark-groth16` proving behind the `WitnessGenerator` trait |
| `witnesscalc` | no | the native `circom-witnesscalc` witness generator; its build script runs `bindgen` and needs `libclang` (`LIBCLANG_PATH`) at build time |
| `devnet` | no | the devnet program-ID / ELF-hash override; never enable in a mainnet build |
| `test-vectors` | no | deterministic vector helpers (explicit ephemeral note keys); never enable in a wallet build |

The protocol state machine never calls `std::fs`, the network or a clock directly. Every key, nonce, salt and jitter draw requires a `CryptoRng` bound.

## Checks

```bash
cd sdk
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo check --target wasm32-unknown-unknown --no-default-features --features wasm
cargo deny check
```

The note-encryption and receipt cross-checks (`tests/notes.rs`) run `python3 -I xcheck/note_xcheck.py` (standard library only) and `node xcheck/note_xcheck.mjs` on the normative vector files `spec/vectors/note_encryption_v1.json` and `spec/vectors/origin_receipt_v1.json` (pinned by `spec/SHA256SUMS`). The Node receipt linkage uses circomlibjs from `spec/vectors/gen/node_modules` (`npm ci` there); `PARNOTE_XCHECK_ALLOW_SKIP=1` tolerates its absence. Vector files are regenerated only with `PARNOTE_REGEN_VECTORS=1`.

Native proving end to end (`tests/prover.rs`), with `libclang` available and the pinned `DEVNET_TEST_ONLY` artifacts in one directory:

```bash
PARNOTE_PROVER_ARTIFACTS=<dir with transact_pk.ark and transact.wcd> \
  cargo test --release --features witnesscalc --test prover -- --nocapture
```

## ELF Conformance

`sdk/conformance/litesvm-elf` (its own workspace, linking the Gate 2 harness in `tests/litesvm`) runs the SDK encoders against the Gate 2 frozen ELFs (`d01e224`, built by `chains/solana/scripts/check.sh`, pinned by SHA-256) and writes `tests/fixtures/elf_conformance.json`, which `tests/wire.rs` replays on every `cargo test`:

```bash
cd sdk/conformance/litesvm-elf
cargo run --release
# With SDK-proved deposit and withdrawal on the pool ELF:
PARNOTE_PROVER_ARTIFACTS=<dir> cargo run --release --features prove
```

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE), at your option.
