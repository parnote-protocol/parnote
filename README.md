# Parnote Protocol

> **Status:** Pre-Phase-0 workspace initialization (private development monorepo).

**Parnote** is a minimal, immutable (`--final`), 1-to-1 native `SOL` shielded pool on Solana L1 paired with a stable composable settlement API (`parnote-cpi`) and an independent `edwards25519` atomic swap escrow adapter (`parnote-escrow-ed25519`), built with a verification-first methodology (`Picus`, `AWS Kani`, `LiteSVM`, deterministic `solana-verify` builds).

## Repository Layout

```text
parnote/
├── spec/                           # [CC0-1.0] Protocol, CPI, escrow, mirror & registry specifications
├── circuits/                       # [MIT OR Apache-2.0] Depth-32 transact.circom (<2^15), Picus harnesses
├── chains/solana/                  # [MIT OR Apache-2.0] Isolated SBPF Cargo workspace (Phase 2)
│   ├── parnote-cpi/                # Zero-dep CPI types, ext_hash builder, invoke helpers
│   ├── parnote-pool/               # Pinocchio --final pool, RootHistory(4096), pure state machine for Kani
│   │   └── program/                # Deployable SBPFv3 entrypoint (parnote_pool_program.so)
│   └── parnote-escrow-ed25519/     # Pinocchio --final ed25519 atomic escrow (Phase 2.2)
├── sdk/
│   ├── parnote-sdk-core/           # [MIT OR Apache-2.0] Pure-Rust prover, mirror sync, HD-ECDH swap WAL
│   ├── parnote-ffi-uniffi/         # [MIT OR Apache-2.0] Kotlin (Android) & Swift (iOS) bindings
│   ├── parnote-ffi-frb/            # [MIT OR Apache-2.0] Dart / Flutter bindings
│   └── parnote-sdk-wasm/           # [MIT OR Apache-2.0] wasm-bindgen binding for the browser wallet (own workspace)
├── maker/                          # [AGPL-3.0-or-later] Standalone parnote-maker daemon (.onion/HTTPS)
├── client/                         # [AGPL-3.0-or-later] CLI, open-bounty submitter, offline recovery tool
├── web/                            # [AGPL-3.0-or-later] Static browser wallet (Worker-confined keys, strict CSP)
└── tests/                          # [MIT OR Apache-2.0] LiteSVM e2e CPI suite, fuzzers, devnet-vps/
```

## Licensing

See [`LICENSING.md`](./LICENSING.md) for the exact per-directory license split (`CC0-1.0`, `MIT OR Apache-2.0`, `AGPL-3.0-or-later`).

## Security & Contact

See [`SECURITY.md`](./SECURITY.md) (`parnote-protocol@pm.me`).
