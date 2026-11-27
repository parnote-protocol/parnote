# Parnote Protocol

> **Status:** Pre-Phase-0 workspace initialization (private development monorepo).

**Parnote** is a minimal, immutable (`--final`), 1-to-1 native `SOL` shielded pool on Solana L1 paired with a stable composable settlement API (`parnote-cpi`) and an independent `edwards25519` atomic swap escrow adapter (`parnote-escrow-ed25519`), built with a verification-first methodology (`Picus`, `AWS Kani`, `LiteSVM`, deterministic `solana-verify` builds).

## Repository Layout

```text
parnote/
├── spec/                           # [CC0-1.0] Protocol, CPI, escrow, mirror & registry specifications
├── circuits/                       # [MIT OR Apache-2.0] Depth-32 transact.circom (<2^15), Picus harnesses
├── programs/
│   ├── parnote-cpi/                # [MIT OR Apache-2.0] Zero-dep CPI types, ext_hash builder, invoke helpers
│   ├── parnote-pool/               # [MIT OR Apache-2.0] Pinocchio --final pool, RootHistory(4096), Kani proofs
│   └── parnote-escrow-ed25519/     # [MIT OR Apache-2.0] Pinocchio --final ed25519 atomic escrow, Kani proofs
├── sdk/
│   ├── parnote-sdk-core/           # [MIT OR Apache-2.0] Pure-Rust prover, mirror sync, HD-ECDH swap WAL
│   ├── parnote-ffi-uniffi/         # [MIT OR Apache-2.0] Kotlin (Android) & Swift (iOS) bindings
│   └── parnote-ffi-frb/            # [MIT OR Apache-2.0] Dart / Flutter bindings
├── maker/                          # [AGPL-3.0-or-later] Standalone parnote-maker daemon (.onion/HTTPS)
├── client/                         # [AGPL-3.0-or-later] CLI, open-bounty submitter, offline recovery tool
└── tests/                          # [MIT OR Apache-2.0] LiteSVM e2e CPI suite, fuzzers, devnet-vps/
```

## Licensing

See [`LICENSING.md`](./LICENSING.md) for the exact per-directory license split (`CC0-1.0`, `MIT OR Apache-2.0`, `AGPL-3.0-or-later`).

## Security & Contact

See [`SECURITY.md`](./SECURITY.md) (`parnote-protocol@pm.me`).
