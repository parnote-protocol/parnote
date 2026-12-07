# Parnote

Native cross-chain atomic swaps between `SOL` and Zephyr assets (`ZPH`, `ZSD`, `ZRS`, `ZYS`). No bridge, no wrapped tokens, no custodian, and no shared liquidity pool or vault. Every swap either executes or refunds.

## Architecture

Parnote splits responsibilities into five layers. L0 through L3 are strictly deterministic and machine-first; human UX lives only in L4.

- **L0 Settlement:** Solana and Zephyr native chains. There is no Parnote chain and no protocol token.
- **L1 Custody:** Immutable (`--final`) 1-to-1 native `SOL` Groth16 shielded pool (`parnote-pool`) paired with a composable CPI interface (`parnote-cpi`) and an `edwards25519` atomic escrow adapter (`parnote-escrow-ed25519`).
- **L2 Swap Engine:** Deterministic state machine (`Open -> Lock -> Ready -> Claim -> Sweep`) with `t0`/`t2` deadlines, crash-safe WAL persistence, local proving, and portable `OriginReceipt` (`PNRCPT01`) verification.
- **L3 Liquidity Network:** Peer-to-peer bilateral RFQ. Makers publish signed `/announcement` quotes; Directory and Mirror provide discovery and sync. There is no global orderbook or shared vault.
- **L4 Surfaces:**
  - `web/` (`parnote/web`): static browser wallet with Worker-confined keys and strict CSP.
  - [Parnote Studio](https://github.com/parnote-protocol/parnote-studio): native desktop cockpit for Takers, Makers, and protocol contributors.
  - [`SKILL.md`](./SKILL.md) + CLI/API: deterministic machine onboarding for autonomous agents and bots.

Built with a verification-first pipeline (`Picus`, `AWS Kani`, `LiteSVM`, reproducible `solana-verify` builds).

## Repository Layout

```text
parnote/
├── SKILL.md                        # Deterministic agent onboarding contract (endpoints, states, errors, rails)
├── spec/                           # [CC0-1.0] Protocol, CPI, escrow, mirror & registry specifications
├── circuits/                       # [MIT OR Apache-2.0] Depth-32 transact.circom (<2^15), Picus harnesses
├── chains/solana/                  # [MIT OR Apache-2.0] Isolated SBPF Cargo workspace
│   ├── parnote-cpi/                # Zero-dep CPI types, ext_hash builder, invoke helpers
│   ├── parnote-pool/               # Pinocchio --final pool, RootHistory(4096), pure state machine for Kani
│   └── parnote-escrow-ed25519/     # Pinocchio --final ed25519 atomic escrow
├── sdk/
│   ├── parnote-sdk-core/           # [MIT OR Apache-2.0] Pure-Rust prover, mirror sync, HD-ECDH swap WAL
│   ├── parnote-ffi-common/         # [MIT OR Apache-2.0] Shared deterministic FFI state machine and callbacks
│   ├── parnote-ffi-uniffi/         # [MIT OR Apache-2.0] Kotlin (Android) & Swift (iOS) bindings
│   ├── parnote-ffi-frb/            # [MIT OR Apache-2.0] Dart / Flutter bindings
│   └── parnote-sdk-wasm/           # [MIT OR Apache-2.0] wasm-bindgen binding for the browser wallet
├── oracle/                         # [MIT OR Apache-2.0] Keyless hash-chained oracle API and verifier
├── directory/                      # [MIT OR Apache-2.0] Signed maker directory and health prober
├── maker/                          # [AGPL-3.0-or-later] Standalone parnote-maker daemon (.onion/HTTPS)
├── client/                         # [AGPL-3.0-or-later] CLI, open-bounty submitter, offline recovery tool
├── web/                            # [AGPL-3.0-or-later] Static browser wallet (Worker-confined keys, strict CSP)
└── tests/                          # [MIT OR Apache-2.0] LiteSVM e2e CPI suite and fuzzers
```

## Licensing

See [`LICENSING.md`](./LICENSING.md) for the exact per-directory license split (`CC0-1.0`, `MIT OR Apache-2.0`, `AGPL-3.0-or-later`).

## Security & Contact

See [`SECURITY.md`](./SECURITY.md) (`info@parnote.org`).
