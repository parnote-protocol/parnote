# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities responsibly to **`parnote-protocol@pm.me`**.

Do not open public GitHub issues for unpatched cryptographic, circuit, on-chain program, or key-management vulnerabilities.

## Release & Commit Verification Key

Git commits and release tags are signed with a dedicated Ed25519 signing key (separate from the email encryption key):

- **Identity:** `Parnote Protocol <parnote-protocol@pm.me>`
- **Key ID:** `B13E9086F3E37DA3`
- **Fingerprint:** `4EEEFC621BFC8E5EA6A7B8A8B13E9086F3E37DA3`

## Scope

- `circuits/`: BN254 Groth16 constraint soundness, nullifier/commitment domain separation, terminal exit invariants
- `chains/solana/parnote-pool/` & `chains/solana/parnote-cpi/`: Solana BPF accounting, rent-exemption safety, field-aliasing checks, CPI boundary invariants
- `chains/solana/parnote-escrow-ed25519/`: `edwards25519` subgroup validation, state-machine timelock disjointness, dust-sweep invariants
- `sdk/`, `maker/`, `client/`: Key derivation, crash-safe swap journaling, `sync_accumulator` verification, side-channel/metadata leaks
