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

## AI-Assisted Report Policy

AI-assisted security and bug reports are welcome **only** when they include all of the following:

1. The exact **commit SHA** tested.
2. The exact **`file:line`** location(s) of the issue.
3. A **minimal, deterministic reproducing test or PoC command** (e.g., a failing `cargo test`, `LiteSVM` harness, or CLI invocation) showing expected vs. actual behavior.

Unverified static LLM output, generic scanner dumps, or speculative reports without a concrete reproduction will be closed (or moved to GitHub Discussions if there is a design question).

## Intentional Non-Issues

The following behaviors are intentional protocol invariants and are **not** vulnerabilities:

- **`DEPLOYER_FEE_RECIPIENT` rent pre-funding (`ESCROW_ED25519.md` Section 7.3):** On `Claimed` settlement with `DEPLOYER_FEE_BPS > 0`, the deployer fee is paid to `DEPLOYER_FEE_RECIPIENT` only if the account is payable and `live_lamports + deployer_fee >= rent_min`. If a deployer configures a non-zero fee without pre-funding `DEPLOYER_FEE_RECIPIENT` to rent-exempt minimum, small fees are intentionally swept to `fee_payer` so settlement never reverts with `InsufficientFundsForRent`.
- **`DEVNET_TEST_ONLY` compile-time mainnet guard:** `parnote-pool` and `parnote-cpi` intentionally refuse default (mainnet) compilation via `compile_error!` until the Phase 5 ceremony verifying key and `--final` program ID are committed, and reject devnet artifacts in `chains/solana/scripts/check_elf_no_devnet_vk.py`. Devnet test builds require explicit `--features devnet-test-vk,parnote-cpi/devnet-test-id` opt-in.
