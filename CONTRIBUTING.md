# Contributing to Parnote Protocol

Thank you for your interest in Parnote Protocol. To keep signal high across cryptographic circuits, on-chain programs, SDKs, and applications, please follow these guidelines before opening an issue or pull request.

## Ideas vs. Issues

- **Ideas, questions, and design proposals (`IDEA`):** Use [GitHub Discussions](https://github.com/parnote-protocol/parnote/discussions). Do not open an issue for feature requests, open-ended questions, or unverified hypotheses.
- **Bug reports (`ISSUE`):** Use the structured Bug Report form in GitHub Issues. Every bug report must include a commit SHA, exact `file:line`, and a minimal deterministic reproduction.
- **Security vulnerabilities:** Do **not** open a public GitHub issue or discussion. Follow [`SECURITY.md`](./SECURITY.md) and report responsibly to `parnote-protocol@pm.me`.

## AI-Assisted Report Policy

AI-assisted bug and security reports are welcome **only** when accompanied by:

1. A specific **commit SHA**.
2. Exact **`file:line`** references.
3. A **minimal, deterministic reproducing test or PoC command** with observed vs. expected output.

Unverified static LLM output, automated scanner dumps, or speculative findings without a working reproduction will be closed or moved to GitHub Discussions.

## Local Test Commands by Module

Before opening an issue or pull request, run the relevant test suite locally:

| Module | Command |
| :--- | :--- |
| Solana programs (`chains/solana/`) | `chains/solana/scripts/check.sh` |
| Host SDK (`sdk/`) | `cargo test --manifest-path sdk/Cargo.toml` |
| Maker daemon (`maker/`) | `cargo test --manifest-path maker/Cargo.toml` |
| Oracle verifier (`oracle/parnote-oracle-verify/`) | `cargo test --manifest-path oracle/parnote-oracle-verify/Cargo.toml` |
| Oracle services (`oracle/services/`) | `cargo test --manifest-path oracle/services/Cargo.toml` |
| Directory service (`directory/`) | `cargo test --manifest-path directory/Cargo.toml` |
| CLI client (`client/`) | `cargo test --manifest-path client/Cargo.toml` |
| Reference state machine (`spec/ref-state-machine/`) | `cargo test --manifest-path spec/ref-state-machine/Cargo.toml` |
| Static browser wallet (`web/`) | `npm --prefix web run test:unit` |

Note: `spec/` is frozen under `spec/SHA256SUMS`; do not modify files under `spec/` or run `cargo fmt --all` from `chains/solana/`.

## Intentional Non-Issues

Please do not file bug or security reports for the following documented behaviors:

- **`DEPLOYER_FEE_RECIPIENT` rent pre-funding (`ESCROW_ED25519.md` Section 7.3):** When `DEPLOYER_FEE_BPS > 0`, `DEPLOYER_FEE_RECIPIENT` should be pre-funded to at least the rent-exempt minimum if the deployer wishes to collect small fees. If `DEPLOYER_FEE_RECIPIENT` is unpayable or `live_lamports + deployer_fee < rent_min`, the unpaid fee is intentionally swept to `fee_payer` so `Claimed` settlement always succeeds.
- **`DEVNET_TEST_ONLY` compile-time mainnet guard:** Default builds of `parnote-pool` and `parnote-cpi` intentionally fail with `compile_error!` until the Phase 5 ceremony verifying key and `--final` program ID are committed. Devnet builds require explicit `--features devnet-test-vk,parnote-cpi/devnet-test-id` opt-in, and `chains/solana/scripts/check_elf_no_devnet_vk.py` intentionally rejects devnet ELFs for mainnet deployment.

## Licensing

Parnote uses a three-tier open-source license split (`CC0-1.0`, `MIT OR Apache-2.0`, `AGPL-3.0-or-later`). See [`LICENSE`](./LICENSE) and [`LICENSING.md`](./LICENSING.md) for per-directory terms.
