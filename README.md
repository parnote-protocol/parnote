# Parnote

Parnote is an open-source protocol for atomic swaps between native cryptocurrencies. It consists of immutable on-chain contracts, a desktop app for takers and makers, a maker daemon and an SDK. Two parties swap directly across chains, and every swap either executes or refunds. No token, no admin keys, no bridge, no custodian.

- Website: [parnote.org](https://parnote.org)
- [Manifesto](https://parnote.org/docs/manifesto/): the full argument, architecture, fees and status
- [In Plain English](https://parnote.org/docs/plain-english/): the same letter without jargon
- [Technical Evidence](https://parnote.org/docs/evidence/): proofs, fuzzing, deployments and live testnet transactions

## Networks and Assets

The protocol covers nine networks. Native shielded pools on the smart-contract chains are optional and charge a `0%` protocol fee.

| Network | Assets | Settlement |
| :--- | :--- | :--- |
| Ethereum L1 | `ETH`, `LUSD` | Public and shielded |
| Solana | `SOL` | Public and shielded |
| Base | `ETH` | Public and shielded |
| Arbitrum One | `ETH` | Public and shielded |
| BNB Smart Chain | `BNB` | Public and shielded |
| Bitcoin | `BTC` | Native Taproot |
| Litecoin | `LTC` | Native Taproot |
| Monero | `XMR` | Native CryptoNote |
| Zephyr | `ZSD` | Native CryptoNote |

## What Is in This Repository Today

This repository contains the Solana programs (shielded pool and Ed25519 escrow), the circuits, the SDK, the wallet daemon `parnote-walletd`, the maker daemon, the CLI and the browser wallet. Together they form the Solana and Zephyr Devnet release, which swaps native `SOL` against `ZPH`, `ZSD`, `ZRS` and `ZYS`.

The EVM contracts, the `secp256k1` escrow adapter, and the PEX (Parnote Exchange) desktop app with its Tor v3 maker daemon are published at [github.com/parnote-protocol](https://github.com/parnote-protocol) as each part is released.

Status: public testnets only, with valueless coins. Mainnet is targeted for early 2027. There is no mainnet deployment today, so never send real funds to a Parnote address or contract.

## Repository Layout

| Path | Contents | License |
| :--- | :--- | :--- |
| [`spec/`](./spec/) | Protocol, pool, escrow, maker API, mirror and registry specifications | `CC0-1.0` |
| [`circuits/`](./circuits/) | `transact.circom`, the Groth16 2-in-2-out circuit, with Picus harnesses | `MIT OR Apache-2.0` |
| [`chains/solana/`](./chains/solana/) | Solana programs: `parnote-pool`, `parnote-escrow-ed25519` and the `parnote-cpi` interface | `MIT OR Apache-2.0` |
| [`sdk/`](./sdk/) | Rust core, WebAssembly, Kotlin, Swift and Dart bindings | `MIT OR Apache-2.0` |
| [`tests/`](./tests/) | LiteSVM end-to-end suite and fuzzers | `MIT OR Apache-2.0` |
| [`oracle/`](./oracle/) | Devnet oracle services, UI and verifier | Verifier: `MIT OR Apache-2.0`; services and UI: `AGPL-3.0-or-later` |
| [`directory/`](./directory/) | Signed maker directory and health prober for the Devnet release | `AGPL-3.0-or-later` |
| [`walletd/`](./walletd/) | `parnote-walletd`, the process-isolated wallet daemon with embedded Tor transport | `AGPL-3.0-or-later` |
| [`maker/`](./maker/) | `parnote-maker`, the standalone maker daemon | `AGPL-3.0-or-later` |
| [`client/`](./client/) | `parnote-cli` and the offline recovery tool | `AGPL-3.0-or-later` |
| [`web/`](./web/) | Static browser wallet for Devnet | `AGPL-3.0-or-later` |

## Build and Devnet

- Solana programs: [`chains/solana/README.md`](./chains/solana/README.md)
- Wallet daemon: [`walletd/README.md`](./walletd/README.md)
- Browser wallet: [`web/README.md`](./web/README.md)
- Devnet walkthrough: [Devnet tester guide](https://parnote.org/docs/devnet/)
- Agents and bots: [`SKILL.md`](./SKILL.md) and [parnote-protocol/skills](https://github.com/parnote-protocol/skills)

## Licensing

See [`LICENSING.md`](./LICENSING.md) for the authoritative per-directory license split.

## Security and Contact

Report vulnerabilities privately to `security@parnote.org`, following [`SECURITY.md`](./SECURITY.md). General contact: `info@parnote.org`.
