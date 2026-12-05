# Licensing

Parnote uses an explicit three-tier open-source license split so specifications are unrestricted public domain, on-chain programs and mobile wallet SDKs can be freely linked into MIT/Apache/iOS/Android wallets, and standalone user/maker applications remain copyleft:

| Directory | License | Rationale |
| :--- | :--- | :--- |
| `spec/` | **CC0-1.0** | Public-domain protocol, CPI, escrow, mirror, oracle, maker API, and registry specifications |
| `circuits/`, `chains/*`, `sdk/*`, `tests/`, `oracle/parnote-oracle-verify/` | **MIT OR Apache-2.0** | Permissive dual license compatible with Solana ecosystem tooling, MIT/Apache wallets, WASM verifiers, and iOS/Android static linking |
| `maker/`, `client/`, `oracle/services/`, `oracle/ui/`, `directory/`, `web/` | **AGPL-3.0-or-later** | Strong copyleft for standalone CLI, maker daemon, oracle publisher/UI services, directory, offline client bundles, and the static browser wallet |

### Notice for the Static Browser Wallet (`web/`)

The page, the wallet Worker and the build and test scripts in `web/` are `AGPL-3.0-or-later`. A built wallet bundles only:

| Component | License | Pin |
| :--- | :--- | :--- |
| `sdk/parnote-sdk-wasm` (`wasm-bindgen` `0.2.130` output, with `parnote-sdk-core`, `parnote-ffi-common`, `parnote-oracle-verify`) | `MIT OR Apache-2.0`; full Rust dependency tree permissive (`cargo deny check` in `sdk/parnote-sdk-wasm`, own lock file) | SHA-256 and SRI in the signed `manifest.json` |
| `circuits/build/transact_js/transact.wasm` (circom witness program) | `MIT OR Apache-2.0` | SHA-256 in the signed manifest |
| `transact_pk.ark` (`DEVNET_TEST_ONLY` proving key) | `MIT OR Apache-2.0` | SHA-256 pinned in `parnote-sdk-core` and in the signed manifest |
| IBM Plex Sans and Mono (Latin subsets) | `OFL-1.1` (`web/src/fonts/OFL-1.1.txt`) | SHA-256 in the signed manifest |

The npm lock file of `web/` holds test tooling only (`@playwright/test` `1.65.2`, `Apache-2.0`); zero npm packages ship in the page (`node web/scripts/license-check.mjs`). The witness runtime `web/src/lib/witness.js` is an independent implementation of the circom WebAssembly ABI; no circom-generated JavaScript is bundled.

**Zephyr WASM wallet:** none is shipped. No Zephyr WASM wallet is pinned by version, hash and license yet, so the swap flow of the web wallet stays disabled (Zephyr key derivation, the `ADR-004` export and the dual-daemon lock check are pure Rust in `parnote-sdk-core`). Pinning one is an open item of Phase 3.5; it enters this table, with its SHA-256 and license, before any swap is enabled.

### Notice for `parnote-ffi-uniffi` Binaries

All Parnote source code under `sdk/` is dual-licensed under `MIT OR Apache-2.0`. `parnote-sdk-core`, `parnote-ffi-common`, and `parnote-ffi-frb` have 100% permissive dependency trees with zero `MPL-2.0` dependencies. Compiled binaries of `sdk/parnote-ffi-uniffi` (Android `.so` and iOS static/dynamic libraries) statically link Mozilla's `uniffi*` crates, which are licensed under the **Mozilla Public License 2.0 (`MPL-2.0`)** (weak file-level copyleft, compatible with linking into MIT, Apache-2.0, and proprietary mobile applications provided the unmodified `uniffi*` crate sources remain available under `MPL-2.0`).

Full license texts will be added to each directory alongside its initial package manifest in Phase 0.
