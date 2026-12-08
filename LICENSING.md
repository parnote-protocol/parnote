# Licensing

Parnote uses an explicit three-tier open-source license split so specifications are unrestricted public domain, on-chain programs and mobile wallet SDKs can be freely linked into MIT/Apache/iOS/Android wallets, and standalone user/maker applications remain copyleft:

| Directory | License | Rationale |
| :--- | :--- | :--- |
| `spec/` | **CC0-1.0** | Public-domain protocol, CPI, escrow, mirror, oracle, maker API, and registry specifications |
| `circuits/`, `chains/*`, `sdk/*`, `tests/`, `oracle/parnote-oracle-verify/` | **MIT OR Apache-2.0** | Permissive dual license compatible with Solana ecosystem tooling, MIT/Apache wallets, WASM verifiers, and iOS/Android static linking |
| `maker/`, `client/`, `walletd/`, `oracle/services/`, `oracle/ui/`, `directory/`, `web/` | **AGPL-3.0-or-later** | Strong copyleft for standalone CLI, maker daemon, wallet daemon (`parnote-walletd`), oracle publisher/UI services, directory, offline client bundles, and the static browser wallet |

### Notice for the Static Browser Wallet (`web/`)

The page, the wallet Worker and the build and test scripts in `web/` are `AGPL-3.0-or-later`. A built wallet bundles only:

| Component | License | Pin |
| :--- | :--- | :--- |
| `sdk/parnote-sdk-wasm` (`wasm-bindgen` `0.2.130` output, with `parnote-sdk-core`, `parnote-ffi-common`, `parnote-oracle-verify`) | `MIT OR Apache-2.0`; full Rust dependency tree permissive (`cargo deny check` in `sdk/parnote-sdk-wasm`, own lock file) | SHA-256 and SRI in the signed `manifest.json` |
| `circuits/build/transact_js/transact.wasm` (circom witness program) | `MIT OR Apache-2.0` | SHA-256 in the signed manifest |
| `transact_pk.ark` (`DEVNET_TEST_ONLY` proving key) | `MIT OR Apache-2.0` | SHA-256 pinned in `parnote-sdk-core` and in the signed manifest |
| IBM Plex Sans and Mono (Latin subsets) | `OFL-1.1` (`web/src/fonts/OFL-1.1.txt`) | SHA-256 in the signed manifest |
| `loki-notfound/myzephyr-ts` `v2.3.0-sec.2-ts.2` (browser Zephyr wallet: `zephyr/zephyr-ts.browser.js`, `zephyr/zephyr.worker.js`, `zephyr/zephyr.wasm`) | `MIT` (the library) and `BSD-3-Clause` (the Zephyr C++ core compiled into `zephyr.wasm`) | tarball SHA-256 `7b4ca3d56e78dccb4af7368c7c7e3276395072dc6ec713e7d67a0a66b5e557b8`; per-file SHA-256 and SRI in the signed manifest |

The npm lock file of `web/` holds test tooling only (`@playwright/test` `1.65.2`, `Apache-2.0`); zero npm packages ship in the page (`node web/scripts/license-check.mjs`). The witness runtime `web/src/lib/witness.js` is an independent implementation of the circom WebAssembly ABI; no circom-generated JavaScript is bundled.

**Zephyr WASM wallet:** the web wallet ships the pinned `loki-notfound/myzephyr-ts` release `v2.3.0-sec.2-ts.2` (`https://github.com/loki-notfound/myzephyr-ts`; a port of `monero-ts` `v0.11.22` onto the signed `zephyr-backports` core). The library is `MIT` (`zephyr/LICENSE.txt`); the Zephyr C++ core compiled into `zephyr.wasm` is `BSD-3-Clause` (`zephyr/LICENSE-zephyr-core.txt`, committed as `web/third_party/zephyr-ts/LICENSE-zephyr-core.txt`, because the tarball carries only the `MIT` text); the bundled third-party notices are `MIT` and `BSD-3-Clause` (`zephyr/THIRD-PARTY-NOTICES.txt`). All are compatible with `AGPL-3.0-or-later`. The build accepts only the release tarball `loki-notfound-zephyr-ts-2.3.0-sec.2-ts.2.tgz` (`3,155,250` bytes, SHA-256 `7b4ca3d56e78dccb4af7368c7c7e3276395072dc6ec713e7d67a0a66b5e557b8`), checked before it is parsed; the SHA-256, size and SRI of every shipped file are listed in [`web/README.md`](web/README.md#pinned-third-party-artifact) and recorded in the signed `manifest.json`, and `node web/scripts/license-check.mjs` re-verifies the pin, the notices and that table. The library is loaded lazily inside the wallet Worker only (never at boot or unlock), and it drives the Zephyr leg of the browser swaps (`parnote-sdk-wasm` swap session); the Section 10.2 lock check, the swap keys and the `ADR-004` derivation stay pure Rust in `parnote-sdk-core` and `parnote-ffi-common`.

### Notice for `parnote-ffi-uniffi` Binaries

All Parnote source code under `sdk/` is dual-licensed under `MIT OR Apache-2.0`. `parnote-sdk-core`, `parnote-ffi-common`, and `parnote-ffi-frb` have 100% permissive dependency trees with zero `MPL-2.0` dependencies. Compiled binaries of `sdk/parnote-ffi-uniffi` (Android `.so` and iOS static/dynamic libraries) statically link Mozilla's `uniffi*` crates, which are licensed under the **Mozilla Public License 2.0 (`MPL-2.0`)** (weak file-level copyleft, compatible with linking into MIT, Apache-2.0, and proprietary mobile applications provided the unmodified `uniffi*` crate sources remain available under `MPL-2.0`).
