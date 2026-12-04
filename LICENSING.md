# Licensing

Parnote uses an explicit three-tier open-source license split so specifications are unrestricted public domain, on-chain programs and mobile wallet SDKs can be freely linked into MIT/Apache/iOS/Android wallets, and standalone user/maker applications remain copyleft:

| Directory | License | Rationale |
| :--- | :--- | :--- |
| `spec/` | **CC0-1.0** | Public-domain protocol, CPI, escrow, mirror, oracle, maker API, and registry specifications |
| `circuits/`, `chains/*`, `sdk/*`, `tests/`, `oracle/parnote-oracle-verify/` | **MIT OR Apache-2.0** | Permissive dual license compatible with Solana ecosystem tooling, MIT/Apache wallets, WASM verifiers, and iOS/Android static linking |
| `maker/`, `client/`, `oracle/services/`, `oracle/ui/`, `directory/` | **AGPL-3.0-or-later** | Strong copyleft for standalone CLI, maker daemon, oracle publisher/UI services, directory, and offline client bundles |

### Notice for `parnote-ffi-uniffi` Binaries

All Parnote source code under `sdk/` is dual-licensed under `MIT OR Apache-2.0`. `parnote-sdk-core`, `parnote-ffi-common`, and `parnote-ffi-frb` have 100% permissive dependency trees with zero `MPL-2.0` dependencies. Compiled binaries of `sdk/parnote-ffi-uniffi` (Android `.so` and iOS static/dynamic libraries) statically link Mozilla's `uniffi*` crates, which are licensed under the **Mozilla Public License 2.0 (`MPL-2.0`)** (weak file-level copyleft, compatible with linking into MIT, Apache-2.0, and proprietary mobile applications provided the unmodified `uniffi*` crate sources remain available under `MPL-2.0`).

Full license texts will be added to each directory alongside its initial package manifest in Phase 0.
