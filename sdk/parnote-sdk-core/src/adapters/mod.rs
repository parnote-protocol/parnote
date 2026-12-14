// SPDX-License-Identifier: MIT OR Apache-2.0
//! Swap adapters.
//!
//! `parnote-pool` knows nothing about swaps (`CPI_INTERFACE.md`); every
//! adapter is a separate `--final` program with its own client code. Each
//! adapter lives in its own namespace here so a second adapter (for example
//! a future `escrow_secp256k1` for Bitcoin Taproot, or an EVM adapter) can be
//! added beside the existing one without renaming or breaking anything:
//!
//! | Namespace | Program | Target chains |
//! | :--- | :--- | :--- |
//! | [`escrow_ed25519`] | `parnote-escrow-ed25519` | `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS`, `zephyr:ZYS` (enabled), `monero:XMR` (disabled) |
//!
//! Adapter-independent building blocks (the encrypted WAL framing in
//! [`crate::wal`], the quorum view, the router, the pool and note code) stay
//! outside this module and are shared by every adapter.
//!
//! Reserved per-adapter identifiers (`MIRROR_AND_REGISTRY.md` Section 8.2):
//!
//! | Adapter | `adapter_id` | Key-derivation roles |
//! | :--- | :--- | :--- |
//! | `escrow-ed25519` | `"escrow-ed25519"` | `1`, `2` |
//! | next adapter (reserved) | assigned at release | `5`, `6` |

pub mod escrow_ed25519;
pub mod escrow_secp256k1;

/// Identifies an adapter in WAL headers and pins.
pub trait AdapterId {
    /// Stable lowercase adapter name, for example `"escrow-ed25519"`.
    const ADAPTER_ID: &'static str;
}
