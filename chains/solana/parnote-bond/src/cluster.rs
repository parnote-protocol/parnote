// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cluster constants (`BOND.md` Section 9).
//!
//! | Constant | `devnet` | `mainnet` (TBD pre-audit) |
//! | :--- | ---: | ---: |
//! | `MIN_BOND_LAMPORTS` (floor and rounding step) | `50_000_000` | `50_000_000` |
//! | `ACTIVATION_DELAY_SLOTS` (off chain) | `150` | `216_000` |
//! | `UNBONDING_DELAY_SLOTS` | `600` | `1_512_000` |

/// The floor and the rounding step of `bonded_lamports` (`0.05 SOL`, both clusters).
pub const MIN_BOND_LAMPORTS: u64 = 50_000_000;

#[cfg(not(feature = "mainnet"))]
mod values {
    pub const ACTIVATION_DELAY_SLOTS: u64 = 150;
    pub const UNBONDING_DELAY_SLOTS: u64 = 600;
}

#[cfg(feature = "mainnet")]
mod values {
    pub const ACTIVATION_DELAY_SLOTS: u64 = 216_000;
    pub const UNBONDING_DELAY_SLOTS: u64 = 1_512_000;
}

pub use values::*;

const _: () = {
    assert!(UNBONDING_DELAY_SLOTS > 300 + 150 + 32);
    // The deployer fee divides MIN_BOND_LAMPORTS exactly at every bps (fee = bonded / 10_000 * bps).
    assert!(MIN_BOND_LAMPORTS.is_multiple_of(10_000));
};

/// `bonded_lamports >= MIN_BOND_LAMPORTS && bonded_lamports % MIN_BOND_LAMPORTS == 0`.
#[inline]
pub const fn bond_amount_ok(bonded_lamports: u64) -> bool {
    bonded_lamports >= MIN_BOND_LAMPORTS && bonded_lamports.is_multiple_of(MIN_BOND_LAMPORTS)
}
