// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cluster constants (`BOND.md` Section 9).
//!
//! | Constant | `devnet` | `mainnet` (TBD pre-audit) |
//! | :--- | ---: | ---: |
//! | `TIER_1_LAMPORTS` | `1_000_000_000` | `10_000_000_000` |
//! | `TIER_2_LAMPORTS` | `5_000_000_000` | `50_000_000_000` |
//! | `TIER_3_LAMPORTS` | `10_000_000_000` | `250_000_000_000` |
//! | `ACTIVATION_DELAY_SLOTS` (off chain) | `150` | `216_000` |
//! | `UNBONDING_DELAY_SLOTS` | `600` | `1_512_000` |

#[cfg(not(feature = "mainnet"))]
mod values {
    pub const TIER_1_LAMPORTS: u64 = 1_000_000_000;
    pub const TIER_2_LAMPORTS: u64 = 5_000_000_000;
    pub const TIER_3_LAMPORTS: u64 = 10_000_000_000;
    pub const ACTIVATION_DELAY_SLOTS: u64 = 150;
    pub const UNBONDING_DELAY_SLOTS: u64 = 600;
}

#[cfg(feature = "mainnet")]
mod values {
    pub const TIER_1_LAMPORTS: u64 = 10_000_000_000;
    pub const TIER_2_LAMPORTS: u64 = 50_000_000_000;
    pub const TIER_3_LAMPORTS: u64 = 250_000_000_000;
    pub const ACTIVATION_DELAY_SLOTS: u64 = 216_000;
    pub const UNBONDING_DELAY_SLOTS: u64 = 1_512_000;
}

pub use values::*;

/// The three tier amounts, indexed by `tier_id - 1`.
pub const TIER_LAMPORTS: [u64; 3] = [TIER_1_LAMPORTS, TIER_2_LAMPORTS, TIER_3_LAMPORTS];

const _: () = {
    assert!(UNBONDING_DELAY_SLOTS > 300 + 150 + 32);
    assert!(TIER_1_LAMPORTS < TIER_2_LAMPORTS && TIER_2_LAMPORTS < TIER_3_LAMPORTS);
};

/// `tier_lamports(tier_id)` for `tier_id in 1..=3`.
#[inline]
pub const fn tier_lamports(tier_id: u8) -> Option<u64> {
    match tier_id {
        1..=3 => Some(TIER_LAMPORTS[tier_id as usize - 1]),
        _ => None,
    }
}
