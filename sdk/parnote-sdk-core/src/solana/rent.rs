// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rent rules the SDK applies before building a transaction.
//!
//! - **E-2 / SIMD-0437:** `rent_min_0` is never a constant. It is a
//!   [`RentFloor`] produced from a live `getMinimumBalanceForRentExemption(0)`
//!   answer (the router caches it per epoch), so builders cannot be called
//!   with a hard-coded `890,880` or `650,240`.
//! - **E-3 / SIMD-0392:** a transaction that leaves an empty (0-lamport)
//!   account with a balance below `rent_min_0` fails. An existing account may
//!   be credited any amount. [`check_credit`] encodes exactly that.

use crate::error::{Result, err};

/// A rent-exempt minimum for 0 bytes, obtained from the cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RentFloor {
    lamports: u64,
    /// The epoch the answer belongs to (SIMD-0437 changes it at epoch boundaries).
    pub epoch: u64,
}

impl RentFloor {
    /// Wraps a value read from `getMinimumBalanceForRentExemption(0)`.
    pub fn from_rpc(lamports: u64, epoch: u64) -> Result<Self> {
        if lamports == 0 {
            return Err(err!(Rpc, "rent-exempt minimum of 0 lamports is implausible"));
        }
        Ok(RentFloor { lamports, epoch })
    }

    pub fn lamports(&self) -> u64 {
        self.lamports
    }

    /// Rent-exempt minimum for `data_len` bytes, from the 0-byte value with
    /// ceiling math: `ceil((128 + data_len) * rent_min_0 / 128)`. It is exact
    /// when `rent_min_0 = 128 * lamports_per_byte` (the runtime rule) and never
    /// underestimates a `rent_min_0` that is not a multiple of 128.
    pub fn for_len(&self, data_len: usize) -> u64 {
        let v = (128u128 + data_len as u128).saturating_mul(self.lamports as u128).div_ceil(128);
        v.min(u64::MAX as u128) as u64
    }
}

/// SIMD-0392 credit rule: crediting `amount` lamports to an account currently
/// holding `balance` lamports cannot fail the post-execution rent check.
pub fn check_credit(what: &str, balance: u64, amount: u64, rent: &RentFloor) -> Result<()> {
    if amount == 0 || balance > 0 {
        return Ok(());
    }
    if amount < rent.lamports() {
        return Err(err!(
            Refused,
            "{what}: paying {amount} lamports to an empty account is below rent_min_0 = {} (SIMD-0392)",
            rent.lamports()
        ));
    }
    Ok(())
}
