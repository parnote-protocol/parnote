// SPDX-License-Identifier: MIT OR Apache-2.0
//! Target-chain wallet abstraction (`ESCROW_ED25519.md` Section 10.5): the
//! 7-method [`CryptoNoteChainWallet`] trait, one implementation per
//! `asset_chain_tag`, plus the reorg-safe lock predicate (Section 10.2) and a
//! `wallet2`-backed implementation.

pub mod cryptonote;
pub mod lock;
pub mod wallet2;

use alloc::{string::String, vec::Vec};
use core::future::Future;

use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

use crate::{
    crypto::ed25519::{decode_checked, mul_base},
    error::{Result, err},
    wallet::cryptonote::{StdAddress, ZEPHYR_STD_PREFIX},
};

/// The split address `(S, V)` and its expected encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitAddress {
    pub spend: [u8; 32],
    pub view: [u8; 32],
    pub address: String,
}

impl SplitAddress {
    /// Builds and self-checks the standard address for `(S, v)`.
    pub fn new(spend: [u8; 32], v: &Scalar) -> Result<Self> {
        if decode_checked(&spend).is_none() {
            return Err(err!(Crypto, "split spend key fails escrow_point_check"));
        }
        let view = mul_base(v);
        let address = StdAddress { prefix: ZEPHYR_STD_PREFIX, spend, view }.encode();
        let a = SplitAddress { spend, view, address };
        a.check(v, None)?;
        Ok(a)
    }

    /// Section 9.5: the address decodes to exactly `(prefix, S, V)`, `v * G == V`
    /// and, for a full-key sweep, `s * G == S`. Runs before any `generate_from_keys`.
    pub fn check(&self, v: &Scalar, s: Option<&Scalar>) -> Result<()> {
        let d = StdAddress::decode(&self.address)?;
        if d.prefix != ZEPHYR_STD_PREFIX || d.spend != self.spend || d.view != self.view {
            return Err(err!(Crypto, "address does not decode to (prefix, S, V)"));
        }
        if mul_base(v) != self.view {
            return Err(err!(Crypto, "v * G != V"));
        }
        if let Some(s) = s
            && mul_base(s) != self.spend
        {
            return Err(err!(Crypto, "s * G != S"));
        }
        Ok(())
    }
}

/// Inputs of `check_lock_output`.
#[derive(Clone)]
pub struct LockCheckRequest {
    pub split: SplitAddress,
    pub view_key: Scalar,
    pub asset_type: String,
    pub target_amount: u64,
    pub target_min_conf: u32,
    /// `zeph_height_hint`; the scan starts at `hint.saturating_sub(10)`.
    pub zeph_height_hint: u64,
    /// A previously bound `(tx_hash, output_key)` (Section 10.2 item 5).
    pub bound: Option<(String, String)>,
}

impl core::fmt::Debug for LockCheckRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LockCheckRequest")
            .field("split", &self.split)
            .field("target_amount", &self.target_amount)
            .finish()
    }
}

impl Drop for LockCheckRequest {
    fn drop(&mut self) {
        self.view_key.zeroize();
    }
}

/// Lock verdict. `Pending` means a lock is visible (mempool or below
/// `target_min_conf`) with `double_spend_seen == false`: the item 9 "no
/// refund race" input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockVerdict {
    NotFound,
    Pending { tx_hash: String, confirmations: u64 },
    Confirmed { tx_hash: String, output_key: String, amount: u64 },
    Rejected { reasons: Vec<String> },
}

/// Inputs of `sweep_split_output`.
#[derive(Clone)]
pub struct SweepRequest {
    pub split: SplitAddress,
    /// `(s_a + s_b) mod l`.
    pub spend_key: Scalar,
    pub view_key: Scalar,
    pub asset_type: String,
    pub restore_height: u64,
    pub destination: String,
}

impl core::fmt::Debug for SweepRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SweepRequest")
            .field("split", &self.split)
            .field("restore_height", &self.restore_height)
            .finish()
    }
}

impl Drop for SweepRequest {
    fn drop(&mut self) {
        self.spend_key.zeroize();
        self.view_key.zeroize();
    }
}

/// Result of a sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepReceipt {
    pub tx_hashes: Vec<String>,
    pub amount: u64,
    pub fee: u64,
}

/// Result of a lock send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReceipt {
    pub tx_hash: String,
    pub fee: u64,
}

/// The 7-method target-chain wallet trait.
pub trait CryptoNoteChainWallet {
    fn get_chain_tip(&self) -> impl Future<Output = Result<u64>>;
    /// `true` when the chain must not be used (halted daemon, stalled tip,
    /// paused conversions for the swap asset).
    fn is_chain_paused(&self) -> impl Future<Output = Result<bool>>;
    fn get_receive_address(&self) -> impl Future<Output = Result<String>>;
    fn estimate_fee(&self, amount: u64) -> impl Future<Output = Result<u64>>;
    /// Exactly one output of `amount` to the split address, `unlock_time == 0`.
    fn send_to_split_address(&self, split: &SplitAddress, amount: u64) -> impl Future<Output = Result<LockReceipt>>;
    fn check_lock_output(&self, req: &LockCheckRequest) -> impl Future<Output = Result<LockVerdict>>;
    fn sweep_split_output(&self, req: &SweepRequest) -> impl Future<Output = Result<SweepReceipt>>;
}
