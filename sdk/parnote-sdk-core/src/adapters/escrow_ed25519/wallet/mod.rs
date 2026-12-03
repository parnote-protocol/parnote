// SPDX-License-Identifier: MIT OR Apache-2.0
//! Target-chain wallet abstraction (`ESCROW_ED25519.md` Section 10.5): the
//! 7-method [`CryptoNoteChainWallet`] trait, one implementation per
//! `asset_chain_tag`, plus the reorg-safe lock predicate (Section 10.2) and a
//! `wallet2`-backed implementation.

pub mod cryptonote;
pub mod lock;
pub mod wallet2;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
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
    /// Standard-address network prefix of the target chain.
    pub prefix: u64,
    pub spend: [u8; 32],
    pub view: [u8; 32],
    pub address: String,
}

impl SplitAddress {
    /// Builds and self-checks the Zephyr standard address for `(S, v)`.
    pub fn new(spend: [u8; 32], v: &Scalar) -> Result<Self> {
        Self::for_prefix(ZEPHYR_STD_PREFIX, spend, v)
    }

    /// Builds and self-checks the standard address for `(S, v)` under any
    /// CryptoNote network prefix (from the adapter asset table).
    pub fn for_prefix(prefix: u64, spend: [u8; 32], v: &Scalar) -> Result<Self> {
        if decode_checked(&spend).is_none() {
            return Err(err!(Crypto, "split spend key fails escrow_point_check"));
        }
        let view = mul_base(v);
        let address = StdAddress { prefix, spend, view }.encode();
        let a = SplitAddress { prefix, spend, view, address };
        a.check(v, None)?;
        Ok(a)
    }

    /// Section 9.5: the address decodes to exactly `(prefix, S, V)`, `v * G == V`
    /// and, for a full-key sweep, `s * G == S`. Runs before any `generate_from_keys`.
    pub fn check(&self, v: &Scalar, s: Option<&Scalar>) -> Result<()> {
        let d = StdAddress::decode(&self.address)?;
        if d.prefix != self.prefix || d.spend != self.spend || d.view != self.view {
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
#[non_exhaustive]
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

/// Result of a sweep broadcast. A sweep is complete only once
/// [`CryptoNoteChainWallet::sweep_confirmed`] reports a confirmed receipt.
/// `remaining_balance` is `Some(0)` when post-broadcast `refresh`/`get_balance`
/// confirmed a zero split balance, `Some(n)` when `n > 0` remained (e.g.
/// locked dust), or `None` if the post-broadcast balance diagnostic failed
/// (broadcast `tx_hashes` are never discarded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepReceipt {
    pub tx_hashes: Vec<String>,
    pub amount: u64,
    pub fee: u64,
    pub remaining_balance: Option<u64>,
}

/// A signed, not yet relayed lock transaction (two-phase lock).
/// `tx_metadata` is the `wallet2::pending_tx` metadata passed to `relay_tx`
/// (it carries wallet accounting and transaction key material, so it is
/// zeroized on drop and redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct BuiltLock {
    pub tx_hash: String,
    /// Raw `tx_metadata` bytes from `transfer(do_not_relay: true, get_tx_metadata: true)`.
    pub tx_metadata: Vec<u8>,
    pub fee: u64,
}

impl Drop for BuiltLock {
    fn drop(&mut self) {
        self.tx_metadata.zeroize();
    }
}

impl core::fmt::Debug for BuiltLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BuiltLock")
            .field("tx_hash", &self.tx_hash)
            .field("tx_metadata_len", &self.tx_metadata.len())
            .field("fee", &self.fee)
            .finish()
    }
}

/// The sending wallet's own history for the split address.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnOutgoing {
    /// An outgoing transfer to the split address exists (`out`, `pending` or `pool`).
    Found { tx_hash: String },
    /// The wallet's history (`out`, `pending`, `pool`, `failed`) has no live transfer to it.
    NotFound,
    /// The wallet cannot answer.
    Unknown,
}

/// Result of a lock send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReceipt {
    pub tx_hash: String,
    pub fee: u64,
}

/// The 7-method target-chain wallet trait (`ESCROW_ED25519.md` Section
/// 10.5), plus provided extensions with conservative defaults: a wallet that
/// does not implement them never enables a re-send of a lock.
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

    /// Two-phase lock, phase 1: build and sign the lock without relaying it
    /// (`None`: not supported, use `send_to_split_address`).
    fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> impl Future<Output = Result<Option<BuiltLock>>> {
        let _ = (split, amount);
        async { Ok(None) }
    }

    /// Two-phase lock, phase 2: relay a persisted lock (idempotent).
    fn relay_lock(&self, built: &BuiltLock) -> impl Future<Output = Result<LockReceipt>> {
        let _ = built;
        async { Err(err!(Wallet, "two-phase lock not supported")) }
    }

    /// The sending wallet's own transfers to the split address.
    fn own_outgoing_to_split(&self, split: &SplitAddress) -> impl Future<Output = Result<OwnOutgoing>> {
        let _ = split;
        async { Ok(OwnOutgoing::Unknown) }
    }

    /// A sweep transaction with at least `min_conf` daemon confirmations.
    fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> impl Future<Output = Result<Option<String>>> {
        let _ = (tx_hashes, min_conf);
        async { Ok(None) }
    }
}

/// Confirmations a sweep needs before it counts as received (Section 10.4).
pub const SWEEP_MIN_CONF: u32 = 10;

/// The built-in wallet implementations behind one type, so one selector can
/// hold different wallet kinds (the trait uses `impl Future` returns and is
/// not object-safe). New implementations become new variants.
#[derive(Debug)]
#[non_exhaustive]
pub enum AnyWallet<T> {
    Wallet2(wallet2::Wallet2<T>),
}

impl<T: crate::platform::HttpTransport> CryptoNoteChainWallet for AnyWallet<T> {
    async fn get_chain_tip(&self) -> Result<u64> {
        match self {
            AnyWallet::Wallet2(w) => w.get_chain_tip().await,
        }
    }
    async fn is_chain_paused(&self) -> Result<bool> {
        match self {
            AnyWallet::Wallet2(w) => w.is_chain_paused().await,
        }
    }
    async fn get_receive_address(&self) -> Result<String> {
        match self {
            AnyWallet::Wallet2(w) => w.get_receive_address().await,
        }
    }
    async fn estimate_fee(&self, amount: u64) -> Result<u64> {
        match self {
            AnyWallet::Wallet2(w) => w.estimate_fee(amount).await,
        }
    }
    async fn send_to_split_address(&self, split: &SplitAddress, amount: u64) -> Result<LockReceipt> {
        match self {
            AnyWallet::Wallet2(w) => w.send_to_split_address(split, amount).await,
        }
    }
    async fn check_lock_output(&self, req: &LockCheckRequest) -> Result<LockVerdict> {
        match self {
            AnyWallet::Wallet2(w) => w.check_lock_output(req).await,
        }
    }
    async fn sweep_split_output(&self, req: &SweepRequest) -> Result<SweepReceipt> {
        match self {
            AnyWallet::Wallet2(w) => w.sweep_split_output(req).await,
        }
    }
    async fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> Result<Option<BuiltLock>> {
        match self {
            AnyWallet::Wallet2(w) => w.build_split_lock(split, amount).await,
        }
    }
    async fn relay_lock(&self, built: &BuiltLock) -> Result<LockReceipt> {
        match self {
            AnyWallet::Wallet2(w) => w.relay_lock(built).await,
        }
    }
    async fn own_outgoing_to_split(&self, split: &SplitAddress) -> Result<OwnOutgoing> {
        match self {
            AnyWallet::Wallet2(w) => w.own_outgoing_to_split(split).await,
        }
    }
    async fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> Result<Option<String>> {
        match self {
            AnyWallet::Wallet2(w) => w.sweep_confirmed(tx_hashes, min_conf).await,
        }
    }
}

/// One target-chain wallet per `asset_chain_tag`, keyed by the adapter's
/// single asset table: the run-time selection a swap driver uses.
#[derive(Debug)]
pub struct WalletSelector<W> {
    by_tag: BTreeMap<String, W>,
}

impl<W> Default for WalletSelector<W> {
    fn default() -> Self {
        WalletSelector { by_tag: BTreeMap::new() }
    }
}

impl<W> WalletSelector<W> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the wallet of one asset. Only tags of the asset table are accepted.
    pub fn insert(&mut self, chain_tag: &str, wallet: W) -> Result<()> {
        if crate::adapters::escrow_ed25519::asset_info(chain_tag).is_none() {
            return Err(err!(Config, "unknown asset_chain_tag {chain_tag}"));
        }
        self.by_tag.insert(chain_tag.into(), wallet);
        Ok(())
    }

    /// The wallet for an enabled asset; an unknown or disabled tag aborts
    /// (the SDK never guesses a chain).
    pub fn get(&self, chain_tag: &str) -> Result<&W> {
        crate::adapters::escrow_ed25519::enabled_asset(chain_tag)?;
        self.by_tag.get(chain_tag).ok_or_else(|| err!(Config, "no wallet configured for {chain_tag}"))
    }
}
