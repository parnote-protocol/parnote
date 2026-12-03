// SPDX-License-Identifier: MIT OR Apache-2.0
//! UniFFI record and enum types plus exhaustive-safe conversions to/from
//! `parnote-sdk-core`.

use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::pok::Pok,
    escrow::{AssetChainTag, Status, SwapTerms, T0Profile, ix::EscrowIxKind, state::EscrowState},
    hex,
    keys::external::Network,
    mirror::tail::Verified,
    note::{
        OwnedNote,
        burned::NoteSafety,
        receipt::{Origin, ReceiptReport},
    },
    rpc::{Caps, Endpoint, RouterConfig, RouterStats, api::Broadcast},
    solana::pubkey::Pubkey,
    swap::{
        engine::{Action, Outcome, Prepared},
        negotiation::{PartyOffer, PartyPoks},
        recovery::{Found, Plan},
        wal::{Role, UserConfirmation},
    },
    wallet::{
        BuiltLock, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress, SweepReceipt, SweepRequest,
    },
};

use crate::error::{FfiResult, ParnoteError};

pub(crate) fn parse_pubkey(s: &str) -> FfiResult<Pubkey> {
    Pubkey::from_base58(s).map_err(ParnoteError::from)
}

pub(crate) fn parse_hex_n<const N: usize>(s: &str) -> FfiResult<[u8; N]> {
    hex::decode_n::<N>(s).map_err(ParnoteError::from)
}

pub(crate) fn scalar_from_hex(s: &str) -> FfiResult<Scalar> {
    let b: [u8; 32] = parse_hex_n(s)?;
    Option::from(Scalar::from_canonical_bytes(b))
        .ok_or_else(|| ParnoteError::Crypto { message: "scalar is not canonical mod l".into() })
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiHttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiHttpResponse {
    pub status: u16,
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiEndpointConfig {
    pub url: String,
    pub wss_url: Option<String>,
    pub operator_id: String,
    /// Capability tags: `"quorum"`, `"bulk"`, `"gpa"`, `"wss"`, `"private"`.
    pub caps: Vec<String>,
    pub rps_cap: u32,
    pub daily_budget: Option<u64>,
    pub monthly_budget: Option<u64>,
    /// Optional Bearer authentication token (for scoped devnet soak gateways
    /// such as `sol-dev.parnote.org`). Never logged.
    pub bearer_token: Option<String>,
}

impl FfiEndpointConfig {
    pub(crate) fn to_core_endpoint(&self) -> FfiResult<Endpoint> {
        let tag_refs: Vec<&str> = self.caps.iter().map(String::as_str).collect();
        let caps = Caps::parse(&tag_refs).map_err(ParnoteError::from)?;
        let mut ep = Endpoint::new(&self.url, &self.operator_id, caps, self.rps_cap);
        ep.wss_url = self.wss_url.clone();
        ep.daily_budget = self.daily_budget;
        ep.monthly_budget = self.monthly_budget;
        Ok(ep)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiClientConfig {
    pub endpoints: Vec<FfiEndpointConfig>,
    /// Optional custom signed registry JSON URL (overrides default).
    pub registry_url: Option<String>,
    /// Base58 Ed25519 public key of the registry signer (required when
    /// `fetch_and_merge_registry` is called).
    pub registry_signer_pubkey: Option<String>,
    pub safety_allow_registry: bool,
    /// Accept loopback/private/plain-HTTP URLs (devnet and test harnesses only).
    pub allow_private_urls: bool,
    pub http_timeout_ms: u64,
    pub rent_ttl_ms: u64,
    pub max_cache_entries: u32,
}

impl FfiClientConfig {
    pub(crate) fn to_router_config(&self) -> RouterConfig {
        RouterConfig {
            rent_ttl_ms: if self.rent_ttl_ms == 0 { 600_000 } else { self.rent_ttl_ms },
            max_cache_entries: if self.max_cache_entries == 0 { 4096 } else { self.max_cache_entries as usize },
            safety_allow_registry: self.safety_allow_registry,
            allow_private_urls: self.allow_private_urls,
        }
    }
}

/// Devnet pin override parameters. Accepted ONLY when compiled with the
/// `devnet` Cargo feature; production builds reject `new_devnet` fail-closed.
/// Even with `devnet` enabled, `Router::verify_pins` still verifies both
/// programs on chain (`--final`, ELF length, ELF SHA-256, zero slack) before
/// minting a `VerifiedPins` witness.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiDevnetPinsConfig {
    pub pool_program_id: String,
    pub pool_elf_len: u32,
    pub pool_elf_sha256_hex: String,
    pub escrow_program_id: String,
    pub escrow_elf_len: u32,
    pub escrow_elf_sha256_hex: String,
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNetwork {
    MainnetBeta,
    Devnet,
}

impl From<FfiNetwork> for Network {
    fn from(n: FfiNetwork) -> Self {
        match n {
            FfiNetwork::MainnetBeta => Network::MainnetBeta,
            FfiNetwork::Devnet => Network::Devnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRole {
    Alice,
    Bob,
}

impl From<FfiRole> for Role {
    fn from(r: FfiRole) -> Self {
        match r {
            FfiRole::Alice => Role::Alice,
            FfiRole::Bob => Role::Bob,
        }
    }
}

impl From<Role> for FfiRole {
    fn from(r: Role) -> Self {
        match r {
            Role::Alice => FfiRole::Alice,
            Role::Bob => FfiRole::Bob,
            _ => FfiRole::Bob,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiT0Profile {
    Standard,
    MakerBobForSolTaker,
}

impl From<FfiT0Profile> for T0Profile {
    fn from(p: FfiT0Profile) -> Self {
        match p {
            FfiT0Profile::Standard => T0Profile::Standard,
            FfiT0Profile::MakerBobForSolTaker => T0Profile::MakerBobForSolTaker,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOpeningKind {
    OpenSwapPublic,
    CreateSwapShielded,
}

impl From<FfiOpeningKind> for EscrowIxKind {
    fn from(k: FfiOpeningKind) -> Self {
        match k {
            FfiOpeningKind::OpenSwapPublic => EscrowIxKind::OpenSwapPublic,
            FfiOpeningKind::CreateSwapShielded => EscrowIxKind::CreateSwap,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSwapStatus {
    Open,
    Ready,
    Claimed,
    Refunded,
    Punished,
    Cancelled,
    Unfunded,
    Unknown,
}

impl From<Status> for FfiSwapStatus {
    fn from(s: Status) -> Self {
        match s {
            Status::Open => FfiSwapStatus::Open,
            Status::Ready => FfiSwapStatus::Ready,
            Status::Claimed => FfiSwapStatus::Claimed,
            Status::Refunded => FfiSwapStatus::Refunded,
            Status::Punished => FfiSwapStatus::Punished,
            Status::Cancelled => FfiSwapStatus::Cancelled,
            Status::Unfunded => FfiSwapStatus::Unfunded,
            _ => FfiSwapStatus::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiEscrowIxKind {
    OpenSwapPublic,
    CreateSwap,
    FundSwapFromPool,
    CloseUnfunded,
    SetReady,
    Claim,
    Refund,
    Punish,
    CancelMutual,
    SettlePublic,
    SettleToPool,
    CloseSettledState,
    Unknown,
}

impl From<EscrowIxKind> for FfiEscrowIxKind {
    fn from(k: EscrowIxKind) -> Self {
        match k {
            EscrowIxKind::OpenSwapPublic => FfiEscrowIxKind::OpenSwapPublic,
            EscrowIxKind::CreateSwap => FfiEscrowIxKind::CreateSwap,
            EscrowIxKind::FundSwapFromPool => FfiEscrowIxKind::FundSwapFromPool,
            EscrowIxKind::CloseUnfunded => FfiEscrowIxKind::CloseUnfunded,
            EscrowIxKind::SetReady => FfiEscrowIxKind::SetReady,
            EscrowIxKind::Claim => FfiEscrowIxKind::Claim,
            EscrowIxKind::Refund => FfiEscrowIxKind::Refund,
            EscrowIxKind::Punish => FfiEscrowIxKind::Punish,
            EscrowIxKind::CancelMutual => FfiEscrowIxKind::CancelMutual,
            EscrowIxKind::SettlePublic => FfiEscrowIxKind::SettlePublic,
            EscrowIxKind::SettleToPool => FfiEscrowIxKind::SettleToPool,
            EscrowIxKind::CloseSettledState => FfiEscrowIxKind::CloseSettledState,
            _ => FfiEscrowIxKind::Unknown,
        }
    }
}

impl TryFrom<FfiEscrowIxKind> for EscrowIxKind {
    type Error = ParnoteError;
    fn try_from(k: FfiEscrowIxKind) -> FfiResult<Self> {
        Ok(match k {
            FfiEscrowIxKind::OpenSwapPublic => EscrowIxKind::OpenSwapPublic,
            FfiEscrowIxKind::CreateSwap => EscrowIxKind::CreateSwap,
            FfiEscrowIxKind::FundSwapFromPool => EscrowIxKind::FundSwapFromPool,
            FfiEscrowIxKind::CloseUnfunded => EscrowIxKind::CloseUnfunded,
            FfiEscrowIxKind::SetReady => EscrowIxKind::SetReady,
            FfiEscrowIxKind::Claim => EscrowIxKind::Claim,
            FfiEscrowIxKind::Refund => EscrowIxKind::Refund,
            FfiEscrowIxKind::Punish => EscrowIxKind::Punish,
            FfiEscrowIxKind::CancelMutual => EscrowIxKind::CancelMutual,
            FfiEscrowIxKind::SettlePublic => EscrowIxKind::SettlePublic,
            FfiEscrowIxKind::SettleToPool => EscrowIxKind::SettleToPool,
            FfiEscrowIxKind::CloseSettledState => EscrowIxKind::CloseSettledState,
            FfiEscrowIxKind::Unknown => return Err(ParnoteError::Refused { message: "unknown escrow ix kind".into() }),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSwapOutcome {
    AliceGotTarget,
    AliceGotSol,
    BobGotSol,
    BobSweptBack,
    BobNeverLocked,
    NeverOpened,
    AlicePunished,
    Renegotiate,
    Unknown,
}

impl From<Outcome> for FfiSwapOutcome {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::AliceGotTarget => FfiSwapOutcome::AliceGotTarget,
            Outcome::AliceGotSol => FfiSwapOutcome::AliceGotSol,
            Outcome::BobGotSol => FfiSwapOutcome::BobGotSol,
            Outcome::BobSweptBack => FfiSwapOutcome::BobSweptBack,
            Outcome::BobNeverLocked => FfiSwapOutcome::BobNeverLocked,
            Outcome::NeverOpened => FfiSwapOutcome::NeverOpened,
            Outcome::AlicePunished => FfiSwapOutcome::AlicePunished,
            Outcome::Renegotiate => FfiSwapOutcome::Renegotiate,
            _ => FfiSwapOutcome::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSwapAction {
    Wait { reason: String },
    NeedsUser { reason: String },
    Escrow { kind: FfiEscrowIxKind },
    Rebroadcast { kind: FfiEscrowIxKind, tx_count: u32 },
    Lock,
    RelayLock,
    ReconcileLock,
    Sweep,
    Done { outcome: FfiSwapOutcome },
    Unknown { detail: String },
}

impl From<&Action> for FfiSwapAction {
    fn from(a: &Action) -> Self {
        match a {
            Action::Wait(r) => FfiSwapAction::Wait { reason: (*r).into() },
            Action::NeedsUser(r) => FfiSwapAction::NeedsUser { reason: (*r).into() },
            Action::Escrow(k) => FfiSwapAction::Escrow { kind: (*k).into() },
            Action::Rebroadcast { kind, txs } => {
                FfiSwapAction::Rebroadcast { kind: (*kind).into(), tx_count: txs.len() as u32 }
            }
            Action::Lock => FfiSwapAction::Lock,
            Action::RelayLock => FfiSwapAction::RelayLock,
            Action::ReconcileLock => FfiSwapAction::ReconcileLock,
            Action::Sweep => FfiSwapAction::Sweep,
            Action::Done(o) => FfiSwapAction::Done { outcome: (*o).into() },
            other => FfiSwapAction::Unknown { detail: format!("{other:?}") },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSwapTerms {
    pub asset_chain_tag: String,
    pub alice_refund_auth: String,
    pub bob_claim_auth: String,
    pub s_a_hex: String,
    pub s_b_hex: String,
    pub u_a_hex: String,
    pub u_b_hex: String,
    pub alice_salt_hex: String,
    pub bob_salt_hex: String,
    pub zeph_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
}

impl FfiSwapTerms {
    pub(crate) fn to_core(&self) -> FfiResult<SwapTerms> {
        Ok(SwapTerms {
            asset_chain_tag: AssetChainTag::new(&self.asset_chain_tag).map_err(ParnoteError::from)?,
            alice_refund_auth: parse_pubkey(&self.alice_refund_auth)?,
            bob_claim_auth: parse_pubkey(&self.bob_claim_auth)?,
            S_a: parse_hex_n(&self.s_a_hex)?,
            S_b: parse_hex_n(&self.s_b_hex)?,
            U_a: parse_hex_n(&self.u_a_hex)?,
            U_b: parse_hex_n(&self.u_b_hex)?,
            alice_salt: parse_hex_n(&self.alice_salt_hex)?,
            bob_salt: parse_hex_n(&self.bob_salt_hex)?,
            zeph_height_hint: self.zeph_height_hint,
            payout_amount: self.payout_amount,
            claim_stipend: self.claim_stipend,
            target_amount: self.target_amount,
            t0: self.t0,
            t_ready_deadline: self.t_ready_deadline,
            t2: self.t2,
            claim_window: self.claim_window,
            target_min_conf: self.target_min_conf,
        })
    }

    pub(crate) fn from_core(t: &SwapTerms) -> Self {
        FfiSwapTerms {
            asset_chain_tag: t.asset_chain_tag.as_str().into(),
            alice_refund_auth: t.alice_refund_auth.to_base58(),
            bob_claim_auth: t.bob_claim_auth.to_base58(),
            s_a_hex: hex::encode(&t.S_a),
            s_b_hex: hex::encode(&t.S_b),
            u_a_hex: hex::encode(&t.U_a),
            u_b_hex: hex::encode(&t.U_b),
            alice_salt_hex: hex::encode(&t.alice_salt),
            bob_salt_hex: hex::encode(&t.bob_salt),
            zeph_height_hint: t.zeph_height_hint,
            payout_amount: t.payout_amount,
            claim_stipend: t.claim_stipend,
            target_amount: t.target_amount,
            t0: t.t0,
            t_ready_deadline: t.t_ready_deadline,
            t2: t.t2,
            claim_window: t.claim_window,
            target_min_conf: t.target_min_conf,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiPartyOffer {
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
}

impl From<PartyOffer> for FfiPartyOffer {
    fn from(o: PartyOffer) -> Self {
        FfiPartyOffer {
            spend_pub_hex: hex::encode(&o.spend_pub),
            view_pub_hex: hex::encode(&o.view_pub),
            salt_hex: hex::encode(&o.salt),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiPartyPoks {
    pub spend_pok_hex: String,
    pub view_pok_hex: String,
}

impl FfiPartyPoks {
    pub(crate) fn from_core(p: &PartyPoks) -> Self {
        let mut sb = [0u8; 64];
        sb[..32].copy_from_slice(&p.spend.k_pub);
        sb[32..].copy_from_slice(&p.spend.z);
        let mut vb = [0u8; 64];
        vb[..32].copy_from_slice(&p.view.k_pub);
        vb[32..].copy_from_slice(&p.view.z);
        FfiPartyPoks { spend_pok_hex: hex::encode(&sb), view_pok_hex: hex::encode(&vb) }
    }

    pub(crate) fn to_core(&self) -> FfiResult<PartyPoks> {
        let sb: [u8; 64] = parse_hex_n(&self.spend_pok_hex)?;
        let vb: [u8; 64] = parse_hex_n(&self.view_pok_hex)?;
        Ok(PartyPoks {
            spend: Pok { k_pub: sb[..32].try_into().expect("32"), z: sb[32..].try_into().expect("32") },
            view: Pok { k_pub: vb[..32].try_into().expect("32"), z: vb[32..].try_into().expect("32") },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSplitAddress {
    pub prefix: u64,
    pub spend_hex: String,
    pub view_hex: String,
    pub address: String,
}

impl FfiSplitAddress {
    pub(crate) fn from_core(s: &SplitAddress) -> Self {
        FfiSplitAddress {
            prefix: s.prefix,
            spend_hex: hex::encode(&s.spend),
            view_hex: hex::encode(&s.view),
            address: s.address.clone(),
        }
    }

    pub(crate) fn to_core(&self) -> FfiResult<SplitAddress> {
        Ok(SplitAddress {
            prefix: self.prefix,
            spend: parse_hex_n(&self.spend_hex)?,
            view: parse_hex_n(&self.view_hex)?,
            address: self.address.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiLockCheckRequest {
    pub split: FfiSplitAddress,
    pub view_key_hex: String,
    pub asset_type: String,
    pub target_amount: u64,
    pub target_min_conf: u32,
    pub zeph_height_hint: u64,
    pub bound_tx_hash: Option<String>,
    pub bound_output_key: Option<String>,
}

impl FfiLockCheckRequest {
    pub(crate) fn from_core(r: &LockCheckRequest) -> Self {
        FfiLockCheckRequest {
            split: FfiSplitAddress::from_core(&r.split),
            view_key_hex: hex::encode(&r.view_key.to_bytes()),
            asset_type: r.asset_type.clone(),
            target_amount: r.target_amount,
            target_min_conf: r.target_min_conf,
            zeph_height_hint: r.zeph_height_hint,
            bound_tx_hash: r.bound.as_ref().map(|(h, _)| h.clone()),
            bound_output_key: r.bound.as_ref().map(|(_, k)| k.clone()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn to_core(&self) -> FfiResult<LockCheckRequest> {
        let bound = match (&self.bound_tx_hash, &self.bound_output_key) {
            (Some(h), Some(k)) => Some((h.clone(), k.clone())),
            _ => None,
        };
        Ok(LockCheckRequest {
            split: self.split.to_core()?,
            view_key: scalar_from_hex(&self.view_key_hex)?,
            asset_type: self.asset_type.clone(),
            target_amount: self.target_amount,
            target_min_conf: self.target_min_conf,
            zeph_height_hint: self.zeph_height_hint,
            bound,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLockVerdict {
    NotFound,
    Pending { tx_hash: String, confirmations: u64 },
    Confirmed { tx_hash: String, output_key: String, amount: u64 },
    Rejected { reasons: Vec<String> },
}

impl From<FfiLockVerdict> for LockVerdict {
    fn from(v: FfiLockVerdict) -> Self {
        match v {
            FfiLockVerdict::NotFound => LockVerdict::NotFound,
            FfiLockVerdict::Pending { tx_hash, confirmations } => LockVerdict::Pending { tx_hash, confirmations },
            FfiLockVerdict::Confirmed { tx_hash, output_key, amount } => {
                LockVerdict::Confirmed { tx_hash, output_key, amount }
            }
            FfiLockVerdict::Rejected { reasons } => LockVerdict::Rejected { reasons },
        }
    }
}

impl From<&LockVerdict> for FfiLockVerdict {
    fn from(v: &LockVerdict) -> Self {
        match v {
            LockVerdict::NotFound => FfiLockVerdict::NotFound,
            LockVerdict::Pending { tx_hash, confirmations } => {
                FfiLockVerdict::Pending { tx_hash: tx_hash.clone(), confirmations: *confirmations }
            }
            LockVerdict::Confirmed { tx_hash, output_key, amount } => {
                FfiLockVerdict::Confirmed { tx_hash: tx_hash.clone(), output_key: output_key.clone(), amount: *amount }
            }
            LockVerdict::Rejected { reasons } => FfiLockVerdict::Rejected { reasons: reasons.clone() },
            other => FfiLockVerdict::Rejected { reasons: vec![format!("unknown verdict: {other:?}")] },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiLockReceipt {
    pub tx_hash: String,
    pub fee: u64,
}

impl From<FfiLockReceipt> for LockReceipt {
    fn from(r: FfiLockReceipt) -> Self {
        LockReceipt { tx_hash: r.tx_hash, fee: r.fee }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiBuiltLock {
    pub tx_hash: String,
    pub tx_metadata: Vec<u8>,
    pub fee: u64,
}

impl From<FfiBuiltLock> for BuiltLock {
    fn from(b: FfiBuiltLock) -> Self {
        BuiltLock { tx_hash: b.tx_hash, tx_metadata: b.tx_metadata, fee: b.fee }
    }
}

impl From<&BuiltLock> for FfiBuiltLock {
    fn from(b: &BuiltLock) -> Self {
        FfiBuiltLock { tx_hash: b.tx_hash.clone(), tx_metadata: b.tx_metadata.clone(), fee: b.fee }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOwnOutgoing {
    Found { tx_hash: String },
    NotFound,
    Unknown,
}

impl From<FfiOwnOutgoing> for OwnOutgoing {
    fn from(o: FfiOwnOutgoing) -> Self {
        match o {
            FfiOwnOutgoing::Found { tx_hash } => OwnOutgoing::Found { tx_hash },
            FfiOwnOutgoing::NotFound => OwnOutgoing::NotFound,
            FfiOwnOutgoing::Unknown => OwnOutgoing::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSweepRequest {
    pub split: FfiSplitAddress,
    pub spend_key_hex: String,
    pub view_key_hex: String,
    pub asset_type: String,
    pub restore_height: u64,
    pub destination: String,
}

impl FfiSweepRequest {
    pub(crate) fn from_core(r: &SweepRequest) -> Self {
        FfiSweepRequest {
            split: FfiSplitAddress::from_core(&r.split),
            spend_key_hex: hex::encode(&r.spend_key.to_bytes()),
            view_key_hex: hex::encode(&r.view_key.to_bytes()),
            asset_type: r.asset_type.clone(),
            restore_height: r.restore_height,
            destination: r.destination.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSweepReceipt {
    pub tx_hashes: Vec<String>,
    pub amount: u64,
    pub fee: u64,
    pub remaining_balance: Option<u64>,
}

impl From<FfiSweepReceipt> for SweepReceipt {
    fn from(r: FfiSweepReceipt) -> Self {
        SweepReceipt { tx_hashes: r.tx_hashes, amount: r.amount, fee: r.fee, remaining_balance: r.remaining_balance }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiFeeDisclosure {
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
    pub payout_lamports: u64,
    pub deployer_fee_lamports: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTailVerified {
    Head,
    Prefix { count: u64 },
    Unknown,
}

impl From<Verified> for FfiTailVerified {
    fn from(v: Verified) -> Self {
        match v {
            Verified::Head => FfiTailVerified::Head,
            Verified::Prefix(n) => FfiTailVerified::Prefix { count: n as u64 },
            _ => FfiTailVerified::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncSummary {
    pub records_applied: u64,
    pub new_notes_found: u64,
    pub burned_unsafe_found: u64,
    pub next_leaf_index: u64,
    pub last_slot: u64,
    pub accumulator_hex: String,
    pub verified: FfiTailVerified,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiShieldedBalance {
    pub spendable_lamports: u64,
    pub unspent_note_count: u32,
    pub burned_unsafe_count: u32,
    pub next_leaf_index: u64,
    pub last_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoteSafety {
    Credited,
    BurnedUnsafe,
    Unknown,
}

impl From<NoteSafety> for FfiNoteSafety {
    fn from(s: NoteSafety) -> Self {
        match s {
            NoteSafety::Credited => FfiNoteSafety::Credited,
            NoteSafety::BurnedUnsafe => FfiNoteSafety::BurnedUnsafe,
            _ => FfiNoteSafety::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiOwnedNote {
    pub amount: u64,
    pub key_index: u32,
    pub leaf_index: u64,
    pub commitment_hex: String,
    pub safety: FfiNoteSafety,
}

impl FfiOwnedNote {
    pub(crate) fn from_core(n: &OwnedNote, safety: NoteSafety) -> Self {
        FfiOwnedNote {
            amount: n.opening.amount,
            key_index: n.key_index,
            leaf_index: n.leaf_index,
            commitment_hex: hex::encode(&n.cm),
            safety: safety.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSignedTransaction {
    pub wire_bytes: Vec<u8>,
    pub signature_b58: String,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiBroadcastResult {
    pub acks: Vec<String>,
    pub mismatched: Vec<String>,
    pub failed: Vec<String>,
}

impl From<Broadcast> for FfiBroadcastResult {
    fn from(b: Broadcast) -> Self {
        FfiBroadcastResult { acks: b.acks, mismatched: b.mismatched, failed: b.failed }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSubscriptionMode {
    WsConnected { url: String },
    PollingFallback { interval_ms: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRegistrySummary {
    pub sequence: u64,
    pub expires_at: i64,
    pub nodes_merged: u32,
    pub confirmed_pins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRouterStats {
    pub cache_hits: u64,
    pub cache_inserts: u64,
    pub failovers: u64,
    pub rate_limited: u64,
}

impl From<RouterStats> for FfiRouterStats {
    fn from(s: RouterStats) -> Self {
        FfiRouterStats {
            cache_hits: s.cache_hits,
            cache_inserts: s.cache_inserts,
            failovers: s.failovers,
            rate_limited: s.rate_limited,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiEndpointCallCount {
    pub url: String,
    pub calls: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiDisclosedNoteInput {
    pub created_in_sig_b58: String,
    pub leaf_index: u64,
    pub amount: u64,
    pub blind_hex: String,
    pub key_index: u32,
    pub include_ct_disclosure: bool,
    pub view_account: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiDisclosedDummyInput {
    pub spent_in_sig_b58: String,
    pub nonce_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiOriginReceiptRequest {
    pub target_sig_b58: String,
    pub target_event: u32,
    pub notes: Vec<FfiDisclosedNoteInput>,
    pub dummies: Vec<FfiDisclosedDummyInput>,
    /// Optional 32-byte verifier challenge hex (allowed ONLY when
    /// `sign_with_depositor_main_key` is true).
    pub challenge_hex: Option<String>,
    pub sign_with_depositor_main_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptOrigin {
    pub deposit_sig_b58: String,
    pub depositor_pubkey: String,
    pub public_in: u64,
}

impl From<&Origin> for FfiReceiptOrigin {
    fn from(o: &Origin) -> Self {
        FfiReceiptOrigin {
            deposit_sig_b58: bs58::encode(o.deposit).into_string(),
            depositor_pubkey: o.depositor.to_base58(),
            public_in: o.public_in,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptReport {
    pub target_sig_b58: String,
    pub target_public_out: u64,
    pub origins: Vec<FfiReceiptOrigin>,
    pub fully_covered: bool,
    pub undisclosed_count: u32,
    pub origins_public_in_str: String,
    pub traced_fees_str: String,
    pub conservation_checked: bool,
    pub attested_by: Option<String>,
    pub attestation_covers_all: bool,
}

impl From<ReceiptReport> for FfiReceiptReport {
    fn from(r: ReceiptReport) -> Self {
        FfiReceiptReport {
            target_sig_b58: bs58::encode(r.target.signature).into_string(),
            target_public_out: r.totals.target_public_out,
            origins: r.origins.iter().map(FfiReceiptOrigin::from).collect(),
            fully_covered: r.fully_covered,
            undisclosed_count: r.undisclosed.len() as u32,
            origins_public_in_str: r.totals.origins_public_in.to_string(),
            traced_fees_str: r.totals.traced_fees.to_string(),
            conservation_checked: r.totals.conservation_checked,
            attested_by: r.attested_by.map(|p| p.to_base58()),
            attestation_covers_all: r.attestation_covers_all,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRecoveryPlan {
    Sweep { request: FfiSweepRequest },
    Live { role: FfiRole, status: FfiSwapStatus, own_spend_ok: bool },
    Settle,
    Nothing,
    Unknown,
}

impl From<Plan> for FfiRecoveryPlan {
    fn from(p: Plan) -> Self {
        match p {
            Plan::Sweep(req) => FfiRecoveryPlan::Sweep { request: FfiSweepRequest::from_core(&req) },
            Plan::Live { role, status, own_spend_ok } => {
                FfiRecoveryPlan::Live { role: role.into(), status: status.into(), own_spend_ok }
            }
            Plan::Settle => FfiRecoveryPlan::Settle,
            Plan::Nothing => FfiRecoveryPlan::Nothing,
            _ => FfiRecoveryPlan::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiFoundSwap {
    pub role: FfiRole,
    pub key_index: u32,
    pub auth_pubkey: String,
    pub state_address: String,
    pub status: FfiSwapStatus,
    pub vault_settled: bool,
    pub asset_chain_tag: String,
    pub zeph_height_hint: u64,
    /// Raw 400-byte or 216-byte on-chain `EscrowState` bytes for exact
    /// lossless handoff to `recover_bob_swap_terms` and `recover_swap_session`.
    pub raw_state_bytes: Vec<u8>,
    pub plan: FfiRecoveryPlan,
}

impl FfiFoundSwap {
    pub(crate) fn from_core(f: &Found, raw_state_bytes: Vec<u8>, plan: Plan) -> Self {
        let hint = match &f.state {
            EscrowState::Full(full) => full.zeph_height_hint,
            EscrowState::Settled(s) => s.zeph_height_hint,
            _ => 0,
        };
        FfiFoundSwap {
            role: f.role.into(),
            key_index: f.key_index,
            auth_pubkey: f.auth.to_base58(),
            state_address: f.state_address.to_base58(),
            status: f.state.status().into(),
            vault_settled: f.state.vault_settled(),
            asset_chain_tag: f.state.asset_chain_tag().as_str().into(),
            zeph_height_hint: hint,
            raw_state_bytes,
            plan: plan.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiUserConfirmation {
    RefundFromReadyWithoutFullTimer,
}

impl From<FfiUserConfirmation> for UserConfirmation {
    fn from(c: FfiUserConfirmation) -> Self {
        match c {
            FfiUserConfirmation::RefundFromReadyWithoutFullTimer => UserConfirmation::RefundFromReadyWithoutFullTimer,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCreateSwapParams {
    pub role: FfiRole,
    pub terms: FfiSwapTerms,
    pub key_index: u32,
    pub opening: Option<FfiOpeningKind>,
    pub t0_profile: FfiT0Profile,
    /// Target-chain receive address for sweeps.
    pub target_destination: String,
    /// Solana destination pubkey for `settle_public`.
    pub settle_destination: String,
    /// Path to encrypted WAL file (if `None`, uses in-memory WAL for ephemeral
    /// tests only; production mobile hosts MUST supply `wal_path`).
    pub wal_path: Option<String>,
    /// Optional separate path for the MAC-ed WAL `.head` file (excluded from
    /// device backups). Ignored when a `WalHeadStore` callback is supplied.
    pub head_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiResumeSwapParams {
    pub swap_id_hex: String,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: FfiT0Profile,
    pub wal_path: String,
    pub head_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRecoverSwapParams {
    pub found: FfiFoundSwap,
    /// Optional candidate target-chain amounts for Bob's `R3-C-I-1`
    /// `recover_terms` check against `full.terms_hash`. When empty for Bob,
    /// the SDK queries `two_phase.incoming_amounts_for_split(...)` if available.
    pub candidate_amounts: Vec<u64>,
    /// Maximum `target_min_conf` searched by `recover_terms` (defaults to 200).
    pub max_conf: u32,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: FfiT0Profile,
    pub wal_path: Option<String>,
    pub head_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiStepResult {
    pub action: FfiSwapAction,
    pub tx_signature_b58: Option<String>,
    pub lock_tx_hash: Option<String>,
    pub sweep_tx_hashes: Vec<String>,
    pub recovered_full_terms: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPreparedStep {
    Escrow { kind: FfiEscrowIxKind, ix_count: u32, cu_limit: Option<u32>, max_total_lamports: u64 },
    Lock { split: FfiSplitAddress, amount: u64 },
    RelayLock { tx_hash: String, tx_metadata: Vec<u8> },
    Sweep { request: FfiSweepRequest },
    Unknown,
}

impl From<&Prepared> for FfiPreparedStep {
    fn from(p: &Prepared) -> Self {
        match p {
            Prepared::Escrow { kind, ixs, cu_limit, fee_policy } => FfiPreparedStep::Escrow {
                kind: (*kind).into(),
                ix_count: ixs.len() as u32,
                cu_limit: *cu_limit,
                max_total_lamports: fee_policy.max_total_lamports,
            },
            Prepared::Lock { split, amount } => {
                FfiPreparedStep::Lock { split: FfiSplitAddress::from_core(split), amount: *amount }
            }
            Prepared::RelayLock { tx_hash, tx_metadata } => {
                FfiPreparedStep::RelayLock { tx_hash: tx_hash.clone(), tx_metadata: tx_metadata.clone() }
            }
            Prepared::Sweep(req) => FfiPreparedStep::Sweep { request: FfiSweepRequest::from_core(req) },
            _ => FfiPreparedStep::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCosignRequest {
    pub message_bytes: Vec<u8>,
    pub own_blockhash_b58: String,
    pub now_lo: i64,
    pub now_hi: i64,
    pub max_fee_lamports: u64,
    pub conflicting_self_spend_confirmations: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCosignResult {
    pub signature_bytes: Vec<u8>,
    pub signer_pubkey: String,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiDecodedShieldedAddress {
    pub owner_pk_hex: String,
    pub view_pub_hex: String,
}
