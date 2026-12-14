// SPDX-License-Identifier: MIT OR Apache-2.0
//! UniFFI records and enums mapped cleanly to `parnote_ffi_common::types`,
//! with redacted `Debug` and `Drop` zeroization on secret-bearing DTOs (`P32-C-P2-2`).

use parnote_ffi_common::types::*;
use zeroize::Zeroize;

/// Heap-zeroized string wrapper mapped transparently to `String` across UniFFI
/// (`P32-C-P2-2`), giving every secret-bearing `uniffi::Record`/`uniffi::Enum`
/// automatic `Drop` zeroization without violating `uniffi`'s field-move lowering.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(pub String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn into_inner(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl core::ops::Deref for SecretString {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        SecretString(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        SecretString(s.to_owned())
    }
}

impl core::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

uniffi::custom_type!(SecretString, String, {
    try_lift: |val| Ok(SecretString(val)),
    lower: |obj| obj.into_inner(),
});

/// Heap-zeroized byte buffer mapped transparently to `Vec<u8>` across UniFFI
/// (`P32-C-P2-2`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBytes(pub Vec<u8>);

impl SecretBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl core::ops::Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(v: Vec<u8>) -> Self {
        SecretBytes(v)
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "<redacted {} bytes>", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

uniffi::custom_type!(SecretBytes, Vec<u8>, {
    try_lift: |val| Ok(SecretBytes(val)),
    lower: |obj| obj.into_inner(),
});

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHttpHeader {
    pub name: String,
    pub value: SecretString,
}

impl core::fmt::Debug for FfiHttpHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let val = if self.name.eq_ignore_ascii_case("authorization") { "<redacted>" } else { self.value.as_str() };
        f.debug_struct("FfiHttpHeader").field("name", &self.name).field("value", &val).finish()
    }
}

impl From<CommonHttpHeader> for FfiHttpHeader {
    fn from(mut h: CommonHttpHeader) -> Self {
        FfiHttpHeader { name: std::mem::take(&mut h.name), value: SecretString(std::mem::take(&mut h.value)) }
    }
}

impl From<FfiHttpHeader> for CommonHttpHeader {
    fn from(h: FfiHttpHeader) -> Self {
        CommonHttpHeader { name: h.name, value: h.value.into_inner() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiHttpResponse {
    pub status: u16,
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

impl From<FfiHttpResponse> for CommonHttpResponse {
    fn from(r: FfiHttpResponse) -> Self {
        CommonHttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body }
    }
}

impl From<CommonHttpResponse> for FfiHttpResponse {
    fn from(r: CommonHttpResponse) -> Self {
        FfiHttpResponse { status: r.status, retry_after_s: r.retry_after_s, body: r.body }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEndpointConfig {
    pub url: String,
    pub wss_url: Option<String>,
    pub operator_id: String,
    pub caps: Vec<String>,
    pub rps_cap: u32,
    pub daily_budget: Option<u64>,
    pub monthly_budget: Option<u64>,
    pub bearer_token: Option<SecretString>,
}

impl core::fmt::Debug for FfiEndpointConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiEndpointConfig")
            .field("url", &self.url)
            .field("wss_url", &self.wss_url)
            .field("operator_id", &self.operator_id)
            .field("caps", &self.caps)
            .field("rps_cap", &self.rps_cap)
            .field("daily_budget", &self.daily_budget)
            .field("monthly_budget", &self.monthly_budget)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl From<FfiEndpointConfig> for CommonEndpointConfig {
    fn from(e: FfiEndpointConfig) -> Self {
        CommonEndpointConfig {
            url: e.url,
            wss_url: e.wss_url,
            operator_id: e.operator_id,
            caps: e.caps,
            rps_cap: e.rps_cap,
            daily_budget: e.daily_budget,
            monthly_budget: e.monthly_budget,
            bearer_token: e.bearer_token.map(SecretString::into_inner),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiClientConfig {
    pub endpoints: Vec<FfiEndpointConfig>,
    pub registry_url: Option<String>,
    pub registry_signer_pubkey: Option<String>,
    pub safety_allow_registry: bool,
    pub allow_private_urls: bool,
    pub http_timeout_ms: u64,
    pub rent_ttl_ms: u64,
    pub max_cache_entries: u32,
    pub burned_keys_path: Option<String>,
    pub key_allocator_path: Option<String>,
}

impl From<FfiClientConfig> for CommonClientConfig {
    fn from(c: FfiClientConfig) -> Self {
        CommonClientConfig {
            endpoints: c.endpoints.into_iter().map(Into::into).collect(),
            registry_url: c.registry_url,
            registry_signer_pubkey: c.registry_signer_pubkey,
            safety_allow_registry: c.safety_allow_registry,
            allow_private_urls: c.allow_private_urls,
            http_timeout_ms: c.http_timeout_ms,
            rent_ttl_ms: c.rent_ttl_ms,
            max_cache_entries: c.max_cache_entries,
            burned_keys_path: c.burned_keys_path,
            key_allocator_path: c.key_allocator_path,
        }
    }
}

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

impl From<FfiDevnetPinsConfig> for CommonDevnetPinsConfig {
    fn from(p: FfiDevnetPinsConfig) -> Self {
        CommonDevnetPinsConfig {
            pool_program_id: p.pool_program_id,
            pool_elf_len: p.pool_elf_len,
            pool_elf_sha256_hex: p.pool_elf_sha256_hex,
            escrow_program_id: p.escrow_program_id,
            escrow_elf_len: p.escrow_elf_len,
            escrow_elf_sha256_hex: p.escrow_elf_sha256_hex,
            deployer_fee_bps: p.deployer_fee_bps,
            deployer_fee_recipient: p.deployer_fee_recipient,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNetwork {
    MainnetBeta,
    Devnet,
}

impl From<FfiNetwork> for CommonNetwork {
    fn from(n: FfiNetwork) -> Self {
        match n {
            FfiNetwork::MainnetBeta => CommonNetwork::MainnetBeta,
            FfiNetwork::Devnet => CommonNetwork::Devnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRole {
    Alice,
    Bob,
}

impl From<FfiRole> for CommonRole {
    fn from(r: FfiRole) -> Self {
        match r {
            FfiRole::Alice => CommonRole::Alice,
            FfiRole::Bob => CommonRole::Bob,
        }
    }
}

impl From<CommonRole> for FfiRole {
    fn from(r: CommonRole) -> Self {
        match r {
            CommonRole::Alice => FfiRole::Alice,
            CommonRole::Bob => FfiRole::Bob,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiT0Profile {
    Standard,
    MakerBobForSolTaker,
}

impl From<FfiT0Profile> for CommonT0Profile {
    fn from(p: FfiT0Profile) -> Self {
        match p {
            FfiT0Profile::Standard => CommonT0Profile::Standard,
            FfiT0Profile::MakerBobForSolTaker => CommonT0Profile::MakerBobForSolTaker,
        }
    }
}

impl From<CommonT0Profile> for FfiT0Profile {
    fn from(p: CommonT0Profile) -> Self {
        match p {
            CommonT0Profile::Standard => FfiT0Profile::Standard,
            CommonT0Profile::MakerBobForSolTaker => FfiT0Profile::MakerBobForSolTaker,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOpeningKind {
    OpenSwapPublic,
    CreateSwapShielded,
}

impl From<FfiOpeningKind> for CommonOpeningKind {
    fn from(k: FfiOpeningKind) -> Self {
        match k {
            FfiOpeningKind::OpenSwapPublic => CommonOpeningKind::OpenSwapPublic,
            FfiOpeningKind::CreateSwapShielded => CommonOpeningKind::CreateSwapShielded,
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

impl From<CommonSwapStatus> for FfiSwapStatus {
    fn from(s: CommonSwapStatus) -> Self {
        match s {
            CommonSwapStatus::Open => FfiSwapStatus::Open,
            CommonSwapStatus::Ready => FfiSwapStatus::Ready,
            CommonSwapStatus::Claimed => FfiSwapStatus::Claimed,
            CommonSwapStatus::Refunded => FfiSwapStatus::Refunded,
            CommonSwapStatus::Punished => FfiSwapStatus::Punished,
            CommonSwapStatus::Cancelled => FfiSwapStatus::Cancelled,
            CommonSwapStatus::Unfunded => FfiSwapStatus::Unfunded,
            CommonSwapStatus::Unknown => FfiSwapStatus::Unknown,
        }
    }
}

impl From<FfiSwapStatus> for CommonSwapStatus {
    fn from(s: FfiSwapStatus) -> Self {
        match s {
            FfiSwapStatus::Open => CommonSwapStatus::Open,
            FfiSwapStatus::Ready => CommonSwapStatus::Ready,
            FfiSwapStatus::Claimed => CommonSwapStatus::Claimed,
            FfiSwapStatus::Refunded => CommonSwapStatus::Refunded,
            FfiSwapStatus::Punished => CommonSwapStatus::Punished,
            FfiSwapStatus::Cancelled => CommonSwapStatus::Cancelled,
            FfiSwapStatus::Unfunded => CommonSwapStatus::Unfunded,
            FfiSwapStatus::Unknown => CommonSwapStatus::Unknown,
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

impl From<CommonEscrowIxKind> for FfiEscrowIxKind {
    fn from(k: CommonEscrowIxKind) -> Self {
        match k {
            CommonEscrowIxKind::OpenSwapPublic => FfiEscrowIxKind::OpenSwapPublic,
            CommonEscrowIxKind::CreateSwap => FfiEscrowIxKind::CreateSwap,
            CommonEscrowIxKind::FundSwapFromPool => FfiEscrowIxKind::FundSwapFromPool,
            CommonEscrowIxKind::CloseUnfunded => FfiEscrowIxKind::CloseUnfunded,
            CommonEscrowIxKind::SetReady => FfiEscrowIxKind::SetReady,
            CommonEscrowIxKind::Claim => FfiEscrowIxKind::Claim,
            CommonEscrowIxKind::Refund => FfiEscrowIxKind::Refund,
            CommonEscrowIxKind::Punish => FfiEscrowIxKind::Punish,
            CommonEscrowIxKind::CancelMutual => FfiEscrowIxKind::CancelMutual,
            CommonEscrowIxKind::SettlePublic => FfiEscrowIxKind::SettlePublic,
            CommonEscrowIxKind::SettleToPool => FfiEscrowIxKind::SettleToPool,
            CommonEscrowIxKind::CloseSettledState => FfiEscrowIxKind::CloseSettledState,
            CommonEscrowIxKind::Unknown => FfiEscrowIxKind::Unknown,
        }
    }
}

impl From<FfiEscrowIxKind> for CommonEscrowIxKind {
    fn from(k: FfiEscrowIxKind) -> Self {
        match k {
            FfiEscrowIxKind::OpenSwapPublic => CommonEscrowIxKind::OpenSwapPublic,
            FfiEscrowIxKind::CreateSwap => CommonEscrowIxKind::CreateSwap,
            FfiEscrowIxKind::FundSwapFromPool => CommonEscrowIxKind::FundSwapFromPool,
            FfiEscrowIxKind::CloseUnfunded => CommonEscrowIxKind::CloseUnfunded,
            FfiEscrowIxKind::SetReady => CommonEscrowIxKind::SetReady,
            FfiEscrowIxKind::Claim => CommonEscrowIxKind::Claim,
            FfiEscrowIxKind::Refund => CommonEscrowIxKind::Refund,
            FfiEscrowIxKind::Punish => CommonEscrowIxKind::Punish,
            FfiEscrowIxKind::CancelMutual => CommonEscrowIxKind::CancelMutual,
            FfiEscrowIxKind::SettlePublic => CommonEscrowIxKind::SettlePublic,
            FfiEscrowIxKind::SettleToPool => CommonEscrowIxKind::SettleToPool,
            FfiEscrowIxKind::CloseSettledState => CommonEscrowIxKind::CloseSettledState,
            FfiEscrowIxKind::Unknown => CommonEscrowIxKind::Unknown,
        }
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

impl From<CommonSwapOutcome> for FfiSwapOutcome {
    fn from(o: CommonSwapOutcome) -> Self {
        match o {
            CommonSwapOutcome::AliceGotTarget => FfiSwapOutcome::AliceGotTarget,
            CommonSwapOutcome::AliceGotSol => FfiSwapOutcome::AliceGotSol,
            CommonSwapOutcome::BobGotSol => FfiSwapOutcome::BobGotSol,
            CommonSwapOutcome::BobSweptBack => FfiSwapOutcome::BobSweptBack,
            CommonSwapOutcome::BobNeverLocked => FfiSwapOutcome::BobNeverLocked,
            CommonSwapOutcome::NeverOpened => FfiSwapOutcome::NeverOpened,
            CommonSwapOutcome::AlicePunished => FfiSwapOutcome::AlicePunished,
            CommonSwapOutcome::Renegotiate => FfiSwapOutcome::Renegotiate,
            CommonSwapOutcome::Unknown => FfiSwapOutcome::Unknown,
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

impl From<CommonSwapAction> for FfiSwapAction {
    fn from(a: CommonSwapAction) -> Self {
        match a {
            CommonSwapAction::Wait { reason } => FfiSwapAction::Wait { reason },
            CommonSwapAction::NeedsUser { reason } => FfiSwapAction::NeedsUser { reason },
            CommonSwapAction::Escrow { kind } => FfiSwapAction::Escrow { kind: kind.into() },
            CommonSwapAction::Rebroadcast { kind, tx_count } => {
                FfiSwapAction::Rebroadcast { kind: kind.into(), tx_count }
            }
            CommonSwapAction::Lock => FfiSwapAction::Lock,
            CommonSwapAction::RelayLock => FfiSwapAction::RelayLock,
            CommonSwapAction::ReconcileLock => FfiSwapAction::ReconcileLock,
            CommonSwapAction::Sweep => FfiSwapAction::Sweep,
            CommonSwapAction::Done { outcome } => FfiSwapAction::Done { outcome: outcome.into() },
            CommonSwapAction::Unknown { detail } => FfiSwapAction::Unknown { detail },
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
    /// Opaque integrator identifier bound in `terms_hash` (`0` = none, the
    /// default when omitted; every value is valid).
    #[uniffi(default = 0)]
    pub integrator_id: u32,
}

impl From<FfiSwapTerms> for CommonSwapTerms {
    fn from(t: FfiSwapTerms) -> Self {
        CommonSwapTerms {
            asset_chain_tag: t.asset_chain_tag,
            alice_refund_auth: t.alice_refund_auth,
            bob_claim_auth: t.bob_claim_auth,
            s_a_hex: t.s_a_hex,
            s_b_hex: t.s_b_hex,
            u_a_hex: t.u_a_hex,
            u_b_hex: t.u_b_hex,
            alice_salt_hex: t.alice_salt_hex,
            bob_salt_hex: t.bob_salt_hex,
            zeph_height_hint: t.zeph_height_hint,
            payout_amount: t.payout_amount,
            claim_stipend: t.claim_stipend,
            target_amount: t.target_amount,
            t0: t.t0,
            t_ready_deadline: t.t_ready_deadline,
            t2: t.t2,
            claim_window: t.claim_window,
            target_min_conf: t.target_min_conf,
            integrator_id: t.integrator_id,
        }
    }
}

impl From<CommonSwapTerms> for FfiSwapTerms {
    fn from(t: CommonSwapTerms) -> Self {
        FfiSwapTerms {
            asset_chain_tag: t.asset_chain_tag,
            alice_refund_auth: t.alice_refund_auth,
            bob_claim_auth: t.bob_claim_auth,
            s_a_hex: t.s_a_hex,
            s_b_hex: t.s_b_hex,
            u_a_hex: t.u_a_hex,
            u_b_hex: t.u_b_hex,
            alice_salt_hex: t.alice_salt_hex,
            bob_salt_hex: t.bob_salt_hex,
            zeph_height_hint: t.zeph_height_hint,
            payout_amount: t.payout_amount,
            claim_stipend: t.claim_stipend,
            target_amount: t.target_amount,
            t0: t.t0,
            t_ready_deadline: t.t_ready_deadline,
            t2: t.t2,
            claim_window: t.claim_window,
            target_min_conf: t.target_min_conf,
            integrator_id: t.integrator_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiPartyOffer {
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
}

impl From<CommonPartyOffer> for FfiPartyOffer {
    fn from(o: CommonPartyOffer) -> Self {
        FfiPartyOffer { spend_pub_hex: o.spend_pub_hex, view_pub_hex: o.view_pub_hex, salt_hex: o.salt_hex }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiPartyPoks {
    pub spend_pok_hex: String,
    pub view_pok_hex: String,
}

impl From<CommonPartyPoks> for FfiPartyPoks {
    fn from(p: CommonPartyPoks) -> Self {
        FfiPartyPoks { spend_pok_hex: p.spend_pok_hex, view_pok_hex: p.view_pok_hex }
    }
}

impl From<FfiPartyPoks> for CommonPartyPoks {
    fn from(p: FfiPartyPoks) -> Self {
        CommonPartyPoks { spend_pok_hex: p.spend_pok_hex, view_pok_hex: p.view_pok_hex }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSplitAddress {
    pub prefix: u64,
    pub spend_hex: String,
    pub view_hex: String,
    pub address: String,
}

impl From<CommonSplitAddress> for FfiSplitAddress {
    fn from(s: CommonSplitAddress) -> Self {
        FfiSplitAddress { prefix: s.prefix, spend_hex: s.spend_hex, view_hex: s.view_hex, address: s.address }
    }
}

impl From<FfiSplitAddress> for CommonSplitAddress {
    fn from(s: FfiSplitAddress) -> Self {
        CommonSplitAddress { prefix: s.prefix, spend_hex: s.spend_hex, view_hex: s.view_hex, address: s.address }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLockCheckRequest {
    pub split: FfiSplitAddress,
    pub view_key_hex: SecretString,
    pub asset_type: String,
    pub target_amount: u64,
    pub target_min_conf: u32,
    pub zeph_height_hint: u64,
    pub bound_tx_hash: Option<String>,
    pub bound_output_key: Option<String>,
}

impl core::fmt::Debug for FfiLockCheckRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiLockCheckRequest")
            .field("split", &self.split)
            .field("view_key_hex", &"<redacted>")
            .field("asset_type", &self.asset_type)
            .field("target_amount", &self.target_amount)
            .field("target_min_conf", &self.target_min_conf)
            .field("zeph_height_hint", &self.zeph_height_hint)
            .field("bound_tx_hash", &self.bound_tx_hash)
            .field("bound_output_key", &self.bound_output_key)
            .finish()
    }
}

impl From<CommonLockCheckRequest> for FfiLockCheckRequest {
    fn from(mut r: CommonLockCheckRequest) -> Self {
        FfiLockCheckRequest {
            split: CommonSplitAddress {
                prefix: r.split.prefix,
                spend_hex: std::mem::take(&mut r.split.spend_hex),
                view_hex: std::mem::take(&mut r.split.view_hex),
                address: std::mem::take(&mut r.split.address),
            }
            .into(),
            view_key_hex: SecretString(std::mem::take(&mut r.view_key_hex)),
            asset_type: std::mem::take(&mut r.asset_type),
            target_amount: r.target_amount,
            target_min_conf: r.target_min_conf,
            zeph_height_hint: r.zeph_height_hint,
            bound_tx_hash: r.bound_tx_hash.take(),
            bound_output_key: r.bound_output_key.take(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLockVerdict {
    NotFound,
    Pending { tx_hash: String, confirmations: u64 },
    Confirmed { tx_hash: String, output_key: String, amount: u64 },
    Rejected { reasons: Vec<String> },
}

impl From<FfiLockVerdict> for CommonLockVerdict {
    fn from(v: FfiLockVerdict) -> Self {
        match v {
            FfiLockVerdict::NotFound => CommonLockVerdict::NotFound,
            FfiLockVerdict::Pending { tx_hash, confirmations } => CommonLockVerdict::Pending { tx_hash, confirmations },
            FfiLockVerdict::Confirmed { tx_hash, output_key, amount } => {
                CommonLockVerdict::Confirmed { tx_hash, output_key, amount }
            }
            FfiLockVerdict::Rejected { reasons } => CommonLockVerdict::Rejected { reasons },
        }
    }
}

impl From<CommonLockVerdict> for FfiLockVerdict {
    fn from(v: CommonLockVerdict) -> Self {
        match v {
            CommonLockVerdict::NotFound => FfiLockVerdict::NotFound,
            CommonLockVerdict::Pending { tx_hash, confirmations } => FfiLockVerdict::Pending { tx_hash, confirmations },
            CommonLockVerdict::Confirmed { tx_hash, output_key, amount } => {
                FfiLockVerdict::Confirmed { tx_hash, output_key, amount }
            }
            CommonLockVerdict::Rejected { reasons } => FfiLockVerdict::Rejected { reasons },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiLockReceipt {
    pub tx_hash: String,
    pub fee: u64,
}

impl From<FfiLockReceipt> for CommonLockReceipt {
    fn from(r: FfiLockReceipt) -> Self {
        CommonLockReceipt { tx_hash: r.tx_hash, fee: r.fee }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBuiltLock {
    pub tx_hash: String,
    pub tx_metadata: SecretBytes,
    pub fee: u64,
}

impl core::fmt::Debug for FfiBuiltLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiBuiltLock")
            .field("tx_hash", &self.tx_hash)
            .field("tx_metadata_len", &self.tx_metadata.len())
            .field("fee", &self.fee)
            .finish()
    }
}

impl From<FfiBuiltLock> for CommonBuiltLock {
    fn from(b: FfiBuiltLock) -> Self {
        CommonBuiltLock { tx_hash: b.tx_hash, tx_metadata: b.tx_metadata.into_inner(), fee: b.fee }
    }
}

impl From<CommonBuiltLock> for FfiBuiltLock {
    fn from(mut b: CommonBuiltLock) -> Self {
        FfiBuiltLock {
            tx_hash: std::mem::take(&mut b.tx_hash),
            tx_metadata: SecretBytes(std::mem::take(&mut b.tx_metadata)),
            fee: b.fee,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOwnOutgoing {
    Found { tx_hash: String },
    NotFound,
    Unknown,
}

impl From<FfiOwnOutgoing> for CommonOwnOutgoing {
    fn from(o: FfiOwnOutgoing) -> Self {
        match o {
            FfiOwnOutgoing::Found { tx_hash } => CommonOwnOutgoing::Found { tx_hash },
            FfiOwnOutgoing::NotFound => CommonOwnOutgoing::NotFound,
            FfiOwnOutgoing::Unknown => CommonOwnOutgoing::Unknown,
        }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSweepRequest {
    pub split: FfiSplitAddress,
    pub spend_key_hex: SecretString,
    pub view_key_hex: SecretString,
    pub asset_type: String,
    pub restore_height: u64,
    pub destination: String,
}

impl core::fmt::Debug for FfiSweepRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiSweepRequest")
            .field("split", &self.split)
            .field("spend_key_hex", &"<redacted>")
            .field("view_key_hex", &"<redacted>")
            .field("asset_type", &self.asset_type)
            .field("restore_height", &self.restore_height)
            .field("destination", &self.destination)
            .finish()
    }
}

impl From<CommonSweepRequest> for FfiSweepRequest {
    fn from(mut r: CommonSweepRequest) -> Self {
        FfiSweepRequest {
            split: CommonSplitAddress {
                prefix: r.split.prefix,
                spend_hex: std::mem::take(&mut r.split.spend_hex),
                view_hex: std::mem::take(&mut r.split.view_hex),
                address: std::mem::take(&mut r.split.address),
            }
            .into(),
            spend_key_hex: SecretString(std::mem::take(&mut r.spend_key_hex)),
            view_key_hex: SecretString(std::mem::take(&mut r.view_key_hex)),
            asset_type: std::mem::take(&mut r.asset_type),
            restore_height: r.restore_height,
            destination: std::mem::take(&mut r.destination),
        }
    }
}

impl From<FfiSweepRequest> for CommonSweepRequest {
    fn from(r: FfiSweepRequest) -> Self {
        CommonSweepRequest {
            split: r.split.into(),
            spend_key_hex: r.spend_key_hex.into_inner(),
            view_key_hex: r.view_key_hex.into_inner(),
            asset_type: r.asset_type,
            restore_height: r.restore_height,
            destination: r.destination,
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

impl From<FfiSweepReceipt> for CommonSweepReceipt {
    fn from(r: FfiSweepReceipt) -> Self {
        CommonSweepReceipt {
            tx_hashes: r.tx_hashes,
            amount: r.amount,
            fee: r.fee,
            remaining_balance: r.remaining_balance,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiFeeDisclosure {
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
    pub payout_lamports: u64,
    pub deployer_fee_lamports: u64,
}

impl From<CommonFeeDisclosure> for FfiFeeDisclosure {
    fn from(d: CommonFeeDisclosure) -> Self {
        FfiFeeDisclosure {
            deployer_fee_bps: d.deployer_fee_bps,
            deployer_fee_recipient: d.deployer_fee_recipient,
            payout_lamports: d.payout_lamports,
            deployer_fee_lamports: d.deployer_fee_lamports,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTailVerified {
    Head,
    Prefix { count: u64 },
    Unknown,
}

impl From<CommonTailVerified> for FfiTailVerified {
    fn from(v: CommonTailVerified) -> Self {
        match v {
            CommonTailVerified::Head => FfiTailVerified::Head,
            CommonTailVerified::Prefix { count } => FfiTailVerified::Prefix { count },
            CommonTailVerified::Unknown => FfiTailVerified::Unknown,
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
    pub last_signature_b58: Option<String>,
}

impl From<CommonSyncSummary> for FfiSyncSummary {
    fn from(s: CommonSyncSummary) -> Self {
        FfiSyncSummary {
            records_applied: s.records_applied,
            new_notes_found: s.new_notes_found,
            burned_unsafe_found: s.burned_unsafe_found,
            next_leaf_index: s.next_leaf_index,
            last_slot: s.last_slot,
            accumulator_hex: s.accumulator_hex,
            verified: s.verified.into(),
            last_signature_b58: s.last_signature_b58,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiShieldedBalance {
    pub spendable_lamports: u64,
    pub unspent_note_count: u32,
    pub burned_unsafe_count: u32,
    pub next_leaf_index: u64,
    pub last_slot: u64,
}

impl From<CommonShieldedBalance> for FfiShieldedBalance {
    fn from(b: CommonShieldedBalance) -> Self {
        FfiShieldedBalance {
            spendable_lamports: b.spendable_lamports,
            unspent_note_count: b.unspent_note_count,
            burned_unsafe_count: b.burned_unsafe_count,
            next_leaf_index: b.next_leaf_index,
            last_slot: b.last_slot,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoteSafety {
    Credited,
    BurnedUnsafe,
    Unknown,
}

impl From<CommonNoteSafety> for FfiNoteSafety {
    fn from(s: CommonNoteSafety) -> Self {
        match s {
            CommonNoteSafety::Credited => FfiNoteSafety::Credited,
            CommonNoteSafety::BurnedUnsafe => FfiNoteSafety::BurnedUnsafe,
            CommonNoteSafety::Unknown => FfiNoteSafety::Unknown,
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

impl From<CommonOwnedNote> for FfiOwnedNote {
    fn from(n: CommonOwnedNote) -> Self {
        FfiOwnedNote {
            amount: n.amount,
            key_index: n.key_index,
            leaf_index: n.leaf_index,
            commitment_hex: n.commitment_hex,
            safety: n.safety.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSignedTransaction {
    pub wire_bytes: Vec<u8>,
    pub signature_b58: String,
}

impl From<CommonSignedTransaction> for FfiSignedTransaction {
    fn from(t: CommonSignedTransaction) -> Self {
        FfiSignedTransaction { wire_bytes: t.wire_bytes, signature_b58: t.signature_b58 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiBroadcastResult {
    pub acks: Vec<String>,
    pub mismatched: Vec<String>,
    pub failed: Vec<String>,
}

impl From<CommonBroadcastResult> for FfiBroadcastResult {
    fn from(b: CommonBroadcastResult) -> Self {
        FfiBroadcastResult { acks: b.acks, mismatched: b.mismatched, failed: b.failed }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSubscriptionMode {
    WsConnected { url: String },
    PollingFallback { interval_ms: u64 },
}

impl From<CommonSubscriptionMode> for FfiSubscriptionMode {
    fn from(m: CommonSubscriptionMode) -> Self {
        match m {
            CommonSubscriptionMode::WsConnected { url } => FfiSubscriptionMode::WsConnected { url },
            CommonSubscriptionMode::PollingFallback { interval_ms } => {
                FfiSubscriptionMode::PollingFallback { interval_ms }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRegistrySummary {
    pub sequence: u64,
    pub expires_at: i64,
    pub nodes_merged: u32,
    pub confirmed_pins: Vec<String>,
}

impl From<CommonRegistrySummary> for FfiRegistrySummary {
    fn from(r: CommonRegistrySummary) -> Self {
        FfiRegistrySummary {
            sequence: r.sequence,
            expires_at: r.expires_at,
            nodes_merged: r.nodes_merged,
            confirmed_pins: r.confirmed_pins,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRouterStats {
    pub cache_hits: u64,
    pub cache_inserts: u64,
    pub failovers: u64,
    pub rate_limited: u64,
}

impl From<CommonRouterStats> for FfiRouterStats {
    fn from(s: CommonRouterStats) -> Self {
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

impl From<CommonEndpointCallCount> for FfiEndpointCallCount {
    fn from(c: CommonEndpointCallCount) -> Self {
        FfiEndpointCallCount { url: c.url, calls: c.calls }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDisclosedNoteInput {
    pub created_in_sig_b58: String,
    pub leaf_index: u64,
    pub amount: u64,
    pub blind_hex: SecretString,
    pub key_index: u32,
    pub include_ct_disclosure: bool,
    pub view_account: u32,
}

impl core::fmt::Debug for FfiDisclosedNoteInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDisclosedNoteInput")
            .field("created_in_sig_b58", &self.created_in_sig_b58)
            .field("leaf_index", &self.leaf_index)
            .field("amount", &self.amount)
            .field("blind_hex", &"<redacted>")
            .field("key_index", &self.key_index)
            .field("include_ct_disclosure", &self.include_ct_disclosure)
            .field("view_account", &self.view_account)
            .finish()
    }
}

impl From<FfiDisclosedNoteInput> for CommonDisclosedNoteInput {
    fn from(n: FfiDisclosedNoteInput) -> Self {
        CommonDisclosedNoteInput {
            created_in_sig_b58: n.created_in_sig_b58,
            leaf_index: n.leaf_index,
            amount: n.amount,
            blind_hex: n.blind_hex.into_inner(),
            key_index: n.key_index,
            include_ct_disclosure: n.include_ct_disclosure,
            view_account: n.view_account,
        }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDisclosedDummyInput {
    pub spent_in_sig_b58: String,
    pub nonce_hex: SecretString,
}

impl core::fmt::Debug for FfiDisclosedDummyInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDisclosedDummyInput")
            .field("spent_in_sig_b58", &self.spent_in_sig_b58)
            .field("nonce_hex", &"<redacted>")
            .finish()
    }
}

impl From<FfiDisclosedDummyInput> for CommonDisclosedDummyInput {
    fn from(d: FfiDisclosedDummyInput) -> Self {
        CommonDisclosedDummyInput { spent_in_sig_b58: d.spent_in_sig_b58, nonce_hex: d.nonce_hex.into_inner() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiOriginReceiptRequest {
    pub target_sig_b58: String,
    pub target_event: u32,
    pub notes: Vec<FfiDisclosedNoteInput>,
    pub dummies: Vec<FfiDisclosedDummyInput>,
    pub challenge_hex: Option<String>,
    pub sign_with_depositor_main_key: bool,
}

impl From<FfiOriginReceiptRequest> for CommonOriginReceiptRequest {
    fn from(r: FfiOriginReceiptRequest) -> Self {
        CommonOriginReceiptRequest {
            target_sig_b58: r.target_sig_b58,
            target_event: r.target_event,
            notes: r.notes.into_iter().map(Into::into).collect(),
            dummies: r.dummies.into_iter().map(Into::into).collect(),
            challenge_hex: r.challenge_hex,
            sign_with_depositor_main_key: r.sign_with_depositor_main_key,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptOrigin {
    pub deposit_sig_b58: String,
    pub depositor_pubkey: String,
    pub public_in: u64,
}

impl From<CommonReceiptOrigin> for FfiReceiptOrigin {
    fn from(o: CommonReceiptOrigin) -> Self {
        FfiReceiptOrigin {
            deposit_sig_b58: o.deposit_sig_b58,
            depositor_pubkey: o.depositor_pubkey,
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

impl From<CommonReceiptReport> for FfiReceiptReport {
    fn from(r: CommonReceiptReport) -> Self {
        FfiReceiptReport {
            target_sig_b58: r.target_sig_b58,
            target_public_out: r.target_public_out,
            origins: r.origins.into_iter().map(Into::into).collect(),
            fully_covered: r.fully_covered,
            undisclosed_count: r.undisclosed_count,
            origins_public_in_str: r.origins_public_in_str,
            traced_fees_str: r.traced_fees_str,
            conservation_checked: r.conservation_checked,
            attested_by: r.attested_by,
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
    Failed { reason: String },
    Unknown,
}

impl From<CommonRecoveryPlan> for FfiRecoveryPlan {
    fn from(p: CommonRecoveryPlan) -> Self {
        match p {
            CommonRecoveryPlan::Sweep { request } => FfiRecoveryPlan::Sweep { request: request.into() },
            CommonRecoveryPlan::Live { role, status, own_spend_ok } => {
                FfiRecoveryPlan::Live { role: role.into(), status: status.into(), own_spend_ok }
            }
            CommonRecoveryPlan::Settle => FfiRecoveryPlan::Settle,
            CommonRecoveryPlan::Nothing => FfiRecoveryPlan::Nothing,
            CommonRecoveryPlan::Failed { reason } => FfiRecoveryPlan::Failed { reason },
            CommonRecoveryPlan::Unknown => FfiRecoveryPlan::Unknown,
        }
    }
}

impl From<FfiRecoveryPlan> for CommonRecoveryPlan {
    fn from(p: FfiRecoveryPlan) -> Self {
        match p {
            FfiRecoveryPlan::Sweep { request } => CommonRecoveryPlan::Sweep { request: request.into() },
            FfiRecoveryPlan::Live { role, status, own_spend_ok } => {
                CommonRecoveryPlan::Live { role: role.into(), status: status.into(), own_spend_ok }
            }
            FfiRecoveryPlan::Settle => CommonRecoveryPlan::Settle,
            FfiRecoveryPlan::Nothing => CommonRecoveryPlan::Nothing,
            FfiRecoveryPlan::Failed { reason } => CommonRecoveryPlan::Failed { reason },
            FfiRecoveryPlan::Unknown => CommonRecoveryPlan::Unknown,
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
    /// Opaque `integrator_id` decoded from the full or settled layout.
    #[uniffi(default = 0)]
    pub integrator_id: u32,
    pub raw_state_bytes: Vec<u8>,
    pub plan: FfiRecoveryPlan,
}

impl From<CommonFoundSwap> for FfiFoundSwap {
    fn from(f: CommonFoundSwap) -> Self {
        FfiFoundSwap {
            role: f.role.into(),
            key_index: f.key_index,
            auth_pubkey: f.auth_pubkey,
            state_address: f.state_address,
            status: f.status.into(),
            vault_settled: f.vault_settled,
            asset_chain_tag: f.asset_chain_tag,
            zeph_height_hint: f.zeph_height_hint,
            integrator_id: f.integrator_id,
            raw_state_bytes: f.raw_state_bytes,
            plan: f.plan.into(),
        }
    }
}

impl From<FfiFoundSwap> for CommonFoundSwap {
    fn from(f: FfiFoundSwap) -> Self {
        CommonFoundSwap {
            role: f.role.into(),
            key_index: f.key_index,
            auth_pubkey: f.auth_pubkey,
            state_address: f.state_address,
            status: f.status.into(),
            vault_settled: f.vault_settled,
            asset_chain_tag: f.asset_chain_tag,
            zeph_height_hint: f.zeph_height_hint,
            integrator_id: f.integrator_id,
            raw_state_bytes: f.raw_state_bytes,
            plan: f.plan.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiUserConfirmation {
    RefundFromReadyWithoutFullTimer,
}

impl From<FfiUserConfirmation> for CommonUserConfirmation {
    fn from(c: FfiUserConfirmation) -> Self {
        match c {
            FfiUserConfirmation::RefundFromReadyWithoutFullTimer => {
                CommonUserConfirmation::RefundFromReadyWithoutFullTimer
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCheckedTermsToken {
    pub terms_hash_hex: String,
    pub role: FfiRole,
    pub t0_profile: FfiT0Profile,
    pub signature_hex: String,
}

impl From<CommonCheckedTermsToken> for FfiCheckedTermsToken {
    fn from(t: CommonCheckedTermsToken) -> Self {
        FfiCheckedTermsToken {
            terms_hash_hex: t.terms_hash_hex,
            role: t.role.into(),
            t0_profile: t.t0_profile.into(),
            signature_hex: t.signature_hex,
        }
    }
}

impl From<FfiCheckedTermsToken> for CommonCheckedTermsToken {
    fn from(t: FfiCheckedTermsToken) -> Self {
        CommonCheckedTermsToken {
            terms_hash_hex: t.terms_hash_hex,
            role: t.role.into(),
            t0_profile: t.t0_profile.into(),
            signature_hex: t.signature_hex,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiOracleMemo {
    pub asset: String,
    pub state_pda: String,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub canonical_memo: String,
}

impl From<CommonOracleMemo> for FfiOracleMemo {
    fn from(m: CommonOracleMemo) -> Self {
        FfiOracleMemo {
            asset: m.asset,
            state_pda: m.state_pda,
            bid_e8: m.bid_e8,
            ask_e8: m.ask_e8,
            canonical_memo: m.canonical_memo,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiOracleMemoConfig {
    pub include_oracle_memo: bool,
    pub oracle_memo: Option<String>,
}

impl From<CommonOracleMemoConfig> for FfiOracleMemoConfig {
    fn from(c: CommonOracleMemoConfig) -> Self {
        FfiOracleMemoConfig { include_oracle_memo: c.include_oracle_memo, oracle_memo: c.oracle_memo }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCreateSwapParams {
    pub role: FfiRole,
    pub terms: FfiSwapTerms,
    pub key_index: u32,
    pub opening: Option<FfiOpeningKind>,
    pub t0_profile: FfiT0Profile,
    pub target_destination: String,
    pub settle_destination: String,
    pub wal_path: Option<String>,
    pub head_path: Option<String>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: Option<bool>,
    pub checked_terms_token: FfiCheckedTermsToken,
    pub include_oracle_memo: bool,
    pub oracle_memo: Option<String>,
}

impl From<FfiCreateSwapParams> for CommonCreateSwapParams {
    fn from(p: FfiCreateSwapParams) -> Self {
        CommonCreateSwapParams {
            role: p.role.into(),
            terms: p.terms.into(),
            key_index: p.key_index,
            opening: p.opening.map(Into::into),
            t0_profile: p.t0_profile.into(),
            target_destination: p.target_destination,
            settle_destination: p.settle_destination,
            wal_path: p.wal_path,
            head_path: p.head_path,
            settle_shielded: p.settle_shielded,
            forbid_main_account_linkage: p.forbid_main_account_linkage,
            checked_terms_token: p.checked_terms_token.into(),
            include_oracle_memo: p.include_oracle_memo,
            oracle_memo: p.oracle_memo,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiResumeSwapParams {
    pub swap_id_hex: String,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: FfiT0Profile,
    pub wal_path: String,
    pub head_path: Option<String>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: Option<bool>,
}

impl From<FfiResumeSwapParams> for CommonResumeSwapParams {
    fn from(p: FfiResumeSwapParams) -> Self {
        CommonResumeSwapParams {
            swap_id_hex: p.swap_id_hex,
            target_destination: p.target_destination,
            settle_destination: p.settle_destination,
            t0_profile: p.t0_profile.into(),
            wal_path: p.wal_path,
            head_path: p.head_path,
            settle_shielded: p.settle_shielded,
            forbid_main_account_linkage: p.forbid_main_account_linkage,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRecoverSwapParams {
    pub found: FfiFoundSwap,
    pub candidate_amounts: Vec<u64>,
    pub max_conf: u32,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: FfiT0Profile,
    pub wal_path: Option<String>,
    pub head_path: Option<String>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: Option<bool>,
}

impl From<FfiRecoverSwapParams> for CommonRecoverSwapParams {
    fn from(p: FfiRecoverSwapParams) -> Self {
        CommonRecoverSwapParams {
            found: p.found.into(),
            candidate_amounts: p.candidate_amounts,
            max_conf: p.max_conf,
            target_destination: p.target_destination,
            settle_destination: p.settle_destination,
            t0_profile: p.t0_profile.into(),
            wal_path: p.wal_path,
            head_path: p.head_path,
            settle_shielded: p.settle_shielded,
            forbid_main_account_linkage: p.forbid_main_account_linkage,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiStepResult {
    pub action: FfiSwapAction,
    pub tx_signature_b58: Option<String>,
    pub lock_tx_hash: Option<String>,
    pub sweep_tx_hashes: Vec<String>,
    pub recovered_full_terms: bool,
}

impl From<CommonStepResult> for FfiStepResult {
    fn from(r: CommonStepResult) -> Self {
        FfiStepResult {
            action: r.action.into(),
            tx_signature_b58: r.tx_signature_b58,
            lock_tx_hash: r.lock_tx_hash,
            sweep_tx_hashes: r.sweep_tx_hashes,
            recovered_full_terms: r.recovered_full_terms,
        }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPreparedStep {
    Escrow { kind: FfiEscrowIxKind, ix_count: u32, cu_limit: Option<u32>, max_total_lamports: u64, escalated: bool },
    Lock { split: FfiSplitAddress, amount: u64 },
    RelayLock { tx_hash: String, tx_metadata: SecretBytes },
    Sweep { request: FfiSweepRequest },
    Unknown,
}

impl core::fmt::Debug for FfiPreparedStep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FfiPreparedStep::Escrow { kind, ix_count, cu_limit, max_total_lamports, escalated } => f
                .debug_struct("Escrow")
                .field("kind", kind)
                .field("ix_count", ix_count)
                .field("cu_limit", cu_limit)
                .field("max_total_lamports", max_total_lamports)
                .field("escalated", escalated)
                .finish(),
            FfiPreparedStep::Lock { split, amount } => {
                f.debug_struct("Lock").field("split", split).field("amount", amount).finish()
            }
            FfiPreparedStep::RelayLock { tx_hash, tx_metadata } => f
                .debug_struct("RelayLock")
                .field("tx_hash", tx_hash)
                .field("tx_metadata_len", &tx_metadata.len())
                .finish(),
            FfiPreparedStep::Sweep { request } => f.debug_struct("Sweep").field("request", request).finish(),
            FfiPreparedStep::Unknown => f.write_str("Unknown"),
        }
    }
}

impl From<CommonPreparedStep> for FfiPreparedStep {
    fn from(mut p: CommonPreparedStep) -> Self {
        match &mut p {
            CommonPreparedStep::Escrow { kind, ix_count, cu_limit, max_total_lamports, escalated } => {
                FfiPreparedStep::Escrow {
                    kind: (*kind).into(),
                    ix_count: *ix_count,
                    cu_limit: *cu_limit,
                    max_total_lamports: *max_total_lamports,
                    escalated: *escalated,
                }
            }
            CommonPreparedStep::Lock { split, amount } => FfiPreparedStep::Lock {
                split: FfiSplitAddress {
                    prefix: split.prefix,
                    spend_hex: std::mem::take(&mut split.spend_hex),
                    view_hex: std::mem::take(&mut split.view_hex),
                    address: std::mem::take(&mut split.address),
                },
                amount: *amount,
            },
            CommonPreparedStep::RelayLock { tx_hash, tx_metadata } => FfiPreparedStep::RelayLock {
                tx_hash: std::mem::take(tx_hash),
                tx_metadata: SecretBytes(std::mem::take(tx_metadata)),
            },
            CommonPreparedStep::Sweep { request } => {
                let req = CommonSweepRequest {
                    split: CommonSplitAddress {
                        prefix: request.split.prefix,
                        spend_hex: std::mem::take(&mut request.split.spend_hex),
                        view_hex: std::mem::take(&mut request.split.view_hex),
                        address: std::mem::take(&mut request.split.address),
                    },
                    spend_key_hex: std::mem::take(&mut request.spend_key_hex),
                    view_key_hex: std::mem::take(&mut request.view_key_hex),
                    asset_type: std::mem::take(&mut request.asset_type),
                    restore_height: request.restore_height,
                    destination: std::mem::take(&mut request.destination),
                };
                FfiPreparedStep::Sweep { request: req.into() }
            }
            CommonPreparedStep::Unknown => FfiPreparedStep::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCosignRequest {
    pub message_bytes: Vec<u8>,
    pub max_fee_lamports: u64,
    pub conflicting_self_spend_confirmations: Option<u64>,
}

impl From<FfiCosignRequest> for CommonCosignRequest {
    fn from(r: FfiCosignRequest) -> Self {
        CommonCosignRequest {
            message_bytes: r.message_bytes,
            max_fee_lamports: r.max_fee_lamports,
            conflicting_self_spend_confirmations: r.conflicting_self_spend_confirmations,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCosignResult {
    pub signature_bytes: Vec<u8>,
    pub signer_pubkey: String,
}

impl From<CommonCosignResult> for FfiCosignResult {
    fn from(r: CommonCosignResult) -> Self {
        FfiCosignResult { signature_bytes: r.signature_bytes, signer_pubkey: r.signer_pubkey }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiDecodedShieldedAddress {
    pub owner_pk_hex: String,
    pub view_pub_hex: String,
}

impl From<CommonDecodedShieldedAddress> for FfiDecodedShieldedAddress {
    fn from(a: CommonDecodedShieldedAddress) -> Self {
        FfiDecodedShieldedAddress { owner_pk_hex: a.owner_pk_hex, view_pub_hex: a.view_pub_hex }
    }
}
