// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared plain-Rust FFI DTOs with redacted `Debug`, `Drop` zeroization
//! (`P32-C-P2-2`), core conversions, and standalone pure-core helper wrappers.

use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::pok::Pok,
    escrow::{AssetChainTag, Status, SwapTerms, T0Profile, ix::EscrowIxKind, state::EscrowState},
    hex,
    keys::{
        WalletRoot, derive_bip39_mnemonic_from_external,
        external::{
            ExternalRootPolicy, Network, derivation_message, root_from_signature, root_from_signatures_checked,
        },
    },
    mirror::tail::Verified,
    note::{
        OwnedNote,
        address::ShieldedAddress,
        burned::NoteSafety,
        receipt::{Origin, ReceiptReport},
    },
    rpc::{Caps, Endpoint, RouterConfig, RouterStats, api::Broadcast},
    solana::pubkey::Pubkey,
    swap::{
        engine::{Action, Outcome, Prepared},
        negotiation::{PartyOffer, PartyPoks},
        oracle_memo::{
            DEFAULT_INCLUDE_ORACLE_MEMO, OracleMemo, OracleMemoConfig, asset_memo_info, realized_price_e8, snap_ask,
            snap_bid,
        },
        recovery::{Found, Plan},
        wal::{Role, UserConfirmation},
    },
    wallet::{
        BuiltLock, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress, SweepReceipt, SweepRequest,
        lock::{collect_facts_verified, cross_check_dual_daemon_responses, verdict as lock_verdict_core},
    },
};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CommonError, CommonResult};

pub fn parse_pubkey(s: &str) -> CommonResult<Pubkey> {
    Pubkey::from_base58(s).map_err(CommonError::from)
}

pub fn parse_hex_n<const N: usize>(s: &str) -> CommonResult<[u8; N]> {
    hex::decode_n::<N>(s).map_err(CommonError::from)
}

pub fn parse_sig64_b58(s: &str) -> CommonResult<[u8; 64]> {
    let b =
        bs58::decode(s).into_vec().map_err(|e| CommonError::Encoding { message: format!("signature base58: {e}") })?;
    b.try_into().map_err(|_| CommonError::Encoding { message: "signature must be 64 bytes".into() })
}

pub fn scalar_from_hex(s: &str) -> CommonResult<Scalar> {
    let mut b: [u8; 32] = parse_hex_n(s)?;
    let res = Option::from(Scalar::from_canonical_bytes(b))
        .ok_or_else(|| CommonError::Crypto { message: "scalar is not canonical mod l".into() });
    b.zeroize();
    res
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc | b) == 0
}

/// Constructs a `WalletRoot` from either a 24-word mnemonic (+ passphrase) or
/// raw 64-byte root bytes, rejecting all-zero `root_bytes` (`P32-C-P1-3`) and
/// zeroizing all temporary secret buffers on every exit path (`P32-C-P2-2`).
pub fn wallet_root_from_mnemonic_or_bytes(
    mnemonic: Option<String>,
    passphrase: String,
    root_bytes: Option<Vec<u8>>,
) -> CommonResult<WalletRoot> {
    let mut pass = Zeroizing::new(passphrase);
    let res = (|| match (mnemonic, root_bytes) {
        (Some(mut phrase), None) => {
            let r = WalletRoot::from_mnemonic(&phrase, &pass).map_err(CommonError::from);
            phrase.zeroize();
            r
        }
        (None, Some(mut bytes)) => {
            let mut arr = Zeroizing::new([0u8; 64]);
            let parsed = if bytes.len() == 64 {
                arr.copy_from_slice(&bytes);
                Ok(())
            } else {
                Err(CommonError::Encoding { message: "wallet root must be 64 bytes".into() })
            };
            bytes.zeroize();
            parsed?;
            if is_all_zero(&arr[..]) {
                return Err(CommonError::Refused { message: "wallet root_bytes must not be all-zero".into() });
            }
            Ok(WalletRoot::from_bytes(*arr))
        }
        (mut m, mut b) => {
            if let Some(ref mut s) = m {
                s.zeroize();
            }
            if let Some(ref mut v) = b {
                v.zeroize();
            }
            Err(CommonError::Config { message: "provide either mnemonic or 64-byte root_bytes (not both)".into() })
        }
    })();
    pass.zeroize();
    res
}

/// Standalone ADR-004 Direction 1 helper (zeroizes input and temp buffers).
pub fn derive_parnote_mnemonic_from_external(chain_tag: String, external_secret_32: Vec<u8>) -> CommonResult<String> {
    let mut raw = external_secret_32;
    let mut secret = Zeroizing::new([0u8; 32]);
    let valid = if raw.len() == 32 {
        secret.copy_from_slice(&raw);
        Ok(())
    } else {
        Err(CommonError::Encoding { message: "external_secret_32 must be 32 bytes".into() })
    };
    raw.zeroize();
    valid?;
    let phrase = derive_bip39_mnemonic_from_external(&chain_tag, &secret).map_err(CommonError::from)?;
    Ok(phrase.to_string())
}

/// Standalone ADR-004 Direction 2 generic target seed helper.
pub fn derive_target_wallet_seed_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> CommonResult<Vec<u8>> {
    let mut phrase = mnemonic;
    let mut pass = passphrase;
    let root_res = WalletRoot::from_mnemonic(&phrase, &pass);
    phrase.zeroize();
    pass.zeroize();
    let root = root_res.map_err(CommonError::from)?;
    let seed = root.derive_target_wallet_seed(&chain_tag).map_err(CommonError::from)?;
    Ok(seed.to_vec())
}

/// Standalone ADR-004 Direction 2 CryptoNote spend key (`sc_reduce32`) helper.
pub fn derive_cryptonote_spend_key_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> CommonResult<Vec<u8>> {
    let mut phrase = mnemonic;
    let mut pass = passphrase;
    let root_res = WalletRoot::from_mnemonic(&phrase, &pass);
    phrase.zeroize();
    pass.zeroize();
    let root = root_res.map_err(CommonError::from)?;
    let key = root.derive_cryptonote_spend_key(&chain_tag).map_err(CommonError::from)?;
    Ok(key.to_vec())
}

/// External Solana wallet `signMessage` text helper.
pub fn external_signer_derivation_message(
    wallet_pubkey: String,
    network: CommonNetwork,
    pool_program_id: String,
) -> CommonResult<Vec<u8>> {
    let w = parse_pubkey(&wallet_pubkey)?;
    let p = parse_pubkey(&pool_program_id)?;
    Ok(derivation_message(&w, network.into(), &p))
}

/// Derives a 64-byte `WalletRoot` from one verified Ed25519 signature,
/// zeroizing all temporary buffers on both success and error paths (`P32-C-P2-2`).
pub fn derive_external_signer_root(
    wallet_pubkey: String,
    network: CommonNetwork,
    pool_program_id: String,
    signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> CommonResult<Vec<u8>> {
    let mut raw_sig = signature_bytes;
    let mut pass = passphrase;
    let mut sig = Zeroizing::new([0u8; 64]);
    let res = (|| {
        let w = parse_pubkey(&wallet_pubkey)?;
        let p = parse_pubkey(&pool_program_id)?;
        if raw_sig.len() != 64 {
            return Err(CommonError::Encoding { message: "Ed25519 signature must be 64 bytes".into() });
        }
        sig.copy_from_slice(&raw_sig);
        let policy = ExternalRootPolicy { passphrase: pass.as_deref(), allow_signature_only };
        let root = root_from_signature(&w, &sig, network.into(), &p, &policy).map_err(CommonError::from)?;
        Ok(root.as_bytes().to_vec())
    })();
    raw_sig.zeroize();
    if let Some(ref mut p) = pass {
        p.zeroize();
    }
    res
}

/// First-setup deterministic signer check (`MIRROR_AND_REGISTRY.md` Section 8.1,
/// `P32-C-P2-2`): verifies two signatures over the derivation message are
/// byte-identical before deriving the 64-byte `WalletRoot`.
#[allow(clippy::too_many_arguments)]
pub fn derive_external_signer_root_checked(
    wallet_pubkey: String,
    network: CommonNetwork,
    pool_program_id: String,
    first_signature_bytes: Vec<u8>,
    second_signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> CommonResult<Vec<u8>> {
    let mut raw1 = first_signature_bytes;
    let mut raw2 = second_signature_bytes;
    let mut pass = passphrase;
    let mut sig1 = Zeroizing::new([0u8; 64]);
    let mut sig2 = Zeroizing::new([0u8; 64]);
    let res = (|| {
        let w = parse_pubkey(&wallet_pubkey)?;
        let p = parse_pubkey(&pool_program_id)?;
        if raw1.len() != 64 || raw2.len() != 64 {
            return Err(CommonError::Encoding { message: "Ed25519 signatures must be 64 bytes each".into() });
        }
        sig1.copy_from_slice(&raw1);
        sig2.copy_from_slice(&raw2);
        let policy = ExternalRootPolicy { passphrase: pass.as_deref(), allow_signature_only };
        let root =
            root_from_signatures_checked(&w, &sig1, &sig2, network.into(), &p, &policy).map_err(CommonError::from)?;
        Ok(root.as_bytes().to_vec())
    })();
    raw1.zeroize();
    raw2.zeroize();
    if let Some(ref mut p) = pass {
        p.zeroize();
    }
    res
}

/// Decodes and validates a base58 Parnote shielded payment address.
pub fn decode_shielded_address(address: String) -> CommonResult<CommonDecodedShieldedAddress> {
    let a = ShieldedAddress::decode(&address).map_err(CommonError::from)?;
    Ok(CommonDecodedShieldedAddress { owner_pk_hex: hex::encode(&a.owner_pk), view_pub_hex: hex::encode(&a.view_pub) })
}

/// Validates a `SplitAddress` against its view key and optional spend key
/// (`ESCROW_ED25519.md` Section 9.5, `P32-C-P2-4`).
pub fn check_split_address(
    split: CommonSplitAddress,
    view_key_hex: String,
    spend_key_hex: Option<String>,
) -> CommonResult<()> {
    let mut vk_str = view_key_hex;
    let mut sk_str = spend_key_hex;
    let res = (|| {
        let core_split = split.to_core()?;
        let mut vk = scalar_from_hex(&vk_str)?;
        let mut sk = match sk_str.as_deref() {
            Some(s) => Some(scalar_from_hex(s)?),
            None => None,
        };
        let check_res = core_split.check(&vk, sk.as_ref()).map_err(CommonError::from);
        vk.zeroize();
        if let Some(ref mut s) = sk {
            s.zeroize();
        }
        check_res
    })();
    vk_str.zeroize();
    if let Some(ref mut s) = sk_str {
        s.zeroize();
    }
    res
}

/// Single-trusted-daemon lock verdict evaluation (`ESCROW_ED25519.md` Section
/// 10.2 + `R3-F-P2-03` RingCT v2 `ecdhInfo` wire consistency check).
///
/// **Single-trusted-daemon only:** this helper accepts one daemon's
/// `get_transactions` array and therefore trusts that single daemon for
/// confirmations, `in_pool`, `block_height`, and `as_json`. Mobile wallets
/// connecting to remote nodes MUST use [`evaluate_lock_verdict_dual`] with two
/// independent daemons (`P32-F-P1-01`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict(
    incoming_transfers_json: String,
    daemon_txs_json: String,
    split: CommonSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> CommonResult<CommonLockVerdict> {
    let mut vk_str = view_key_hex;
    let res = (|| {
        let core_split = split.to_core()?;
        let mut vk = scalar_from_hex(&vk_str)?;
        let check_res = core_split.check(&vk, None).map_err(CommonError::from);
        if let Err(e) = check_res {
            vk.zeroize();
            return Err(e);
        }
        let incoming: Vec<Value> = serde_json::from_str(&incoming_transfers_json)
            .map_err(|e| CommonError::Encoding { message: format!("incoming_transfers_json: {e}") })?;
        let daemon_txs: Vec<Value> = serde_json::from_str(&daemon_txs_json)
            .map_err(|e| CommonError::Encoding { message: format!("daemon_txs_json: {e}") })?;
        let facts =
            collect_facts_verified(&incoming, &daemon_txs, Some((&vk, &core_split.spend))).map_err(CommonError::from);
        vk.zeroize();
        let facts = facts?;
        let bound = match (bound_tx_hash, bound_output_key) {
            (Some(h), Some(k)) => Some((h, k)),
            _ => None,
        };
        let v = lock_verdict_core(&facts, &asset_type, target_amount, target_min_conf, bound.as_ref());
        Ok(CommonLockVerdict::from(&v))
    })();
    vk_str.zeroize();
    res
}

fn parse_header_json_list(raw: &str, label: &str) -> CommonResult<Vec<Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let v: Value =
        serde_json::from_str(trimmed).map_err(|e| CommonError::Encoding { message: format!("{label}: {e}") })?;
    match v {
        Value::Array(arr) => Ok(arr),
        Value::Object(_) => Ok(vec![v]),
        Value::Null => Ok(Vec::new()),
        _ => Err(CommonError::Encoding { message: format!("{label} must be a JSON object or array of objects") }),
    }
}

/// Dual-daemon lock verdict evaluation (`P32-F-P1-01`, `ESCROW_ED25519.md`
/// Section 10.2 + `R3-F-P2-03` RingCT v2 `ecdhInfo` wire consistency check).
///
/// Cross-checks raw `/get_transactions` responses and
/// `get_block_header_by_height` responses from two independently operated
/// target-chain daemons (requiring `status == "OK"`, `!untrusted`,
/// `orphan_status == false`, identical `[tx_hash, in_pool, block_height,
/// double_spend_seen, as_hex, as_json]`, identical block `hash`, confirmation
/// and depth skew `<= 5`, and conservative
/// `min(conf_a, conf_b, min(depth_a, depth_b) + 1)`) before evaluating the
/// lock predicate.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict_dual(
    incoming_transfers_json: String,
    daemon_a_txs_response_json: String,
    daemon_b_txs_response_json: String,
    daemon_a_block_headers_json: String,
    daemon_b_block_headers_json: String,
    split: CommonSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> CommonResult<CommonLockVerdict> {
    let mut vk_str = view_key_hex;
    let res = (|| {
        let core_split = split.to_core()?;
        let mut vk = scalar_from_hex(&vk_str)?;
        if let Err(e) = core_split.check(&vk, None).map_err(CommonError::from) {
            vk.zeroize();
            return Err(e);
        }
        let incoming: Vec<Value> = serde_json::from_str(&incoming_transfers_json)
            .map_err(|e| CommonError::Encoding { message: format!("incoming_transfers_json: {e}") })?;
        let txs_resp_a: Value = serde_json::from_str(&daemon_a_txs_response_json)
            .map_err(|e| CommonError::Encoding { message: format!("daemon_a_txs_response_json: {e}") })?;
        let txs_resp_b: Value = serde_json::from_str(&daemon_b_txs_response_json)
            .map_err(|e| CommonError::Encoding { message: format!("daemon_b_txs_response_json: {e}") })?;
        let headers_a = parse_header_json_list(&daemon_a_block_headers_json, "daemon_a_block_headers_json")?;
        let headers_b = parse_header_json_list(&daemon_b_block_headers_json, "daemon_b_block_headers_json")?;

        let mut expected_hashes: Vec<String> =
            incoming.iter().filter_map(|o| o.get("tx_hash").and_then(Value::as_str).map(String::from)).collect();
        expected_hashes.sort();
        expected_hashes.dedup();
        let expected_opt = (!expected_hashes.is_empty()).then_some(expected_hashes.as_slice());

        let agreed_txs =
            match cross_check_dual_daemon_responses(&txs_resp_a, &txs_resp_b, &headers_a, &headers_b, expected_opt) {
                Ok(txs) => txs,
                Err(e) => {
                    vk.zeroize();
                    return Err(CommonError::from(e));
                }
            };
        let facts =
            collect_facts_verified(&incoming, &agreed_txs, Some((&vk, &core_split.spend))).map_err(CommonError::from);
        vk.zeroize();
        let facts = facts?;
        let bound = match (bound_tx_hash, bound_output_key) {
            (Some(h), Some(k)) => Some((h, k)),
            _ => None,
        };
        let v = lock_verdict_core(&facts, &asset_type, target_amount, target_min_conf, bound.as_ref());
        Ok(CommonLockVerdict::from(&v))
    })();
    vk_str.zeroize();
    res
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonHttpHeader {
    pub name: String,
    pub value: String,
}

impl core::fmt::Debug for CommonHttpHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let val = if self.name.eq_ignore_ascii_case("authorization") { "<redacted>" } else { &self.value };
        f.debug_struct("CommonHttpHeader").field("name", &self.name).field("value", &val).finish()
    }
}

impl Drop for CommonHttpHeader {
    fn drop(&mut self) {
        if self.name.eq_ignore_ascii_case("authorization") {
            self.value.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonHttpResponse {
    pub status: u16,
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonEndpointConfig {
    pub url: String,
    pub wss_url: Option<String>,
    pub operator_id: String,
    pub caps: Vec<String>,
    pub rps_cap: u32,
    pub daily_budget: Option<u64>,
    pub monthly_budget: Option<u64>,
    pub bearer_token: Option<String>,
}

impl core::fmt::Debug for CommonEndpointConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonEndpointConfig")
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

impl Drop for CommonEndpointConfig {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.bearer_token {
            t.zeroize();
        }
    }
}

impl CommonEndpointConfig {
    pub fn to_core_endpoint(&self) -> CommonResult<Endpoint> {
        let tag_refs: Vec<&str> = self.caps.iter().map(String::as_str).collect();
        let caps = Caps::parse(&tag_refs).map_err(CommonError::from)?;
        let mut ep = Endpoint::new(&self.url, &self.operator_id, caps, self.rps_cap);
        ep.wss_url = self.wss_url.clone();
        ep.daily_budget = self.daily_budget;
        ep.monthly_budget = self.monthly_budget;
        Ok(ep)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonClientConfig {
    pub endpoints: Vec<CommonEndpointConfig>,
    pub registry_url: Option<String>,
    pub registry_signer_pubkey: Option<String>,
    pub safety_allow_registry: bool,
    pub allow_private_urls: bool,
    pub http_timeout_ms: u64,
    pub rent_ttl_ms: u64,
    pub max_cache_entries: u32,
    /// Optional durable file path for persisting `BurnedKeys` (`P32-C-P1-2`).
    pub burned_keys_path: Option<String>,
    /// Optional durable file path for persisting swap `KeyIndexAllocator` state
    /// (`P32-F-P2-02`, mutually exclusive with `HostKeyAllocatorStore`;
    /// required in production builds unless `feature = "devnet"`).
    pub key_allocator_path: Option<String>,
}

impl CommonClientConfig {
    pub fn to_router_config(&self) -> RouterConfig {
        RouterConfig {
            rent_ttl_ms: if self.rent_ttl_ms == 0 { 600_000 } else { self.rent_ttl_ms },
            max_cache_entries: if self.max_cache_entries == 0 { 4096 } else { self.max_cache_entries as usize },
            safety_allow_registry: self.safety_allow_registry,
            allow_private_urls: self.allow_private_urls,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonDevnetPinsConfig {
    pub pool_program_id: String,
    pub pool_elf_len: u32,
    pub pool_elf_sha256_hex: String,
    pub escrow_program_id: String,
    pub escrow_elf_len: u32,
    pub escrow_elf_sha256_hex: String,
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonNetwork {
    MainnetBeta,
    Devnet,
}

impl From<CommonNetwork> for Network {
    fn from(n: CommonNetwork) -> Self {
        match n {
            CommonNetwork::MainnetBeta => Network::MainnetBeta,
            CommonNetwork::Devnet => Network::Devnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonRole {
    Alice,
    Bob,
}

impl From<CommonRole> for Role {
    fn from(r: CommonRole) -> Self {
        match r {
            CommonRole::Alice => Role::Alice,
            CommonRole::Bob => Role::Bob,
        }
    }
}

impl From<Role> for CommonRole {
    fn from(r: Role) -> Self {
        match r {
            Role::Alice => CommonRole::Alice,
            Role::Bob => CommonRole::Bob,
            _ => CommonRole::Bob,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonT0Profile {
    Standard,
    MakerBobForSolTaker,
}

impl From<CommonT0Profile> for T0Profile {
    fn from(p: CommonT0Profile) -> Self {
        match p {
            CommonT0Profile::Standard => T0Profile::Standard,
            CommonT0Profile::MakerBobForSolTaker => T0Profile::MakerBobForSolTaker,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonOpeningKind {
    OpenSwapPublic,
    CreateSwapShielded,
}

impl From<CommonOpeningKind> for EscrowIxKind {
    fn from(k: CommonOpeningKind) -> Self {
        match k {
            CommonOpeningKind::OpenSwapPublic => EscrowIxKind::OpenSwapPublic,
            CommonOpeningKind::CreateSwapShielded => EscrowIxKind::CreateSwap,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonSwapStatus {
    Open,
    Ready,
    Claimed,
    Refunded,
    Punished,
    Cancelled,
    Unfunded,
    Unknown,
}

impl From<Status> for CommonSwapStatus {
    fn from(s: Status) -> Self {
        match s {
            Status::Open => CommonSwapStatus::Open,
            Status::Ready => CommonSwapStatus::Ready,
            Status::Claimed => CommonSwapStatus::Claimed,
            Status::Refunded => CommonSwapStatus::Refunded,
            Status::Punished => CommonSwapStatus::Punished,
            Status::Cancelled => CommonSwapStatus::Cancelled,
            Status::Unfunded => CommonSwapStatus::Unfunded,
            _ => CommonSwapStatus::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonEscrowIxKind {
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

impl From<EscrowIxKind> for CommonEscrowIxKind {
    fn from(k: EscrowIxKind) -> Self {
        match k {
            EscrowIxKind::OpenSwapPublic => CommonEscrowIxKind::OpenSwapPublic,
            EscrowIxKind::CreateSwap => CommonEscrowIxKind::CreateSwap,
            EscrowIxKind::FundSwapFromPool => CommonEscrowIxKind::FundSwapFromPool,
            EscrowIxKind::CloseUnfunded => CommonEscrowIxKind::CloseUnfunded,
            EscrowIxKind::SetReady => CommonEscrowIxKind::SetReady,
            EscrowIxKind::Claim => CommonEscrowIxKind::Claim,
            EscrowIxKind::Refund => CommonEscrowIxKind::Refund,
            EscrowIxKind::Punish => CommonEscrowIxKind::Punish,
            EscrowIxKind::CancelMutual => CommonEscrowIxKind::CancelMutual,
            EscrowIxKind::SettlePublic => CommonEscrowIxKind::SettlePublic,
            EscrowIxKind::SettleToPool => CommonEscrowIxKind::SettleToPool,
            EscrowIxKind::CloseSettledState => CommonEscrowIxKind::CloseSettledState,
            _ => CommonEscrowIxKind::Unknown,
        }
    }
}

impl TryFrom<CommonEscrowIxKind> for EscrowIxKind {
    type Error = CommonError;
    fn try_from(k: CommonEscrowIxKind) -> CommonResult<Self> {
        Ok(match k {
            CommonEscrowIxKind::OpenSwapPublic => EscrowIxKind::OpenSwapPublic,
            CommonEscrowIxKind::CreateSwap => EscrowIxKind::CreateSwap,
            CommonEscrowIxKind::FundSwapFromPool => EscrowIxKind::FundSwapFromPool,
            CommonEscrowIxKind::CloseUnfunded => EscrowIxKind::CloseUnfunded,
            CommonEscrowIxKind::SetReady => EscrowIxKind::SetReady,
            CommonEscrowIxKind::Claim => EscrowIxKind::Claim,
            CommonEscrowIxKind::Refund => EscrowIxKind::Refund,
            CommonEscrowIxKind::Punish => EscrowIxKind::Punish,
            CommonEscrowIxKind::CancelMutual => EscrowIxKind::CancelMutual,
            CommonEscrowIxKind::SettlePublic => EscrowIxKind::SettlePublic,
            CommonEscrowIxKind::SettleToPool => EscrowIxKind::SettleToPool,
            CommonEscrowIxKind::CloseSettledState => EscrowIxKind::CloseSettledState,
            CommonEscrowIxKind::Unknown => {
                return Err(CommonError::Refused { message: "unknown escrow ix kind".into() });
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonSwapOutcome {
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

impl From<Outcome> for CommonSwapOutcome {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::AliceGotTarget => CommonSwapOutcome::AliceGotTarget,
            Outcome::AliceGotSol => CommonSwapOutcome::AliceGotSol,
            Outcome::BobGotSol => CommonSwapOutcome::BobGotSol,
            Outcome::BobSweptBack => CommonSwapOutcome::BobSweptBack,
            Outcome::BobNeverLocked => CommonSwapOutcome::BobNeverLocked,
            Outcome::NeverOpened => CommonSwapOutcome::NeverOpened,
            Outcome::AlicePunished => CommonSwapOutcome::AlicePunished,
            Outcome::Renegotiate => CommonSwapOutcome::Renegotiate,
            _ => CommonSwapOutcome::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonSwapAction {
    Wait { reason: String },
    NeedsUser { reason: String },
    Escrow { kind: CommonEscrowIxKind },
    Rebroadcast { kind: CommonEscrowIxKind, tx_count: u32 },
    Lock,
    RelayLock,
    ReconcileLock,
    Sweep,
    Done { outcome: CommonSwapOutcome },
    Unknown { detail: String },
}

impl From<&Action> for CommonSwapAction {
    fn from(a: &Action) -> Self {
        match a {
            Action::Wait(r) => CommonSwapAction::Wait { reason: (*r).into() },
            Action::NeedsUser(r) => CommonSwapAction::NeedsUser { reason: (*r).into() },
            Action::Escrow(k) => CommonSwapAction::Escrow { kind: (*k).into() },
            Action::Rebroadcast { kind, txs } => {
                CommonSwapAction::Rebroadcast { kind: (*kind).into(), tx_count: txs.len() as u32 }
            }
            Action::Lock => CommonSwapAction::Lock,
            Action::RelayLock => CommonSwapAction::RelayLock,
            Action::ReconcileLock => CommonSwapAction::ReconcileLock,
            Action::Sweep => CommonSwapAction::Sweep,
            Action::Done(o) => CommonSwapAction::Done { outcome: (*o).into() },
            other => CommonSwapAction::Unknown { detail: format!("{other:?}") },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonSwapTerms {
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
    /// Opaque integrator identifier bound in `terms_hash` (`0` = none; every
    /// value is valid and never validated).
    pub integrator_id: u32,
}

impl CommonSwapTerms {
    pub fn to_core(&self) -> CommonResult<SwapTerms> {
        Ok(SwapTerms {
            asset_chain_tag: AssetChainTag::new(&self.asset_chain_tag).map_err(CommonError::from)?,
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
            integrator_id: self.integrator_id,
        })
    }

    pub fn from_core(t: &SwapTerms) -> Self {
        CommonSwapTerms {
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
            integrator_id: t.integrator_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonPartyOffer {
    pub spend_pub_hex: String,
    pub view_pub_hex: String,
    pub salt_hex: String,
}

impl From<PartyOffer> for CommonPartyOffer {
    fn from(o: PartyOffer) -> Self {
        CommonPartyOffer {
            spend_pub_hex: hex::encode(&o.spend_pub),
            view_pub_hex: hex::encode(&o.view_pub),
            salt_hex: hex::encode(&o.salt),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonPartyPoks {
    pub spend_pok_hex: String,
    pub view_pok_hex: String,
}

impl CommonPartyPoks {
    pub fn from_core(p: &PartyPoks) -> Self {
        let mut sb = [0u8; 64];
        sb[..32].copy_from_slice(&p.spend.k_pub);
        sb[32..].copy_from_slice(&p.spend.z);
        let mut vb = [0u8; 64];
        vb[..32].copy_from_slice(&p.view.k_pub);
        vb[32..].copy_from_slice(&p.view.z);
        CommonPartyPoks { spend_pok_hex: hex::encode(&sb), view_pok_hex: hex::encode(&vb) }
    }

    pub fn to_core(&self) -> CommonResult<PartyPoks> {
        let sb: [u8; 64] = parse_hex_n(&self.spend_pok_hex)?;
        let vb: [u8; 64] = parse_hex_n(&self.view_pok_hex)?;
        Ok(PartyPoks {
            spend: Pok { k_pub: sb[..32].try_into().expect("32"), z: sb[32..].try_into().expect("32") },
            view: Pok { k_pub: vb[..32].try_into().expect("32"), z: vb[32..].try_into().expect("32") },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonSplitAddress {
    pub prefix: u64,
    pub spend_hex: String,
    pub view_hex: String,
    pub address: String,
}

impl CommonSplitAddress {
    pub fn from_core(s: &SplitAddress) -> Self {
        CommonSplitAddress {
            prefix: s.prefix,
            spend_hex: hex::encode(&s.spend),
            view_hex: hex::encode(&s.view),
            address: s.address.clone(),
        }
    }

    pub fn to_core(&self) -> CommonResult<SplitAddress> {
        Ok(SplitAddress {
            prefix: self.prefix,
            spend: parse_hex_n(&self.spend_hex)?,
            view: parse_hex_n(&self.view_hex)?,
            address: self.address.clone(),
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonLockCheckRequest {
    pub split: CommonSplitAddress,
    pub view_key_hex: String,
    pub asset_type: String,
    pub target_amount: u64,
    pub target_min_conf: u32,
    pub zeph_height_hint: u64,
    pub bound_tx_hash: Option<String>,
    pub bound_output_key: Option<String>,
}

impl core::fmt::Debug for CommonLockCheckRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonLockCheckRequest")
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

impl Drop for CommonLockCheckRequest {
    fn drop(&mut self) {
        self.view_key_hex.zeroize();
    }
}

impl CommonLockCheckRequest {
    pub fn from_core(r: &LockCheckRequest) -> Self {
        CommonLockCheckRequest {
            split: CommonSplitAddress::from_core(&r.split),
            view_key_hex: hex::encode(&r.view_key.to_bytes()),
            asset_type: r.asset_type.clone(),
            target_amount: r.target_amount,
            target_min_conf: r.target_min_conf,
            zeph_height_hint: r.zeph_height_hint,
            bound_tx_hash: r.bound.as_ref().map(|(h, _)| h.clone()),
            bound_output_key: r.bound.as_ref().map(|(_, k)| k.clone()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonLockVerdict {
    NotFound,
    Pending { tx_hash: String, confirmations: u64 },
    Confirmed { tx_hash: String, output_key: String, amount: u64 },
    Rejected { reasons: Vec<String> },
}

impl From<CommonLockVerdict> for LockVerdict {
    fn from(v: CommonLockVerdict) -> Self {
        match v {
            CommonLockVerdict::NotFound => LockVerdict::NotFound,
            CommonLockVerdict::Pending { tx_hash, confirmations } => LockVerdict::Pending { tx_hash, confirmations },
            CommonLockVerdict::Confirmed { tx_hash, output_key, amount } => {
                LockVerdict::Confirmed { tx_hash, output_key, amount }
            }
            CommonLockVerdict::Rejected { reasons } => LockVerdict::Rejected { reasons },
        }
    }
}

impl From<&LockVerdict> for CommonLockVerdict {
    fn from(v: &LockVerdict) -> Self {
        match v {
            LockVerdict::NotFound => CommonLockVerdict::NotFound,
            LockVerdict::Pending { tx_hash, confirmations } => {
                CommonLockVerdict::Pending { tx_hash: tx_hash.clone(), confirmations: *confirmations }
            }
            LockVerdict::Confirmed { tx_hash, output_key, amount } => CommonLockVerdict::Confirmed {
                tx_hash: tx_hash.clone(),
                output_key: output_key.clone(),
                amount: *amount,
            },
            LockVerdict::Rejected { reasons } => CommonLockVerdict::Rejected { reasons: reasons.clone() },
            other => CommonLockVerdict::Rejected { reasons: vec![format!("unknown verdict: {other:?}")] },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonLockReceipt {
    pub tx_hash: String,
    pub fee: u64,
}

impl From<CommonLockReceipt> for LockReceipt {
    fn from(r: CommonLockReceipt) -> Self {
        LockReceipt { tx_hash: r.tx_hash, fee: r.fee }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonBuiltLock {
    pub tx_hash: String,
    pub tx_metadata: Vec<u8>,
    pub fee: u64,
}

impl core::fmt::Debug for CommonBuiltLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonBuiltLock")
            .field("tx_hash", &self.tx_hash)
            .field("tx_metadata_len", &self.tx_metadata.len())
            .field("fee", &self.fee)
            .finish()
    }
}

impl Drop for CommonBuiltLock {
    fn drop(&mut self) {
        self.tx_metadata.zeroize();
    }
}

impl From<CommonBuiltLock> for BuiltLock {
    fn from(mut b: CommonBuiltLock) -> Self {
        let tx_hash = std::mem::take(&mut b.tx_hash);
        let tx_metadata = std::mem::take(&mut b.tx_metadata);
        let fee = b.fee;
        BuiltLock { tx_hash, tx_metadata, fee }
    }
}

impl From<&BuiltLock> for CommonBuiltLock {
    fn from(b: &BuiltLock) -> Self {
        CommonBuiltLock { tx_hash: b.tx_hash.clone(), tx_metadata: b.tx_metadata.clone(), fee: b.fee }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonOwnOutgoing {
    Found { tx_hash: String },
    NotFound,
    Unknown,
}

impl From<CommonOwnOutgoing> for OwnOutgoing {
    fn from(o: CommonOwnOutgoing) -> Self {
        match o {
            CommonOwnOutgoing::Found { tx_hash } => OwnOutgoing::Found { tx_hash },
            CommonOwnOutgoing::NotFound => OwnOutgoing::NotFound,
            CommonOwnOutgoing::Unknown => OwnOutgoing::Unknown,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonSweepRequest {
    pub split: CommonSplitAddress,
    pub spend_key_hex: String,
    pub view_key_hex: String,
    pub asset_type: String,
    pub restore_height: u64,
    pub destination: String,
}

impl core::fmt::Debug for CommonSweepRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonSweepRequest")
            .field("split", &self.split)
            .field("spend_key_hex", &"<redacted>")
            .field("view_key_hex", &"<redacted>")
            .field("asset_type", &self.asset_type)
            .field("restore_height", &self.restore_height)
            .field("destination", &self.destination)
            .finish()
    }
}

impl Drop for CommonSweepRequest {
    fn drop(&mut self) {
        self.spend_key_hex.zeroize();
        self.view_key_hex.zeroize();
    }
}

impl CommonSweepRequest {
    pub fn from_core(r: &SweepRequest) -> Self {
        CommonSweepRequest {
            split: CommonSplitAddress::from_core(&r.split),
            spend_key_hex: hex::encode(&r.spend_key.to_bytes()),
            view_key_hex: hex::encode(&r.view_key.to_bytes()),
            asset_type: r.asset_type.clone(),
            restore_height: r.restore_height,
            destination: r.destination.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonSweepReceipt {
    pub tx_hashes: Vec<String>,
    pub amount: u64,
    pub fee: u64,
    pub remaining_balance: Option<u64>,
}

impl From<CommonSweepReceipt> for SweepReceipt {
    fn from(r: CommonSweepReceipt) -> Self {
        SweepReceipt { tx_hashes: r.tx_hashes, amount: r.amount, fee: r.fee, remaining_balance: r.remaining_balance }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonFeeDisclosure {
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
    pub payout_lamports: u64,
    pub deployer_fee_lamports: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonTailVerified {
    Head,
    Prefix { count: u64 },
    Unknown,
}

impl From<Verified> for CommonTailVerified {
    fn from(v: Verified) -> Self {
        match v {
            Verified::Head => CommonTailVerified::Head,
            Verified::Prefix(n) => CommonTailVerified::Prefix { count: n as u64 },
            _ => CommonTailVerified::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonSyncSummary {
    pub records_applied: u64,
    pub new_notes_found: u64,
    pub burned_unsafe_found: u64,
    pub next_leaf_index: u64,
    pub last_slot: u64,
    pub accumulator_hex: String,
    pub verified: CommonTailVerified,
    /// Base58 signature of the last applied authenticated sync record (`P32-C-P1-1`).
    pub last_signature_b58: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonShieldedBalance {
    pub spendable_lamports: u64,
    pub unspent_note_count: u32,
    pub burned_unsafe_count: u32,
    pub next_leaf_index: u64,
    pub last_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonNoteSafety {
    Credited,
    BurnedUnsafe,
    Unknown,
}

impl From<NoteSafety> for CommonNoteSafety {
    fn from(s: NoteSafety) -> Self {
        match s {
            NoteSafety::Credited => CommonNoteSafety::Credited,
            NoteSafety::BurnedUnsafe => CommonNoteSafety::BurnedUnsafe,
            _ => CommonNoteSafety::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonOwnedNote {
    pub amount: u64,
    pub key_index: u32,
    pub leaf_index: u64,
    pub commitment_hex: String,
    pub safety: CommonNoteSafety,
}

impl CommonOwnedNote {
    pub fn from_core(n: &OwnedNote, safety: NoteSafety) -> Self {
        CommonOwnedNote {
            amount: n.opening.amount,
            key_index: n.key_index,
            leaf_index: n.leaf_index,
            commitment_hex: hex::encode(&n.cm),
            safety: safety.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonSignedTransaction {
    pub wire_bytes: Vec<u8>,
    pub signature_b58: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonBroadcastResult {
    pub acks: Vec<String>,
    pub mismatched: Vec<String>,
    pub failed: Vec<String>,
}

impl From<Broadcast> for CommonBroadcastResult {
    fn from(b: Broadcast) -> Self {
        CommonBroadcastResult { acks: b.acks, mismatched: b.mismatched, failed: b.failed }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonSubscriptionMode {
    WsConnected { url: String },
    PollingFallback { interval_ms: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonRegistrySummary {
    pub sequence: u64,
    pub expires_at: i64,
    pub nodes_merged: u32,
    pub confirmed_pins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonRouterStats {
    pub cache_hits: u64,
    pub cache_inserts: u64,
    pub failovers: u64,
    pub rate_limited: u64,
}

impl From<RouterStats> for CommonRouterStats {
    fn from(s: RouterStats) -> Self {
        CommonRouterStats {
            cache_hits: s.cache_hits,
            cache_inserts: s.cache_inserts,
            failovers: s.failovers,
            rate_limited: s.rate_limited,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonEndpointCallCount {
    pub url: String,
    pub calls: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonDisclosedNoteInput {
    pub created_in_sig_b58: String,
    pub leaf_index: u64,
    pub amount: u64,
    pub blind_hex: String,
    pub key_index: u32,
    pub include_ct_disclosure: bool,
    pub view_account: u32,
}

impl core::fmt::Debug for CommonDisclosedNoteInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonDisclosedNoteInput")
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

impl Drop for CommonDisclosedNoteInput {
    fn drop(&mut self) {
        self.blind_hex.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommonDisclosedDummyInput {
    pub spent_in_sig_b58: String,
    pub nonce_hex: String,
}

impl core::fmt::Debug for CommonDisclosedDummyInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommonDisclosedDummyInput")
            .field("spent_in_sig_b58", &self.spent_in_sig_b58)
            .field("nonce_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for CommonDisclosedDummyInput {
    fn drop(&mut self) {
        self.nonce_hex.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonOriginReceiptRequest {
    pub target_sig_b58: String,
    pub target_event: u32,
    pub notes: Vec<CommonDisclosedNoteInput>,
    pub dummies: Vec<CommonDisclosedDummyInput>,
    pub challenge_hex: Option<String>,
    pub sign_with_depositor_main_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonReceiptOrigin {
    pub deposit_sig_b58: String,
    pub depositor_pubkey: String,
    pub public_in: u64,
}

impl From<&Origin> for CommonReceiptOrigin {
    fn from(o: &Origin) -> Self {
        CommonReceiptOrigin {
            deposit_sig_b58: bs58::encode(o.deposit).into_string(),
            depositor_pubkey: o.depositor.to_base58(),
            public_in: o.public_in,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonReceiptReport {
    pub target_sig_b58: String,
    pub target_public_out: u64,
    pub origins: Vec<CommonReceiptOrigin>,
    pub fully_covered: bool,
    pub undisclosed_count: u32,
    pub origins_public_in_str: String,
    pub traced_fees_str: String,
    pub conservation_checked: bool,
    pub attested_by: Option<String>,
    pub attestation_covers_all: bool,
}

impl From<ReceiptReport> for CommonReceiptReport {
    fn from(r: ReceiptReport) -> Self {
        CommonReceiptReport {
            target_sig_b58: bs58::encode(r.target.signature).into_string(),
            target_public_out: r.totals.target_public_out,
            origins: r.origins.iter().map(CommonReceiptOrigin::from).collect(),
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonRecoveryPlan {
    Sweep {
        request: CommonSweepRequest,
    },
    Live {
        role: CommonRole,
        status: CommonSwapStatus,
        own_spend_ok: bool,
    },
    Settle,
    Nothing,
    /// Surfaced when `recovery::plan` fails (e.g. unsupported `asset_chain_tag`
    /// or invalid cryptographic check), never masked as `Nothing` (`P32-C-P1-4`).
    Failed {
        reason: String,
    },
    Unknown,
}

impl From<Plan> for CommonRecoveryPlan {
    fn from(p: Plan) -> Self {
        match p {
            Plan::Sweep(req) => CommonRecoveryPlan::Sweep { request: CommonSweepRequest::from_core(&req) },
            Plan::Live { role, status, own_spend_ok } => {
                CommonRecoveryPlan::Live { role: role.into(), status: status.into(), own_spend_ok }
            }
            Plan::Settle => CommonRecoveryPlan::Settle,
            Plan::Nothing => CommonRecoveryPlan::Nothing,
            _ => CommonRecoveryPlan::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonFoundSwap {
    pub role: CommonRole,
    pub key_index: u32,
    pub auth_pubkey: String,
    pub state_address: String,
    pub status: CommonSwapStatus,
    pub vault_settled: bool,
    pub asset_chain_tag: String,
    pub zeph_height_hint: u64,
    /// Opaque `integrator_id` decoded from the full or settled layout.
    pub integrator_id: u32,
    pub raw_state_bytes: Vec<u8>,
    pub plan: CommonRecoveryPlan,
}

impl CommonFoundSwap {
    pub fn from_core(f: &Found, raw_state_bytes: Vec<u8>, plan: CommonRecoveryPlan) -> Self {
        let hint = match &f.state {
            EscrowState::Full(full) => full.zeph_height_hint,
            EscrowState::Settled(s) => s.zeph_height_hint,
            _ => 0,
        };
        CommonFoundSwap {
            role: f.role.into(),
            key_index: f.key_index,
            auth_pubkey: f.auth.to_base58(),
            state_address: f.state_address.to_base58(),
            status: f.state.status().into(),
            vault_settled: f.state.vault_settled(),
            asset_chain_tag: f.state.asset_chain_tag().as_str().into(),
            zeph_height_hint: hint,
            integrator_id: f.state.integrator_id(),
            raw_state_bytes,
            plan,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommonUserConfirmation {
    RefundFromReadyWithoutFullTimer,
}

impl From<CommonUserConfirmation> for UserConfirmation {
    fn from(c: CommonUserConfirmation) -> Self {
        match c {
            CommonUserConfirmation::RefundFromReadyWithoutFullTimer => {
                UserConfirmation::RefundFromReadyWithoutFullTimer
            }
        }
    }
}

/// Opaque token returned by `check_agreed_terms` (`P32-F-P2-08`) binding
/// `open_swap_session` to quorum-clock-validated terms and counterparty PoK
/// proofs for `(role, t0_profile, terms_hash)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonCheckedTermsToken {
    pub terms_hash_hex: String,
    pub role: CommonRole,
    pub t0_profile: CommonT0Profile,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonCreateSwapParams {
    pub role: CommonRole,
    pub terms: CommonSwapTerms,
    pub key_index: u32,
    pub opening: Option<CommonOpeningKind>,
    pub t0_profile: CommonT0Profile,
    pub target_destination: String,
    pub settle_destination: String,
    pub wal_path: Option<String>,
    pub head_path: Option<String>,
    /// When `true`, `step()` latches `SettleToPool` instead of broadcasting
    /// `SettlePublic` (`P32-C-P1-3`).
    pub settle_shielded: bool,
    /// When `true`, forbids falling back to `solana_main_account` as fee payer
    /// (`P32-C-P0-2`). Defaults to `true` when `opening == Some(CreateSwapShielded)`
    /// or `settle_shielded == true`.
    pub forbid_main_account_linkage: Option<bool>,
    /// Mandatory token returned by `check_agreed_terms` for these exact terms,
    /// role, and `t0_profile` (`P32-F-P2-08`).
    pub checked_terms_token: CommonCheckedTermsToken,
    /// `ADR-005`: bilaterally negotiated memo flag (persisted in WAL before
    /// signing). Must match `oracle_memo.is_some()`.
    pub include_oracle_memo: bool,
    /// `ADR-005`: exact canonical `PNQ1:...` memo string when
    /// `include_oracle_memo == true`, or `None` when opted out.
    pub oracle_memo: Option<String>,
}

/// Parsed `ADR-005` `PNQ1` bilateral quote memo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonOracleMemo {
    pub asset: String,
    pub state_pda: String,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub canonical_memo: String,
}

/// Result of bilateral `ADR-005` memo negotiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonOracleMemoConfig {
    pub include_oracle_memo: bool,
    pub oracle_memo: Option<String>,
}

/// Returns the SDK default for `include_oracle_memo` (`true`, `ADR-005`).
pub fn default_include_oracle_memo() -> bool {
    DEFAULT_INCLUDE_ORACLE_MEMO
}

/// Builds and validates a canonical `PNQ1` memo string against `terms`,
/// snapping raw `bid_e8` down and `ask_e8` up onto the `50 bps` tick grid.
pub fn build_oracle_memo(
    terms: CommonSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
    raw_bid_e8: u64,
    raw_ask_e8: u64,
) -> CommonResult<CommonOracleMemo> {
    let core_terms = terms.to_core()?;
    let prog = parse_pubkey(&escrow_program_id)?;
    let addrs = core_terms.addresses(&prog);
    let (asset, _dec) = asset_memo_info(core_terms.asset_chain_tag.as_str()).map_err(CommonError::from)?;
    let bid = snap_bid(raw_bid_e8).map_err(CommonError::from)?;
    let ask = snap_ask(raw_ask_e8).map_err(CommonError::from)?;
    let memo = OracleMemo::new(asset, addrs.state, bid, ask).map_err(CommonError::from)?;
    let _ = memo.validate_against_terms(&core_terms, &addrs.state, deployer_fee_bps).map_err(CommonError::from)?;
    Ok(CommonOracleMemo {
        asset: memo.asset.clone(),
        state_pda: memo.state_pda.to_base58(),
        bid_e8: memo.bid_e8,
        ask_e8: memo.ask_e8,
        canonical_memo: memo.encode(),
    })
}

/// Strictly parses a canonical `PNQ1:...` memo string.
pub fn parse_oracle_memo(memo_str: String) -> CommonResult<CommonOracleMemo> {
    let memo = OracleMemo::parse(memo_str.as_bytes()).map_err(CommonError::from)?;
    Ok(CommonOracleMemo {
        asset: memo.asset.clone(),
        state_pda: memo.state_pda.to_base58(),
        bid_e8: memo.bid_e8,
        ask_e8: memo.ask_e8,
        canonical_memo: memo.encode(),
    })
}

/// Computes the exact integer-only realized `PRICE_E8` for a swap.
pub fn compute_realized_price_e8(
    asset_chain_tag: String,
    target_amount: u64,
    payout_amount: u64,
    deployer_fee_bps: u16,
) -> CommonResult<u64> {
    let (_, dec) = asset_memo_info(&asset_chain_tag).map_err(CommonError::from)?;
    realized_price_e8(target_amount, payout_amount, dec, deployer_fee_bps).map_err(CommonError::from)
}

/// Runs the bilateral `ADR-005` 2x2 opt-in negotiation (`local_opt_in` defaults
/// to `true` when `None`) and validates any negotiated memo against `terms`.
#[allow(clippy::too_many_arguments)]
pub fn negotiate_oracle_memo(
    local_opt_in: Option<bool>,
    peer_opt_in: bool,
    memo_str: Option<String>,
    terms: CommonSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
) -> CommonResult<CommonOracleMemoConfig> {
    let core_terms = terms.to_core()?;
    let prog = parse_pubkey(&escrow_program_id)?;
    let addrs = core_terms.addresses(&prog);
    let cfg = OracleMemoConfig::negotiate(
        local_opt_in.unwrap_or(DEFAULT_INCLUDE_ORACLE_MEMO),
        peer_opt_in,
        memo_str.as_deref(),
        &core_terms,
        &addrs.state,
        deployer_fee_bps,
    )
    .map_err(CommonError::from)?;
    Ok(CommonOracleMemoConfig { include_oracle_memo: cfg.include_oracle_memo, oracle_memo: cfg.memo })
}

impl CommonCreateSwapParams {
    pub fn effective_forbid_main_linkage(&self) -> bool {
        self.forbid_main_account_linkage
            .unwrap_or_else(|| self.settle_shielded || self.opening == Some(CommonOpeningKind::CreateSwapShielded))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonResumeSwapParams {
    pub swap_id_hex: String,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: CommonT0Profile,
    pub wal_path: String,
    pub head_path: Option<String>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonRecoverSwapParams {
    pub found: CommonFoundSwap,
    pub candidate_amounts: Vec<u64>,
    pub max_conf: u32,
    pub target_destination: String,
    pub settle_destination: String,
    pub t0_profile: CommonT0Profile,
    pub wal_path: Option<String>,
    pub head_path: Option<String>,
    pub settle_shielded: bool,
    pub forbid_main_account_linkage: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonStepResult {
    pub action: CommonSwapAction,
    pub tx_signature_b58: Option<String>,
    pub lock_tx_hash: Option<String>,
    pub sweep_tx_hashes: Vec<String>,
    pub recovered_full_terms: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub enum CommonPreparedStep {
    Escrow { kind: CommonEscrowIxKind, ix_count: u32, cu_limit: Option<u32>, max_total_lamports: u64, escalated: bool },
    Lock { split: CommonSplitAddress, amount: u64 },
    RelayLock { tx_hash: String, tx_metadata: Vec<u8> },
    Sweep { request: CommonSweepRequest },
    Unknown,
}

impl core::fmt::Debug for CommonPreparedStep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CommonPreparedStep::Escrow { kind, ix_count, cu_limit, max_total_lamports, escalated } => f
                .debug_struct("Escrow")
                .field("kind", kind)
                .field("ix_count", ix_count)
                .field("cu_limit", cu_limit)
                .field("max_total_lamports", max_total_lamports)
                .field("escalated", escalated)
                .finish(),
            CommonPreparedStep::Lock { split, amount } => {
                f.debug_struct("Lock").field("split", split).field("amount", amount).finish()
            }
            CommonPreparedStep::RelayLock { tx_hash, tx_metadata } => f
                .debug_struct("RelayLock")
                .field("tx_hash", tx_hash)
                .field("tx_metadata_len", &tx_metadata.len())
                .finish(),
            CommonPreparedStep::Sweep { request } => f.debug_struct("Sweep").field("request", request).finish(),
            CommonPreparedStep::Unknown => f.write_str("Unknown"),
        }
    }
}

impl Drop for CommonPreparedStep {
    fn drop(&mut self) {
        if let CommonPreparedStep::RelayLock { tx_metadata, .. } = self {
            tx_metadata.zeroize();
        }
    }
}

impl From<&Prepared> for CommonPreparedStep {
    fn from(p: &Prepared) -> Self {
        match p {
            Prepared::Escrow { kind, ixs, cu_limit, fee_policy, escalated } => CommonPreparedStep::Escrow {
                kind: (*kind).into(),
                ix_count: ixs.len() as u32,
                cu_limit: *cu_limit,
                max_total_lamports: fee_policy.max_total_lamports,
                escalated: *escalated,
            },
            Prepared::Lock { split, amount } => {
                CommonPreparedStep::Lock { split: CommonSplitAddress::from_core(split), amount: *amount }
            }
            Prepared::RelayLock { tx_hash, tx_metadata } => {
                CommonPreparedStep::RelayLock { tx_hash: tx_hash.clone(), tx_metadata: tx_metadata.to_vec() }
            }
            Prepared::Sweep(req) => CommonPreparedStep::Sweep { request: CommonSweepRequest::from_core(req) },
            _ => CommonPreparedStep::Unknown,
        }
    }
}

/// Request for co-signing a counterparty-initiated `cancel_mutual` or early
/// `close_settled_state` (`P32-F-I-05`: quorum clocks and finalized blockhash
/// are fetched inside the SDK rather than host-asserted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonCosignRequest {
    pub message_bytes: Vec<u8>,
    pub max_fee_lamports: u64,
    pub conflicting_self_spend_confirmations: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonCosignResult {
    pub signature_bytes: Vec<u8>,
    pub signer_pubkey: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonDecodedShieldedAddress {
    pub owner_pk_hex: String,
    pub view_pub_hex: String,
}
