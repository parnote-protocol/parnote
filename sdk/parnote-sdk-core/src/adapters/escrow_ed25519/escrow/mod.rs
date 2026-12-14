// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-escrow-ed25519` client (`ESCROW_ED25519.md` frozen at `66ba674`):
//! `SwapTermsV3`, `terms_hash`, PDAs, on-chain and SDK guards, the 12
//! instruction encoders (Section 12) and the 400-byte / 220-byte
//! `EscrowState` decoders (Section 8).

pub mod ix;
pub mod state;

use sha2::{Digest, Sha256};

use crate::{
    consts::*,
    crypto::ed25519::{point_check, split_ok},
    error::{Result, err},
    solana::pubkey::Pubkey,
};

/// 16-byte NUL-padded `asset_chain_tag`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssetChainTag(pub [u8; 16]);

impl AssetChainTag {
    pub const ZEPHYR_ZPH: &'static str = "zephyr:ZPH";
    pub const ZEPHYR_ZSD: &'static str = "zephyr:ZSD";
    pub const ZEPHYR_ZRS: &'static str = "zephyr:ZRS";
    pub const ZEPHYR_ZYS: &'static str = "zephyr:ZYS";
    pub const MONERO_XMR: &'static str = "monero:XMR";

    pub fn new(s: &str) -> Result<Self> {
        let b = s.as_bytes();
        if b.is_empty() || b.len() > 16 || !b.iter().all(|x| x.is_ascii_graphic()) {
            return Err(err!(Encoding, "asset_chain_tag must be 1 to 16 printable ASCII bytes"));
        }
        let mut t = [0u8; 16];
        t[..b.len()].copy_from_slice(b);
        Ok(AssetChainTag(t))
    }

    /// Strict parse of on-chain bytes: ASCII, NUL padding only on the right.
    pub fn from_bytes(b: [u8; 16]) -> Result<Self> {
        let n = b.iter().position(|x| *x == 0).unwrap_or(16);
        if n == 0 || b[n..].iter().any(|x| *x != 0) || !b[..n].iter().all(|x| x.is_ascii_graphic()) {
            return Err(err!(Encoding, "malformed asset_chain_tag"));
        }
        Ok(AssetChainTag(b))
    }

    pub fn as_str(&self) -> &str {
        let n = self.0.iter().position(|x| *x == 0).unwrap_or(16);
        core::str::from_utf8(&self.0[..n]).unwrap_or("")
    }

    /// Tags this SDK release enables (the four Zephyr assets since Phase 3.5b).
    /// Driven by the adapter asset table.
    pub fn is_enabled(&self) -> bool {
        crate::adapters::escrow_ed25519::asset_info(self.as_str()).is_some_and(|a| a.enabled)
    }
}

impl core::fmt::Debug for AssetChainTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// `SwapTermsV3` (308 bytes, little-endian).
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapTerms {
    pub asset_chain_tag: AssetChainTag,
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub S_a: [u8; 32],
    pub S_b: [u8; 32],
    pub U_a: [u8; 32],
    pub U_b: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub zeph_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    /// Opaque integrator (affiliate) identifier at offset 304, bound in
    /// `terms_hash` and stored in both `EscrowState` layouts. Every value is
    /// valid; `0` means no integrator. Never validated on chain or by the SDK.
    pub integrator_id: u32,
}

impl SwapTerms {
    pub fn to_bytes(&self) -> [u8; SWAP_TERMS_LEN] {
        let mut t = [0u8; SWAP_TERMS_LEN];
        t[0..16].copy_from_slice(&self.asset_chain_tag.0);
        t[16..48].copy_from_slice(&self.alice_refund_auth.0);
        t[48..80].copy_from_slice(&self.bob_claim_auth.0);
        t[80..112].copy_from_slice(&self.S_a);
        t[112..144].copy_from_slice(&self.S_b);
        t[144..176].copy_from_slice(&self.U_a);
        t[176..208].copy_from_slice(&self.U_b);
        t[208..224].copy_from_slice(&self.alice_salt);
        t[224..240].copy_from_slice(&self.bob_salt);
        t[240..248].copy_from_slice(&self.zeph_height_hint.to_le_bytes());
        t[248..256].copy_from_slice(&self.payout_amount.to_le_bytes());
        t[256..264].copy_from_slice(&self.claim_stipend.to_le_bytes());
        t[264..272].copy_from_slice(&self.target_amount.to_le_bytes());
        t[272..280].copy_from_slice(&self.t0.to_le_bytes());
        t[280..288].copy_from_slice(&self.t_ready_deadline.to_le_bytes());
        t[288..296].copy_from_slice(&self.t2.to_le_bytes());
        t[296..300].copy_from_slice(&self.claim_window.to_le_bytes());
        t[300..304].copy_from_slice(&self.target_min_conf.to_le_bytes());
        t[304..308].copy_from_slice(&self.integrator_id.to_le_bytes());
        t
    }

    pub fn from_bytes(t: &[u8]) -> Result<Self> {
        if t.len() != SWAP_TERMS_LEN {
            return Err(err!(Encoding, "SwapTermsV3 must be 308 bytes"));
        }
        let b32 = |o: usize| -> [u8; 32] { t[o..o + 32].try_into().expect("32") };
        let b16 = |o: usize| -> [u8; 16] { t[o..o + 16].try_into().expect("16") };
        let u = |o: usize| u64::from_le_bytes(t[o..o + 8].try_into().expect("8"));
        let w = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().expect("4"));
        Ok(SwapTerms {
            asset_chain_tag: AssetChainTag::from_bytes(b16(0))?,
            alice_refund_auth: Pubkey(b32(16)),
            bob_claim_auth: Pubkey(b32(48)),
            S_a: b32(80),
            S_b: b32(112),
            U_a: b32(144),
            U_b: b32(176),
            alice_salt: b16(208),
            bob_salt: b16(224),
            zeph_height_hint: u(240),
            payout_amount: u(248),
            claim_stipend: u(256),
            target_amount: u(264),
            t0: u(272) as i64,
            t_ready_deadline: u(280) as i64,
            t2: u(288) as i64,
            claim_window: w(296),
            target_min_conf: w(300),
            integrator_id: w(304),
        })
    }

    /// `terms_hash = SHA256("parnote-terms-v3" || escrow_program_id || SwapTermsV3)`.
    pub fn terms_hash(&self, escrow_program: &Pubkey) -> [u8; 32] {
        Sha256::new()
            .chain_update(TERMS_TAG)
            .chain_update(escrow_program.0)
            .chain_update(self.to_bytes())
            .finalize()
            .into()
    }

    /// The PDAs and the hash of these terms under one deployment.
    pub fn addresses(&self, escrow_program: &Pubkey) -> SwapAddresses {
        SwapAddresses::from_terms_hash(self.terms_hash(escrow_program), escrow_program)
    }

    /// `vault_required = payout_amount + deployer_fee + claim_stipend` (checked).
    pub fn vault_required(&self, deployer_fee_bps: u16) -> Result<u64> {
        let fee = deployer_fee(self.payout_amount, deployer_fee_bps)?;
        self.payout_amount
            .checked_add(fee)
            .and_then(|x| x.checked_add(self.claim_stipend))
            .ok_or_else(|| err!(Refused, "vault_required overflows u64"))
    }

    /// The PoK context of these terms (Section 9.4).
    pub fn pok_context(&self, escrow_program: &Pubkey) -> crate::crypto::pok::PokContext {
        crate::crypto::pok::PokContext {
            chain_id: self.asset_chain_tag.0,
            program_id: escrow_program.0,
            alice_salt: self.alice_salt,
            bob_salt: self.bob_salt,
            S_a: self.S_a,
            S_b: self.S_b,
            U_a: self.U_a,
            U_b: self.U_b,
        }
    }
}

/// PDAs of one swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapAddresses {
    pub terms_hash: [u8; 32],
    pub state: Pubkey,
    pub state_bump: u8,
    pub vault: Pubkey,
    pub vault_bump: u8,
}

impl SwapAddresses {
    /// The PDAs of a known `terms_hash` (seed-only recovery from the on-chain
    /// state, where the full terms are not available).
    pub fn from_terms_hash(terms_hash: [u8; 32], escrow_program: &Pubkey) -> Self {
        let (state, state_bump) = Pubkey::find_program_address(&[b"escrow-state", &terms_hash], escrow_program);
        let (vault, vault_bump) = Pubkey::find_program_address(&[b"escrow-vault", &terms_hash], escrow_program);
        SwapAddresses { terms_hash, state, state_bump, vault, vault_bump }
    }
}

/// `deployer_fee = floor(payout * bps / 10_000)` with `bps <= 200`.
pub fn deployer_fee(payout_amount: u64, bps: u16) -> Result<u64> {
    if bps > MAX_DEPLOYER_FEE_BPS {
        return Err(err!(Config, "DEPLOYER_FEE_BPS {bps} exceeds 200"));
    }
    Ok(((payout_amount as u128 * bps as u128) / 10_000) as u64)
}

/// On-chain window guards (Section 5.1), overflow-safe.
pub fn open_swap_guards(open_ts: i64, t0: i64, t_ready_deadline: i64, claim_window: u32, t2: i64) -> bool {
    if !(open_ts < t0 && t0 <= t_ready_deadline) || (claim_window as i64) < MIN_CLAIM_WINDOW {
        return false;
    }
    match t_ready_deadline.checked_add(claim_window as i64).and_then(|x| x.checked_add(MIN_REFUND_WINDOW)) {
        Some(end) => end <= t2,
        None => false,
    }
}

/// `tier(payout_amount)` (Section 10.3).
pub fn min_conf_tier(payout_amount: u64) -> u32 {
    let sol = LAMPORTS_PER_SOL;
    if payout_amount <= sol / 2 {
        10
    } else if payout_amount < 2 * sol {
        15
    } else if payout_amount < 10 * sol {
        30
    } else if payout_amount <= 25 * sol {
        60
    } else {
        90
    }
}

/// `t0 + max(3_600, target_min_conf * 240)`; `None` on overflow.
pub fn ready_deadline_floor(t0: i64, target_min_conf: u32) -> Option<i64> {
    t0.checked_add(READY_DEADLINE_MIN_S.max(target_min_conf as i64 * READY_DEADLINE_SECS_PER_CONF))
}

/// Which SDK `t0` floor applies (Section 6.4 item 10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum T0Profile {
    #[default]
    /// `900` s.
    Standard,
    /// A maker acting as Bob for a `SOL -> ZEPH` taker: `3,600` s.
    MakerBobForSolTaker,
}

impl T0Profile {
    /// The `t0` floor in seconds before `now_hi`.
    pub fn floor_s(&self) -> i64 {
        match self {
            T0Profile::Standard => SDK_T0_FLOOR,
            T0Profile::MakerBobForSolTaker => SDK_T0_FLOOR_MAKER_BOB,
        }
    }
}

/// Inputs of the Section 6.4 item 10 profile check.
#[derive(Clone, Copy, Debug)]
pub struct ProfileCheck {
    pub now_hi: i64,
    pub target_tip: u64,
    pub profile: T0Profile,
    pub deployer_fee_bps: u16,
    pub rent_min_0: u64,
}

/// Every normative check a party runs on agreed terms before Alice signs an
/// opening or Bob locks (Section 6.4 item 10 plus Sections 4, 5.1, 5.2).
/// Terms that fail are refused, never "fixed up". PoK verification is a
/// separate step ([`crate::swap::negotiation`]).
pub fn check_profile_floors(t: &SwapTerms, c: &ProfileCheck) -> Result<()> {
    if !t.asset_chain_tag.is_enabled() {
        return Err(err!(Refused, "asset {} is not enabled in this SDK", t.asset_chain_tag.as_str()));
    }
    for (n, p) in [("S_a", &t.S_a), ("S_b", &t.S_b), ("U_a", &t.U_a), ("U_b", &t.U_b)] {
        if !point_check(p) {
            return Err(err!(Refused, "{n} fails escrow_point_check"));
        }
    }
    if !split_ok(&t.S_a, &t.S_b) {
        return Err(err!(Refused, "rogue-key rule: S_b == +-S_a or S_a + S_b == O"));
    }
    let floor = c.profile.floor_s();
    if t.t0 < c.now_hi.saturating_add(floor) {
        return Err(err!(Refused, "t0 is closer than {floor} s to now_hi"));
    }
    if t.target_amount == 0 {
        return Err(err!(Refused, "target_amount must be non-zero"));
    }
    if t.target_min_conf == 0 {
        return Err(err!(Refused, "target_min_conf must be non-zero"));
    }
    if t.target_min_conf < min_conf_tier(t.payout_amount) {
        return Err(err!(Refused, "target_min_conf below the tier for payout_amount"));
    }
    match ready_deadline_floor(t.t0, t.target_min_conf) {
        Some(f) if t.t_ready_deadline >= f => {}
        _ => return Err(err!(Refused, "t_ready_deadline below t0 + max(3600, conf * 240)")),
    }
    if t.claim_window < SDK_CLAIM_WINDOW_FLOOR {
        return Err(err!(Refused, "claim_window below 1,800 s"));
    }
    if !open_swap_guards(c.now_hi, t.t0, t.t_ready_deadline, t.claim_window, t.t2) {
        return Err(err!(Refused, "on-chain window guards fail"));
    }
    let lo = c.target_tip.saturating_sub(SDK_HINT_MAX_AGE);
    if t.zeph_height_hint < lo || t.zeph_height_hint > c.target_tip {
        return Err(err!(Refused, "zeph_height_hint outside [tip - 30, tip]"));
    }
    if t.payout_amount < c.rent_min_0 {
        return Err(err!(Refused, "payout_amount below rent_min_0"));
    }
    if t.claim_stipend != 0 && t.claim_stipend < c.rent_min_0 {
        return Err(err!(Refused, "claim_stipend is non-zero and below rent_min_0"));
    }
    t.vault_required(c.deployer_fee_bps)?;
    if t.alice_refund_auth == t.bob_claim_auth {
        return Err(err!(Refused, "alice_refund_auth equals bob_claim_auth"));
    }
    Ok(())
}

/// What the user sees before signing an opening (ADR-003: the compile-time
/// `DEPLOYER_FEE_BPS` is always shown upfront).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeDisclosure {
    pub deployer_fee_bps: u16,
    pub deployer_fee: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub vault_required: u64,
    pub deployer_fee_recipient: Pubkey,
}

/// The fee disclosure for agreed terms under a pinned deployment.
pub fn fee_disclosure(d: &ix::EscrowDeployment, t: &SwapTerms) -> Result<FeeDisclosure> {
    Ok(FeeDisclosure {
        deployer_fee_bps: d.deployer_fee_bps,
        deployer_fee: deployer_fee(t.payout_amount, d.deployer_fee_bps)?,
        payout_amount: t.payout_amount,
        claim_stipend: t.claim_stipend,
        vault_required: t.vault_required(d.deployer_fee_bps)?,
        deployer_fee_recipient: d.deployer_fee_recipient,
    })
}

/// Escrow custom codes the SDK interprets (implementation-defined, Gate 2 ELFs).
pub mod codes {
    pub const STATE_ALREADY_EXISTS: u32 = 0x6020;
    pub const RETENTION_ACTIVE: u32 = 0x600E;
}

/// Classification of a failed early `close_settled_state`: `RetentionActive`
/// means a co-signature is missing (Gate 2 audit Section 11.6), never a fault.
pub fn close_failure_is_missing_cosignature(custom_code: Option<u32>) -> bool {
    custom_code == Some(codes::RETENTION_ACTIVE)
}

/// `EscrowState.status` (Section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Status {
    Open = 1,
    Ready = 2,
    Claimed = 3,
    Refunded = 4,
    Punished = 5,
    Cancelled = 6,
    Unfunded = 7,
}

impl Status {
    pub fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            1 => Status::Open,
            2 => Status::Ready,
            3 => Status::Claimed,
            4 => Status::Refunded,
            5 => Status::Punished,
            6 => Status::Cancelled,
            7 => Status::Unfunded,
            _ => return Err(err!(Encoding, "unknown escrow status {b}")),
        })
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Status::Claimed | Status::Refunded | Status::Punished | Status::Cancelled)
    }

    /// The winner of a terminal state (Section 7.1): `true` for Bob.
    pub fn bob_wins(&self) -> Option<bool> {
        match self {
            Status::Claimed | Status::Punished => Some(true),
            Status::Refunded | Status::Cancelled => Some(false),
            _ => None,
        }
    }
}

/// `winner_amount` of Section 7.2.
pub fn winner_amount(t: &SwapTerms, status: Status, stipend_disbursed: bool, deployer_fee_bps: u16) -> Result<u64> {
    let fee = deployer_fee(t.payout_amount, deployer_fee_bps)?;
    Ok(match status {
        Status::Claimed => t.payout_amount,
        Status::Refunded | Status::Punished | Status::Cancelled => t
            .payout_amount
            .checked_add(fee)
            .and_then(|x| x.checked_add(if stipend_disbursed { 0 } else { t.claim_stipend }))
            .ok_or_else(|| err!(Refused, "winner_amount overflows u64"))?,
        _ => return Err(err!(Refused, "no winner in a live state")),
    })
}
