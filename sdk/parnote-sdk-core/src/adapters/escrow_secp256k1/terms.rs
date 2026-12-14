// SPDX-License-Identifier: MIT OR Apache-2.0
//! `SwapTermsSecp256k1` (316 bytes, `ESCROW_SECP256K1.md` Section 4),
//! `terms_hash`, the PDAs, the on-chain open guards (Sections 4 and 6.1, in
//! the reference order of `validate_open`) and the off-chain SDK policy
//! (Section 8.1 rule 1, Section 8.7).

use super::{TargetNetwork, curve, enabled_network_for, network_for};
use crate::{
    error::{Result, err},
    solana::pubkey::Pubkey,
};

pub const TERMS_TAG: &[u8; 16] = b"parnote-secp-v02";
pub const ESCROW_STATE_SEED: &[u8] = b"escrow-secp-st";
pub const ESCROW_VAULT_SEED: &[u8] = b"escrow-secp-vt";
pub const SWAP_TERMS_LEN: usize = 316;
/// Offset of the opaque `integrator_id` (`u32`) in `SwapTermsSecp256k1`.
pub const SWAP_TERMS_INTEGRATOR_ID_OFFSET: usize = 312;
pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
pub const MIN_TARGET_REFUND_GAP_S: i64 = 86_400;
pub const SECRETLESS_REFUND_MARGIN_S: i64 = 3_600;
pub const RETENTION_S: i64 = 2_592_000;
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;
/// Off-chain policy: `t_target_refund - (t_ready_deadline + claim_window) >= 48 h` (Section 8.1 rule 1).
pub const SDK_TARGET_REFUND_GAP_POLICY_S: i64 = 172_800;
/// Off-chain P2TR dust and fee floor of `target_amount` (Section 4).
pub const SDK_MIN_TARGET_AMOUNT: u64 = 10_000;
/// Off-chain floor between signing and `t0` (as `ESCROW_ED25519.md` `SDK_T0_FLOOR`).
pub const SDK_T0_FLOOR_S: i64 = 900;

/// The 16-byte `asset_chain_tag`: non-empty printable ASCII (`0x21..=0x7E`)
/// containing `:`, NUL padding only on the right.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecpAssetTag(pub [u8; 16]);

impl SecpAssetTag {
    pub fn new(s: &str) -> Result<Self> {
        let b = s.as_bytes();
        if b.is_empty() || b.len() > 16 {
            return Err(err!(Encoding, "asset_chain_tag must be 1 to 16 bytes"));
        }
        let mut t = [0u8; 16];
        t[..b.len()].copy_from_slice(b);
        Self::from_bytes(t)
    }

    /// The on-chain `asset_tag_is_valid` rule.
    pub fn from_bytes(t: [u8; 16]) -> Result<Self> {
        let n = t.iter().position(|x| *x == 0).unwrap_or(16);
        if n == 0
            || t[n..].iter().any(|x| *x != 0)
            || !t[..n].iter().all(|x| (0x21..=0x7e).contains(x))
            || !t[..n].contains(&b':')
        {
            return Err(err!(Encoding, "malformed secp256k1 asset_chain_tag"));
        }
        Ok(SecpAssetTag(t))
    }

    pub fn as_str(&self) -> &str {
        let n = self.0.iter().position(|x| *x == 0).unwrap_or(16);
        core::str::from_utf8(&self.0[..n]).unwrap_or("")
    }
}

impl core::fmt::Debug for SecpAssetTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `SwapTermsSecp256k1` (Section 4).
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapTermsSecp256k1 {
    pub asset_chain_tag: SecpAssetTag,
    pub alice_refund_auth: Pubkey,
    pub bob_claim_auth: Pubkey,
    pub U_a: [u8; 33],
    pub U_b: [u8; 33],
    pub bob_refund_xonly: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub target_height_hint: u64,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t_target_refund: i64,
    pub claim_window: u32,
    pub target_min_conf: u32,
    pub target_network_id: [u8; 32],
    /// Opaque integrator (affiliate) identifier at offset 312, bound in
    /// `terms_hash` and stored in both `EscrowState` layouts. Every value is
    /// valid; `0` means no integrator. Never validated on chain or by the SDK.
    pub integrator_id: u32,
}

/// The swap's two PDAs and their canonical bumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecpSwapAddresses {
    pub terms_hash: [u8; 32],
    pub state: Pubkey,
    pub state_bump: u8,
    pub vault: Pubkey,
    pub vault_bump: u8,
}

impl SecpSwapAddresses {
    pub fn from_terms_hash(terms_hash: [u8; 32], program_id: &Pubkey) -> Self {
        let (state, state_bump) = Pubkey::find_program_address(&[ESCROW_STATE_SEED, &terms_hash], program_id);
        let (vault, vault_bump) = Pubkey::find_program_address(&[ESCROW_VAULT_SEED, &terms_hash], program_id);
        SecpSwapAddresses { terms_hash, state, state_bump, vault, vault_bump }
    }
}

/// `floor(payout_amount * bps / 10_000)` (fixed at opening, paid only on `Claimed`).
pub fn deployer_fee(payout_amount: u64, bps: u16) -> Result<u64> {
    if bps > MAX_DEPLOYER_FEE_BPS {
        return Err(err!(Config, "deployer fee bps {bps} exceeds 200"));
    }
    Ok((payout_amount as u128 * bps as u128 / 10_000) as u64)
}

/// The on-chain window guards (Section 4, checked `i64` arithmetic).
pub fn window_guards(open_ts: i64, t0: i64, t_ready_deadline: i64, claim_window: u32, t_target_refund: i64) -> bool {
    let cw = claim_window as i64;
    let Some(floor) = t_ready_deadline.checked_add(cw).and_then(|x| x.checked_add(MIN_TARGET_REFUND_GAP_S)) else {
        return false;
    };
    open_ts < t0
        && t0 < t_ready_deadline
        && cw >= MIN_CLAIM_WINDOW_S
        && (curve::MIN_T_TARGET_REFUND..=curve::MAX_T_TARGET_REFUND).contains(&t_target_refund)
        && t_target_refund >= floor
}

/// Amounts fixed by a successful [`SwapTermsSecp256k1::validate_open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPlan {
    pub deployer_fee: u64,
    pub vault_required: u64,
}

impl SwapTermsSecp256k1 {
    pub fn to_bytes(&self) -> [u8; SWAP_TERMS_LEN] {
        let mut t = [0u8; SWAP_TERMS_LEN];
        t[0..16].copy_from_slice(&self.asset_chain_tag.0);
        t[16..48].copy_from_slice(&self.alice_refund_auth.0);
        t[48..80].copy_from_slice(&self.bob_claim_auth.0);
        t[80..113].copy_from_slice(&self.U_a);
        t[113..146].copy_from_slice(&self.U_b);
        t[146..178].copy_from_slice(&self.bob_refund_xonly);
        // 178..184: _pad, zero.
        t[184..200].copy_from_slice(&self.alice_salt);
        t[200..216].copy_from_slice(&self.bob_salt);
        t[216..224].copy_from_slice(&self.target_height_hint.to_le_bytes());
        t[224..232].copy_from_slice(&self.payout_amount.to_le_bytes());
        t[232..240].copy_from_slice(&self.claim_stipend.to_le_bytes());
        t[240..248].copy_from_slice(&self.target_amount.to_le_bytes());
        t[248..256].copy_from_slice(&self.t0.to_le_bytes());
        t[256..264].copy_from_slice(&self.t_ready_deadline.to_le_bytes());
        t[264..272].copy_from_slice(&self.t_target_refund.to_le_bytes());
        t[272..276].copy_from_slice(&self.claim_window.to_le_bytes());
        t[276..280].copy_from_slice(&self.target_min_conf.to_le_bytes());
        t[280..312].copy_from_slice(&self.target_network_id);
        t[312..316].copy_from_slice(&self.integrator_id.to_le_bytes());
        t
    }

    /// Strict decoding: exactly 316 bytes, a valid tag and a zero `_pad`.
    /// Every `integrator_id` value is accepted.
    pub fn from_bytes(t: &[u8]) -> Result<Self> {
        if t.len() != SWAP_TERMS_LEN {
            return Err(err!(Encoding, "SwapTermsSecp256k1 must be 316 bytes"));
        }
        if t[178..184] != [0u8; 6] {
            return Err(err!(Encoding, "SwapTermsSecp256k1 _pad must be zero"));
        }
        let u64_at = |o: usize| u64::from_le_bytes(t[o..o + 8].try_into().expect("8"));
        let u32_at = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().expect("4"));
        Ok(SwapTermsSecp256k1 {
            asset_chain_tag: SecpAssetTag::from_bytes(t[0..16].try_into().expect("16"))?,
            alice_refund_auth: Pubkey(t[16..48].try_into().expect("32")),
            bob_claim_auth: Pubkey(t[48..80].try_into().expect("32")),
            U_a: t[80..113].try_into().expect("33"),
            U_b: t[113..146].try_into().expect("33"),
            bob_refund_xonly: t[146..178].try_into().expect("32"),
            alice_salt: t[184..200].try_into().expect("16"),
            bob_salt: t[200..216].try_into().expect("16"),
            target_height_hint: u64_at(216),
            payout_amount: u64_at(224),
            claim_stipend: u64_at(232),
            target_amount: u64_at(240),
            t0: u64_at(248) as i64,
            t_ready_deadline: u64_at(256) as i64,
            t_target_refund: u64_at(264) as i64,
            claim_window: u32_at(272),
            target_min_conf: u32_at(276),
            target_network_id: t[280..312].try_into().expect("32"),
            integrator_id: u32_at(312),
        })
    }

    /// `SHA256("parnote-secp-v02" || program_id || terms)` (a 364-byte preimage).
    pub fn terms_hash(&self, program_id: &Pubkey) -> [u8; 32] {
        curve::sha256(&[TERMS_TAG, &program_id.0, &self.to_bytes()])
    }

    pub fn addresses(&self, program_id: &Pubkey) -> SecpSwapAddresses {
        SecpSwapAddresses::from_terms_hash(self.terms_hash(program_id), program_id)
    }

    /// The supported Section 8.7 row (any row: recovery and exits).
    pub fn network(&self) -> Result<&'static TargetNetwork> {
        network_for(self.asset_chain_tag.as_str(), &self.target_network_id)
    }

    /// The P2TR lock output of these terms.
    pub fn taproot(&self, program_id: &Pubkey) -> Result<curve::TaprootOutput> {
        curve::TaprootOutput::new(
            &self.U_a,
            &self.U_b,
            &self.terms_hash(program_id),
            self.t_target_refund,
            &self.bob_refund_xonly,
        )
    }

    /// The Section 8.6 proof context.
    pub fn pok_context(&self, program_id: &Pubkey) -> [u8; curve::POK_CTX_LEN] {
        curve::pok_context(
            &self.asset_chain_tag.0,
            &self.target_network_id,
            &program_id.0,
            &self.alice_salt,
            &self.bob_salt,
            &self.U_a,
            &self.U_b,
            &self.bob_refund_xonly,
        )
    }

    /// The on-chain open validation of `create_swap` / `open_swap_public`, in the
    /// reference order (fee bps, tag, key encodings, rogue key, refund key, field
    /// rules, windows, payout rent, stipend rent, overflow). Error text names the
    /// on-chain `SecpEscrowError` variant.
    pub fn validate_open(&self, open_ts: i64, bps: u16, rent_min_0: u64) -> Result<OpenPlan> {
        if bps > MAX_DEPLOYER_FEE_BPS {
            return Err(err!(Refused, "FeeBpsOutOfRange"));
        }
        SecpAssetTag::from_bytes(self.asset_chain_tag.0).map_err(|_| err!(Refused, "BadAssetTag"))?;
        if !curve::compressed_is_canonical(&self.U_a) || !curve::compressed_is_canonical(&self.U_b) {
            return Err(err!(Refused, "BadPoint"));
        }
        if self.U_a[1..] == self.U_b[1..] {
            return Err(err!(Refused, "RogueKey"));
        }
        if !curve::x_is_canonical(&self.bob_refund_xonly)
            || self.bob_refund_xonly[..] == self.U_a[1..]
            || self.bob_refund_xonly[..] == self.U_b[1..]
        {
            return Err(err!(Refused, "BadRefundKey"));
        }
        if self.target_amount == 0 || self.target_min_conf == 0 || self.target_network_id == [0u8; 32] {
            return Err(err!(Refused, "BadTerms"));
        }
        if !window_guards(open_ts, self.t0, self.t_ready_deadline, self.claim_window, self.t_target_refund) {
            return Err(err!(Refused, "WindowGuard"));
        }
        if self.payout_amount < rent_min_0 {
            return Err(err!(Refused, "PayoutBelowRent"));
        }
        if self.claim_stipend != 0 && self.claim_stipend < rent_min_0 {
            return Err(err!(Refused, "StipendBelowRent"));
        }
        let fee = deployer_fee(self.payout_amount, bps)?;
        let vault_required = self
            .payout_amount
            .checked_add(fee)
            .and_then(|x| x.checked_add(self.claim_stipend))
            .ok_or_else(|| err!(Refused, "Overflow"))?;
        Ok(OpenPlan { deployer_fee: fee, vault_required })
    }

    /// The off-chain SDK policy both parties apply before any risk entry
    /// (Section 8.1 rule 1, Section 4 `target_amount` floor, Section 8.7 network
    /// table, the claim-window floor of Section 3 and the `t0` floor), on top of
    /// [`Self::validate_open`] at `now_hi`. A party MUST refuse failing terms and
    /// never "fix them up".
    pub fn check_policy(
        &self,
        program_id: &Pubkey,
        now_hi: i64,
        bps: u16,
        rent_min_0: u64,
    ) -> Result<&'static TargetNetwork> {
        let net = enabled_network_for(self.asset_chain_tag.as_str(), &self.target_network_id)?;
        self.validate_open(now_hi, bps, rent_min_0)?;
        let gap = self
            .t_target_refund
            .checked_sub(self.t_ready_deadline.saturating_add(self.claim_window as i64))
            .unwrap_or(i64::MIN);
        if gap < SDK_TARGET_REFUND_GAP_POLICY_S {
            return Err(err!(Refused, "t_target_refund gap {gap} s is below the 172_800 s SDK policy"));
        }
        if self.claim_window < net.chain.claim_window_floor_s() {
            return Err(err!(
                Refused,
                "claim_window below the {} s floor of {}",
                net.chain.claim_window_floor_s(),
                net.chain_tag
            ));
        }
        if self.target_amount < SDK_MIN_TARGET_AMOUNT {
            return Err(err!(Refused, "target_amount below the 10_000 unit P2TR dust and fee floor"));
        }
        if self.t0 < now_hi.saturating_add(SDK_T0_FLOOR_S) {
            return Err(err!(Refused, "t0 is less than 900 s after now_hi"));
        }
        // The output must be constructible (P != O, t < N, Q != O).
        self.taproot(program_id)?;
        Ok(net)
    }
}
