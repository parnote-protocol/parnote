// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict atomic sponsorship engine (`NEW-3`, `MK-07`, `spec/MAKER_API.md`
//! Section 7.2).
//!
//! Off-chain verifies every Groth16, root-history, nullifier, fee-binding,
//! vault-recipient, `adapter_data_hash`, `public_out >= vault_required`, and
//! live-rent invariant BEFORE submitting ONLY via an atomic path (single Tx v1
//! or Jito bundle with tip strictly in a separate bundle tx). Fails closed with
//! `503 SPONSOR_UNAVAILABLE` if no atomic path exists; NEVER falls back to
//! non-atomic sequential submission.

use std::collections::BTreeMap;

use parnote_sdk_core::{
    consts::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH},
    escrow::{SwapTerms, deployer_fee, ix::EscrowDeployment},
    pool::TransactArgs,
    solana::pubkey::Pubkey,
};

use crate::error::{HttpErrorCode, MakerError, Result};

/// Live chain facts needed to verify a `NEW-3` sponsorship request off-chain.
#[derive(Clone, Debug)]
pub struct SponsorChainContext {
    pub state_rent_lamports: u64,
    pub rent_min_0_lamports: u64,
    pub gas_and_tip_lamports: u64,
    pub known_roots: Vec<[u8; 32]>,
    pub spent_nullifiers: Vec<[u8; 32]>,
}

/// Parsed sponsorship request for a shielded `create_swap` + `fund_swap_from_pool`.
#[derive(Clone, Debug)]
pub struct SponsorRequest {
    pub requester_id: String,
    pub terms: SwapTerms,
    pub fund_args: TransactArgs,
    pub fee_recipient: Pubkey,
    pub recipient: Pubkey,
    /// Pre-verified Groth16 proof verdict (caller runs pinned verifying key).
    pub groth16_proof_valid: bool,
}

/// Atomic submission mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtomicSubmissionMode {
    /// Single Solana Tx v1 containing both `create_swap` and `fund_swap_from_pool`.
    SingleTxV1,
    /// Jito atomic bundle: `[create_swap_tx, fund_swap_from_pool_tx, tip_tx]`.
    /// Note: tip MUST live in its own separate bundle tx, never inside `set_ready`/`claim`.
    JitoBundle { tip_lamports: u64 },
}

/// Result of an atomic sponsored submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsorSubmission {
    pub mode: AtomicSubmissionMode,
    pub bundle_or_tx_id: String,
    pub rent_advanced_lamports: u64,
}

/// Trait abstracting atomic bundle / Tx v1 submission so tests can simulate
/// Tx v1 acceptance, Jito bundle submission, and `503 SPONSOR_UNAVAILABLE`
/// fail-closed unavailability without non-atomic fallback.
pub trait AtomicBundleSubmitter: Send + Sync {
    fn submit_atomic(
        &self,
        create_swap_wire: &[u8],
        fund_swap_wire: &[u8],
        tip_tx_wire: Option<&[u8]>,
    ) -> Result<SponsorSubmission>;
}

/// Fail-closed submitter used when neither Tx v1 nor a Jito bundle engine is
/// available: ALWAYS returns `503 SPONSOR_UNAVAILABLE` (zero non-atomic fallback).
#[derive(Debug, Default)]
pub struct UnavailableSponsorSubmitter;

impl AtomicBundleSubmitter for UnavailableSponsorSubmitter {
    fn submit_atomic(&self, _: &[u8], _: &[u8], _: Option<&[u8]>) -> Result<SponsorSubmission> {
        Err(MakerError::http(
            HttpErrorCode::SponsorUnavailable,
            "no atomic Tx v1 or Jito bundle sponsorship path available; refusing non-atomic fallback",
        ))
    }
}

/// Tracks global & per-requester outstanding sponsored rent and enforces all
/// `NEW-3` off-chain verification gates.
#[derive(Debug)]
pub struct SponsorController {
    pub self_fee_recipient: Pubkey,
    pub deployment: EscrowDeployment,
    pub max_global_rent_lamports: u64,
    pub max_per_requester_rent_lamports: u64,
    pub outstanding_global_rent: u64,
    pub outstanding_per_requester: BTreeMap<String, u64>,
}

impl SponsorController {
    pub fn new(
        self_fee_recipient: Pubkey,
        deployment: EscrowDeployment,
        max_global_rent_lamports: u64,
        max_per_requester_rent_lamports: u64,
    ) -> Self {
        SponsorController {
            self_fee_recipient,
            deployment,
            max_global_rent_lamports,
            max_per_requester_rent_lamports,
            outstanding_global_rent: 0,
            outstanding_per_requester: BTreeMap::new(),
        }
    }

    /// Strictly verifies EVERY `NEW-3` off-chain check before any submission:
    /// 1. Groth16 proof valid,
    /// 2. Root in `RootHistory`,
    /// 3. Both nullifiers unspent,
    /// 4. `bind_fee_recipient == 1` and `fee_recipient == self`,
    /// 5. `recipient == escrow_vault_pda`,
    /// 6. `has_adapter_data_hash == 1` and `adapter_data_hash == Some(terms_hash)`,
    /// 7. `public_out >= vault_required` (`payout + deployer_fee + claim_stipend`),
    /// 8. Live-rent check `fee >= state_rent + 2 * rent_min_0 + gas_and_tip`,
    /// 9. Global & per-requester outstanding rent caps.
    pub fn verify_request(&self, req: &SponsorRequest, ctx: &SponsorChainContext) -> Result<u64> {
        if !req.groth16_proof_valid {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "off-chain Groth16 proof verification failed",
            ));
        }
        if !ctx.known_roots.contains(&req.fund_args.root) {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "pool root is not present in RootHistory",
            ));
        }
        if ctx.spent_nullifiers.contains(&req.fund_args.nf_0)
            || ctx.spent_nullifiers.contains(&req.fund_args.nf_1)
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "input nullifier already spent",
            ));
        }
        if req.fund_args.nf_0 == req.fund_args.nf_1 {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "duplicate nullifiers",
            ));
        }
        if (req.fund_args.flags & FLAG_BIND_FEE_RECIPIENT) == 0 {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "bind_fee_recipient flag must be 1",
            ));
        }
        if req.fee_recipient != self.self_fee_recipient {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "fee_recipient does not match maker",
            ));
        }
        let addrs = req.terms.addresses(&self.deployment.program_id);
        if req.recipient != addrs.vault {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "recipient does not match escrow_vault_pda",
            ));
        }
        if (req.fund_args.flags & FLAG_HAS_ADAPTER_DATA_HASH) == 0
            || req.fund_args.adapter_data_hash != Some(addrs.terms_hash)
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "adapter_data_hash does not match swap terms_hash",
            ));
        }

        let df = deployer_fee(req.terms.payout_amount, self.deployment.deployer_fee_bps)?;
        let vault_required = req
            .terms
            .payout_amount
            .checked_add(df)
            .and_then(|v| v.checked_add(req.terms.claim_stipend))
            .ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "vault_required overflow")
            })?;
        if req.fund_args.public_out < vault_required {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "public_out {} < vault_required {vault_required}",
                    req.fund_args.public_out
                ),
            ));
        }

        // Live-rent fee check: fee >= state_rent + 2 * rent_min_0 + gas_and_tip
        let min_fee = ctx
            .state_rent_lamports
            .saturating_add(ctx.rent_min_0_lamports.saturating_mul(2))
            .saturating_add(ctx.gas_and_tip_lamports);
        if req.fund_args.fee < min_fee {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "sponsored fee {} below live-rent minimum {min_fee}",
                    req.fund_args.fee
                ),
            ));
        }

        // Outstanding rent caps (global + per-requester)
        let rent_advance = ctx.state_rent_lamports;
        if self.outstanding_global_rent.saturating_add(rent_advance) > self.max_global_rent_lamports
        {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "global sponsored rent cap exceeded",
            ));
        }
        let per_req = self
            .outstanding_per_requester
            .get(&req.requester_id)
            .copied()
            .unwrap_or(0);
        if per_req.saturating_add(rent_advance) > self.max_per_requester_rent_lamports {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "per-requester sponsored rent cap exceeded",
            ));
        }

        Ok(rent_advance)
    }

    /// Verifies and submits strictly atomically. Releases rent accounting on failure.
    pub fn verify_and_submit(
        &mut self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        create_swap_wire: &[u8],
        fund_swap_wire: &[u8],
        tip_tx_wire: Option<&[u8]>,
        submitter: &dyn AtomicBundleSubmitter,
    ) -> Result<SponsorSubmission> {
        let rent_advance = self.verify_request(req, ctx)?;
        let res = submitter.submit_atomic(create_swap_wire, fund_swap_wire, tip_tx_wire)?;
        self.outstanding_global_rent = self.outstanding_global_rent.saturating_add(rent_advance);
        *self
            .outstanding_per_requester
            .entry(req.requester_id.clone())
            .or_insert(0) += rent_advance;
        Ok(res)
    }

    pub fn release_rent(&mut self, requester_id: &str, rent_lamports: u64) {
        self.outstanding_global_rent = self.outstanding_global_rent.saturating_sub(rent_lamports);
        if let Some(v) = self.outstanding_per_requester.get_mut(requester_id) {
            *v = v.saturating_sub(rent_lamports);
        }
    }
}
