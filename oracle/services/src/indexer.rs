// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict on-chain memo indexer (`OR-02`, `ORACLE_AND_MEMO.md` Sections 3, 6, 9.5).
//!
//! Hard rules:
//! - Only `meta.err == None` finalized transactions.
//! - NEVER reads `meta.logMessages`.
//! - NEVER reads inner CPI instructions (`inner_instructions` are ignored/rejected).
//! - Exactly 1 registered escrow instruction at top-level index `i`, optional 1
//!   0-account SPL Memo v2 instruction strictly at top-level index `i + 1`, and
//!   zero non-ComputeBudget auxiliary instructions (any in-tx Jito tip or extra
//!   program instruction causes immediate rejection).
//! - Mandatory `SwapTermsV3` realized-ratio cross-check and bilateral
//!   `set_ready` + `claim` exact memo match.

use std::collections::BTreeMap;

use parnote_oracle_verify::{
    claims::ClaimRecord,
    memo::{ParsedPnq1Memo, SPL_MEMO_V2_PROGRAM_ID},
};

pub const COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";
pub const MIN_CLAIM_DELAY_SLOTS: u64 = 150;

/// Top-level decoded Solana instruction from a finalized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopLevelInstruction {
    pub program_id: String,
    pub accounts: Vec<String>,
    pub data: Vec<u8>,
}

/// Escrows' `SwapTermsV3` subset needed for strict realized-ratio cross-check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedSwapTerms {
    pub asset_chain_tag: String,
    pub state_pda_b58: String,
    pub payout_amount: u64,
    pub target_amount: u64,
}

/// Escrow instruction kind observed in a finalized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscrowTxEvent {
    Init { terms: IndexedSwapTerms },
    SetReady { state_pda_b58: String },
    Claim { state_pda_b58: String },
    Other { state_pda_b58: String },
}

/// Finalized transaction input to the strict oracle indexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedTx {
    pub slot: u64,
    pub signature: String,
    pub meta_err: Option<String>,
    /// Top-level instructions ONLY.
    pub instructions: Vec<TopLevelInstruction>,
    /// Inner CPI instructions (NEVER parsed for memos; present to verify indexer ignores them).
    pub inner_instructions: Vec<TopLevelInstruction>,
    /// `meta.logMessages` (NEVER parsed for memos; present to verify indexer ignores them).
    pub log_messages: Vec<String>,
    /// Decoded escrow event for the single registered escrow ix (if any).
    pub decoded_escrow: Option<(String, usize, EscrowTxEvent)>, // (adapter_program_id, ix_index, event)
}

/// Reason a memo-bearing transaction was rejected by the strict indexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexerRejectReason {
    MetaError,
    UnregisteredAdapter,
    MultipleEscrowInstructions,
    MultipleMemoInstructions,
    NonZeroMemoAccounts,
    MemoWrongPosition,
    ForbiddenAuxiliaryInstruction,
    InvalidPnq1Memo(String),
    MemoOnForbiddenEscrowIx,
    TermsCrossCheckFailed(String),
}

/// Extracted memo state for one validated transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedTx {
    pub slot: u64,
    pub adapter_program_id: String,
    pub event: EscrowTxEvent,
    pub memo: Option<ParsedPnq1Memo>,
}

/// Validates a single finalized transaction under all `OR-02` structural rules.
pub fn extract_transaction(
    tx: &FinalizedTx,
    registered_adapters: &BTreeMap<String, u16>, // program_id -> deployer_fee_bps
) -> Result<ExtractedTx, IndexerRejectReason> {
    if tx.meta_err.is_some() {
        return Err(IndexerRejectReason::MetaError);
    }

    // Explicitly ignore `tx.inner_instructions` and `tx.log_messages`!
    let _ = (&tx.inner_instructions, &tx.log_messages);

    let Some((adapter_pid, escrow_idx, event)) = &tx.decoded_escrow else {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    };
    if !registered_adapters.contains_key(adapter_pid) {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    }
    if *escrow_idx >= tx.instructions.len()
        || tx.instructions[*escrow_idx].program_id != *adapter_pid
    {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    }

    let mut escrow_count = 0usize;
    let mut memo_indices = Vec::new();
    let mut aux_found = false;

    for (idx, ix) in tx.instructions.iter().enumerate() {
        if registered_adapters.contains_key(&ix.program_id) {
            escrow_count += 1;
        } else if ix.program_id == SPL_MEMO_V2_PROGRAM_ID {
            memo_indices.push(idx);
        } else if ix.program_id == COMPUTE_BUDGET_PROGRAM_ID {
            // Allowed ComputeBudget instruction
        } else {
            aux_found = true;
        }
    }

    if escrow_count != 1 {
        return Err(IndexerRejectReason::MultipleEscrowInstructions);
    }
    if memo_indices.len() > 1 {
        return Err(IndexerRejectReason::MultipleMemoInstructions);
    }

    let memo = if let Some(&memo_idx) = memo_indices.first() {
        // Any memo-bearing tx MUST have zero non-ComputeBudget auxiliary instructions
        // (rejects in-tx Jito tips and arbitrary extra instructions!).
        if aux_found {
            return Err(IndexerRejectReason::ForbiddenAuxiliaryInstruction);
        }
        // Only set_ready and claim may carry a memo!
        if !matches!(
            event,
            EscrowTxEvent::SetReady { .. } | EscrowTxEvent::Claim { .. }
        ) {
            return Err(IndexerRejectReason::MemoOnForbiddenEscrowIx);
        }
        // Strictly at top-level index i + 1 immediately following the escrow ix at i!
        if memo_idx != escrow_idx + 1 {
            return Err(IndexerRejectReason::MemoWrongPosition);
        }
        let memo_ix = &tx.instructions[memo_idx];
        // Strictly 0 accounts!
        if !memo_ix.accounts.is_empty() {
            return Err(IndexerRejectReason::NonZeroMemoAccounts);
        }
        let parsed =
            ParsedPnq1Memo::parse(&memo_ix.data).map_err(IndexerRejectReason::InvalidPnq1Memo)?;
        Some(parsed)
    } else {
        None
    };

    Ok(ExtractedTx {
        slot: tx.slot,
        adapter_program_id: adapter_pid.clone(),
        event: event.clone(),
        memo,
    })
}

/// Output of indexing a finalized slot window `[window_start_slot, finalized_slot]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedWindow {
    /// Eligible bilateral-memo claims (passing min_payout, delay >= 150, terms cross-check,
    /// bilateral match, and non-quarantined slot filter).
    pub bilateral_claims: Vec<ClaimRecord>,
    /// Per-adapter eligible swap counts (`(adapter_program_id, asset)` -> counts).
    pub eligible_swaps_by_adapter: BTreeMap<(String, String), u64>,
    /// Per-adapter bilateral-memo swap counts.
    pub bilateral_swaps_by_adapter: BTreeMap<(String, String), u64>,
    /// Per-asset one-sided memo counts strictly among otherwise-eligible swaps.
    pub one_sided_memo_by_asset: BTreeMap<String, u64>,
    /// Count of rejected malformed/invalid transactions (telemetry).
    pub rejected_tx_count: u64,
}

#[derive(Default)]
struct SwapLifecycle {
    init_slot: Option<u64>,
    terms: Option<IndexedSwapTerms>,
    set_ready_memo: Option<ParsedPnq1Memo>,
    claim_slot: Option<u64>,
    claim_memo: Option<ParsedPnq1Memo>,
}

/// Indexes a stream of finalized transactions over `[window_start_slot, finalized_slot]`,
/// applying `min_payout_lamports`, `claim_slot >= init_slot + 150`, bilateral matching,
/// `SwapTermsV3` realized-ratio cross-check, and retroactive quarantine cutoff
/// (`quarantine_cutoff_slot`: exclude any swap with `claim_slot >= cutoff` or `init_slot >= cutoff`).
pub fn index_window(
    txs: &[FinalizedTx],
    registered_adapters: &BTreeMap<String, u16>,
    quarantine_cutoffs: &BTreeMap<String, u64>, // program_id -> quarantine_since_slot
    window_start_slot: u64,
    finalized_slot: u64,
    min_payout_lamports: u64,
) -> IndexedWindow {
    let mut lifecycles: BTreeMap<(String, String), SwapLifecycle> = BTreeMap::new();
    let mut rejected_tx_count = 0u64;

    for tx in txs {
        if tx.slot > finalized_slot {
            continue;
        }
        match extract_transaction(tx, registered_adapters) {
            Ok(ex) => match ex.event {
                EscrowTxEvent::Init { terms } => {
                    let key = (ex.adapter_program_id, terms.state_pda_b58.clone());
                    let lc = lifecycles.entry(key).or_default();
                    lc.init_slot = Some(ex.slot);
                    lc.terms = Some(terms);
                }
                EscrowTxEvent::SetReady { state_pda_b58 } => {
                    let key = (ex.adapter_program_id, state_pda_b58);
                    let lc = lifecycles.entry(key).or_default();
                    lc.set_ready_memo = ex.memo;
                }
                EscrowTxEvent::Claim { state_pda_b58 } => {
                    let key = (ex.adapter_program_id, state_pda_b58);
                    let lc = lifecycles.entry(key).or_default();
                    lc.claim_slot = Some(ex.slot);
                    lc.claim_memo = ex.memo;
                }
                EscrowTxEvent::Other { .. } => {}
            },
            Err(_) => {
                rejected_tx_count += 1;
            }
        }
    }

    let mut bilateral_claims = Vec::new();
    let mut eligible_swaps_by_adapter: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut bilateral_swaps_by_adapter: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut one_sided_memo_by_asset: BTreeMap<String, u64> = BTreeMap::new();

    for ((adapter_pid, state_pda), lc) in lifecycles {
        let (Some(init_slot), Some(terms), Some(claim_slot)) =
            (lc.init_slot, lc.terms, lc.claim_slot)
        else {
            continue;
        };
        if claim_slot < window_start_slot || claim_slot > finalized_slot {
            continue;
        }
        // Retroactive quarantine exclusion (`OR-03`)
        if let Some(&cutoff) = quarantine_cutoffs.get(&adapter_pid)
            && (claim_slot >= cutoff || init_slot >= cutoff)
        {
            continue;
        }
        // Eligibility: payout >= min_payout_lamports AND claim_slot >= init_slot + 150
        if terms.payout_amount < min_payout_lamports {
            continue;
        }
        if claim_slot < init_slot.saturating_add(MIN_CLAIM_DELAY_SLOTS) {
            continue;
        }
        let Some((asset_token, _)) =
            parnote_oracle_verify::memo::asset_mapping(&terms.asset_chain_tag)
        else {
            continue;
        };
        let fee_bps = *registered_adapters.get(&adapter_pid).unwrap_or(&0);

        *eligible_swaps_by_adapter
            .entry((adapter_pid.clone(), asset_token.to_string()))
            .or_insert(0) += 1;

        // Validate each side's memo against SwapTermsV3
        let sr_valid = lc.set_ready_memo.as_ref().filter(|m| {
            m.verify_against_terms(
                &terms.asset_chain_tag,
                &state_pda,
                terms.target_amount,
                terms.payout_amount,
                fee_bps,
            )
            .is_ok()
        });
        let cl_valid = lc.claim_memo.as_ref().filter(|m| {
            m.verify_against_terms(
                &terms.asset_chain_tag,
                &state_pda,
                terms.target_amount,
                terms.payout_amount,
                fee_bps,
            )
            .is_ok()
        });

        match (sr_valid, cl_valid) {
            (Some(sr), Some(cl)) if sr == cl => {
                *bilateral_swaps_by_adapter
                    .entry((adapter_pid.clone(), asset_token.to_string()))
                    .or_insert(0) += 1;
                bilateral_claims.push(ClaimRecord {
                    claim_slot,
                    init_slot,
                    adapter_program_id_b58: adapter_pid,
                    state_pda_b58: state_pda,
                    asset: sr.asset.clone(),
                    payout_lamports: terms.payout_amount,
                    target_amount: terms.target_amount,
                    bid_e8: sr.bid_e8,
                    ask_e8: sr.ask_e8,
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                *one_sided_memo_by_asset
                    .entry(asset_token.to_string())
                    .or_insert(0) += 1;
            }
            (Some(_), Some(_)) => {
                // Mismatched set_ready vs claim memos -> rejected from bilateral claims
                rejected_tx_count += 1;
            }
            (None, None) => {
                if lc.set_ready_memo.is_some() || lc.claim_memo.is_some() {
                    rejected_tx_count += 1;
                }
            }
        }
    }

    bilateral_claims.sort_by(|a, b| {
        (
            a.claim_slot,
            a.state_pda_b58.as_str(),
            a.adapter_program_id_b58.as_str(),
        )
            .cmp(&(
                b.claim_slot,
                b.state_pda_b58.as_str(),
                b.adapter_program_id_b58.as_str(),
            ))
    });

    IndexedWindow {
        bilateral_claims,
        eligible_swaps_by_adapter,
        bilateral_swaps_by_adapter,
        one_sided_memo_by_asset,
        rejected_tx_count,
    }
}
