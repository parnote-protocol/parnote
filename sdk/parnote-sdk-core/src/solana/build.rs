// SPDX-License-Identifier: MIT OR Apache-2.0
//! Transaction assembly for local or external (Wallet Standard) signing:
//! explicit `SetComputeUnitLimit` (simulated units plus headroom), an
//! optional bounded `SetComputeUnitPrice`, a `"finalized"` recent blockhash
//! (never a durable nonce) and Tx v0 with optional lookup tables.

use alloc::vec::Vec;

use crate::{
    error::{Result, err},
    solana::{
        compute_budget::{with_budget, with_budget_explicit_price},
        message::{Instruction, LookupTable, Message, PACKET_LIMIT, Transaction},
        pubkey::{Pubkey, well_known},
    },
};

/// Parameters of one transaction.
#[derive(Clone, Debug)]
pub struct TxParams {
    pub fee_payer: Pubkey,
    /// From `getLatestBlockhash` at `"finalized"`.
    pub recent_blockhash: [u8; 32],
    /// From `compute_budget::tight_limit` over a simulation.
    pub cu_limit: u32,
    pub unit_price: u64,
    pub tables: Vec<LookupTable>,
}

/// Builds an unsigned Tx v0 (`deposit`, `open_swap_public` and every other
/// builder go through here): sign locally with `Transaction::sign`, or hand
/// `message.serialize()` to an external wallet and `attach_signature`.
///
/// Whenever `ixs` includes an SPL Memo v2 instruction (`spl_memo_v2`),
/// prepends `[SetComputeUnitLimit, SetComputeUnitPrice]` unconditionally via
/// [`with_budget_explicit_price`] so the canonical 4-instruction layout
/// (`ORACLE_AND_MEMO.md` Section 3.1) is preserved even at `unit_price == 0`.
pub fn unsigned(ixs: &[Instruction], p: &TxParams) -> Result<Transaction> {
    let has_memo = ixs.iter().any(|ix| ix.program_id == well_known::spl_memo_v2());
    let all = if has_memo {
        with_budget_explicit_price(ixs, p.cu_limit, p.unit_price)
    } else {
        with_budget(ixs, p.cu_limit, p.unit_price)
    };
    let msg = Message::compile_v0(&p.fee_payer, &all, &p.tables, p.recent_blockhash)?;
    let tx = Transaction::unsigned(msg);
    if tx.serialize().len() > PACKET_LIMIT {
        return Err(err!(Refused, "transaction exceeds the 1,232-byte packet limit"));
    }
    Ok(tx)
}

/// Builds an unsigned Tx v0 with explicit `[SetComputeUnitLimit,
/// SetComputeUnitPrice]` ordering (`ORACLE_AND_MEMO.md` Section 3.1).
pub fn unsigned_with_explicit_price(ixs: &[Instruction], p: &TxParams) -> Result<Transaction> {
    let all = with_budget_explicit_price(ixs, p.cu_limit, p.unit_price);
    let msg = Message::compile_v0(&p.fee_payer, &all, &p.tables, p.recent_blockhash)?;
    let tx = Transaction::unsigned(msg);
    if tx.serialize().len() > PACKET_LIMIT {
        return Err(err!(Refused, "transaction exceeds the 1,232-byte packet limit"));
    }
    Ok(tx)
}

/// Builds a memo-bearing escrow transaction with fixed instruction order
/// `[SetComputeUnitLimit, SetComputeUnitPrice, escrow_ix, spl_memo_v2_ix]`.
/// If attaching the memo would exceed Solana's `1,232 B` packet limit,
/// automatically omits the memo and falls back to `[escrow_ix]` so swap
/// liveness always dominates (`ORACLE_AND_MEMO.md` Section 7).
///
/// Returns `(tx, memo_attached)`.
pub fn unsigned_memo_with_fallback(
    escrow_ix: &Instruction,
    memo_ix: Option<&Instruction>,
    p: &TxParams,
) -> Result<(Transaction, bool)> {
    if let Some(memo) = memo_ix {
        let pair = [escrow_ix.clone(), memo.clone()];
        let all = with_budget_explicit_price(&pair, p.cu_limit, p.unit_price);
        let msg = Message::compile_v0(&p.fee_payer, &all, &p.tables, p.recent_blockhash)?;
        let tx = Transaction::unsigned(msg);
        if tx.serialize().len() <= PACKET_LIMIT {
            return Ok((tx, true));
        }
    }
    let tx = unsigned(core::slice::from_ref(escrow_ix), p)?;
    Ok((tx, false))
}

/// The simulation twin: same instructions with a provisional 1,400,000-unit
/// limit (simulation only, never sent), so `simulateTransaction` reports the
/// consumption that `tight_limit` then turns into the real request.
pub fn for_simulation(ixs: &[Instruction], p: &TxParams) -> Result<Transaction> {
    let sim = TxParams { cu_limit: crate::consts::CU_MAX_REQUEST, unit_price: 0, ..p.clone() };
    unsigned(ixs, &sim)
}

/// `SystemProgram::Transfer` (`u32_le(2) || u64_le(lamports)`, accounts
/// `[from (writable, signer), to (writable)]`): the only instruction a
/// connected external wallet signs when it funds a derived fee payer or the
/// derived main account (the Wallet Standard signing boundary of the web
/// wallet).
pub fn system_transfer_ix(from: &Pubkey, to: &Pubkey, lamports: u64) -> Result<Instruction> {
    if lamports == 0 {
        return Err(err!(Refused, "a funding transfer of 0 lamports is refused"));
    }
    if from == to {
        return Err(err!(Refused, "a funding transfer to the funding account itself is refused"));
    }
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Ok(Instruction {
        program_id: well_known::SYSTEM_PROGRAM,
        accounts: alloc::vec![
            crate::solana::message::AccountMeta::writable(*from, true),
            crate::solana::message::AccountMeta::writable(*to, false),
        ],
        data,
    })
}
