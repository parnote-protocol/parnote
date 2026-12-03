// SPDX-License-Identifier: MIT OR Apache-2.0
//! Transaction assembly for local or external (Wallet Standard) signing:
//! explicit `SetComputeUnitLimit` (simulated units plus headroom), an
//! optional bounded `SetComputeUnitPrice`, a `"finalized"` recent blockhash
//! (never a durable nonce) and Tx v0 with optional lookup tables.

use alloc::vec::Vec;

use crate::{
    error::{Result, err},
    solana::{
        compute_budget::with_budget,
        message::{Instruction, LookupTable, Message, PACKET_LIMIT, Transaction},
        pubkey::Pubkey,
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
pub fn unsigned(ixs: &[Instruction], p: &TxParams) -> Result<Transaction> {
    let all = with_budget(ixs, p.cu_limit, p.unit_price);
    let msg = Message::compile_v0(&p.fee_payer, &all, &p.tables, p.recent_blockhash)?;
    let tx = Transaction::unsigned(msg);
    if tx.serialize().len() > PACKET_LIMIT {
        return Err(err!(Refused, "transaction exceeds the 1,232-byte packet limit"));
    }
    Ok(tx)
}

/// The simulation twin: same instructions with a provisional 1,400,000-unit
/// limit (simulation only, never sent), so `simulateTransaction` reports the
/// consumption that `tight_limit` then turns into the real request.
pub fn for_simulation(ixs: &[Instruction], p: &TxParams) -> Result<Transaction> {
    let sim = TxParams { cu_limit: crate::consts::CU_MAX_REQUEST, unit_price: 0, ..p.clone() };
    unsigned(ixs, &sim)
}
