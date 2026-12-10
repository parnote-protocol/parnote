// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict on-chain memo indexer (`OR-02`, `O-02`, `O-11`, `O-15`).
//!
//! Directly re-exports the pure, zero-unsafe raw Solana transaction decoder
//! (`SwapTermsV3`, PDA derivation, signer auth check, top-level last-ix memo
//! extraction) and `index_window` from `parnote-oracle-verify` so the live
//! oracle pipeline and independent `oracle-verify replay` execute identical code.

pub use parnote_oracle_verify::{
    engine::{
        IndexedWindow, ZEPHYR_ASSETS, default_enabled_assets, index_window,
        index_window_with_assets, zephyr_assets,
    },
    solana_tx::{
        BPF_LOADER_UPGRADEABLE_ID, COMPUTE_BUDGET_PROGRAM_ID, DecodedSwapTermsV3, EscrowTxEvent,
        ExtractedTx, FinalizedTx, IndexedSwapTerms, IndexerRejectReason, MIN_CLAIM_DELAY_SLOTS,
        TopLevelInstruction, decode_swap_terms_v3, encode_swap_terms_v3_minimal,
        extract_transaction, parse_raw_solana_tx_json,
    },
};
