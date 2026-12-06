// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ParnoteSwapSession`: thin `flutter_rust_bridge` v2 wrapper over
//! `parnote_ffi_common::session::CommonSwapSession` with 100% UniFFI parity
//! (`P32-C-P1-5`).

use flutter_rust_bridge::frb;
use parnote_ffi_common::session::CommonSwapSession;

use crate::{
    callbacks::{FrbWalletCallback, FrbWalletTwoPhaseCallback},
    error::{FfiResult, ParnoteError, guard_ffi},
    types::{
        FfiCosignRequest, FfiCosignResult, FfiEscrowIxKind, FfiLockVerdict, FfiOwnOutgoing, FfiSignedTransaction,
        FfiStepResult, FfiUserConfirmation,
    },
};

/// Opaque FRB handle to a live or recovered atomic swap session.
#[frb(opaque)]
pub struct ParnoteSwapSession {
    inner: CommonSwapSession,
}

impl ParnoteSwapSession {
    pub(crate) fn new(inner: CommonSwapSession) -> Self {
        ParnoteSwapSession { inner }
    }

    #[frb(sync)]
    pub fn swap_id_hex(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.swap_id_hex()))
    }

    #[frb(sync)]
    pub fn state_address(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.state_address()))
    }

    #[frb(sync)]
    pub fn vault_address(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.vault_address()))
    }

    pub fn is_recovered(&self) -> FfiResult<bool> {
        guard_ffi(|| self.inner.is_recovered().map_err(ParnoteError::from))
    }

    /// The swap's exact wire asset (`"ZPH"`, `"ZSD"`, `"ZRS"` or `"ZYS"`) from
    /// the WAL-authenticated swap terms: the asset every lock callback must use.
    pub fn wire_asset(&self) -> FfiResult<String> {
        guard_ffi(|| self.inner.wire_asset().map_err(ParnoteError::from))
    }

    /// The swap's `asset_chain_tag` (for example `"zephyr:ZSD"`) from the
    /// WAL-authenticated swap terms.
    pub fn asset_chain_tag(&self) -> FfiResult<String> {
        guard_ffi(|| self.inner.asset_chain_tag().map_err(ParnoteError::from))
    }

    pub fn has_full_terms(&self) -> FfiResult<bool> {
        guard_ffi(|| self.inner.has_full_terms().map_err(ParnoteError::from))
    }

    #[frb(sync)]
    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| Ok(self.inner.deployer_fee_bps()))
    }

    #[frb(sync)]
    pub fn include_oracle_memo(&self) -> FfiResult<bool> {
        guard_ffi(|| Ok(self.inner.include_oracle_memo()))
    }

    #[frb(sync)]
    pub fn oracle_memo(&self) -> FfiResult<Option<String>> {
        guard_ffi(|| Ok(self.inner.oracle_memo()))
    }

    /// Fetches a finalized blockhash from the router and registers it on this
    /// session for an upcoming co-sign exchange (`P32-F-I-05`).
    pub fn fetch_cosign_blockhash(&self) -> FfiResult<String> {
        guard_ffi(|| self.inner.fetch_cosign_blockhash().map_err(ParnoteError::from))
    }

    /// Runs one complete crash-safe swap driver tick, taking opaque callback
    /// handles by reference so Dart handles remain reusable across ticks
    /// (`P32-F-P2-09`).
    pub fn step(
        &self,
        wallet: &FrbWalletCallback,
        two_phase: Option<&FrbWalletTwoPhaseCallback>,
    ) -> FfiResult<FfiStepResult> {
        guard_ffi(|| {
            self.inner
                .step(std::sync::Arc::clone(&wallet.inner), two_phase.map(|c| std::sync::Arc::clone(&c.inner)))
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn submit_fund_swap_from_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .submit_fund_swap_from_pool(
                    root_history_pubkey,
                    pool_fee_recipient_pubkey,
                    transact_args_bytes,
                    cu_limit,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn submit_settle_to_pool(
        &self,
        root_history_pubkey: String,
        pool_fee_recipient_pubkey: String,
        transact_args_bytes: Vec<u8>,
        cu_limit: Option<u32>,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .submit_settle_to_pool(root_history_pubkey, pool_fee_recipient_pubkey, transact_args_bytes, cu_limit)
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn build_close_settled_state(&self, cosigned: bool) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| self.inner.build_close_settled_state(cosigned).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn authorize_cancel(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| self.inner.authorize_cancel(req.into()).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn authorize_close(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| self.inner.authorize_close(req.into()).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn confirm_user(&self, confirmation: FfiUserConfirmation) -> FfiResult<()> {
        guard_ffi(|| self.inner.confirm_user(confirmation.into()).map_err(ParnoteError::from))
    }

    pub fn reconcile_lock(&self, view: FfiLockVerdict, own_outgoing: FfiOwnOutgoing, tip: u64) -> FfiResult<()> {
        guard_ffi(|| self.inner.reconcile_lock(view.into(), own_outgoing.into(), tip).map_err(ParnoteError::from))
    }

    pub fn mark_sweep_confirmed(&self, tx_hash: String) -> FfiResult<()> {
        guard_ffi(|| self.inner.mark_sweep_confirmed(tx_hash).map_err(ParnoteError::from))
    }

    /// Reports an opening error (`StateAlreadyExists` on `Unfunded` -> `Renegotiate`).
    pub fn on_open_failed(&self, kind: FfiEscrowIxKind, custom_code: Option<u32>) -> FfiResult<()> {
        guard_ffi(|| self.inner.on_open_failed(kind.into(), custom_code).map_err(ParnoteError::from))
    }

    /// Records an externally signed escrow transaction in the WAL before sending.
    pub fn mark_signed_external(
        &self,
        kind: FfiEscrowIxKind,
        sig_hex: String,
        last_valid_block_height: u64,
        wire: Vec<u8>,
    ) -> FfiResult<()> {
        guard_ffi(|| {
            self.inner
                .mark_signed_external(kind.into(), sig_hex, last_valid_block_height, wire)
                .map_err(ParnoteError::from)
        })
    }

    /// Broadcasts a raw signed transaction on the router's safety/fan-out route.
    pub fn broadcast_raw(&self, wire: Vec<u8>) -> FfiResult<Vec<String>> {
        guard_ffi(|| self.inner.broadcast_raw(wire).map_err(ParnoteError::from))
    }
}
