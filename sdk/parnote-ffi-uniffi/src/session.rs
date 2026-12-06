// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ParnoteSwapSession`: thin UniFFI wrapper over `parnote_ffi_common::session::CommonSwapSession`.

use std::sync::Arc;

use parnote_ffi_common::session::CommonSwapSession;

use crate::{
    callbacks::{CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, TwoPhaseAdapter, WalletAdapter},
    error::{FfiResult, ParnoteError, guard_ffi},
    types::{
        FfiCosignRequest, FfiCosignResult, FfiEscrowIxKind, FfiLockVerdict, FfiOwnOutgoing, FfiSignedTransaction,
        FfiStepResult, FfiUserConfirmation,
    },
};

/// A live or recovered atomic swap session backed by an encrypted WAL and
/// gated by `VerifiedPins`.
#[derive(uniffi::Object)]
pub struct ParnoteSwapSession {
    inner: CommonSwapSession,
}

impl ParnoteSwapSession {
    pub(crate) fn new(inner: CommonSwapSession) -> Self {
        ParnoteSwapSession { inner }
    }
}

#[uniffi::export]
impl ParnoteSwapSession {
    /// Hex-encoded 32-byte `terms_hash` (swap ID). Safe to call from host callbacks.
    pub fn swap_id_hex(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.swap_id_hex()))
    }

    /// Base58 `escrow_state` PDA address. Safe to call from host callbacks.
    pub fn state_address(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.state_address()))
    }

    /// Base58 `escrow_vault` PDA address. Safe to call from host callbacks.
    pub fn vault_address(&self) -> FfiResult<String> {
        guard_ffi(|| Ok(self.inner.vault_address()))
    }

    /// True if this session is running under the conservative recovered-party rules.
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

    /// True if Bob's `R3-C-I-1` recovery reconstructed full `SwapTerms` against `terms_hash`.
    pub fn has_full_terms(&self) -> FfiResult<bool> {
        guard_ffi(|| self.inner.has_full_terms().map_err(ParnoteError::from))
    }

    /// Compile-time `DEPLOYER_FEE_BPS` from the verified escrow deployment. Safe to call from host callbacks.
    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| Ok(self.inner.deployer_fee_bps()))
    }

    /// `ADR-005`: true if both parties opted into attaching the `PNQ1` oracle memo.
    pub fn include_oracle_memo(&self) -> FfiResult<bool> {
        guard_ffi(|| Ok(self.inner.include_oracle_memo()))
    }

    /// `ADR-005`: canonical `PNQ1:...` memo string persisted in WAL, if enabled.
    pub fn oracle_memo(&self) -> FfiResult<Option<String>> {
        guard_ffi(|| Ok(self.inner.oracle_memo()))
    }

    /// Fetches a finalized blockhash from the router and registers it on this
    /// session for an upcoming co-sign exchange (`P32-F-I-05`).
    pub fn fetch_cosign_blockhash(&self) -> FfiResult<String> {
        guard_ffi(|| self.inner.fetch_cosign_blockhash().map_err(ParnoteError::from))
    }

    /// Runs one complete crash-safe swap driver tick.
    pub fn step(
        &self,
        wallet: Arc<dyn CryptoNoteChainWalletCallback>,
        two_phase: Option<Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>>,
    ) -> FfiResult<FfiStepResult> {
        guard_ffi(|| {
            let w: Arc<dyn parnote_ffi_common::callbacks::HostWalletCallback> = Arc::new(WalletAdapter(wallet));
            let tp: Option<Arc<dyn parnote_ffi_common::callbacks::HostWalletTwoPhaseCallback>> =
                two_phase.map(|c| Arc::new(TwoPhaseAdapter(c)) as _);
            self.inner.step(w, tp).map(Into::into).map_err(ParnoteError::from)
        })
    }

    /// Submits a shielded `fund_swap_from_pool` transaction after `step()`
    /// latched `FundSwapFromPool`.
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

    /// Submits a shielded `settle_to_pool` transaction after `step()` latched
    /// `SettleToPool` (including when `settle_shielded == true`).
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

    /// Builds and optionally co-signs a `close_settled_state` transaction.
    pub fn build_close_settled_state(&self, cosigned: bool) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| self.inner.build_close_settled_state(cosigned).map(Into::into).map_err(ParnoteError::from))
    }

    /// Inspects and co-signs a counterparty `cancel_mutual` message.
    pub fn authorize_cancel(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| self.inner.authorize_cancel(req.into()).map(Into::into).map_err(ParnoteError::from))
    }

    /// Inspects and co-signs a counterparty early `close_settled_state` message.
    pub fn authorize_close(&self, req: FfiCosignRequest) -> FfiResult<FfiCosignResult> {
        guard_ffi(|| self.inner.authorize_close(req.into()).map(Into::into).map_err(ParnoteError::from))
    }

    /// Records the user's explicit confirmation for an `Action::NeedsUser` prompt.
    pub fn confirm_user(&self, confirmation: FfiUserConfirmation) -> FfiResult<()> {
        guard_ffi(|| self.inner.confirm_user(confirmation.into()).map_err(ParnoteError::from))
    }

    /// Manually reconciles an `INTENT_TARGET_LOCK` against explicit target-chain facts.
    pub fn reconcile_lock(&self, view: FfiLockVerdict, own_outgoing: FfiOwnOutgoing, tip: u64) -> FfiResult<()> {
        guard_ffi(|| self.inner.reconcile_lock(view.into(), own_outgoing.into(), tip).map_err(ParnoteError::from))
    }

    /// Records a confirmed sweep receipt hash in the WAL.
    pub fn mark_sweep_confirmed(&self, tx_hash: String) -> FfiResult<()> {
        guard_ffi(|| self.inner.mark_sweep_confirmed(tx_hash).map_err(ParnoteError::from))
    }

    /// Reports an opening error (`StateAlreadyExists` on `Unfunded` -> `Renegotiate`).
    pub fn on_open_failed(&self, kind: FfiEscrowIxKind, custom_code: Option<u32>) -> FfiResult<()> {
        guard_ffi(|| self.inner.on_open_failed(kind.into(), custom_code).map_err(ParnoteError::from))
    }

    /// Records an externally signed escrow transaction in the WAL before sending
    /// (requires a matching latched/prepared decision token and non-empty wire).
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
