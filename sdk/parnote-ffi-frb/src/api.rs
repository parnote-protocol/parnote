// SPDX-License-Identifier: MIT OR Apache-2.0
//! `flutter_rust_bridge` v2 API surface (`ParnoteClient` + standalone helpers)
//! delegating 100% to `parnote-ffi-common` (`P32-C-P1-5`).

use flutter_rust_bridge::frb;
use parnote_ffi_common::client::CommonClient;

use crate::{
    callbacks::{
        FrbBurnedKeysStore, FrbClockCallback, FrbFeePayerCallback, FrbHttpTransportCallback, FrbKeyAllocatorStore,
        FrbWalHeadStore, FrbWalletCallback, FrbWalletTwoPhaseCallback,
    },
    error::{FfiResult, ParnoteError, guard_ffi},
    session::ParnoteSwapSession,
    types::{
        FfiBroadcastResult, FfiCheckedTermsToken, FfiClientConfig, FfiCreateSwapParams, FfiDecodedShieldedAddress,
        FfiDevnetPinsConfig, FfiEndpointCallCount, FfiFeeDisclosure, FfiFoundSwap, FfiLockVerdict, FfiNetwork,
        FfiOracleMemo, FfiOracleMemoConfig, FfiOriginReceiptRequest, FfiOwnedNote, FfiPartyOffer, FfiPartyPoks,
        FfiReceiptReport, FfiRecoverSwapParams, FfiRegistrySummary, FfiResumeSwapParams, FfiRole, FfiRouterStats,
        FfiShieldedBalance, FfiSignedTransaction, FfiSplitAddress, FfiSubscriptionMode, FfiSwapTerms, FfiSyncSummary,
        FfiT0Profile,
    },
};

#[frb(sync)]
pub fn sdk_version() -> String {
    parnote_ffi_common::sdk_version()
}

#[frb(sync)]
pub fn generate_mnemonic_24() -> String {
    parnote_ffi_common::generate_mnemonic_24()
}

#[frb(sync)]
pub fn derive_parnote_mnemonic_from_external(chain_tag: String, external_secret_32: Vec<u8>) -> FfiResult<String> {
    guard_ffi(move || {
        parnote_ffi_common::derive_parnote_mnemonic_from_external(chain_tag, external_secret_32)
            .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn derive_target_wallet_seed_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        parnote_ffi_common::derive_target_wallet_seed_from_mnemonic(mnemonic, passphrase, chain_tag)
            .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn derive_cryptonote_spend_key_from_mnemonic(
    mnemonic: String,
    passphrase: String,
    chain_tag: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(move || {
        parnote_ffi_common::derive_cryptonote_spend_key_from_mnemonic(mnemonic, passphrase, chain_tag)
            .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn external_signer_derivation_message(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::external_signer_derivation_message(wallet_pubkey, network.into(), pool_program_id)
            .map_err(ParnoteError::from)
    })
}

pub fn derive_external_signer_root(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
    signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::derive_external_signer_root(
            wallet_pubkey,
            network.into(),
            pool_program_id,
            signature_bytes,
            passphrase,
            allow_signature_only,
        )
        .map_err(ParnoteError::from)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn derive_external_signer_root_checked(
    wallet_pubkey: String,
    network: FfiNetwork,
    pool_program_id: String,
    first_signature_bytes: Vec<u8>,
    second_signature_bytes: Vec<u8>,
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> FfiResult<Vec<u8>> {
    guard_ffi(|| {
        parnote_ffi_common::derive_external_signer_root_checked(
            wallet_pubkey,
            network.into(),
            pool_program_id,
            first_signature_bytes,
            second_signature_bytes,
            passphrase,
            allow_signature_only,
        )
        .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn decode_shielded_address(address: String) -> FfiResult<FfiDecodedShieldedAddress> {
    guard_ffi(|| parnote_ffi_common::decode_shielded_address(address).map(Into::into).map_err(ParnoteError::from))
}

#[frb(sync)]
pub fn validate_wss_endpoint_url(url: String, allow_private: bool) -> FfiResult<()> {
    guard_ffi(|| parnote_ffi_common::validate_wss_endpoint_url(url, allow_private).map_err(ParnoteError::from))
}

#[frb(sync)]
pub fn check_split_address(
    split: FfiSplitAddress,
    view_key_hex: String,
    spend_key_hex: Option<String>,
) -> FfiResult<()> {
    guard_ffi(|| {
        parnote_ffi_common::check_split_address(split.into(), view_key_hex, spend_key_hex).map_err(ParnoteError::from)
    })
}

/// Single-trusted-daemon lock verdict evaluation (remote-node mobile wallets
/// MUST use [`evaluate_lock_verdict_dual`], `P32-F-P1-01`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict(
    incoming_transfers_json: String,
    daemon_txs_json: String,
    split: FfiSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> FfiResult<FfiLockVerdict> {
    guard_ffi(|| {
        parnote_ffi_common::evaluate_lock_verdict(
            incoming_transfers_json,
            daemon_txs_json,
            split.into(),
            view_key_hex,
            asset_type,
            target_amount,
            target_min_conf,
            bound_tx_hash,
            bound_output_key,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}

/// Dual-daemon lock verdict evaluation (`P32-F-P1-01`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lock_verdict_dual(
    incoming_transfers_json: String,
    daemon_a_txs_response_json: String,
    daemon_b_txs_response_json: String,
    daemon_a_block_headers_json: String,
    daemon_b_block_headers_json: String,
    split: FfiSplitAddress,
    view_key_hex: String,
    asset_type: String,
    target_amount: u64,
    target_min_conf: u32,
    bound_tx_hash: Option<String>,
    bound_output_key: Option<String>,
) -> FfiResult<FfiLockVerdict> {
    guard_ffi(|| {
        parnote_ffi_common::evaluate_lock_verdict_dual(
            incoming_transfers_json,
            daemon_a_txs_response_json,
            daemon_b_txs_response_json,
            daemon_a_block_headers_json,
            daemon_b_block_headers_json,
            split.into(),
            view_key_hex,
            asset_type,
            target_amount,
            target_min_conf,
            bound_tx_hash,
            bound_output_key,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn default_include_oracle_memo() -> bool {
    parnote_ffi_common::default_include_oracle_memo()
}

#[frb(sync)]
pub fn build_oracle_memo(
    terms: FfiSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
    raw_bid_e8: u64,
    raw_ask_e8: u64,
) -> FfiResult<FfiOracleMemo> {
    guard_ffi(|| {
        parnote_ffi_common::build_oracle_memo(terms.into(), escrow_program_id, deployer_fee_bps, raw_bid_e8, raw_ask_e8)
            .map(Into::into)
            .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
pub fn parse_oracle_memo(memo_str: String) -> FfiResult<FfiOracleMemo> {
    guard_ffi(|| parnote_ffi_common::parse_oracle_memo(memo_str).map(Into::into).map_err(ParnoteError::from))
}

#[frb(sync)]
pub fn compute_realized_price_e8(
    asset_chain_tag: String,
    target_amount: u64,
    payout_amount: u64,
    deployer_fee_bps: u16,
) -> FfiResult<u64> {
    guard_ffi(|| {
        parnote_ffi_common::compute_realized_price_e8(asset_chain_tag, target_amount, payout_amount, deployer_fee_bps)
            .map_err(ParnoteError::from)
    })
}

#[frb(sync)]
#[allow(clippy::too_many_arguments)]
pub fn negotiate_oracle_memo(
    local_opt_in: Option<bool>,
    peer_opt_in: bool,
    memo_str: Option<String>,
    terms: FfiSwapTerms,
    escrow_program_id: String,
    deployer_fee_bps: u16,
) -> FfiResult<FfiOracleMemoConfig> {
    guard_ffi(|| {
        parnote_ffi_common::negotiate_oracle_memo(
            local_opt_in,
            peer_opt_in,
            memo_str,
            terms.into(),
            escrow_program_id,
            deployer_fee_bps,
        )
        .map(Into::into)
        .map_err(ParnoteError::from)
    })
}

/// Main opaque FRB v2 Parnote client handle.
#[frb(opaque)]
pub struct ParnoteClient {
    inner: CommonClient,
}

impl ParnoteClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new_mainnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        clock: Option<FrbClockCallback>,
        http_transport: Option<FrbHttpTransportCallback>,
        burned_keys_store: Option<FrbBurnedKeysStore>,
        key_allocator_store: Option<FrbKeyAllocatorStore>,
    ) -> FfiResult<Self> {
        guard_ffi(|| {
            let inner = CommonClient::new_mainnet(
                mnemonic,
                passphrase,
                root_bytes,
                config.into(),
                clock.map(|c| c.inner),
                http_transport.map(|h| h.inner),
                burned_keys_store.map(|b| b.inner),
                key_allocator_store.map(|k| k.inner),
            )
            .map_err(ParnoteError::from)?;
            Ok(ParnoteClient { inner })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_devnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        devnet_pins: FfiDevnetPinsConfig,
        clock: Option<FrbClockCallback>,
        http_transport: Option<FrbHttpTransportCallback>,
        burned_keys_store: Option<FrbBurnedKeysStore>,
        key_allocator_store: Option<FrbKeyAllocatorStore>,
    ) -> FfiResult<Self> {
        guard_ffi(|| {
            let inner = CommonClient::new_devnet(
                mnemonic,
                passphrase,
                root_bytes,
                config.into(),
                devnet_pins.into(),
                clock.map(|c| c.inner),
                http_transport.map(|h| h.inner),
                burned_keys_store.map(|b| b.inner),
                key_allocator_store.map(|k| k.inner),
            )
            .map_err(ParnoteError::from)?;
            Ok(ParnoteClient { inner })
        })
    }

    #[frb(sync)]
    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| self.inner.deployer_fee_bps().map_err(ParnoteError::from))
    }

    #[frb(sync)]
    pub fn deployer_fee_disclosure(&self, payout_lamports: u64) -> FfiResult<FfiFeeDisclosure> {
        guard_ffi(|| self.inner.deployer_fee_disclosure(payout_lamports).map(Into::into).map_err(ParnoteError::from))
    }

    #[frb(sync)]
    pub fn wallet_public_solana_address(&self) -> String {
        self.inner.wallet_public_solana_address()
    }

    #[frb(sync)]
    pub fn derive_target_wallet_seed(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| self.inner.derive_target_wallet_seed(chain_tag).map_err(ParnoteError::from))
    }

    #[frb(sync)]
    pub fn derive_cryptonote_spend_key(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| self.inner.derive_cryptonote_spend_key(chain_tag).map_err(ParnoteError::from))
    }

    #[frb(sync)]
    pub fn wallet_swap_auth_address(&self, role: FfiRole, key_index: u32) -> String {
        self.inner.wallet_swap_auth_address(role.into(), key_index)
    }

    pub fn allocate_swap_key_index(&self, role: FfiRole) -> FfiResult<u32> {
        guard_ffi(|| self.inner.allocate_swap_key_index(role.into()).map_err(ParnoteError::from))
    }

    pub fn mark_swap_key_abandoned(&self, role: FfiRole, key_index: u32) -> FfiResult<()> {
        guard_ffi(|| self.inner.mark_swap_key_abandoned(role.into(), key_index).map_err(ParnoteError::from))
    }

    pub fn record_swap_key_on_chain(&self, role: FfiRole, key_index: u32) -> FfiResult<()> {
        guard_ffi(|| self.inner.record_swap_key_on_chain(role.into(), key_index).map_err(ParnoteError::from))
    }

    pub fn wallet_shielded_address(&self, key_index: u32, view_account: u32) -> FfiResult<String> {
        guard_ffi(|| self.inner.wallet_shielded_address(key_index, view_account).map_err(ParnoteError::from))
    }

    pub fn public_sol_balance(&self, pubkey_b58: Option<String>) -> FfiResult<u64> {
        guard_ffi(|| self.inner.public_sol_balance(pubkey_b58).map_err(ParnoteError::from))
    }

    pub fn sync_wallet(
        &self,
        until_signature: Option<String>,
        view_accounts: Vec<u32>,
        max_signatures_per_slice: Option<u32>,
    ) -> FfiResult<FfiSyncSummary> {
        guard_ffi(|| {
            self.inner
                .sync_wallet(until_signature, view_accounts, max_signatures_per_slice)
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn shielded_balance(&self) -> FfiResult<FfiShieldedBalance> {
        guard_ffi(|| self.inner.shielded_balance().map(Into::into).map_err(ParnoteError::from))
    }

    pub fn list_unspent_notes(&self) -> FfiResult<Vec<FfiOwnedNote>> {
        guard_ffi(|| {
            self.inner.list_unspent_notes().map(|v| v.into_iter().map(Into::into).collect()).map_err(ParnoteError::from)
        })
    }

    pub fn load_prover(
        &self,
        pk_ark_bytes: Vec<u8>,
        pk_sha256_hex: String,
        wcd_bytes: Option<Vec<u8>>,
        wcd_sha256_hex: Option<String>,
    ) -> FfiResult<()> {
        guard_ffi(|| {
            self.inner.load_prover(pk_ark_bytes, pk_sha256_hex, wcd_bytes, wcd_sha256_hex).map_err(ParnoteError::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_deposit(
        &self,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        out_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .build_transact_deposit(
                    amount_lamports,
                    fee_lamports,
                    fee_recipient_pubkey,
                    out_key_index,
                    view_account,
                    recent_blockhash_b58,
                    cu_limit,
                    unit_price,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_transfer(
        &self,
        recipient_shielded_address: String,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        change_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .build_transact_transfer(
                    recipient_shielded_address,
                    amount_lamports,
                    fee_lamports,
                    fee_recipient_pubkey,
                    change_key_index,
                    view_account,
                    recent_blockhash_b58,
                    cu_limit,
                    unit_price,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_withdraw(
        &self,
        recipient_pubkey: String,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        change_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .build_transact_withdraw(
                    recipient_pubkey,
                    amount_lamports,
                    fee_lamports,
                    fee_recipient_pubkey,
                    change_key_index,
                    view_account,
                    recent_blockhash_b58,
                    cu_limit,
                    unit_price,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_from_args(
        &self,
        root_history_pubkey: String,
        transact_args_bytes: Vec<u8>,
        recipient_pubkey: Option<String>,
        fee_recipient_pubkey: Option<String>,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            self.inner
                .build_transact_from_args(
                    root_history_pubkey,
                    transact_args_bytes,
                    recipient_pubkey,
                    fee_recipient_pubkey,
                    recent_blockhash_b58,
                    cu_limit,
                    unit_price,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn broadcast_transaction(&self, wire_bytes: Vec<u8>) -> FfiResult<FfiBroadcastResult> {
        guard_ffi(|| self.inner.broadcast_transaction(wire_bytes).map(Into::into).map_err(ParnoteError::from))
    }

    /// Probes pure-Rust TLS WebSocket (`accountSubscribe`) connectivity,
    /// falling back to HTTP polling (`P32-C-I-1`: does not hold a live stream).
    pub fn probe_wss_subscription(&self, account_pubkey: String, commitment: String) -> FfiResult<FfiSubscriptionMode> {
        guard_ffi(|| {
            self.inner.probe_wss_subscription(account_pubkey, commitment).map(Into::into).map_err(ParnoteError::from)
        })
    }

    pub fn fetch_and_merge_registry(
        &self,
        highest_seen_sequence: u64,
        max_nodes: u32,
    ) -> FfiResult<FfiRegistrySummary> {
        guard_ffi(|| {
            self.inner
                .fetch_and_merge_registry(highest_seen_sequence, max_nodes)
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn generate_origin_receipt(&self, req: FfiOriginReceiptRequest) -> FfiResult<Vec<u8>> {
        guard_ffi(|| self.inner.generate_origin_receipt(req.into()).map_err(ParnoteError::from))
    }

    pub fn verify_origin_receipt(
        &self,
        receipt_bytes: Vec<u8>,
        expected_challenge_hex: Option<String>,
    ) -> FfiResult<FfiReceiptReport> {
        guard_ffi(|| {
            self.inner
                .verify_origin_receipt(receipt_bytes, expected_challenge_hex)
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn new_swap_offer(&self, role: FfiRole) -> FfiResult<FfiPartyOffer> {
        guard_ffi(|| self.inner.new_swap_offer(role.into()).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn prove_swap_keys(&self, role: FfiRole, terms: FfiSwapTerms) -> FfiResult<FfiPartyPoks> {
        guard_ffi(|| self.inner.prove_swap_keys(role.into(), terms.into()).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn check_agreed_terms(
        &self,
        own_role: FfiRole,
        terms: FfiSwapTerms,
        counterparty_poks: FfiPartyPoks,
        t0_profile: FfiT0Profile,
        target_tip: u64,
    ) -> FfiResult<FfiCheckedTermsToken> {
        guard_ffi(|| {
            self.inner
                .check_agreed_terms(
                    own_role.into(),
                    terms.into(),
                    counterparty_poks.into(),
                    t0_profile.into(),
                    target_tip,
                )
                .map(Into::into)
                .map_err(ParnoteError::from)
        })
    }

    pub fn open_swap_session(
        &self,
        params: FfiCreateSwapParams,
        head_store: Option<FrbWalHeadStore>,
        fee_payer: Option<FrbFeePayerCallback>,
    ) -> FfiResult<ParnoteSwapSession> {
        guard_ffi(|| {
            let sess = self
                .inner
                .open_swap_session(params.into(), head_store.map(|h| h.inner), fee_payer.map(|f| f.inner))
                .map_err(ParnoteError::from)?;
            Ok(ParnoteSwapSession::new(sess))
        })
    }

    pub fn resume_swap_session(
        &self,
        params: FfiResumeSwapParams,
        head_store: Option<FrbWalHeadStore>,
        fee_payer: Option<FrbFeePayerCallback>,
    ) -> FfiResult<ParnoteSwapSession> {
        guard_ffi(|| {
            let sess = self
                .inner
                .resume_swap_session(params.into(), head_store.map(|h| h.inner), fee_payer.map(|f| f.inner))
                .map_err(ParnoteError::from)?;
            Ok(ParnoteSwapSession::new(sess))
        })
    }

    pub fn scan_seed_only_recovery(
        &self,
        target_destination: String,
        gap_limit: Option<u32>,
    ) -> FfiResult<Vec<FfiFoundSwap>> {
        guard_ffi(|| {
            self.inner
                .scan_seed_only_recovery(target_destination, gap_limit)
                .map(|v| v.into_iter().map(Into::into).collect())
                .map_err(ParnoteError::from)
        })
    }

    pub fn recover_bob_swap_terms(
        &self,
        found: FfiFoundSwap,
        candidate_amounts: Vec<u64>,
        max_conf: u32,
    ) -> FfiResult<Option<FfiSwapTerms>> {
        guard_ffi(|| {
            self.inner
                .recover_bob_swap_terms(found.into(), candidate_amounts, max_conf)
                .map(|o| o.map(Into::into))
                .map_err(ParnoteError::from)
        })
    }

    pub fn recover_swap_session(
        &self,
        params: FfiRecoverSwapParams,
        head_store: Option<FrbWalHeadStore>,
        wallet: Option<FrbWalletCallback>,
        two_phase: Option<FrbWalletTwoPhaseCallback>,
        fee_payer: Option<FrbFeePayerCallback>,
    ) -> FfiResult<ParnoteSwapSession> {
        guard_ffi(|| {
            let sess = self
                .inner
                .recover_swap_session(
                    params.into(),
                    head_store.map(|h| h.inner),
                    wallet.map(|w| w.inner),
                    two_phase.map(|tp| tp.inner),
                    fee_payer.map(|f| f.inner),
                )
                .map_err(ParnoteError::from)?;
            Ok(ParnoteSwapSession::new(sess))
        })
    }

    /// Async-dispatched router diagnostics (`P32-C-P1-5`: NOT `#[frb(sync)]`,
    /// never blocks the Dart UI isolate).
    pub fn router_stats(&self) -> FfiResult<FfiRouterStats> {
        guard_ffi(|| self.inner.router_stats().map(Into::into).map_err(ParnoteError::from))
    }

    /// Async-dispatched per-endpoint call counts (`P32-C-P1-5`: NOT `#[frb(sync)]`).
    pub fn calls_per_endpoint(&self) -> FfiResult<Vec<FfiEndpointCallCount>> {
        guard_ffi(|| {
            self.inner.calls_per_endpoint().map(|v| v.into_iter().map(Into::into).collect()).map_err(ParnoteError::from)
        })
    }
}
