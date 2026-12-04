// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ParnoteClient`: thin UniFFI wrapper over `parnote_ffi_common::client::CommonClient`.

use std::sync::Arc;

use parnote_ffi_common::{
    callbacks::{
        HostBurnedKeysStore, HostClockCallback, HostFeePayerCallback, HostHttpTransportCallback, HostKeyAllocatorStore,
        HostWalHeadStore, HostWalletCallback, HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
};

use crate::{
    callbacks::{
        BurnedKeysAdapter, BurnedKeysStore, ClockAdapter, CryptoNoteChainWalletCallback,
        CryptoNoteChainWalletTwoPhaseCallback, FeePayerAdapter, FeePayerCallback, HeadStoreAdapter, HttpAdapter,
        HttpTransportCallback, KeyAllocatorAdapter, KeyAllocatorStore, MonotonicClockCallback, TwoPhaseAdapter,
        WalHeadStore, WalletAdapter,
    },
    error::{FfiResult, ParnoteError, guard_ffi},
    session::ParnoteSwapSession,
    types::{
        FfiBroadcastResult, FfiCheckedTermsToken, FfiClientConfig, FfiCreateSwapParams, FfiDevnetPinsConfig,
        FfiEndpointCallCount, FfiFeeDisclosure, FfiFoundSwap, FfiOriginReceiptRequest, FfiOwnedNote, FfiPartyOffer,
        FfiPartyPoks, FfiReceiptReport, FfiRecoverSwapParams, FfiRegistrySummary, FfiResumeSwapParams, FfiRole,
        FfiRouterStats, FfiShieldedBalance, FfiSignedTransaction, FfiSubscriptionMode, FfiSwapTerms, FfiSyncSummary,
        FfiT0Profile,
    },
};

/// Main async-safe, thread-safe Parnote v3 mobile FFI client.
#[derive(uniffi::Object)]
pub struct ParnoteClient {
    inner: CommonClient,
}

#[uniffi::export]
impl ParnoteClient {
    /// Constructs a production mainnet client. Enforces `Pins::mainnet()` and
    /// verifies every pinned program (`--final`, ELF length, ELF SHA-256) on
    /// `>= 2` distinct operators before returning.
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new_mainnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        clock: Option<Arc<dyn MonotonicClockCallback>>,
        http_transport: Option<Arc<dyn HttpTransportCallback>>,
        burned_keys_store: Option<Arc<dyn BurnedKeysStore>>,
        key_allocator_store: Option<Arc<dyn KeyAllocatorStore>>,
    ) -> FfiResult<Arc<Self>> {
        guard_ffi(|| {
            let c: Option<Arc<dyn HostClockCallback>> = clock.map(|x| Arc::new(ClockAdapter(x)) as _);
            let h: Option<Arc<dyn HostHttpTransportCallback>> = http_transport.map(|x| Arc::new(HttpAdapter(x)) as _);
            let b: Option<Arc<dyn HostBurnedKeysStore>> =
                burned_keys_store.map(|x| Arc::new(BurnedKeysAdapter(x)) as _);
            let ka: Option<Arc<dyn HostKeyAllocatorStore>> =
                key_allocator_store.map(|x| Arc::new(KeyAllocatorAdapter(x)) as _);
            let inner = CommonClient::new_mainnet(mnemonic, passphrase, root_bytes, config.into(), c, h, b, ka)
                .map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteClient { inner }))
        })
    }

    /// Constructs a devnet client (compiled ONLY with the `devnet` feature;
    /// fails closed in production builds).
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new_devnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        devnet_pins: FfiDevnetPinsConfig,
        clock: Option<Arc<dyn MonotonicClockCallback>>,
        http_transport: Option<Arc<dyn HttpTransportCallback>>,
        burned_keys_store: Option<Arc<dyn BurnedKeysStore>>,
        key_allocator_store: Option<Arc<dyn KeyAllocatorStore>>,
    ) -> FfiResult<Arc<Self>> {
        guard_ffi(|| {
            let c: Option<Arc<dyn HostClockCallback>> = clock.map(|x| Arc::new(ClockAdapter(x)) as _);
            let h: Option<Arc<dyn HostHttpTransportCallback>> = http_transport.map(|x| Arc::new(HttpAdapter(x)) as _);
            let b: Option<Arc<dyn HostBurnedKeysStore>> =
                burned_keys_store.map(|x| Arc::new(BurnedKeysAdapter(x)) as _);
            let ka: Option<Arc<dyn HostKeyAllocatorStore>> =
                key_allocator_store.map(|x| Arc::new(KeyAllocatorAdapter(x)) as _);
            let inner = CommonClient::new_devnet(
                mnemonic,
                passphrase,
                root_bytes,
                config.into(),
                devnet_pins.into(),
                c,
                h,
                b,
                ka,
            )
            .map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteClient { inner }))
        })
    }

    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| self.inner.deployer_fee_bps().map_err(ParnoteError::from))
    }

    pub fn deployer_fee_disclosure(&self, payout_lamports: u64) -> FfiResult<FfiFeeDisclosure> {
        guard_ffi(|| self.inner.deployer_fee_disclosure(payout_lamports).map(Into::into).map_err(ParnoteError::from))
    }

    pub fn wallet_public_solana_address(&self) -> String {
        self.inner.wallet_public_solana_address()
    }

    pub fn derive_target_wallet_seed(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| self.inner.derive_target_wallet_seed(chain_tag).map_err(ParnoteError::from))
    }

    pub fn derive_cryptonote_spend_key(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| self.inner.derive_cryptonote_spend_key(chain_tag).map_err(ParnoteError::from))
    }

    pub fn wallet_swap_auth_address(&self, role: FfiRole, key_index: u32) -> String {
        self.inner.wallet_swap_auth_address(role.into(), key_index)
    }

    /// Allocates the next deterministic swap `key_index` for `role` (`R3-F-P2-04`).
    pub fn allocate_swap_key_index(&self, role: FfiRole) -> FfiResult<u32> {
        guard_ffi(|| self.inner.allocate_swap_key_index(role.into()).map_err(ParnoteError::from))
    }

    /// Marks an abandoned swap `key_index` reusable (`R3-F-P2-04`).
    pub fn mark_swap_key_abandoned(&self, role: FfiRole, key_index: u32) -> FfiResult<()> {
        guard_ffi(|| self.inner.mark_swap_key_abandoned(role.into(), key_index).map_err(ParnoteError::from))
    }

    /// Records confirmed on-chain evidence for `key_index` (`R3-F-P2-04`).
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
        head_store: Option<Arc<dyn WalHeadStore>>,
        fee_payer: Option<Arc<dyn FeePayerCallback>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let hs: Option<Arc<dyn HostWalHeadStore>> = head_store.map(|x| Arc::new(HeadStoreAdapter(x)) as _);
            let fp: Option<Arc<dyn HostFeePayerCallback>> = fee_payer.map(|x| Arc::new(FeePayerAdapter(x)) as _);
            let sess = self.inner.open_swap_session(params.into(), hs, fp).map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteSwapSession::new(sess)))
        })
    }

    pub fn resume_swap_session(
        &self,
        params: FfiResumeSwapParams,
        head_store: Option<Arc<dyn WalHeadStore>>,
        fee_payer: Option<Arc<dyn FeePayerCallback>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let hs: Option<Arc<dyn HostWalHeadStore>> = head_store.map(|x| Arc::new(HeadStoreAdapter(x)) as _);
            let fp: Option<Arc<dyn HostFeePayerCallback>> = fee_payer.map(|x| Arc::new(FeePayerAdapter(x)) as _);
            let sess = self.inner.resume_swap_session(params.into(), hs, fp).map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteSwapSession::new(sess)))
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
        head_store: Option<Arc<dyn WalHeadStore>>,
        wallet: Option<Arc<dyn CryptoNoteChainWalletCallback>>,
        two_phase: Option<Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>>,
        fee_payer: Option<Arc<dyn FeePayerCallback>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let hs: Option<Arc<dyn HostWalHeadStore>> = head_store.map(|x| Arc::new(HeadStoreAdapter(x)) as _);
            let w: Option<Arc<dyn HostWalletCallback>> = wallet.map(|x| Arc::new(WalletAdapter(x)) as _);
            let tp: Option<Arc<dyn HostWalletTwoPhaseCallback>> = two_phase.map(|x| Arc::new(TwoPhaseAdapter(x)) as _);
            let fp: Option<Arc<dyn HostFeePayerCallback>> = fee_payer.map(|x| Arc::new(FeePayerAdapter(x)) as _);
            let sess = self.inner.recover_swap_session(params.into(), hs, w, tp, fp).map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteSwapSession::new(sess)))
        })
    }

    pub fn router_stats(&self) -> FfiResult<FfiRouterStats> {
        guard_ffi(|| self.inner.router_stats().map(Into::into).map_err(ParnoteError::from))
    }

    pub fn calls_per_endpoint(&self) -> FfiResult<Vec<FfiEndpointCallCount>> {
        guard_ffi(|| {
            self.inner.calls_per_endpoint().map(|v| v.into_iter().map(Into::into).collect()).map_err(ParnoteError::from)
        })
    }
}
