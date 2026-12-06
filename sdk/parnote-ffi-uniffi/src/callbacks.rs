// SPDX-License-Identifier: MIT OR Apache-2.0
//! Foreign callback interfaces (implemented by Kotlin/Swift host apps) bridged
//! to `parnote-ffi-common::callbacks`.

use std::sync::Arc;

use parnote_ffi_common::{
    callbacks::{
        HostBurnedKeysStore, HostClockCallback, HostFeePayerCallback, HostHttpTransportCallback, HostKeyAllocatorStore,
        HostWalHeadStore, HostWalletCallback, HostWalletTwoPhaseCallback,
    },
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonHttpHeader, CommonHttpResponse, CommonLockCheckRequest, CommonLockReceipt,
        CommonLockVerdict, CommonOwnOutgoing, CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};

use crate::{
    error::FfiResult,
    types::{
        FfiBuiltLock, FfiHttpHeader, FfiHttpResponse, FfiLockCheckRequest, FfiLockReceipt, FfiLockVerdict,
        FfiOwnOutgoing, FfiSplitAddress, FfiSweepReceipt, FfiSweepRequest,
    },
};

/// The 7-method target-chain wallet callback interface (`ESCROW_ED25519.md`
/// Section 10.5), implemented by the host Android (Kotlin/Java) or iOS (Swift)
/// wallet.
#[uniffi::export(with_foreign)]
pub trait CryptoNoteChainWalletCallback: Send + Sync {
    fn get_chain_tip(&self) -> FfiResult<u64>;
    fn is_chain_paused(&self) -> FfiResult<bool>;
    fn get_receive_address(&self) -> FfiResult<String>;
    fn estimate_fee(&self, amount: u64) -> FfiResult<u64>;
    fn send_to_split_address(
        &self,
        split: FfiSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> FfiResult<FfiLockReceipt>;
    fn check_lock_output(&self, req: FfiLockCheckRequest) -> FfiResult<FfiLockVerdict>;
    fn sweep_split_output(&self, req: FfiSweepRequest) -> FfiResult<FfiSweepReceipt>;
}

/// Optional host-wallet extensions for two-phase locking, own-history
/// reconciliation, sweep confirmation tracking, and `R3-C-I-1` Bob recovery.
#[uniffi::export(with_foreign)]
pub trait CryptoNoteChainWalletTwoPhaseCallback: Send + Sync {
    fn build_split_lock(
        &self,
        split: FfiSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> FfiResult<Option<FfiBuiltLock>>;
    fn relay_lock(&self, built: FfiBuiltLock) -> FfiResult<FfiLockReceipt>;
    fn own_outgoing_to_split(&self, split: FfiSplitAddress, asset_type: String) -> FfiResult<FfiOwnOutgoing>;
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> FfiResult<Option<String>>;
    fn incoming_amounts_for_split(
        &self,
        split: FfiSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> FfiResult<Vec<u64>>;
}

/// Optional platform secure-storage callback for the MAC-ed WAL `.head`
/// commitment (Android Keystore / iOS Keychain excluded from backups).
#[uniffi::export(with_foreign)]
pub trait WalHeadStore: Send + Sync {
    fn read_head(&self, swap_id_hex: String) -> FfiResult<Option<Vec<u8>>>;
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> FfiResult<()>;
    fn delete_head(&self, swap_id_hex: String) -> FfiResult<()>;
}

/// Persistent storage callback for `BurnedKeys` (`P32-C-P1-2`,
/// `MIRROR_AND_REGISTRY.md` Section 9.1).
#[uniffi::export(with_foreign)]
pub trait BurnedKeysStore: Send + Sync {
    fn load_burned_keys(&self) -> FfiResult<Option<Vec<u8>>>;
    fn save_burned_keys(&self, bytes: Vec<u8>) -> FfiResult<()>;
}

/// Persistent storage callback for deterministic swap `KeyIndexAllocator` state
/// (`P32-F-P2-02`, `MIRROR_AND_REGISTRY.md` Section 8.3).
#[uniffi::export(with_foreign)]
pub trait KeyAllocatorStore: Send + Sync {
    fn load_key_allocator(&self) -> FfiResult<Option<Vec<u8>>>;
    fn save_key_allocator(&self, bytes: Vec<u8>) -> FfiResult<()>;
}

/// Optional user-controlled fee-payer callback for shielded swaps so
/// `solana_main_account` is never linked to shielded swap authorities
/// (`P32-C-P0-2`, `P32-F-I-09`: must be user-controlled, never an untrusted
/// remote relayer).
#[uniffi::export(with_foreign)]
pub trait FeePayerCallback: Send + Sync {
    fn fee_payer_pubkey(&self) -> FfiResult<String>;
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> FfiResult<Vec<u8>>;
}

/// Optional sleep-inclusive monotonic clock callback so iOS/macOS hosts can
/// supply `CLOCK_MONOTONIC_RAW` / `mach_continuous_time()` (NEVER
/// `CLOCK_UPTIME_RAW`, which pauses during sleep, `P32-F-P2-03` /
/// `R2-P32-C-P2-1`). Fallible so unexpected host exceptions never panic
/// (`P32-F-P2-04`).
#[uniffi::export(with_foreign)]
pub trait MonotonicClockCallback: Send + Sync {
    fn device_utc(&self) -> FfiResult<i64>;
    fn monotonic_ms(&self) -> FfiResult<u64>;
}

/// Optional custom HTTP transport callback supporting both `POST` (JSON-RPC)
/// and `GET` (signed `parnote-registry.json`, `P32-C-P2-1`).
#[uniffi::export(with_foreign)]
pub trait HttpTransportCallback: Send + Sync {
    fn post(&self, url: String, headers: Vec<FfiHttpHeader>, body: Vec<u8>) -> FfiResult<FfiHttpResponse>;
    fn get(&self, url: String, headers: Vec<FfiHttpHeader>) -> FfiResult<FfiHttpResponse>;
}

pub(crate) struct WalletAdapter(pub Arc<dyn CryptoNoteChainWalletCallback>);

impl HostWalletCallback for WalletAdapter {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.0.get_chain_tip().map_err(CommonError::from)
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.0.is_chain_paused().map_err(CommonError::from)
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.0.get_receive_address().map_err(CommonError::from)
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.0.estimate_fee(amount).map_err(CommonError::from)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.0.send_to_split_address(split.into(), asset_type, amount).map(Into::into).map_err(CommonError::from)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.0.check_lock_output(req.into()).map(Into::into).map_err(CommonError::from)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.0.sweep_split_output(req.into()).map(Into::into).map_err(CommonError::from)
    }
}

pub(crate) struct TwoPhaseAdapter(pub Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>);

impl HostWalletTwoPhaseCallback for TwoPhaseAdapter {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.0.build_split_lock(split.into(), asset_type, amount).map(|o| o.map(Into::into)).map_err(CommonError::from)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.0.relay_lock(built.into()).map(Into::into).map_err(CommonError::from)
    }
    fn own_outgoing_to_split(&self, split: CommonSplitAddress, asset_type: String) -> CommonResult<CommonOwnOutgoing> {
        self.0.own_outgoing_to_split(split.into(), asset_type).map(Into::into).map_err(CommonError::from)
    }
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> CommonResult<Option<String>> {
        self.0.sweep_confirmed(tx_hashes, min_conf).map_err(CommonError::from)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        self.0.incoming_amounts_for_split(split.into(), view_key_hex, restore_height).map_err(CommonError::from)
    }
}

pub(crate) struct HeadStoreAdapter(pub Arc<dyn WalHeadStore>);

impl HostWalHeadStore for HeadStoreAdapter {
    fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
        self.0.read_head(swap_id_hex).map_err(CommonError::from)
    }
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> CommonResult<()> {
        self.0.write_head(swap_id_hex, head).map_err(CommonError::from)
    }
    fn delete_head(&self, swap_id_hex: String) -> CommonResult<()> {
        self.0.delete_head(swap_id_hex).map_err(CommonError::from)
    }
}

pub(crate) struct BurnedKeysAdapter(pub Arc<dyn BurnedKeysStore>);

impl HostBurnedKeysStore for BurnedKeysAdapter {
    fn load_burned_keys(&self) -> CommonResult<Option<Vec<u8>>> {
        self.0.load_burned_keys().map_err(CommonError::from)
    }
    fn save_burned_keys(&self, bytes: Vec<u8>) -> CommonResult<()> {
        self.0.save_burned_keys(bytes).map_err(CommonError::from)
    }
}

pub(crate) struct KeyAllocatorAdapter(pub Arc<dyn KeyAllocatorStore>);

impl HostKeyAllocatorStore for KeyAllocatorAdapter {
    fn load_key_allocator(&self) -> CommonResult<Option<Vec<u8>>> {
        self.0.load_key_allocator().map_err(CommonError::from)
    }
    fn save_key_allocator(&self, bytes: Vec<u8>) -> CommonResult<()> {
        self.0.save_key_allocator(bytes).map_err(CommonError::from)
    }
}

pub(crate) struct FeePayerAdapter(pub Arc<dyn FeePayerCallback>);

impl HostFeePayerCallback for FeePayerAdapter {
    fn fee_payer_pubkey(&self) -> CommonResult<String> {
        self.0.fee_payer_pubkey().map_err(CommonError::from)
    }
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> CommonResult<Vec<u8>> {
        self.0.sign_fee_payer(message_bytes).map_err(CommonError::from)
    }
}

pub(crate) struct ClockAdapter(pub Arc<dyn MonotonicClockCallback>);

impl HostClockCallback for ClockAdapter {
    fn device_utc(&self) -> CommonResult<i64> {
        self.0.device_utc().map_err(CommonError::from)
    }
    fn monotonic_ms(&self) -> CommonResult<u64> {
        self.0.monotonic_ms().map_err(CommonError::from)
    }
}

pub(crate) struct HttpAdapter(pub Arc<dyn HttpTransportCallback>);

impl HostHttpTransportCallback for HttpAdapter {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        let ffi_headers: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        self.0.post(url, ffi_headers, body).map(Into::into).map_err(CommonError::from)
    }
    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        let ffi_headers: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        self.0.get(url, ffi_headers).map(Into::into).map_err(CommonError::from)
    }
}
