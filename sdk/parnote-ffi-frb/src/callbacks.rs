// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host callback traits and Dart-callable FRB v2 `DartFnFuture` opaque
//! handles bridged cleanly to `parnote-ffi-common::callbacks` (`P32-C-P1-5`).
//!
//! All Dart-facing callback handles accept async `DartFnFuture` closures and
//! resolve them on FRB's Rust worker thread pool via `block_on`, never blocking
//! the Dart UI isolate. Rust integration tests can also construct any handle
//! via `from_arc(...)` (`#[frb(ignore)]`).

use std::sync::Arc;

use flutter_rust_bridge::{DartFnFuture, frb};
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
use parnote_sdk_core::platform::block_on;

use crate::{
    error::FfiResult,
    types::{
        FfiBuiltLock, FfiHttpHeader, FfiHttpResponse, FfiLockCheckRequest, FfiLockReceipt, FfiLockVerdict,
        FfiOwnOutgoing, FfiSplitAddress, FfiSweepReceipt, FfiSweepRequest,
    },
};

/// Rust trait for the 7-method target-chain wallet callback interface.
#[frb(ignore)]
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

/// Rust trait for optional two-phase locking, own-history reconciliation,
/// sweep confirmation tracking, and `R3-C-I-1` Bob recovery lookup.
#[frb(ignore)]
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

/// Rust trait for separated MAC-ed WAL `.head` storage.
#[frb(ignore)]
pub trait WalHeadStore: Send + Sync {
    fn read_head(&self, swap_id_hex: String) -> FfiResult<Option<Vec<u8>>>;
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> FfiResult<()>;
    fn delete_head(&self, swap_id_hex: String) -> FfiResult<()>;
}

/// Rust trait for durable `BurnedKeys` persistence (`P32-C-P1-2`).
#[frb(ignore)]
pub trait BurnedKeysStore: Send + Sync {
    fn load_burned_keys(&self) -> FfiResult<Option<Vec<u8>>>;
    fn save_burned_keys(&self, bytes: Vec<u8>) -> FfiResult<()>;
}

/// Rust trait for durable swap `KeyIndexAllocator` persistence (`P32-F-P2-02`).
#[frb(ignore)]
pub trait KeyAllocatorStore: Send + Sync {
    fn load_key_allocator(&self) -> FfiResult<Option<Vec<u8>>>;
    fn save_key_allocator(&self, bytes: Vec<u8>) -> FfiResult<()>;
}

/// Rust trait for user-controlled fee-payer signing (`P32-C-P0-2`).
#[frb(ignore)]
pub trait FeePayerCallback: Send + Sync {
    fn fee_payer_pubkey(&self) -> FfiResult<String>;
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> FfiResult<Vec<u8>>;
}

/// Rust trait for sleep-inclusive monotonic clock callbacks (`P32-F-P2-03`,
/// `P32-F-P2-04`; on iOS/macOS use `CLOCK_MONOTONIC_RAW` /
/// `mach_continuous_time()`, NEVER `CLOCK_UPTIME_RAW`).
#[frb(ignore)]
pub trait MonotonicClockCallback: Send + Sync {
    fn device_utc(&self) -> FfiResult<i64>;
    fn monotonic_ms(&self) -> FfiResult<u64>;
}

/// Rust trait for custom HTTP transport callbacks (`POST` + `GET`, `P32-C-P2-1`).
#[frb(ignore)]
pub trait HttpTransportCallback: Send + Sync {
    fn post(&self, url: String, headers: Vec<FfiHttpHeader>, body: Vec<u8>) -> FfiResult<FfiHttpResponse>;
    fn get(&self, url: String, headers: Vec<FfiHttpHeader>) -> FfiResult<FfiHttpResponse>;
}

// ---------------------------------------------------------------------------
// Adapters from Rust traits -> parnote-ffi-common Host* traits
// ---------------------------------------------------------------------------

struct TraitWalletAdapter(Arc<dyn CryptoNoteChainWalletCallback>);
impl HostWalletCallback for TraitWalletAdapter {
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

struct TraitTwoPhaseAdapter(Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>);
impl HostWalletTwoPhaseCallback for TraitTwoPhaseAdapter {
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

struct TraitHeadStoreAdapter(Arc<dyn WalHeadStore>);
impl HostWalHeadStore for TraitHeadStoreAdapter {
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

struct TraitBurnedKeysAdapter(Arc<dyn BurnedKeysStore>);
impl HostBurnedKeysStore for TraitBurnedKeysAdapter {
    fn load_burned_keys(&self) -> CommonResult<Option<Vec<u8>>> {
        self.0.load_burned_keys().map_err(CommonError::from)
    }
    fn save_burned_keys(&self, bytes: Vec<u8>) -> CommonResult<()> {
        self.0.save_burned_keys(bytes).map_err(CommonError::from)
    }
}

struct TraitKeyAllocatorAdapter(Arc<dyn KeyAllocatorStore>);
impl HostKeyAllocatorStore for TraitKeyAllocatorAdapter {
    fn load_key_allocator(&self) -> CommonResult<Option<Vec<u8>>> {
        self.0.load_key_allocator().map_err(CommonError::from)
    }
    fn save_key_allocator(&self, bytes: Vec<u8>) -> CommonResult<()> {
        self.0.save_key_allocator(bytes).map_err(CommonError::from)
    }
}

struct TraitFeePayerAdapter(Arc<dyn FeePayerCallback>);
impl HostFeePayerCallback for TraitFeePayerAdapter {
    fn fee_payer_pubkey(&self) -> CommonResult<String> {
        self.0.fee_payer_pubkey().map_err(CommonError::from)
    }
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> CommonResult<Vec<u8>> {
        self.0.sign_fee_payer(message_bytes).map_err(CommonError::from)
    }
}

struct TraitClockAdapter(Arc<dyn MonotonicClockCallback>);
impl HostClockCallback for TraitClockAdapter {
    fn device_utc(&self) -> CommonResult<i64> {
        self.0.device_utc().map_err(CommonError::from)
    }
    fn monotonic_ms(&self) -> CommonResult<u64> {
        self.0.monotonic_ms().map_err(CommonError::from)
    }
}

struct TraitHttpAdapter(Arc<dyn HttpTransportCallback>);
impl HostHttpTransportCallback for TraitHttpAdapter {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        let h: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        self.0.post(url, h, body).map(Into::into).map_err(CommonError::from)
    }
    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        let h: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        self.0.get(url, h).map(Into::into).map_err(CommonError::from)
    }
}

// ---------------------------------------------------------------------------
// DartFnFuture closure adapters -> parnote-ffi-common Host* traits (P32-C-P1-5)
// ---------------------------------------------------------------------------

type DartFn0<R> = Box<dyn Fn() -> DartFnFuture<R> + Send + Sync>;
type DartFn1<A, R> = Box<dyn Fn(A) -> DartFnFuture<R> + Send + Sync>;
type DartFn2<A, B, R> = Box<dyn Fn(A, B) -> DartFnFuture<R> + Send + Sync>;
type DartFn3<A, B, C, R> = Box<dyn Fn(A, B, C) -> DartFnFuture<R> + Send + Sync>;

struct DartWalletAdapter {
    get_chain_tip: DartFn0<FfiResult<u64>>,
    is_chain_paused: DartFn0<FfiResult<bool>>,
    get_receive_address: DartFn0<FfiResult<String>>,
    estimate_fee: DartFn1<u64, FfiResult<u64>>,
    send_to_split_address: DartFn3<FfiSplitAddress, String, u64, FfiResult<FfiLockReceipt>>,
    check_lock_output: DartFn1<FfiLockCheckRequest, FfiResult<FfiLockVerdict>>,
    sweep_split_output: DartFn1<FfiSweepRequest, FfiResult<FfiSweepReceipt>>,
}

impl HostWalletCallback for DartWalletAdapter {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        block_on((self.get_chain_tip)()).map_err(CommonError::from)
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        block_on((self.is_chain_paused)()).map_err(CommonError::from)
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        block_on((self.get_receive_address)()).map_err(CommonError::from)
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        block_on((self.estimate_fee)(amount)).map_err(CommonError::from)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        block_on((self.send_to_split_address)(split.into(), asset_type, amount))
            .map(Into::into)
            .map_err(CommonError::from)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        block_on((self.check_lock_output)(req.into())).map(Into::into).map_err(CommonError::from)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        block_on((self.sweep_split_output)(req.into())).map(Into::into).map_err(CommonError::from)
    }
}

struct DartTwoPhaseAdapter {
    build_split_lock: DartFn3<FfiSplitAddress, String, u64, FfiResult<Option<FfiBuiltLock>>>,
    relay_lock: DartFn1<FfiBuiltLock, FfiResult<FfiLockReceipt>>,
    own_outgoing_to_split: DartFn2<FfiSplitAddress, String, FfiResult<FfiOwnOutgoing>>,
    sweep_confirmed: DartFn2<Vec<String>, u32, FfiResult<Option<String>>>,
    incoming_amounts_for_split: DartFn3<FfiSplitAddress, String, u64, FfiResult<Vec<u64>>>,
}

impl HostWalletTwoPhaseCallback for DartTwoPhaseAdapter {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        block_on((self.build_split_lock)(split.into(), asset_type, amount))
            .map(|o| o.map(Into::into))
            .map_err(CommonError::from)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        block_on((self.relay_lock)(built.into())).map(Into::into).map_err(CommonError::from)
    }
    fn own_outgoing_to_split(&self, split: CommonSplitAddress, asset_type: String) -> CommonResult<CommonOwnOutgoing> {
        block_on((self.own_outgoing_to_split)(split.into(), asset_type)).map(Into::into).map_err(CommonError::from)
    }
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> CommonResult<Option<String>> {
        block_on((self.sweep_confirmed)(tx_hashes, min_conf)).map_err(CommonError::from)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        block_on((self.incoming_amounts_for_split)(split.into(), view_key_hex, restore_height))
            .map_err(CommonError::from)
    }
}

struct DartHeadStoreAdapter {
    read_head: DartFn1<String, FfiResult<Option<Vec<u8>>>>,
    write_head: DartFn2<String, Vec<u8>, FfiResult<()>>,
    delete_head: DartFn1<String, FfiResult<()>>,
}

impl HostWalHeadStore for DartHeadStoreAdapter {
    fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
        block_on((self.read_head)(swap_id_hex)).map_err(CommonError::from)
    }
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> CommonResult<()> {
        block_on((self.write_head)(swap_id_hex, head)).map_err(CommonError::from)
    }
    fn delete_head(&self, swap_id_hex: String) -> CommonResult<()> {
        block_on((self.delete_head)(swap_id_hex)).map_err(CommonError::from)
    }
}

struct DartBurnedKeysAdapter {
    load_burned_keys: DartFn0<FfiResult<Option<Vec<u8>>>>,
    save_burned_keys: DartFn1<Vec<u8>, FfiResult<()>>,
}

impl HostBurnedKeysStore for DartBurnedKeysAdapter {
    fn load_burned_keys(&self) -> CommonResult<Option<Vec<u8>>> {
        block_on((self.load_burned_keys)()).map_err(CommonError::from)
    }
    fn save_burned_keys(&self, bytes: Vec<u8>) -> CommonResult<()> {
        block_on((self.save_burned_keys)(bytes)).map_err(CommonError::from)
    }
}

struct DartKeyAllocatorAdapter {
    load_key_allocator: DartFn0<FfiResult<Option<Vec<u8>>>>,
    save_key_allocator: DartFn1<Vec<u8>, FfiResult<()>>,
}

impl HostKeyAllocatorStore for DartKeyAllocatorAdapter {
    fn load_key_allocator(&self) -> CommonResult<Option<Vec<u8>>> {
        block_on((self.load_key_allocator)()).map_err(CommonError::from)
    }
    fn save_key_allocator(&self, bytes: Vec<u8>) -> CommonResult<()> {
        block_on((self.save_key_allocator)(bytes)).map_err(CommonError::from)
    }
}

struct DartFeePayerAdapter {
    fee_payer_pubkey: DartFn0<FfiResult<String>>,
    sign_fee_payer: DartFn1<Vec<u8>, FfiResult<Vec<u8>>>,
}

impl HostFeePayerCallback for DartFeePayerAdapter {
    fn fee_payer_pubkey(&self) -> CommonResult<String> {
        block_on((self.fee_payer_pubkey)()).map_err(CommonError::from)
    }
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> CommonResult<Vec<u8>> {
        block_on((self.sign_fee_payer)(message_bytes)).map_err(CommonError::from)
    }
}

struct DartClockAdapter {
    device_utc: DartFn0<FfiResult<i64>>,
    monotonic_ms: DartFn0<FfiResult<u64>>,
}

impl HostClockCallback for DartClockAdapter {
    fn device_utc(&self) -> CommonResult<i64> {
        block_on((self.device_utc)()).map_err(CommonError::from)
    }
    fn monotonic_ms(&self) -> CommonResult<u64> {
        block_on((self.monotonic_ms)()).map_err(CommonError::from)
    }
}

struct DartHttpAdapter {
    post: DartFn3<String, Vec<FfiHttpHeader>, Vec<u8>, FfiResult<FfiHttpResponse>>,
    get: DartFn2<String, Vec<FfiHttpHeader>, FfiResult<FfiHttpResponse>>,
}

impl HostHttpTransportCallback for DartHttpAdapter {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        let h: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        block_on((self.post)(url, h, body)).map(Into::into).map_err(CommonError::from)
    }
    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        let h: Vec<FfiHttpHeader> = headers.into_iter().map(Into::into).collect();
        block_on((self.get)(url, h)).map(Into::into).map_err(CommonError::from)
    }
}

// ---------------------------------------------------------------------------
// Dart-facing FRB v2 opaque callback handles
// ---------------------------------------------------------------------------

/// Dart-constructible handle for the 7-method CryptoNote wallet callback.
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbWalletCallback {
    pub(crate) inner: Arc<dyn HostWalletCallback>,
}

impl FrbWalletCallback {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        get_chain_tip: impl Fn() -> DartFnFuture<FfiResult<u64>> + Send + Sync + 'static,
        is_chain_paused: impl Fn() -> DartFnFuture<FfiResult<bool>> + Send + Sync + 'static,
        get_receive_address: impl Fn() -> DartFnFuture<FfiResult<String>> + Send + Sync + 'static,
        estimate_fee: impl Fn(u64) -> DartFnFuture<FfiResult<u64>> + Send + Sync + 'static,
        send_to_split_address: impl Fn(FfiSplitAddress, String, u64) -> DartFnFuture<FfiResult<FfiLockReceipt>>
        + Send
        + Sync
        + 'static,
        check_lock_output: impl Fn(FfiLockCheckRequest) -> DartFnFuture<FfiResult<FfiLockVerdict>> + Send + Sync + 'static,
        sweep_split_output: impl Fn(FfiSweepRequest) -> DartFnFuture<FfiResult<FfiSweepReceipt>> + Send + Sync + 'static,
    ) -> Self {
        FrbWalletCallback {
            inner: Arc::new(DartWalletAdapter {
                get_chain_tip: Box::new(get_chain_tip),
                is_chain_paused: Box::new(is_chain_paused),
                get_receive_address: Box::new(get_receive_address),
                estimate_fee: Box::new(estimate_fee),
                send_to_split_address: Box::new(send_to_split_address),
                check_lock_output: Box::new(check_lock_output),
                sweep_split_output: Box::new(sweep_split_output),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn CryptoNoteChainWalletCallback>) -> Self {
        FrbWalletCallback { inner: Arc::new(TraitWalletAdapter(cb)) }
    }
}

/// Dart-constructible handle for optional two-phase locking and recovery callbacks.
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbWalletTwoPhaseCallback {
    pub(crate) inner: Arc<dyn HostWalletTwoPhaseCallback>,
}

impl FrbWalletTwoPhaseCallback {
    pub fn new(
        build_split_lock: impl Fn(FfiSplitAddress, String, u64) -> DartFnFuture<FfiResult<Option<FfiBuiltLock>>>
        + Send
        + Sync
        + 'static,
        relay_lock: impl Fn(FfiBuiltLock) -> DartFnFuture<FfiResult<FfiLockReceipt>> + Send + Sync + 'static,
        own_outgoing_to_split: impl Fn(FfiSplitAddress, String) -> DartFnFuture<FfiResult<FfiOwnOutgoing>>
        + Send
        + Sync
        + 'static,
        sweep_confirmed: impl Fn(Vec<String>, u32) -> DartFnFuture<FfiResult<Option<String>>> + Send + Sync + 'static,
        incoming_amounts_for_split: impl Fn(FfiSplitAddress, String, u64) -> DartFnFuture<FfiResult<Vec<u64>>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        FrbWalletTwoPhaseCallback {
            inner: Arc::new(DartTwoPhaseAdapter {
                build_split_lock: Box::new(build_split_lock),
                relay_lock: Box::new(relay_lock),
                own_outgoing_to_split: Box::new(own_outgoing_to_split),
                sweep_confirmed: Box::new(sweep_confirmed),
                incoming_amounts_for_split: Box::new(incoming_amounts_for_split),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>) -> Self {
        FrbWalletTwoPhaseCallback { inner: Arc::new(TraitTwoPhaseAdapter(cb)) }
    }
}

/// Dart-constructible handle for separated WAL `.head` storage.
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbWalHeadStore {
    pub(crate) inner: Arc<dyn HostWalHeadStore>,
}

impl FrbWalHeadStore {
    pub fn new(
        read_head: impl Fn(String) -> DartFnFuture<FfiResult<Option<Vec<u8>>>> + Send + Sync + 'static,
        write_head: impl Fn(String, Vec<u8>) -> DartFnFuture<FfiResult<()>> + Send + Sync + 'static,
        delete_head: impl Fn(String) -> DartFnFuture<FfiResult<()>> + Send + Sync + 'static,
    ) -> Self {
        FrbWalHeadStore {
            inner: Arc::new(DartHeadStoreAdapter {
                read_head: Box::new(read_head),
                write_head: Box::new(write_head),
                delete_head: Box::new(delete_head),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn WalHeadStore>) -> Self {
        FrbWalHeadStore { inner: Arc::new(TraitHeadStoreAdapter(cb)) }
    }
}

/// Dart-constructible handle for durable `BurnedKeys` persistence (`P32-C-P1-2`).
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbBurnedKeysStore {
    pub(crate) inner: Arc<dyn HostBurnedKeysStore>,
}

impl FrbBurnedKeysStore {
    pub fn new(
        load_burned_keys: impl Fn() -> DartFnFuture<FfiResult<Option<Vec<u8>>>> + Send + Sync + 'static,
        save_burned_keys: impl Fn(Vec<u8>) -> DartFnFuture<FfiResult<()>> + Send + Sync + 'static,
    ) -> Self {
        FrbBurnedKeysStore {
            inner: Arc::new(DartBurnedKeysAdapter {
                load_burned_keys: Box::new(load_burned_keys),
                save_burned_keys: Box::new(save_burned_keys),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn BurnedKeysStore>) -> Self {
        FrbBurnedKeysStore { inner: Arc::new(TraitBurnedKeysAdapter(cb)) }
    }
}

/// Dart-constructible handle for durable swap `KeyIndexAllocator` persistence
/// (`P32-F-P2-02`).
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbKeyAllocatorStore {
    pub(crate) inner: Arc<dyn HostKeyAllocatorStore>,
}

impl FrbKeyAllocatorStore {
    pub fn new(
        load_key_allocator: impl Fn() -> DartFnFuture<FfiResult<Option<Vec<u8>>>> + Send + Sync + 'static,
        save_key_allocator: impl Fn(Vec<u8>) -> DartFnFuture<FfiResult<()>> + Send + Sync + 'static,
    ) -> Self {
        FrbKeyAllocatorStore {
            inner: Arc::new(DartKeyAllocatorAdapter {
                load_key_allocator: Box::new(load_key_allocator),
                save_key_allocator: Box::new(save_key_allocator),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn KeyAllocatorStore>) -> Self {
        FrbKeyAllocatorStore { inner: Arc::new(TraitKeyAllocatorAdapter(cb)) }
    }
}

/// Dart-constructible handle for user-controlled fee-payer signing (`P32-C-P0-2`).
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbFeePayerCallback {
    pub(crate) inner: Arc<dyn HostFeePayerCallback>,
}

impl FrbFeePayerCallback {
    pub fn new(
        fee_payer_pubkey: impl Fn() -> DartFnFuture<FfiResult<String>> + Send + Sync + 'static,
        sign_fee_payer: impl Fn(Vec<u8>) -> DartFnFuture<FfiResult<Vec<u8>>> + Send + Sync + 'static,
    ) -> Self {
        FrbFeePayerCallback {
            inner: Arc::new(DartFeePayerAdapter {
                fee_payer_pubkey: Box::new(fee_payer_pubkey),
                sign_fee_payer: Box::new(sign_fee_payer),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn FeePayerCallback>) -> Self {
        FrbFeePayerCallback { inner: Arc::new(TraitFeePayerAdapter(cb)) }
    }
}

/// Dart-constructible handle for sleep-inclusive monotonic clock callbacks
/// (`P32-F-P2-03`, `P32-F-P2-04`).
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbClockCallback {
    pub(crate) inner: Arc<dyn HostClockCallback>,
}

impl FrbClockCallback {
    pub fn new(
        device_utc: impl Fn() -> DartFnFuture<FfiResult<i64>> + Send + Sync + 'static,
        monotonic_ms: impl Fn() -> DartFnFuture<FfiResult<u64>> + Send + Sync + 'static,
    ) -> Self {
        FrbClockCallback {
            inner: Arc::new(DartClockAdapter {
                device_utc: Box::new(device_utc),
                monotonic_ms: Box::new(monotonic_ms),
            }),
        }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn MonotonicClockCallback>) -> Self {
        FrbClockCallback { inner: Arc::new(TraitClockAdapter(cb)) }
    }
}

/// Dart-constructible handle for custom HTTP transport (`POST` + `GET`, `P32-C-P2-1`).
#[frb(opaque)]
#[derive(Clone)]
pub struct FrbHttpTransportCallback {
    pub(crate) inner: Arc<dyn HostHttpTransportCallback>,
}

impl FrbHttpTransportCallback {
    pub fn new(
        post: impl Fn(String, Vec<FfiHttpHeader>, Vec<u8>) -> DartFnFuture<FfiResult<FfiHttpResponse>>
        + Send
        + Sync
        + 'static,
        get: impl Fn(String, Vec<FfiHttpHeader>) -> DartFnFuture<FfiResult<FfiHttpResponse>> + Send + Sync + 'static,
    ) -> Self {
        FrbHttpTransportCallback { inner: Arc::new(DartHttpAdapter { post: Box::new(post), get: Box::new(get) }) }
    }

    #[frb(ignore)]
    pub fn from_arc(cb: Arc<dyn HttpTransportCallback>) -> Self {
        FrbHttpTransportCallback { inner: Arc::new(TraitHttpAdapter(cb)) }
    }
}
