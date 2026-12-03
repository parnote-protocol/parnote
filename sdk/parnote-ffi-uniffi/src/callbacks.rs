// SPDX-License-Identifier: MIT OR Apache-2.0
//! Foreign callback interfaces (implemented by Kotlin/Swift host apps) and
//! their `parnote-sdk-core` trait bridges.

use std::sync::Arc;

use parnote_sdk_core::{
    Error as CoreError, Result as CoreResult,
    platform::{
        Clock, MemWal, WalStorage,
        native::{FileWal, SystemClock},
    },
    wallet::{
        BuiltLock, CryptoNoteChainWallet, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress,
        SweepReceipt, SweepRequest,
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
/// wallet (for example wrapping a native `wallet2` JNI library).
#[uniffi::export(with_foreign)]
pub trait CryptoNoteChainWalletCallback: Send + Sync {
    fn get_chain_tip(&self) -> FfiResult<u64>;
    fn is_chain_paused(&self) -> FfiResult<bool>;
    fn get_receive_address(&self) -> FfiResult<String>;
    fn estimate_fee(&self, amount: u64) -> FfiResult<u64>;
    fn send_to_split_address(&self, split: FfiSplitAddress, amount: u64) -> FfiResult<FfiLockReceipt>;
    fn check_lock_output(&self, req: FfiLockCheckRequest) -> FfiResult<FfiLockVerdict>;
    fn sweep_split_output(&self, req: FfiSweepRequest) -> FfiResult<FfiSweepReceipt>;
}

/// Optional host-wallet extensions for two-phase locking (`get_tx_metadata` +
/// `relay_tx`), own-history reconciliation, sweep confirmation tracking, and
/// `R3-C-I-1` seed-only Bob recovery amount lookup.
///
/// Hosts that only implement [`CryptoNoteChainWalletCallback`] automatically
/// inherit the conservative defaults of `parnote-sdk-core`.
#[uniffi::export(with_foreign)]
pub trait CryptoNoteChainWalletTwoPhaseCallback: Send + Sync {
    fn build_split_lock(&self, split: FfiSplitAddress, amount: u64) -> FfiResult<Option<FfiBuiltLock>>;
    fn relay_lock(&self, built: FfiBuiltLock) -> FfiResult<FfiLockReceipt>;
    fn own_outgoing_to_split(&self, split: FfiSplitAddress) -> FfiResult<FfiOwnOutgoing>;
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> FfiResult<Option<String>>;
    /// Returns candidate incoming/outgoing transfer amounts for `(S, V)` so
    /// `recover_swap_session` can test `recovery::recover_terms` against
    /// `full.terms_hash` before falling back to partial terms (`R3-C-I-1`).
    fn incoming_amounts_for_split(
        &self,
        split: FfiSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> FfiResult<Vec<u64>>;
}

/// Optional platform secure-storage callback for the MAC-ed WAL `.head`
/// commitment (e.g. Android Keystore / EncryptedSharedPreferences or iOS
/// Keychain excluded from device backups).
#[uniffi::export(with_foreign)]
pub trait WalHeadStore: Send + Sync {
    fn read_head(&self, swap_id_hex: String) -> FfiResult<Option<Vec<u8>>>;
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> FfiResult<()>;
}

/// Optional boot-time monotonic clock callback so iOS/macOS hosts can supply
/// `CLOCK_UPTIME_RAW` / `mach_continuous_time` (on Linux and Android,
/// `SystemClock` reads `/proc/uptime` automatically).
#[uniffi::export(with_foreign)]
pub trait MonotonicClockCallback: Send + Sync {
    fn device_utc(&self) -> i64;
    fn monotonic_ms(&self) -> u64;
}

/// Optional custom HTTP transport callback (for platform HTTP stacks, Tor
/// proxies, or deterministic host integration tests).
#[uniffi::export(with_foreign)]
pub trait HttpTransportCallback: Send + Sync {
    fn post(&self, url: String, headers: Vec<FfiHttpHeader>, body: Vec<u8>) -> FfiResult<FfiHttpResponse>;
}

/// Bridges the foreign `CryptoNoteChainWalletCallback` (plus optional
/// two-phase extension) directly to `parnote-sdk-core`'s `CryptoNoteChainWallet`.
pub(crate) struct FfiWalletBridge {
    pub core: Arc<dyn CryptoNoteChainWalletCallback>,
    pub two_phase: Option<Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>>,
}

impl CryptoNoteChainWallet for FfiWalletBridge {
    async fn get_chain_tip(&self) -> CoreResult<u64> {
        self.core.get_chain_tip().map_err(CoreError::from)
    }

    async fn is_chain_paused(&self) -> CoreResult<bool> {
        self.core.is_chain_paused().map_err(CoreError::from)
    }

    async fn get_receive_address(&self) -> CoreResult<String> {
        self.core.get_receive_address().map_err(CoreError::from)
    }

    async fn estimate_fee(&self, amount: u64) -> CoreResult<u64> {
        self.core.estimate_fee(amount).map_err(CoreError::from)
    }

    async fn send_to_split_address(&self, split: &SplitAddress, amount: u64) -> CoreResult<LockReceipt> {
        self.core
            .send_to_split_address(FfiSplitAddress::from_core(split), amount)
            .map(LockReceipt::from)
            .map_err(CoreError::from)
    }

    async fn check_lock_output(&self, req: &LockCheckRequest) -> CoreResult<LockVerdict> {
        self.core.check_lock_output(FfiLockCheckRequest::from_core(req)).map(LockVerdict::from).map_err(CoreError::from)
    }

    async fn sweep_split_output(&self, req: &SweepRequest) -> CoreResult<SweepReceipt> {
        self.core.sweep_split_output(FfiSweepRequest::from_core(req)).map(SweepReceipt::from).map_err(CoreError::from)
    }

    async fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> CoreResult<Option<BuiltLock>> {
        match &self.two_phase {
            Some(tp) => tp
                .build_split_lock(FfiSplitAddress::from_core(split), amount)
                .map(|opt| opt.map(BuiltLock::from))
                .map_err(CoreError::from),
            None => Ok(None),
        }
    }

    async fn relay_lock(&self, built: &BuiltLock) -> CoreResult<LockReceipt> {
        match &self.two_phase {
            Some(tp) => tp.relay_lock(FfiBuiltLock::from(built)).map(LockReceipt::from).map_err(CoreError::from),
            None => Err(CoreError::Wallet("two-phase lock not supported".into())),
        }
    }

    async fn own_outgoing_to_split(&self, split: &SplitAddress) -> CoreResult<OwnOutgoing> {
        match &self.two_phase {
            Some(tp) => tp
                .own_outgoing_to_split(FfiSplitAddress::from_core(split))
                .map(OwnOutgoing::from)
                .map_err(CoreError::from),
            None => Ok(OwnOutgoing::Unknown),
        }
    }

    async fn sweep_confirmed(&self, tx_hashes: &[String], min_conf: u32) -> CoreResult<Option<String>> {
        match &self.two_phase {
            Some(tp) => tp.sweep_confirmed(tx_hashes.to_vec(), min_conf).map_err(CoreError::from),
            None => Ok(None),
        }
    }
}

/// WAL storage adapter supporting:
/// 1. `FileWal::open_with_head_path(wal_path, head_path)` (or `FileWal::open(wal_path)`),
/// 2. Optional host-provided `WalHeadStore` callback (Android Keystore / iOS Keychain)
///    overriding `read_head` / `write_head` so device backups cannot roll back the WAL,
/// 3. In-memory `MemWal` fallback when `wal_path` is `None` (tests only).
pub(crate) struct FfiWalStorage {
    inner: WalBackend,
    head_store: Option<(String, Arc<dyn WalHeadStore>)>,
}

enum WalBackend {
    File(FileWal),
    Mem(MemWal),
}

impl core::fmt::Debug for FfiWalStorage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiWalStorage")
            .field("file_backed", &matches!(self.inner, WalBackend::File(_)))
            .field("external_head_store", &self.head_store.is_some())
            .finish()
    }
}

impl FfiWalStorage {
    pub(crate) fn open(
        wal_path: Option<&str>,
        head_path: Option<&str>,
        swap_id_hex: String,
        head_store: Option<Arc<dyn WalHeadStore>>,
    ) -> CoreResult<Self> {
        let inner = match (wal_path, head_path) {
            (Some(wp), Some(hp)) => WalBackend::File(FileWal::open_with_head_path(wp, hp)?),
            (Some(wp), None) => WalBackend::File(FileWal::open(wp)?),
            (None, _) => WalBackend::Mem(MemWal::with_head()),
        };
        Ok(FfiWalStorage { inner, head_store: head_store.map(|s| (swap_id_hex, s)) })
    }
}

impl WalStorage for FfiWalStorage {
    fn append(&mut self, bytes: &[u8]) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.append(bytes),
            WalBackend::Mem(m) => m.append(bytes),
        }
    }

    fn sync(&mut self) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.sync(),
            WalBackend::Mem(m) => m.sync(),
        }
    }

    fn read_all(&self) -> CoreResult<Vec<u8>> {
        match &self.inner {
            WalBackend::File(f) => f.read_all(),
            WalBackend::Mem(m) => m.read_all(),
        }
    }

    fn truncate_to(&mut self, len: usize) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.truncate_to(len),
            WalBackend::Mem(m) => m.truncate_to(len),
        }
    }

    fn supports_head(&self) -> bool {
        self.head_store.is_some()
            || match &self.inner {
                WalBackend::File(f) => f.supports_head(),
                WalBackend::Mem(m) => m.supports_head(),
            }
    }

    fn read_head(&self) -> CoreResult<Option<Vec<u8>>> {
        if let Some((swap_id, store)) = &self.head_store {
            return store.read_head(swap_id.clone()).map_err(CoreError::from);
        }
        match &self.inner {
            WalBackend::File(f) => f.read_head(),
            WalBackend::Mem(m) => m.read_head(),
        }
    }

    fn write_head(&mut self, head: &[u8]) -> CoreResult<()> {
        if let Some((swap_id, store)) = &self.head_store {
            return store.write_head(swap_id.clone(), head.to_vec()).map_err(CoreError::from);
        }
        match &mut self.inner {
            WalBackend::File(f) => f.write_head(head),
            WalBackend::Mem(m) => m.write_head(head),
        }
    }
}

/// Clock bridge: defaults to `SystemClock` (`/proc/uptime` on Linux/Android) or
/// delegates to a host-supplied `MonotonicClockCallback` (for iOS/macOS
/// `CLOCK_UPTIME_RAW` / `mach_continuous_time` or deterministic tests).
pub(crate) enum FfiClock {
    System(SystemClock),
    Host(Arc<dyn MonotonicClockCallback>),
}

impl FfiClock {
    pub(crate) fn new(host: Option<Arc<dyn MonotonicClockCallback>>) -> Self {
        match host {
            Some(cb) => FfiClock::Host(cb),
            None => FfiClock::System(SystemClock::default()),
        }
    }
}

impl Clock for FfiClock {
    fn device_utc(&self) -> i64 {
        match self {
            FfiClock::System(s) => s.device_utc(),
            FfiClock::Host(h) => h.device_utc(),
        }
    }

    fn monotonic_ms(&self) -> u64 {
        match self {
            FfiClock::System(s) => s.monotonic_ms(),
            FfiClock::Host(h) => h.monotonic_ms(),
        }
    }
}
