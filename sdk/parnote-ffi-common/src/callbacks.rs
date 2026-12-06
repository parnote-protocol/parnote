// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared host callback traits bridged to `parnote-sdk-core`.

use std::sync::Arc;

use parnote_sdk_core::{
    Error as CoreError, Result as CoreResult,
    wallet::{
        BuiltLock, CryptoNoteChainWallet, LockCheckRequest, LockReceipt, LockVerdict, OwnOutgoing, SplitAddress,
        SweepReceipt, SweepRequest,
    },
};

use crate::{
    error::CommonResult,
    types::{
        CommonBuiltLock, CommonHttpHeader, CommonHttpResponse, CommonLockCheckRequest, CommonLockReceipt,
        CommonLockVerdict, CommonOwnOutgoing, CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};

/// The 7-method target-chain wallet callback interface (`ESCROW_ED25519.md` Section 10.5).
///
/// Every lock-sending or lock-reconciling method carries the swap's exact
/// wire `asset_type` (`"ZPH"`, `"ZSD"`, `"ZRS"`, `"ZYS"`, taken from the
/// WAL-authenticated swap terms). The host MUST send the lock in exactly that
/// asset (`source_asset == destination_asset == asset_type`) and MUST refuse
/// an asset it does not serve (Phase 3.5b audit R1 `P1-02`).
pub trait HostWalletCallback: Send + Sync {
    fn get_chain_tip(&self) -> CommonResult<u64>;
    fn is_chain_paused(&self) -> CommonResult<bool>;
    fn get_receive_address(&self) -> CommonResult<String>;
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64>;
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt>;
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict>;
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt>;
}

/// Optional host-wallet extensions for two-phase locking, own-history
/// reconciliation, sweep confirmation, and `R3-C-I-1` Bob recovery lookup.
///
/// `build_split_lock` and `own_outgoing_to_split` carry the swap's exact wire
/// `asset_type`: build the lock only in that asset, and report only an
/// outgoing transfer of that asset (Phase 3.5b audit R1 `P1-02`).
pub trait HostWalletTwoPhaseCallback: Send + Sync {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>>;
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt>;
    fn own_outgoing_to_split(&self, split: CommonSplitAddress, asset_type: String) -> CommonResult<CommonOwnOutgoing>;
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, min_conf: u32) -> CommonResult<Option<String>>;
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>>;
}

/// Platform secure-storage callback for the MAC-ed WAL `.head` commitment.
pub trait HostWalHeadStore: Send + Sync {
    fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>>;
    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> CommonResult<()>;
    fn delete_head(&self, swap_id_hex: String) -> CommonResult<()>;
}

/// Host-backed append-only WAL log storage, keyed by `swap_id_hex`, for
/// builds without a file system (`wasm32-unknown-unknown`: an OPFS
/// `FileSystemSyncAccessHandle` inside the dedicated browser Worker).
///
/// Contract (identical to `parnote_sdk_core::platform::WalStorage`): `append`
/// buffers bytes, `sync` makes every appended byte durable **and reads them
/// back** before returning (only then may the engine act on the record, for
/// example broadcast a secret-carrying `claim` or `refund`), `read_all`
/// returns the durable log, and `truncate` durably drops a torn final frame.
/// The MAC-ed head commitment is kept apart in a [`HostWalHeadStore`].
pub trait HostWalStorage: Send + Sync {
    fn append(&self, swap_id_hex: String, bytes: Vec<u8>) -> CommonResult<()>;
    fn sync(&self, swap_id_hex: String) -> CommonResult<()>;
    fn read_all(&self, swap_id_hex: String) -> CommonResult<Vec<u8>>;
    fn truncate(&self, swap_id_hex: String, len: u64) -> CommonResult<()>;
}

/// Host-supplied `transact.circom` witness generator for builds without the
/// native `witnesscalc` graph (`wasm32`: circom's `transact.wasm` witness
/// calculator running inside the same dedicated Worker as the prover).
///
/// `input_json` is the circom input of `TransactWitness::to_circom_json` and
/// carries spending secrets: the host MUST keep it inside the process or
/// Worker that holds the wallet keys. The callback returns the binary `.wtns`
/// file (`parse_wtns`).
pub trait HostWitnessCallback: Send + Sync {
    fn generate_wtns(&self, input_json: String) -> CommonResult<Vec<u8>>;
}

/// Persistent storage callback for `BurnedKeys` (`P32-C-P1-2`, `MIRROR_AND_REGISTRY.md` Section 9.1).
pub trait HostBurnedKeysStore: Send + Sync {
    fn load_burned_keys(&self) -> CommonResult<Option<Vec<u8>>>;
    fn save_burned_keys(&self, bytes: Vec<u8>) -> CommonResult<()>;
}

/// Persistent storage callback for deterministic swap `KeyIndexAllocator` state
/// (`P32-F-P2-02`, `MIRROR_AND_REGISTRY.md` Section 8.3).
pub trait HostKeyAllocatorStore: Send + Sync {
    fn load_key_allocator(&self) -> CommonResult<Option<Vec<u8>>>;
    fn save_key_allocator(&self, bytes: Vec<u8>) -> CommonResult<()>;
}

/// Optional user-controlled fee-payer callback for shielded swaps so
/// `solana_main_account` is never linked to shielded swap authorities (`P32-C-P0-2`).
/// Must be user-controlled (never an untrusted remote relayer) because `claim`
/// and `refund` messages carry secret scalars.
pub trait HostFeePayerCallback: Send + Sync {
    fn fee_payer_pubkey(&self) -> CommonResult<String>;
    fn sign_fee_payer(&self, message_bytes: Vec<u8>) -> CommonResult<Vec<u8>>;
}

/// Optional sleep-inclusive monotonic clock callback (on iOS/macOS, back with
/// `CLOCK_MONOTONIC_RAW` / `mach_continuous_time()`, NEVER `CLOCK_UPTIME_RAW`).
/// Fallible so foreign callback errors never panic across the FFI boundary (`P32-F-P2-04`).
pub trait HostClockCallback: Send + Sync {
    fn device_utc(&self) -> CommonResult<i64>;
    fn monotonic_ms(&self) -> CommonResult<u64>;
}

/// Optional custom HTTP transport callback supporting both `POST` (JSON-RPC)
/// and `GET` (signed `parnote-registry.json`, `P32-C-P2-1`).
pub trait HostHttpTransportCallback: Send + Sync {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse>;
    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse>;
}

/// Bridges `HostWalletCallback` + optional `HostWalletTwoPhaseCallback` into
/// `parnote-sdk-core`'s `CryptoNoteChainWallet`, bound to one swap's exact
/// wire `asset_type` (from its WAL-authenticated `SwapTerms`).
pub struct CommonWalletBridge {
    pub core: Arc<dyn HostWalletCallback>,
    pub two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
    pub asset_type: String,
}

impl CryptoNoteChainWallet for CommonWalletBridge {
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
            .send_to_split_address(CommonSplitAddress::from_core(split), self.asset_type.clone(), amount)
            .map(LockReceipt::from)
            .map_err(CoreError::from)
    }

    async fn check_lock_output(&self, req: &LockCheckRequest) -> CoreResult<LockVerdict> {
        self.core
            .check_lock_output(CommonLockCheckRequest::from_core(req))
            .map(LockVerdict::from)
            .map_err(CoreError::from)
    }

    async fn sweep_split_output(&self, req: &SweepRequest) -> CoreResult<SweepReceipt> {
        self.core
            .sweep_split_output(CommonSweepRequest::from_core(req))
            .map(SweepReceipt::from)
            .map_err(CoreError::from)
    }

    async fn build_split_lock(&self, split: &SplitAddress, amount: u64) -> CoreResult<Option<BuiltLock>> {
        match &self.two_phase {
            Some(tp) => tp
                .build_split_lock(CommonSplitAddress::from_core(split), self.asset_type.clone(), amount)
                .map(|opt| opt.map(BuiltLock::from))
                .map_err(CoreError::from),
            None => Ok(None),
        }
    }

    async fn relay_lock(&self, built: &BuiltLock) -> CoreResult<LockReceipt> {
        match &self.two_phase {
            Some(tp) => tp.relay_lock(CommonBuiltLock::from(built)).map(LockReceipt::from).map_err(CoreError::from),
            None => Err(CoreError::Wallet("two-phase lock not supported".into())),
        }
    }

    async fn own_outgoing_to_split(&self, split: &SplitAddress) -> CoreResult<OwnOutgoing> {
        match &self.two_phase {
            Some(tp) => tp
                .own_outgoing_to_split(CommonSplitAddress::from_core(split), self.asset_type.clone())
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
