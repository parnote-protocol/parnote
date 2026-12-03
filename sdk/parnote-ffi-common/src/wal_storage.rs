// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crash-safe WAL storage adapter (`C6`, `P32-C-P1-3`).
//!
//! In production builds (`not(feature = "devnet")`), refuses volatile RAM WALs
//! (`wal_path: None`) and requires an explicit separated anti-rollback head
//! store (either `head_path` or `head_store`, never both).

use std::sync::Arc;

#[cfg(feature = "devnet")]
use parnote_sdk_core::platform::MemWal;
use parnote_sdk_core::{
    Error as CoreError, Result as CoreResult,
    platform::{WalStorage, native::FileWal},
};

use crate::callbacks::HostWalHeadStore;

enum WalBackend {
    File(FileWal),
    #[cfg(feature = "devnet")]
    Mem(MemWal),
}

/// WAL storage bridging `FileWal` (and devnet-only `MemWal`) with an optional
/// host-supplied anti-rollback `HostWalHeadStore` (Android Keystore / iOS Keychain).
pub struct FfiWalStorage {
    inner: WalBackend,
    head_store: Option<(String, Arc<dyn HostWalHeadStore>)>,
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
    /// Opens WAL storage, enforcing strict separation rules:
    /// - Rejects supplying both `head_path` and `head_store` simultaneously so
    ///   `head_path` is never silently left unwritten.
    /// - Under `#[cfg(not(feature = "devnet"))]` (production builds), requires
    ///   `wal_path: Some(...)` AND either `head_path: Some(...)` or
    ///   `head_store: Some(...)`.
    pub fn open(
        wal_path: Option<&str>,
        head_path: Option<&str>,
        swap_id_hex: String,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
    ) -> CoreResult<Self> {
        if head_path.is_some() && head_store.is_some() {
            return Err(CoreError::Config(
                "provide either head_path or head_store, not both (passing both would leave head_path unwritten)"
                    .into(),
            ));
        }

        #[cfg(not(feature = "devnet"))]
        {
            let wp = wal_path.ok_or_else(|| {
                CoreError::Config("wal_path is required in production builds; volatile MemWal is disabled".into())
            })?;
            if head_path.is_none() && head_store.is_none() {
                return Err(CoreError::Config(
                    "a separated head_path (excluded from backups) or HostWalHeadStore is required in production builds"
                        .into(),
                ));
            }
            let inner = match head_path {
                Some(hp) => WalBackend::File(FileWal::open_with_head_path(wp, hp)?),
                None => WalBackend::File(FileWal::open(wp)?),
            };
            Ok(FfiWalStorage { inner, head_store: head_store.map(|s| (swap_id_hex, s)) })
        }

        #[cfg(feature = "devnet")]
        {
            let inner = match (wal_path, head_path) {
                (Some(wp), Some(hp)) => WalBackend::File(FileWal::open_with_head_path(wp, hp)?),
                (Some(wp), None) => WalBackend::File(FileWal::open(wp)?),
                (None, _) => WalBackend::Mem(MemWal::with_head()),
            };
            Ok(FfiWalStorage { inner, head_store: head_store.map(|s| (swap_id_hex, s)) })
        }
    }
}

impl WalStorage for FfiWalStorage {
    fn append(&mut self, bytes: &[u8]) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.append(bytes),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.append(bytes),
        }
    }

    fn sync(&mut self) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.sync(),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.sync(),
        }
    }

    fn read_all(&self) -> CoreResult<Vec<u8>> {
        match &self.inner {
            WalBackend::File(f) => f.read_all(),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.read_all(),
        }
    }

    fn truncate_to(&mut self, len: usize) -> CoreResult<()> {
        match &mut self.inner {
            WalBackend::File(f) => f.truncate_to(len),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.truncate_to(len),
        }
    }

    fn supports_head(&self) -> bool {
        self.head_store.is_some()
            || match &self.inner {
                WalBackend::File(f) => f.supports_head(),
                #[cfg(feature = "devnet")]
                WalBackend::Mem(m) => m.supports_head(),
            }
    }

    fn read_head(&self) -> CoreResult<Option<Vec<u8>>> {
        if let Some((swap_id, store)) = &self.head_store {
            return store.read_head(swap_id.clone()).map_err(CoreError::from);
        }
        match &self.inner {
            WalBackend::File(f) => f.read_head(),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.read_head(),
        }
    }

    fn write_head(&mut self, head: &[u8]) -> CoreResult<()> {
        if let Some((swap_id, store)) = &self.head_store {
            return store.write_head(swap_id.clone(), head.to_vec()).map_err(CoreError::from);
        }
        match &mut self.inner {
            WalBackend::File(f) => f.write_head(head),
            #[cfg(feature = "devnet")]
            WalBackend::Mem(m) => m.write_head(head),
        }
    }
}
