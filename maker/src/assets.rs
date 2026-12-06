// SPDX-License-Identifier: AGPL-3.0-or-later
//! Split address to wire asset binding (Phase 3.5b).
//!
//! Every Zephyr asset shares one address format. Before a swap step forwards
//! a wallet call, the maker binds the swap's split address to the exact wire
//! asset of its `asset_chain_tag` (`ZPH`, `ZSD`, `ZRS`, `ZYS`). The live
//! wallet worker reads the binding to pick the per-asset `Wallet2` (its
//! `transfer` `source_asset` and `destination_asset`) and refuses any split
//! it has no binding for, so a lock is never sent in a guessed asset. Since
//! Phase 3.5b audit R1 `P1-02`, `send_to_split_address`, `build_split_lock`
//! and `own_outgoing_to_split` also carry the SDK's `asset_type` (from the
//! swap's WAL-authenticated terms), which must equal the binding.

use std::{collections::BTreeMap, sync::Mutex};

/// Thread-safe `split address -> wire asset` map shared by the maker engine
/// (writer) and the wallet workers (readers).
#[derive(Debug, Default)]
pub struct SplitAssetRegistry {
    map: Mutex<BTreeMap<String, String>>,
}

impl SplitAssetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds `split_address` to `wire_asset`. Rebinding to the same asset is
    /// a no-op; rebinding to a different asset is refused (two swaps can
    /// never share a split address, so this signals a bug or an attack).
    pub fn bind(&self, split_address: &str, wire_asset: &str) -> Result<(), String> {
        let mut g = self.map.lock().unwrap_or_else(|p| p.into_inner());
        match g.get(split_address) {
            Some(prev) if prev != wire_asset => Err(format!(
                "split address already bound to asset {prev}, refusing {wire_asset}"
            )),
            Some(_) => Ok(()),
            None => {
                g.insert(split_address.to_string(), wire_asset.to_string());
                Ok(())
            }
        }
    }

    /// The wire asset bound to `split_address`, if any.
    pub fn get(&self, split_address: &str) -> Option<String> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(split_address)
            .cloned()
    }

    /// Drops the binding once the swap leaves `active`.
    pub fn unbind(&self, split_address: &str) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(split_address);
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::SplitAssetRegistry;

    #[test]
    fn binding_is_exact_and_never_switches_asset() {
        let r = SplitAssetRegistry::new();
        assert_eq!(r.get("ZEPHYRa"), None);
        r.bind("ZEPHYRa", "ZSD").unwrap();
        r.bind("ZEPHYRa", "ZSD").unwrap();
        for other in ["ZPH", "ZRS", "ZYS"] {
            assert!(r.bind("ZEPHYRa", other).is_err(), "{other}");
        }
        assert_eq!(r.get("ZEPHYRa").as_deref(), Some("ZSD"));
        r.unbind("ZEPHYRa");
        assert!(r.is_empty());
        r.bind("ZEPHYRa", "ZYS").unwrap();
        assert_eq!(r.get("ZEPHYRa").as_deref(), Some("ZYS"));
    }
}
