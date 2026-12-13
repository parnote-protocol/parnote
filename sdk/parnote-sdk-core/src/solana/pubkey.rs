// SPDX-License-Identifier: MIT OR Apache-2.0
//! 32-byte Solana addresses, base58 and canonical program-derived addresses.

use alloc::string::String;
use core::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::{Result, err};

/// A Solana address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub const fn new(b: [u8; 32]) -> Self {
        Pubkey(b)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }

    pub fn from_base58(s: &str) -> Result<Self> {
        let v = bs58::decode(s).into_vec().map_err(|e| err!(Encoding, "base58: {e}"))?;
        let b: [u8; 32] = v.try_into().map_err(|_| err!(Encoding, "address is not 32 bytes"))?;
        Ok(Pubkey(b))
    }

    /// `true` iff the bytes decode to an Ed25519 point (a PDA never does).
    pub fn is_on_curve(&self) -> bool {
        CompressedEdwardsY(self.0).decompress().is_some()
    }

    /// `create_program_address(seeds, program_id)`; `None` if the hash is on the curve.
    pub fn create_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> Option<Pubkey> {
        let mut h = Sha256::new();
        for s in seeds {
            h.update(s);
        }
        h.update(program_id.0);
        h.update(b"ProgramDerivedAddress");
        let p = Pubkey(h.finalize().into());
        (!p.is_on_curve()).then_some(p)
    }

    /// Canonical `find_program_address`: the highest bump whose address is off
    /// the curve. The search is never capped (`PROTOCOL_POOL.md` Section 4.4).
    pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
        for bump in (0..=255u8).rev() {
            let b = [bump];
            let mut s: alloc::vec::Vec<&[u8]> = seeds.to_vec();
            s.push(&b);
            if let Some(p) = Self::create_program_address(&s, program_id) {
                return (p, bump);
            }
        }
        unreachable!("no off-curve bump (probability 2^-256)")
    }
}

impl fmt::Debug for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_base58())
    }
}

impl fmt::Display for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_base58())
    }
}

impl Serialize for Pubkey {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base58())
    }
}

impl<'de> Deserialize<'de> for Pubkey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Pubkey::from_base58(&s).map_err(serde::de::Error::custom)
    }
}

/// Well-known program and sysvar addresses.
pub mod well_known {
    use super::Pubkey;

    pub const SYSTEM_PROGRAM: Pubkey = Pubkey([0u8; 32]);

    /// `ComputeBudget111111111111111111111111111111`.
    pub fn compute_budget() -> Pubkey {
        Pubkey::from_base58("ComputeBudget111111111111111111111111111111").expect("static")
    }

    /// `BPFLoaderUpgradeab1e11111111111111111111111`.
    pub fn bpf_loader_upgradeable() -> Pubkey {
        Pubkey::from_base58("BPFLoaderUpgradeab1e11111111111111111111111").expect("static")
    }

    /// `SysvarC1ock11111111111111111111111111111111`.
    pub fn sysvar_clock() -> Pubkey {
        Pubkey::from_base58("SysvarC1ock11111111111111111111111111111111").expect("static")
    }

    /// `SysvarLastRestartS1ot1111111111111111111111` (SIMD-0047).
    pub fn sysvar_last_restart_slot() -> Pubkey {
        Pubkey::from_base58("SysvarLastRestartS1ot1111111111111111111111").expect("static")
    }

    /// `AddressLookupTab1e1111111111111111111111111`.
    pub fn address_lookup_table() -> Pubkey {
        Pubkey::from_base58("AddressLookupTab1e1111111111111111111111111").expect("static")
    }

    /// SPL Memo v2 (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
    pub fn spl_memo_v2() -> Pubkey {
        Pubkey::from_base58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").expect("static")
    }
}
