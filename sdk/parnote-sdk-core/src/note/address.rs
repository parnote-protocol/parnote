// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shielded payment addresses (`MIRROR_AND_REGISTRY.md` Section 7.3).
//!
//! An address is `(owner_pk_j, view_pub)`: a one-time pool owner key and the
//! wallet's X25519 view key. The string form is base58 of
//! `0x50 || owner_pk[32] || view_pub[32] || SHA256(SHA256(prefix || ...))[0..4]`.
//! A wallet hands out a fresh `j` per payment request, which keeps every
//! received note under its own spending key (the Origin Receipt relies on it).
//!
//! **Linkability:** every address of one view account carries the same
//! `view_pub`, so two payers who compare addresses (or a receipt with a
//! ciphertext disclosure) learn that they belong to one wallet. Wallets that
//! need unlinkable personas derive one view key per persona account
//! (`WalletRoot::note_view_secret_for(account)`, account `0` is the default)
//! and scan each account they use; the scan cost grows linearly with the
//! number of active accounts. The address carries no network or pool
//! identifier.

use alloc::string::String;

use sha2::{Digest, Sha256};

use crate::{
    crypto::bn254::is_canonical,
    error::{Result, err},
};

pub const ADDRESS_VERSION: u8 = 0x50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldedAddress {
    pub owner_pk: [u8; 32],
    pub view_pub: [u8; 32],
}

impl ShieldedAddress {
    /// The address of index `j` under view account `view_pub`, refusing a
    /// burned index.
    pub fn issue(
        owner_pk_j: [u8; 32],
        j: u32,
        view_pub: [u8; 32],
        burned: &crate::note::burned::BurnedKeys,
    ) -> Result<Self> {
        burned.check_issue(j)?;
        Ok(ShieldedAddress { owner_pk: owner_pk_j, view_pub })
    }

    pub fn encode(&self) -> String {
        let mut b = alloc::vec::Vec::with_capacity(69);
        b.push(ADDRESS_VERSION);
        b.extend_from_slice(&self.owner_pk);
        b.extend_from_slice(&self.view_pub);
        let ck = Sha256::digest(Sha256::digest(&b));
        b.extend_from_slice(&ck[..4]);
        bs58::encode(b).into_string()
    }

    pub fn decode(s: &str) -> Result<Self> {
        let b = bs58::decode(s).into_vec().map_err(|e| err!(Encoding, "address base58: {e}"))?;
        if b.len() != 69 || b[0] != ADDRESS_VERSION {
            return Err(err!(Encoding, "not a Parnote shielded address"));
        }
        let ck = Sha256::digest(Sha256::digest(&b[..65]));
        if ck[..4] != b[65..] {
            return Err(err!(Encoding, "address checksum mismatch"));
        }
        let a =
            ShieldedAddress { owner_pk: b[1..33].try_into().expect("32"), view_pub: b[33..65].try_into().expect("32") };
        if !is_canonical(&a.owner_pk) {
            return Err(err!(Encoding, "owner_pk not canonical"));
        }
        Ok(a)
    }
}
