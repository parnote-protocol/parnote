// SPDX-License-Identifier: MIT OR Apache-2.0
//! `transact` instruction data (`PROTOCOL_POOL.md` Section 5.2.2).

use crate::{
    CT_LEN, CpiError, FLAG_HAS_ADAPTER_DATA_HASH, FLAGS_DEFINED, IX_TRANSACT, PROOF_LEN, TRANSACT_DATA_LEN,
    TRANSACT_DATA_LEN_WITH_ADAPTER, offsets,
};

/// Owned `transact` arguments, mirroring `PROTOCOL_POOL.md` Section 5.2.2
/// (`CPI_INTERFACE.md` Section 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactArgs {
    /// `-A || B || C`, 128 bytes (`PROTOCOL_POOL.md` Section 7.2).
    pub proof: [u8; PROOF_LEN],
    /// Merkle root (BE).
    pub root: [u8; 32],
    /// First nullifier (BE).
    pub nf_0: [u8; 32],
    /// Second nullifier (BE).
    pub nf_1: [u8; 32],
    /// First output commitment (BE).
    pub cm_0: [u8; 32],
    /// Second output commitment (BE).
    pub cm_1: [u8; 32],
    /// Lamports deposited from `depositor` into the pool vault.
    pub public_in: u64,
    /// Lamports withdrawn from the pool vault to `recipient`.
    pub public_out: u64,
    /// Lamports paid from the pool vault to `fee_recipient`.
    pub fee: u64,
    /// Caller-supplied index into `RootHistory` (O(1) lookup).
    pub root_index: u16,
    /// `bind_fee_recipient` (bit 0) and `has_adapter_data_hash` (bit 1).
    pub flags: u8,
    /// First note ciphertext, exactly 89 bytes.
    pub ct_0: [u8; CT_LEN],
    /// Second note ciphertext, exactly 89 bytes.
    pub ct_1: [u8; CT_LEN],
    /// Present iff `flags & FLAG_HAS_ADAPTER_DATA_HASH != 0`.
    pub adapter_data_hash: Option<[u8; 32]>,
}

/// Byte-exact `transact` instruction data on the stack (494 or 526 bytes).
#[derive(Clone, Debug)]
pub struct EncodedTransact {
    buf: [u8; TRANSACT_DATA_LEN_WITH_ADAPTER],
    len: usize,
}

impl EncodedTransact {
    /// The encoded instruction data.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl TransactArgs {
    /// Encoded length: 494 bytes, or 526 bytes with `adapter_data_hash`.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        if self.adapter_data_hash.is_some() { TRANSACT_DATA_LEN_WITH_ADAPTER } else { TRANSACT_DATA_LEN }
    }

    /// Byte-exact instruction data with discriminator `0x01`.
    ///
    /// Rejects an `adapter_data_hash` whose presence disagrees with
    /// `flags & FLAG_HAS_ADAPTER_DATA_HASH`. Reserved flag bits are encoded as
    /// given (the pool rejects them); this lets negative tests build such data.
    pub fn encode(&self) -> Result<EncodedTransact, CpiError> {
        crate::program_id::retain_devnet_sentinel();
        if (self.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0) != self.adapter_data_hash.is_some() {
            return Err(CpiError::AdapterHashMismatch);
        }
        let mut buf = [0u8; TRANSACT_DATA_LEN_WITH_ADAPTER];
        buf[offsets::DISCRIMINATOR] = IX_TRANSACT;
        buf[offsets::PROOF..offsets::ROOT].copy_from_slice(&self.proof);
        buf[offsets::ROOT..offsets::NF_0].copy_from_slice(&self.root);
        buf[offsets::NF_0..offsets::NF_1].copy_from_slice(&self.nf_0);
        buf[offsets::NF_1..offsets::CM_0].copy_from_slice(&self.nf_1);
        buf[offsets::CM_0..offsets::CM_1].copy_from_slice(&self.cm_0);
        buf[offsets::CM_1..offsets::PUBLIC_IN].copy_from_slice(&self.cm_1);
        buf[offsets::PUBLIC_IN..offsets::PUBLIC_OUT].copy_from_slice(&self.public_in.to_le_bytes());
        buf[offsets::PUBLIC_OUT..offsets::FEE].copy_from_slice(&self.public_out.to_le_bytes());
        buf[offsets::FEE..offsets::ROOT_INDEX].copy_from_slice(&self.fee.to_le_bytes());
        buf[offsets::ROOT_INDEX..offsets::FLAGS].copy_from_slice(&self.root_index.to_le_bytes());
        buf[offsets::FLAGS] = self.flags;
        buf[offsets::CT_0..offsets::CT_1].copy_from_slice(&self.ct_0);
        buf[offsets::CT_1..TRANSACT_DATA_LEN].copy_from_slice(&self.ct_1);
        if let Some(h) = &self.adapter_data_hash {
            buf[offsets::ADAPTER_DATA_HASH..TRANSACT_DATA_LEN_WITH_ADAPTER].copy_from_slice(h);
        }
        Ok(EncodedTransact { buf, len: self.encoded_len() })
    }

    /// Decodes instruction data produced by [`TransactArgs::encode`].
    ///
    /// Unlike the layout-only [`TransactView::parse`] used by the pool (which
    /// checks `flags` itself, in the mandated order), this rejects reserved
    /// flag bits and an `adapter_data_hash` whose presence disagrees with
    /// `flags & FLAG_HAS_ADAPTER_DATA_HASH`, so a decoded value always
    /// re-encodes to the same bytes.
    pub fn decode(data: &[u8]) -> Result<Self, CpiError> {
        let v = TransactView::parse(data)?;
        if v.flags & !FLAGS_DEFINED != 0 {
            return Err(CpiError::InvalidTransactData);
        }
        if (v.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0) != v.adapter_data_hash.is_some() {
            return Err(CpiError::AdapterHashMismatch);
        }
        Ok(TransactArgs {
            proof: *v.proof,
            root: *v.root,
            nf_0: *v.nf_0,
            nf_1: *v.nf_1,
            cm_0: *v.cm_0,
            cm_1: *v.cm_1,
            public_in: v.public_in,
            public_out: v.public_out,
            fee: v.fee,
            root_index: v.root_index,
            flags: v.flags,
            ct_0: *v.ct_0,
            ct_1: *v.ct_1,
            adapter_data_hash: v.adapter_data_hash.copied(),
        })
    }
}

/// Zero-copy view of `transact` instruction data, as parsed by the pool.
///
/// [`TransactView::parse`] performs `PROTOCOL_POOL.md` Section 5.2.3 step 1
/// only (fixed layout, exact length). It deliberately does not check `flags`:
/// step 2 (reserved bits) and the `adapter_data_hash` presence rule are checked
/// by the pool's state machine in the mandated order.
#[derive(Clone, Copy, Debug)]
pub struct TransactView<'a> {
    /// `-A || B || C`.
    pub proof: &'a [u8; PROOF_LEN],
    /// Merkle root (BE).
    pub root: &'a [u8; 32],
    /// First nullifier (BE).
    pub nf_0: &'a [u8; 32],
    /// Second nullifier (BE).
    pub nf_1: &'a [u8; 32],
    /// First output commitment (BE).
    pub cm_0: &'a [u8; 32],
    /// Second output commitment (BE).
    pub cm_1: &'a [u8; 32],
    /// `public_in` (decoded from `u64` LE).
    pub public_in: u64,
    /// `public_out` (decoded from `u64` LE).
    pub public_out: u64,
    /// `fee` (decoded from `u64` LE).
    pub fee: u64,
    /// `root_index` (decoded from `u16` LE).
    pub root_index: u16,
    /// Raw `flags` byte.
    pub flags: u8,
    /// `ct_0[89]`.
    pub ct_0: &'a [u8; CT_LEN],
    /// `ct_1[89]`.
    pub ct_1: &'a [u8; CT_LEN],
    /// `ct_0 || ct_1` (contiguous in the instruction data).
    pub ct: &'a [u8; 2 * CT_LEN],
    /// Present iff the data is 526 bytes long.
    pub adapter_data_hash: Option<&'a [u8; 32]>,
}

impl<'a> TransactView<'a> {
    /// Parses the fixed layout. The data MUST be exactly 494 or 526 bytes and
    /// start with discriminator `0x01`.
    pub fn parse(data: &'a [u8]) -> Result<Self, CpiError> {
        let has_adapter = match data.len() {
            TRANSACT_DATA_LEN => false,
            TRANSACT_DATA_LEN_WITH_ADAPTER => true,
            _ => return Err(CpiError::InvalidTransactData),
        };
        let (disc, rest) = data.split_first().ok_or(CpiError::InvalidTransactData)?;
        if *disc != IX_TRANSACT {
            return Err(CpiError::InvalidTransactData);
        }
        let (proof, rest) = take::<PROOF_LEN>(rest)?;
        let (root, rest) = take::<32>(rest)?;
        let (nf_0, rest) = take::<32>(rest)?;
        let (nf_1, rest) = take::<32>(rest)?;
        let (cm_0, rest) = take::<32>(rest)?;
        let (cm_1, rest) = take::<32>(rest)?;
        let (public_in, rest) = take::<8>(rest)?;
        let (public_out, rest) = take::<8>(rest)?;
        let (fee, rest) = take::<8>(rest)?;
        let (root_index, rest) = take::<2>(rest)?;
        let (flags, rest) = take::<1>(rest)?;
        let (ct, rest) = take::<{ 2 * CT_LEN }>(rest)?;
        let (ct_0, ct_1) = split_ct(ct)?;
        let (adapter_data_hash, rest) = if has_adapter {
            let (h, rest) = take::<32>(rest)?;
            (Some(h), rest)
        } else {
            (None, rest)
        };
        if !rest.is_empty() {
            return Err(CpiError::InvalidTransactData);
        }
        Ok(TransactView {
            proof,
            root,
            nf_0,
            nf_1,
            cm_0,
            cm_1,
            public_in: u64::from_le_bytes(*public_in),
            public_out: u64::from_le_bytes(*public_out),
            fee: u64::from_le_bytes(*fee),
            root_index: u16::from_le_bytes(*root_index),
            flags: flags[0],
            ct_0,
            ct_1,
            ct,
            adapter_data_hash,
        })
    }
}

#[inline]
fn take<const N: usize>(d: &[u8]) -> Result<(&[u8; N], &[u8]), CpiError> {
    d.split_first_chunk::<N>().ok_or(CpiError::InvalidTransactData)
}

#[inline]
fn split_ct(ct: &[u8; 2 * CT_LEN]) -> Result<(&[u8; CT_LEN], &[u8; CT_LEN]), CpiError> {
    let (a, b) = take::<CT_LEN>(ct)?;
    let b: &[u8; CT_LEN] = b.try_into().map_err(|_| CpiError::InvalidTransactData)?;
    Ok((a, b))
}
