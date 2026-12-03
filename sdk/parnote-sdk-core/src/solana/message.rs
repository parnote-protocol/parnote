// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instructions, legacy and v0 message compilation (with address lookup
//! tables) and transactions. The compiler follows the Agave `CompiledKeys`
//! rules exactly: privileges are merged across every meta of every
//! instruction (the runtime merges them too, Gate 2 audit Section 11.6), the
//! fee payer comes first, keys are grouped `writable signer, readonly signer,
//! writable non-signer, readonly non-signer` and ordered by address inside
//! each group, and lookups take non-signer, non-invoked keys in address order.

use alloc::{collections::BTreeMap, vec::Vec};

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};

use crate::{
    error::{Result, err},
    solana::pubkey::Pubkey,
};

/// One account of an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub fn writable(pubkey: Pubkey, is_signer: bool) -> Self {
        AccountMeta { pubkey, is_signer, is_writable: true }
    }

    pub fn readonly(pubkey: Pubkey, is_signer: bool) -> Self {
        AccountMeta { pubkey, is_signer, is_writable: false }
    }
}

/// A program instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

/// An address lookup table as seen by the message compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupTable {
    pub key: Pubkey,
    pub addresses: Vec<Pubkey>,
}

#[derive(Clone, Copy, Debug, Default)]
struct KeyMeta {
    is_signer: bool,
    is_writable: bool,
    is_invoked: bool,
}

/// `compact-u16` (shortvec) encoding.
pub fn push_shortvec(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

/// Message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub num_required_signatures: u8,
    pub num_readonly_signed: u8,
    pub num_readonly_unsigned: u8,
}

/// A compiled instruction (indices into the full account list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

/// A compiled table lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableLookup {
    pub table: Pubkey,
    pub writable: Vec<u8>,
    pub readonly: Vec<u8>,
}

/// A compiled message (legacy when `lookups` is `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub static_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
    pub lookups: Option<Vec<TableLookup>>,
    /// Loaded addresses in index order (writable of every table, then readonly).
    pub loaded_writable: Vec<Pubkey>,
    pub loaded_readonly: Vec<Pubkey>,
}

impl Message {
    /// Compiles a legacy message.
    pub fn compile_legacy(payer: &Pubkey, ixs: &[Instruction], recent_blockhash: [u8; 32]) -> Result<Self> {
        Self::compile(payer, ixs, None, recent_blockhash)
    }

    /// Compiles a v0 message against the given lookup tables.
    pub fn compile_v0(
        payer: &Pubkey,
        ixs: &[Instruction],
        tables: &[LookupTable],
        recent_blockhash: [u8; 32],
    ) -> Result<Self> {
        Self::compile(payer, ixs, Some(tables), recent_blockhash)
    }

    fn compile(payer: &Pubkey, ixs: &[Instruction], tables: Option<&[LookupTable]>, bh: [u8; 32]) -> Result<Self> {
        let mut map: BTreeMap<Pubkey, KeyMeta> = BTreeMap::new();
        for ix in ixs {
            map.entry(ix.program_id).or_default().is_invoked = true;
            for a in &ix.accounts {
                let m = map.entry(a.pubkey).or_default();
                m.is_signer |= a.is_signer;
                m.is_writable |= a.is_writable;
            }
        }
        {
            let m = map.entry(*payer).or_default();
            m.is_signer = true;
            m.is_writable = true;
        }
        let mut lookups = Vec::new();
        let mut loaded_writable = Vec::new();
        let mut loaded_readonly = Vec::new();
        if let Some(tables) = tables {
            for t in tables {
                let mut drain = |f: &dyn Fn(&KeyMeta) -> bool| -> Result<(Vec<u8>, Vec<Pubkey>)> {
                    let mut idx = Vec::new();
                    let mut keys = Vec::new();
                    for (k, m) in map.iter() {
                        if !f(m) {
                            continue;
                        }
                        if let Some(i) = t.addresses.iter().position(|a| a == k) {
                            idx.push(u8::try_from(i).map_err(|_| err!(Encoding, "lookup index > 255"))?);
                            keys.push(*k);
                        }
                    }
                    for k in &keys {
                        map.remove(k);
                    }
                    Ok((idx, keys))
                };
                let (w, wk) = drain(&|m| !m.is_signer && m.is_writable && !m.is_invoked)?;
                let (r, rk) = drain(&|m| !m.is_signer && !m.is_writable && !m.is_invoked)?;
                if !w.is_empty() || !r.is_empty() {
                    lookups.push(TableLookup { table: t.key, writable: w, readonly: r });
                    loaded_writable.extend(wk);
                    loaded_readonly.extend(rk);
                }
            }
        }
        let group = |f: &dyn Fn(&KeyMeta) -> bool| -> Vec<Pubkey> {
            map.iter().filter(|(k, m)| *k != payer && f(m)).map(|(k, _)| *k).collect()
        };
        let mut ws = alloc::vec![*payer];
        ws.extend(group(&|m| m.is_signer && m.is_writable));
        let rs = group(&|m| m.is_signer && !m.is_writable);
        let wn = group(&|m| !m.is_signer && m.is_writable);
        let rn = group(&|m| !m.is_signer && !m.is_writable);
        let header = Header {
            num_required_signatures: u8::try_from(ws.len() + rs.len())
                .map_err(|_| err!(Encoding, "too many signers"))?,
            num_readonly_signed: u8::try_from(rs.len()).map_err(|_| err!(Encoding, "too many signers"))?,
            num_readonly_unsigned: u8::try_from(rn.len()).map_err(|_| err!(Encoding, "too many keys"))?,
        };
        let mut static_keys = ws;
        static_keys.extend(rs);
        static_keys.extend(wn);
        static_keys.extend(rn);
        let all: Vec<Pubkey> =
            static_keys.iter().chain(loaded_writable.iter()).chain(loaded_readonly.iter()).copied().collect();
        if all.len() > 256 {
            return Err(err!(Encoding, "more than 256 account keys"));
        }
        let index_of = |k: &Pubkey| -> Result<u8> {
            all.iter().position(|a| a == k).map(|i| i as u8).ok_or_else(|| err!(Encoding, "key {k} missing"))
        };
        let instructions = ixs
            .iter()
            .map(|ix| {
                Ok(CompiledInstruction {
                    program_id_index: index_of(&ix.program_id)?,
                    accounts: ix.accounts.iter().map(|a| index_of(&a.pubkey)).collect::<Result<Vec<u8>>>()?,
                    data: ix.data.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Message {
            header,
            static_keys,
            recent_blockhash: bh,
            instructions,
            lookups: tables.map(|_| lookups),
            loaded_writable,
            loaded_readonly,
        })
    }

    /// The exact bytes a signature covers (v0 messages carry the `0x80` prefix).
    pub fn serialize(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(1232);
        if self.lookups.is_some() {
            o.push(0x80);
        }
        o.push(self.header.num_required_signatures);
        o.push(self.header.num_readonly_signed);
        o.push(self.header.num_readonly_unsigned);
        push_shortvec(&mut o, self.static_keys.len());
        for k in &self.static_keys {
            o.extend_from_slice(&k.0);
        }
        o.extend_from_slice(&self.recent_blockhash);
        push_shortvec(&mut o, self.instructions.len());
        for ix in &self.instructions {
            o.push(ix.program_id_index);
            push_shortvec(&mut o, ix.accounts.len());
            o.extend_from_slice(&ix.accounts);
            push_shortvec(&mut o, ix.data.len());
            o.extend_from_slice(&ix.data);
        }
        if let Some(l) = &self.lookups {
            push_shortvec(&mut o, l.len());
            for t in l {
                o.extend_from_slice(&t.table.0);
                push_shortvec(&mut o, t.writable.len());
                o.extend_from_slice(&t.writable);
                push_shortvec(&mut o, t.readonly.len());
                o.extend_from_slice(&t.readonly);
            }
        }
        o
    }

    /// Required signers in signature order.
    pub fn signers(&self) -> &[Pubkey] {
        &self.static_keys[..self.header.num_required_signatures as usize]
    }

    /// Every key, static then loaded, with its effective writability.
    pub fn account_keys(&self) -> Vec<(Pubkey, bool, bool)> {
        let h = &self.header;
        let n = self.static_keys.len();
        let nrs = h.num_required_signatures as usize;
        let mut out = Vec::new();
        for (i, k) in self.static_keys.iter().enumerate() {
            let signer = i < nrs;
            let writable = if signer {
                i < nrs - h.num_readonly_signed as usize
            } else {
                i < n - h.num_readonly_unsigned as usize
            };
            out.push((*k, signer, writable));
        }
        out.extend(self.loaded_writable.iter().map(|k| (*k, false, true)));
        out.extend(self.loaded_readonly.iter().map(|k| (*k, false, false)));
        out
    }

    /// Writable accounts (input to `getRecentPrioritizationFees`).
    pub fn writable_keys(&self) -> Vec<Pubkey> {
        self.account_keys().into_iter().filter(|k| k.2).map(|k| k.0).collect()
    }
}

/// A transaction with signature slots (zero = not yet signed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub signatures: Vec<[u8; 64]>,
    pub message: Message,
}

impl Transaction {
    /// An unsigned transaction for external signing (Wallet Standard).
    pub fn unsigned(message: Message) -> Self {
        let n = message.header.num_required_signatures as usize;
        Transaction { signatures: alloc::vec![[0u8; 64]; n], message }
    }

    /// Signs every slot whose key matches one of `keys`.
    pub fn sign(&mut self, keys: &[&SigningKey]) -> Result<()> {
        let msg = self.message.serialize();
        for k in keys {
            let pk = Pubkey(k.verifying_key().to_bytes());
            let pos = self
                .message
                .signers()
                .iter()
                .position(|s| *s == pk)
                .ok_or_else(|| err!(Refused, "{pk} is not a required signer"))?;
            self.signatures[pos] = k.sign(&msg).to_bytes();
        }
        Ok(())
    }

    /// Inserts an externally produced signature after verifying it.
    pub fn attach_signature(&mut self, signer: &Pubkey, sig: [u8; 64]) -> Result<()> {
        let pos = self
            .message
            .signers()
            .iter()
            .position(|s| s == signer)
            .ok_or_else(|| err!(Refused, "{signer} is not a required signer"))?;
        let vk = VerifyingKey::from_bytes(&signer.0).map_err(|e| err!(Crypto, "signer key: {e}"))?;
        vk.verify(&self.message.serialize(), &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| err!(Crypto, "external signature does not verify"))?;
        self.signatures[pos] = sig;
        Ok(())
    }

    pub fn is_fully_signed(&self) -> bool {
        let msg = self.message.serialize();
        self.message.signers().iter().zip(&self.signatures).all(|(k, s)| {
            VerifyingKey::from_bytes(&k.0)
                .map(|vk| vk.verify(&msg, &ed25519_dalek::Signature::from_bytes(s)).is_ok())
                .unwrap_or(false)
        })
    }

    /// Wire bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(1232);
        push_shortvec(&mut o, self.signatures.len());
        for s in &self.signatures {
            o.extend_from_slice(s);
        }
        o.extend(self.message.serialize());
        o
    }

    /// The transaction ID (first signature).
    pub fn signature(&self) -> [u8; 64] {
        self.signatures[0]
    }
}

/// Packet limit of a Tx v0 / legacy transaction.
pub const PACKET_LIMIT: usize = 1_232;

/// Reads a `compact-u16`.
fn read_shortvec(b: &[u8], i: &mut usize) -> Result<usize> {
    let mut n = 0usize;
    for k in 0..3 {
        let c = *b.get(*i).ok_or_else(|| err!(Encoding, "shortvec truncated"))?;
        *i += 1;
        n |= ((c & 0x7f) as usize) << (7 * k);
        if c & 0x80 == 0 {
            if k > 0 && c == 0 {
                return Err(err!(Encoding, "non-canonical shortvec"));
            }
            return Ok(n);
        }
    }
    Err(err!(Encoding, "shortvec too long"))
}

fn take<'a>(b: &'a [u8], i: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = i.checked_add(n).ok_or_else(|| err!(Encoding, "length overflow"))?;
    let s = b.get(*i..end).ok_or_else(|| err!(Encoding, "message truncated"))?;
    *i = end;
    Ok(s)
}

/// A decoded transaction: signatures, static keys, instructions and table lookups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTransaction {
    pub signatures: Vec<[u8; 64]>,
    pub header: Header,
    pub static_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
    pub lookups: Vec<TableLookup>,
    pub versioned: bool,
}

/// Bounds-checked decoder of a legacy or v0 wire transaction.
pub fn decode_transaction(b: &[u8]) -> Result<DecodedTransaction> {
    let mut i = 0usize;
    let ns = read_shortvec(b, &mut i)?;
    let mut signatures = Vec::with_capacity(ns);
    for _ in 0..ns {
        signatures.push(take(b, &mut i, 64)?.try_into().expect("64"));
    }
    let versioned = *b.get(i).ok_or_else(|| err!(Encoding, "empty message"))? & 0x80 != 0;
    if versioned {
        if b[i] != 0x80 {
            return Err(err!(Encoding, "unsupported message version {}", b[i] & 0x7f));
        }
        i += 1;
    }
    let h = take(b, &mut i, 3)?;
    let header = Header { num_required_signatures: h[0], num_readonly_signed: h[1], num_readonly_unsigned: h[2] };
    let nk = read_shortvec(b, &mut i)?;
    let mut static_keys = Vec::with_capacity(nk);
    for _ in 0..nk {
        static_keys.push(Pubkey(take(b, &mut i, 32)?.try_into().expect("32")));
    }
    let recent_blockhash = take(b, &mut i, 32)?.try_into().expect("32");
    let ni = read_shortvec(b, &mut i)?;
    let mut instructions = Vec::with_capacity(ni);
    for _ in 0..ni {
        let program_id_index = take(b, &mut i, 1)?[0];
        let na = read_shortvec(b, &mut i)?;
        let accounts = take(b, &mut i, na)?.to_vec();
        let nd = read_shortvec(b, &mut i)?;
        let data = take(b, &mut i, nd)?.to_vec();
        instructions.push(CompiledInstruction { program_id_index, accounts, data });
    }
    let mut lookups = Vec::new();
    if versioned {
        let nl = read_shortvec(b, &mut i)?;
        for _ in 0..nl {
            let table = Pubkey(take(b, &mut i, 32)?.try_into().expect("32"));
            let nw = read_shortvec(b, &mut i)?;
            let writable = take(b, &mut i, nw)?.to_vec();
            let nr = read_shortvec(b, &mut i)?;
            let readonly = take(b, &mut i, nr)?.to_vec();
            lookups.push(TableLookup { table, writable, readonly });
        }
    }
    if i != b.len() {
        return Err(err!(Encoding, "trailing bytes after transaction"));
    }
    if signatures.len() != header.num_required_signatures as usize {
        return Err(err!(Encoding, "signature count does not match the header"));
    }
    Ok(DecodedTransaction { signatures, header, static_keys, recent_blockhash, instructions, lookups, versioned })
}
