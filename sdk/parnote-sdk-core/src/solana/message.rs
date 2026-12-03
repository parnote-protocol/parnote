// SPDX-License-Identifier: MIT OR Apache-2.0
//! Instructions, legacy and v0 message compilation (with address lookup
//! tables) and transactions. The compiler follows the Agave `CompiledKeys`
//! rules exactly: privileges are merged across every meta of every
//! instruction (the runtime merges them too, Gate 2 audit Section 11.6), the
//! fee payer comes first, keys are grouped `writable signer, readonly signer,
//! writable non-signer, readonly non-signer` and ordered by address inside
//! each group, and lookups take non-signer, non-invoked keys in address order.

use alloc::{collections::BTreeMap, vec::Vec};

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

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

    /// Solana header invariants: at least one signer, the fee payer is a
    /// writable signer (`num_readonly_signed < num_required_signatures`), and
    /// the signer and read-only unsigned groups fit in the static keys.
    pub fn validate_header(&self) -> Result<()> {
        validate_header(&self.header, self.static_keys.len())
    }

    /// Required signers in signature order (empty on a malformed header).
    pub fn signers(&self) -> &[Pubkey] {
        let n = (self.header.num_required_signatures as usize).min(self.static_keys.len());
        &self.static_keys[..n]
    }

    /// Every key, static then loaded, with its signer and effective
    /// writability flags. Never panics; a malformed header yields read-only flags.
    pub fn account_keys(&self) -> Vec<(Pubkey, bool, bool)> {
        let h = &self.header;
        let n = self.static_keys.len();
        let nrs = h.num_required_signatures as usize;
        let ws = nrs.saturating_sub(h.num_readonly_signed as usize);
        let wn = n.saturating_sub(h.num_readonly_unsigned as usize);
        let mut out = Vec::with_capacity(n + self.loaded_writable.len() + self.loaded_readonly.len());
        for (i, k) in self.static_keys.iter().enumerate() {
            let signer = i < nrs;
            let writable = if signer { i < ws } else { i < wn };
            out.push((*k, signer, writable));
        }
        out.extend(self.loaded_writable.iter().map(|k| (*k, false, true)));
        out.extend(self.loaded_readonly.iter().map(|k| (*k, false, false)));
        out
    }

    /// Decodes the exact message bytes a counterparty sent (legacy or v0),
    /// with full header validation, so an integrator inspects and signs the
    /// received bytes themselves. Loaded addresses of v0 lookups are unknown
    /// here (empty); co-sign inspection rejects lookups anyway.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut i = 0usize;
        let m = decode_message_body(b, &mut i)?;
        if i != b.len() {
            return Err(err!(Encoding, "trailing bytes after message"));
        }
        m.into_message()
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

    /// Inserts an externally produced signature after verifying it strictly.
    pub fn attach_signature(&mut self, signer: &Pubkey, sig: [u8; 64]) -> Result<()> {
        let pos = self
            .message
            .signers()
            .iter()
            .position(|s| s == signer)
            .ok_or_else(|| err!(Refused, "{signer} is not a required signer"))?;
        if !verify_strict(signer, &self.message.serialize(), &sig) {
            return Err(err!(Crypto, "external signature does not verify"));
        }
        self.signatures[pos] = sig;
        Ok(())
    }

    pub fn is_fully_signed(&self) -> bool {
        let msg = self.message.serialize();
        self.message.signers().len() == self.signatures.len()
            && self.message.signers().iter().zip(&self.signatures).all(|(k, s)| verify_strict(k, &msg, s))
    }

    /// Decodes a legacy or v0 wire transaction into an inspectable
    /// [`Transaction`] (header validated, every signature slot kept as sent).
    pub fn decode(wire: &[u8]) -> Result<Self> {
        let d = decode_transaction(wire)?;
        if d.version == TxVersion::V1 {
            return Err(err!(Encoding, "a v1 transaction has no legacy/v0 Message form"));
        }
        let message = Message {
            header: d.header,
            static_keys: d.static_keys,
            recent_blockhash: d.recent_blockhash,
            instructions: d.instructions,
            lookups: d.versioned.then_some(d.lookups),
            loaded_writable: Vec::new(),
            loaded_readonly: Vec::new(),
        };
        Ok(Transaction { signatures: d.signatures, message })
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

    /// The transaction ID (first signature; zero when there is none).
    pub fn signature(&self) -> [u8; 64] {
        self.signatures.first().copied().unwrap_or([0u8; 64])
    }
}

/// Strict Ed25519 verification: the key must not be a weak (small-order)
/// point and `verify_strict` rejects malleable and small-order components.
pub fn verify_strict(key: &Pubkey, msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(&key.0) {
        Ok(vk) if !vk.is_weak() => vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok(),
        _ => false,
    }
}

fn validate_header(h: &Header, n_static: usize) -> Result<()> {
    if h.num_required_signatures == 0 {
        return Err(err!(Encoding, "message header requires at least one signature"));
    }
    if h.num_readonly_signed >= h.num_required_signatures {
        return Err(err!(Encoding, "the fee payer must be a writable signer"));
    }
    if h.num_required_signatures as usize + h.num_readonly_unsigned as usize > n_static {
        return Err(err!(Encoding, "message header counts exceed the static keys"));
    }
    Ok(())
}

/// Packet limit of a Tx v0 / legacy transaction.
pub const PACKET_LIMIT: usize = 1_232;

/// Largest v1 transaction (SIMD-0296).
pub const PACKET_LIMIT_V1: usize = 4_096;

/// Reads a canonical `compact-u16` (at most 3 bytes, value `<= u16::MAX`).
fn read_shortvec(b: &[u8], i: &mut usize) -> Result<usize> {
    let mut n = 0usize;
    for k in 0..3 {
        let c = *b.get(*i).ok_or_else(|| err!(Encoding, "shortvec truncated"))?;
        *i += 1;
        if k == 2 && c > 0x03 {
            return Err(err!(Encoding, "shortvec exceeds u16::MAX"));
        }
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

/// A count read from untrusted input, checked against the bytes left for
/// `elem` bytes per element before anything is allocated.
fn bounded(b: &[u8], i: usize, n: usize, elem: usize) -> Result<usize> {
    let need = n.checked_mul(elem).ok_or_else(|| err!(Encoding, "length overflow"))?;
    if need > b.len().saturating_sub(i) {
        return Err(err!(Encoding, "count {n} exceeds the remaining input"));
    }
    Ok(n)
}

/// Wire format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxVersion {
    Legacy,
    V0,
    /// SIMD-0385 (version byte `0x81` at offset 0, signatures at the tail).
    V1,
}

/// The v1 message config (SIMD-0385): only the fields the mask marks present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V1Config {
    pub mask: u32,
    /// Total priority fee in lamports (mask bits 0 and 1).
    pub priority_fee_lamports: Option<u64>,
    /// Mask bit 2.
    pub compute_unit_limit: Option<u32>,
    /// Mask bit 3.
    pub loaded_accounts_data_size_limit: Option<u32>,
    /// Mask bit 4.
    pub heap_size: Option<u32>,
}

/// Mask bits this decoder understands; any other bit is rejected.
const V1_KNOWN_MASK: u32 = 0b1_1111;

/// A decoded transaction: signatures, static keys, instructions and table lookups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTransaction {
    pub signatures: Vec<[u8; 64]>,
    pub header: Header,
    pub static_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
    /// v0 only (legacy and v1 carry no lookups).
    pub lookups: Vec<TableLookup>,
    /// `true` for v0 and v1.
    pub versioned: bool,
    pub version: TxVersion,
    pub v1_config: Option<V1Config>,
    /// The exact bytes the signatures cover.
    pub message_bytes: Vec<u8>,
}

impl DecodedTransaction {
    /// `true` when every signature verifies strictly against its signer.
    pub fn signatures_verify(&self) -> bool {
        self.signatures.len() == self.header.num_required_signatures as usize
            && self.static_keys.len() >= self.signatures.len()
            && self.signatures.iter().zip(&self.static_keys).all(|(s, k)| verify_strict(k, &self.message_bytes, s))
    }
}

/// A legacy / v0 message body as read from the wire.
struct Body {
    header: Header,
    static_keys: Vec<Pubkey>,
    recent_blockhash: [u8; 32],
    instructions: Vec<CompiledInstruction>,
    lookups: Option<Vec<TableLookup>>,
}

impl Body {
    fn into_message(self) -> Result<Message> {
        validate_header(&self.header, self.static_keys.len())?;
        Ok(Message {
            header: self.header,
            static_keys: self.static_keys,
            recent_blockhash: self.recent_blockhash,
            instructions: self.instructions,
            lookups: self.lookups,
            loaded_writable: Vec::new(),
            loaded_readonly: Vec::new(),
        })
    }
}

fn decode_message_body(b: &[u8], i: &mut usize) -> Result<Body> {
    let first = *b.get(*i).ok_or_else(|| err!(Encoding, "empty message"))?;
    let versioned = first & 0x80 != 0;
    if versioned {
        if first != 0x80 {
            return Err(err!(Encoding, "unsupported message version {}", first & 0x7f));
        }
        *i += 1;
    }
    let h = take(b, i, 3)?;
    let header = Header { num_required_signatures: h[0], num_readonly_signed: h[1], num_readonly_unsigned: h[2] };
    let nk = read_shortvec(b, i)?;
    let nk = bounded(b, *i, nk, 32)?;
    let mut static_keys = Vec::with_capacity(nk);
    for _ in 0..nk {
        static_keys.push(Pubkey(take(b, i, 32)?.try_into().expect("32")));
    }
    let recent_blockhash = take(b, i, 32)?.try_into().expect("32");
    let ni = read_shortvec(b, i)?;
    let ni = bounded(b, *i, ni, 3)?;
    let mut instructions = Vec::with_capacity(ni);
    for _ in 0..ni {
        let program_id_index = take(b, i, 1)?[0];
        let na = read_shortvec(b, i)?;
        let accounts = take(b, i, na)?.to_vec();
        let nd = read_shortvec(b, i)?;
        let data = take(b, i, nd)?.to_vec();
        instructions.push(CompiledInstruction { program_id_index, accounts, data });
    }
    let lookups = if versioned {
        let nl = read_shortvec(b, i)?;
        let nl = bounded(b, *i, nl, 34)?;
        let mut v = Vec::with_capacity(nl);
        for _ in 0..nl {
            let table = Pubkey(take(b, i, 32)?.try_into().expect("32"));
            let nw = read_shortvec(b, i)?;
            let writable = take(b, i, nw)?.to_vec();
            let nr = read_shortvec(b, i)?;
            let readonly = take(b, i, nr)?.to_vec();
            v.push(TableLookup { table, writable, readonly });
        }
        Some(v)
    } else {
        None
    };
    Ok(Body { header, static_keys, recent_blockhash, instructions, lookups })
}

/// Bounds-checked decoder of a legacy, v0 or v1 wire transaction. Every
/// count is checked against the remaining input before allocation, shortvecs
/// are canonical `compact-u16`, and the Solana header invariants hold.
pub fn decode_transaction(b: &[u8]) -> Result<DecodedTransaction> {
    if b.first() == Some(&0x81) {
        return decode_v1(b);
    }
    let mut i = 0usize;
    let ns = read_shortvec(b, &mut i)?;
    let ns = bounded(b, i, ns, 64)?;
    let mut signatures = Vec::with_capacity(ns);
    for _ in 0..ns {
        signatures.push(take(b, &mut i, 64)?.try_into().expect("64"));
    }
    let msg_start = i;
    let body = decode_message_body(b, &mut i)?;
    if i != b.len() {
        return Err(err!(Encoding, "trailing bytes after transaction"));
    }
    validate_header(&body.header, body.static_keys.len())?;
    if signatures.len() != body.header.num_required_signatures as usize {
        return Err(err!(Encoding, "signature count does not match the header"));
    }
    let versioned = body.lookups.is_some();
    Ok(DecodedTransaction {
        signatures,
        header: body.header,
        static_keys: body.static_keys,
        recent_blockhash: body.recent_blockhash,
        instructions: body.instructions,
        lookups: body.lookups.unwrap_or_default(),
        versioned,
        version: if versioned { TxVersion::V0 } else { TxVersion::Legacy },
        v1_config: None,
        message_bytes: b[msg_start..].to_vec(),
    })
}

/// SIMD-0385 v1:
///
/// ```text
/// 0x81 | header[3] | config_mask u32_le | lifetime[32] | n_ix u8 | n_keys u8
///      | keys[n_keys * 32] | config values (u32_le per set mask bit)
///      | ix headers (program u8, n_accounts u8, data_len u16_le) * n_ix
///      | ix payloads (accounts, data) * n_ix | signatures[n_sig * 64]
/// ```
///
/// No lookup tables; duplicate keys are rejected; the priority fee occupies
/// mask bits 0 and 1 together (a `u64`).
fn decode_v1(b: &[u8]) -> Result<DecodedTransaction> {
    if b.len() > PACKET_LIMIT_V1 {
        return Err(err!(Encoding, "v1 transaction above 4,096 bytes"));
    }
    let mut i = 1usize;
    let h = take(b, &mut i, 3)?;
    let header = Header { num_required_signatures: h[0], num_readonly_signed: h[1], num_readonly_unsigned: h[2] };
    let mask = u32::from_le_bytes(take(b, &mut i, 4)?.try_into().expect("4"));
    if mask & !V1_KNOWN_MASK != 0 {
        return Err(err!(Encoding, "unknown v1 config mask bits {mask:#x}"));
    }
    if (mask & 0b01 != 0) != (mask & 0b10 != 0) {
        return Err(err!(Encoding, "v1 priority fee needs both mask bits 0 and 1"));
    }
    let recent_blockhash: [u8; 32] = take(b, &mut i, 32)?.try_into().expect("32");
    let ni = take(b, &mut i, 1)?[0] as usize;
    let nk = take(b, &mut i, 1)?[0] as usize;
    let mut static_keys: Vec<Pubkey> = Vec::with_capacity(bounded(b, i, nk, 32)?);
    for _ in 0..nk {
        let k = Pubkey(take(b, &mut i, 32)?.try_into().expect("32"));
        if static_keys.contains(&k) {
            return Err(err!(Encoding, "duplicate account key in a v1 transaction"));
        }
        static_keys.push(k);
    }
    let mut cfg = V1Config { mask, ..Default::default() };
    let word = |i: &mut usize| -> Result<u32> { Ok(u32::from_le_bytes(take(b, i, 4)?.try_into().expect("4"))) };
    if mask & 0b11 != 0 {
        let lo = word(&mut i)? as u64;
        let hi = word(&mut i)? as u64;
        cfg.priority_fee_lamports = Some(lo | (hi << 32));
    }
    if mask & 0b100 != 0 {
        cfg.compute_unit_limit = Some(word(&mut i)?);
    }
    if mask & 0b1000 != 0 {
        cfg.loaded_accounts_data_size_limit = Some(word(&mut i)?);
    }
    if mask & 0b1_0000 != 0 {
        cfg.heap_size = Some(word(&mut i)?);
    }
    let mut heads = Vec::with_capacity(bounded(b, i, ni, 4)?);
    for _ in 0..ni {
        let hd = take(b, &mut i, 4)?;
        heads.push((hd[0], hd[1] as usize, u16::from_le_bytes([hd[2], hd[3]]) as usize));
    }
    let mut instructions = Vec::with_capacity(ni);
    for (program_id_index, na, nd) in heads {
        let accounts = take(b, &mut i, na)?.to_vec();
        let data = take(b, &mut i, nd)?.to_vec();
        instructions.push(CompiledInstruction { program_id_index, accounts, data });
    }
    let msg_end = i;
    validate_header(&header, static_keys.len())?;
    let ns = header.num_required_signatures as usize;
    let mut signatures = Vec::with_capacity(bounded(b, i, ns, 64)?);
    for _ in 0..ns {
        signatures.push(take(b, &mut i, 64)?.try_into().expect("64"));
    }
    if i != b.len() {
        return Err(err!(Encoding, "trailing bytes after v1 transaction"));
    }
    Ok(DecodedTransaction {
        signatures,
        header,
        static_keys,
        recent_blockhash,
        instructions,
        lookups: Vec::new(),
        versioned: true,
        version: TxVersion::V1,
        v1_config: Some(cfg),
        message_bytes: b[..msg_end].to_vec(),
    })
}
