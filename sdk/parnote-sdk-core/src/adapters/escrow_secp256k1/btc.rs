// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal Bitcoin / Litecoin transaction support for the Taproot Key
//! Handover (`ESCROW_SECP256K1.md` Section 8.7): serialization, `txid`,
//! weight and `vsize`, the BIP341 `TapSighash` (`SIGHASH_DEFAULT`, no annex),
//! the lock-output check, and the two sweeps (key path with `d_Q`, CLTV
//! script path with `bob_refund_sk`) with their verifiers. The raw hex is
//! ready for `sendrawtransaction` on Bitcoin Core, Litecoin Core or Electrum.

use alloc::{string::String, vec::Vec};

use super::{
    bech32::Destination,
    curve::{self, TaprootOutput},
};
use crate::error::{Result, err};

/// `nSequence` of the key-path sweep (BIP125 replaceable).
pub const SEQUENCE_KEY_PATH: u32 = 0xffff_fffd;
/// `nSequence` of the CLTV script-path sweep (non-final, enables `nLockTime`).
pub const SEQUENCE_SCRIPT_PATH: u32 = 0xffff_fffe;
/// Minimum relay fee rate (sat/vB).
pub const MIN_FEE_RATE: u64 = 1;
/// Sanity ceiling of the sweep fee rate (sat/vB); a higher rate is refused as an input error.
pub const MAX_FEE_RATE: u64 = 10_000;

/// A transaction outpoint; `txid_le` is in internal (little-endian) byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutPoint {
    pub txid_le: [u8; 32],
    pub vout: u32,
}

impl OutPoint {
    /// From the display (RPC) hex `txid`.
    pub fn from_display_txid(txid_hex: &str, vout: u32) -> Result<Self> {
        let mut b: [u8; 32] =
            crate::hex::decode(txid_hex)?.try_into().map_err(|_| err!(Encoding, "txid must be 32 bytes"))?;
        b.reverse();
        Ok(OutPoint { txid_le: b, vout })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
}

fn put_compact(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| err!(Encoding, "truncated transaction"))?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn compact(&mut self) -> Result<usize> {
        let first = self.take(1)?[0];
        let (n, min) = match first {
            0xfd => (u16::from_le_bytes(self.take(2)?.try_into().expect("2")) as u64, 0xfd),
            0xfe => (u32::from_le_bytes(self.take(4)?.try_into().expect("4")) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.take(8)?.try_into().expect("8")), 0x1_0000_0000),
            x => (x as u64, 0),
        };
        if n < min || n > self.b.len() as u64 {
            return Err(err!(Encoding, "non-canonical or oversized CompactSize"));
        }
        Ok(n as usize)
    }
}

impl Transaction {
    fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Serialization; `with_witness` adds the BIP144 marker, flag and witnesses
    /// when any input carries a witness.
    pub fn serialize(&self, with_witness: bool) -> Vec<u8> {
        let wit = with_witness && self.has_witness();
        let mut o = Vec::with_capacity(256);
        o.extend_from_slice(&self.version.to_le_bytes());
        if wit {
            o.extend_from_slice(&[0x00, 0x01]);
        }
        put_compact(&mut o, self.inputs.len());
        for i in &self.inputs {
            o.extend_from_slice(&i.prevout.txid_le);
            o.extend_from_slice(&i.prevout.vout.to_le_bytes());
            put_compact(&mut o, i.script_sig.len());
            o.extend_from_slice(&i.script_sig);
            o.extend_from_slice(&i.sequence.to_le_bytes());
        }
        put_compact(&mut o, self.outputs.len());
        for x in &self.outputs {
            o.extend_from_slice(&x.value.to_le_bytes());
            put_compact(&mut o, x.script_pubkey.len());
            o.extend_from_slice(&x.script_pubkey);
        }
        if wit {
            for i in &self.inputs {
                put_compact(&mut o, i.witness.len());
                for item in &i.witness {
                    put_compact(&mut o, item.len());
                    o.extend_from_slice(item);
                }
            }
        }
        o.extend_from_slice(&self.lock_time.to_le_bytes());
        o
    }

    /// Strict parse of a legacy or BIP144 serialization (no trailing bytes).
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader { b: raw, at: 0 };
        let version = r.u32()?;
        let mut segwit = false;
        if raw.len() > 6 && raw[4] == 0x00 {
            if raw[5] != 0x01 {
                return Err(err!(Encoding, "unknown segwit flag"));
            }
            segwit = true;
            r.take(2)?;
        }
        let nin = r.compact()?;
        if nin == 0 {
            return Err(err!(Encoding, "transaction without inputs"));
        }
        let mut inputs = Vec::with_capacity(nin);
        for _ in 0..nin {
            let txid_le: [u8; 32] = r.take(32)?.try_into().expect("32");
            let vout = r.u32()?;
            let l = r.compact()?;
            let script_sig = r.take(l)?.to_vec();
            let sequence = r.u32()?;
            inputs.push(TxIn { prevout: OutPoint { txid_le, vout }, script_sig, sequence, witness: Vec::new() });
        }
        let nout = r.compact()?;
        let mut outputs = Vec::with_capacity(nout);
        for _ in 0..nout {
            let value = r.u64()?;
            let l = r.compact()?;
            outputs.push(TxOut { value, script_pubkey: r.take(l)?.to_vec() });
        }
        if segwit {
            for i in inputs.iter_mut() {
                let n = r.compact()?;
                for _ in 0..n {
                    let l = r.compact()?;
                    i.witness.push(r.take(l)?.to_vec());
                }
            }
        }
        let lock_time = r.u32()?;
        if r.at != raw.len() {
            return Err(err!(Encoding, "trailing bytes after the transaction"));
        }
        let tx = Transaction { version, inputs, outputs, lock_time };
        if segwit && !tx.has_witness() {
            return Err(err!(Encoding, "segwit serialization without witnesses"));
        }
        Ok(tx)
    }

    /// `txid` in internal byte order (double SHA-256 of the stripped serialization).
    pub fn txid_le(&self) -> [u8; 32] {
        curve::sha256(&[&curve::sha256(&[&self.serialize(false)])])
    }

    /// `txid` in display (RPC) hex.
    pub fn txid_hex(&self) -> String {
        let mut t = self.txid_le();
        t.reverse();
        crate::hex::encode(&t)
    }

    pub fn weight(&self) -> u64 {
        3 * self.serialize(false).len() as u64 + self.serialize(true).len() as u64
    }

    pub fn vsize(&self) -> u64 {
        self.weight().div_ceil(4)
    }
}

/// BIP341 `TapSighash` with `SIGHASH_DEFAULT` and no annex; `spent` lists the
/// output every input spends. `leaf_hash` selects the script path (`spend_type = 2`,
/// `key_version = 0`, `codesep_pos = 0xFFFFFFFF`).
pub fn taproot_sighash(
    tx: &Transaction,
    input: usize,
    spent: &[TxOut],
    leaf_hash: Option<&[u8; 32]>,
) -> Result<[u8; 32]> {
    if input >= tx.inputs.len() || spent.len() != tx.inputs.len() {
        return Err(err!(Encoding, "sighash input index or spent outputs mismatch"));
    }
    let mut prevouts = Vec::with_capacity(36 * tx.inputs.len());
    let mut sequences = Vec::with_capacity(4 * tx.inputs.len());
    for i in &tx.inputs {
        prevouts.extend_from_slice(&i.prevout.txid_le);
        prevouts.extend_from_slice(&i.prevout.vout.to_le_bytes());
        sequences.extend_from_slice(&i.sequence.to_le_bytes());
    }
    let mut amounts = Vec::with_capacity(8 * spent.len());
    let mut spks = Vec::new();
    for s in spent {
        amounts.extend_from_slice(&s.value.to_le_bytes());
        put_compact(&mut spks, s.script_pubkey.len());
        spks.extend_from_slice(&s.script_pubkey);
    }
    let mut outs = Vec::new();
    for o in &tx.outputs {
        outs.extend_from_slice(&o.value.to_le_bytes());
        put_compact(&mut outs, o.script_pubkey.len());
        outs.extend_from_slice(&o.script_pubkey);
    }
    let mut m = Vec::with_capacity(250);
    m.push(0x00); // epoch
    m.push(0x00); // SIGHASH_DEFAULT
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&tx.lock_time.to_le_bytes());
    m.extend_from_slice(&curve::sha256(&[&prevouts]));
    m.extend_from_slice(&curve::sha256(&[&amounts]));
    m.extend_from_slice(&curve::sha256(&[&spks]));
    m.extend_from_slice(&curve::sha256(&[&sequences]));
    m.extend_from_slice(&curve::sha256(&[&outs]));
    m.push(if leaf_hash.is_some() { 2 } else { 0 });
    m.extend_from_slice(&(input as u32).to_le_bytes());
    if let Some(l) = leaf_hash {
        m.extend_from_slice(l);
        m.push(0x00);
        m.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    }
    Ok(curve::tagged_hash("TapSighash", &[&m]))
}

/// The lock UTXO a sweep spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockUtxo {
    pub outpoint: OutPoint,
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

/// Alice's lock check before `set_ready` (Section 8 step 1): the output at
/// `vout` of `raw_lock_tx` pays exactly `target_amount` to exactly the swap's
/// P2TR `scriptPubKey`. Confirmations and duplicate-outpoint checks are the
/// wallet's (`target_min_conf`, non-duplicate `(txid, vout)`).
pub fn check_lock_output(
    raw_lock_tx: &[u8],
    vout: u32,
    output: &TaprootOutput,
    target_amount: u64,
) -> Result<LockUtxo> {
    let tx = Transaction::parse(raw_lock_tx)?;
    let o = tx.outputs.get(vout as usize).ok_or_else(|| err!(Refused, "lock vout out of range"))?;
    if o.script_pubkey != output.script_pubkey() {
        return Err(err!(Refused, "lock output scriptPubKey differs from the swap's P2TR output"));
    }
    if o.value != target_amount {
        return Err(err!(Refused, "lock output value {} differs from target_amount {target_amount}", o.value));
    }
    Ok(LockUtxo {
        outpoint: OutPoint { txid_le: tx.txid_le(), vout },
        value: o.value,
        script_pubkey: o.script_pubkey.clone(),
    })
}

/// Sweep parameters chosen by the sweeper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepParams {
    pub lock: LockUtxo,
    pub destination: Destination,
    /// Integer fee rate in sat/vB (litoshi/vB on Litecoin).
    pub fee_rate: u64,
}

/// A signed sweep, ready for `sendrawtransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSweep {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub weight: u64,
    pub vsize: u64,
    pub fee: u64,
    pub sighash: [u8; 32],
    pub signature: [u8; 64],
}

fn sweep_skeleton(
    p: &SweepParams,
    sequence: u32,
    lock_time: u32,
    dummy_witness: Vec<Vec<u8>>,
) -> Result<(Transaction, u64, u64)> {
    if !(MIN_FEE_RATE..=MAX_FEE_RATE).contains(&p.fee_rate) {
        return Err(err!(Refused, "sweep fee rate {} is outside [1, 10000] per vB", p.fee_rate));
    }
    let mut tx = Transaction {
        version: 2,
        inputs: alloc::vec![TxIn {
            prevout: p.lock.outpoint,
            script_sig: Vec::new(),
            sequence,
            witness: dummy_witness
        }],
        outputs: alloc::vec![TxOut { value: 0, script_pubkey: p.destination.script_pubkey() }],
        lock_time,
    };
    // A BIP340 SIGHASH_DEFAULT signature is always 64 bytes, so the size is exact.
    let vsize = tx.vsize();
    let fee = p.fee_rate.checked_mul(vsize).ok_or_else(|| err!(Refused, "fee overflow"))?;
    let value = p
        .lock
        .value
        .checked_sub(fee)
        .filter(|v| *v >= p.destination.dust_floor())
        .ok_or_else(|| err!(Refused, "sweep output would fall below the dust floor"))?;
    tx.outputs[0].value = value;
    Ok((tx, vsize, fee))
}

fn finish(tx: Transaction, vsize: u64, fee: u64, sighash: [u8; 32], signature: [u8; 64]) -> SignedSweep {
    debug_assert_eq!(tx.vsize(), vsize);
    SignedSweep {
        raw: tx.serialize(true),
        txid_hex: tx.txid_hex(),
        weight: tx.weight(),
        vsize,
        fee,
        sighash,
        signature,
        tx,
    }
}

/// Key-path sweep with `d_Q` (Alice on `Claimed`, Bob on `Refunded` with `u_a`).
pub fn sweep_key_path(
    output: &TaprootOutput,
    d_q: &[u8; 32],
    p: &SweepParams,
    aux_rand: &[u8; 32],
) -> Result<SignedSweep> {
    if p.lock.script_pubkey != output.script_pubkey() {
        return Err(err!(Refused, "the lock UTXO is not the swap's P2TR output"));
    }
    if curve::public_xonly(d_q)? != output.output_xonly() {
        return Err(err!(Crypto, "d_Q does not open the output key"));
    }
    let (mut tx, vsize, fee) = sweep_skeleton(p, SEQUENCE_KEY_PATH, 0, alloc::vec![alloc::vec![0u8; 64]])?;
    let spent = [TxOut { value: p.lock.value, script_pubkey: p.lock.script_pubkey.clone() }];
    let sighash = taproot_sighash(&tx, 0, &spent, None)?;
    let sig = curve::bip340_sign(d_q, &sighash, aux_rand)?;
    tx.inputs[0].witness = alloc::vec![sig.to_vec()];
    Ok(finish(tx, vsize, fee, sighash, sig))
}

/// CLTV script-path sweep with `bob_refund_sk` (Bob after the secretless refund,
/// or on `Cancelled`): `nLockTime = t_target_refund`, `nSequence = 0xFFFFFFFE`,
/// witness `[sig, leaf_script, control_block]`. A block accepts it only once the
/// target chain's MTP exceeds `t_target_refund` (Section 8.4).
pub fn sweep_script_path(
    output: &TaprootOutput,
    t_target_refund: i64,
    bob_refund_sk: &[u8; 32],
    p: &SweepParams,
    aux_rand: &[u8; 32],
) -> Result<SignedSweep> {
    if p.lock.script_pubkey != output.script_pubkey() {
        return Err(err!(Refused, "the lock UTXO is not the swap's P2TR output"));
    }
    if output.leaf_script[output.leaf_script.len() - 33..output.leaf_script.len() - 1]
        != curve::public_xonly(bob_refund_sk)?
    {
        return Err(err!(Crypto, "bob_refund_sk does not match the leaf key"));
    }
    if curve::cscriptnum_push(t_target_refund)?[..] != output.leaf_script[34..34 + output.leaf_script.len() - 70] {
        return Err(err!(Refused, "t_target_refund does not match the leaf script"));
    }
    let witness = alloc::vec![alloc::vec![0u8; 64], output.leaf_script.clone(), output.control_block().to_vec()];
    let (mut tx, vsize, fee) = sweep_skeleton(p, SEQUENCE_SCRIPT_PATH, t_target_refund as u32, witness)?;
    let spent = [TxOut { value: p.lock.value, script_pubkey: p.lock.script_pubkey.clone() }];
    let sighash = taproot_sighash(&tx, 0, &spent, Some(&output.leaf_hash))?;
    let sig = curve::bip340_sign(bob_refund_sk, &sighash, aux_rand)?;
    tx.inputs[0].witness[0] = sig.to_vec();
    Ok(finish(tx, vsize, fee, sighash, sig))
}

/// Verifies a one-input sweep of the swap output: structure, timelocks, fee,
/// and the BIP340 signature over the recomputed sighash (key path against
/// `x(Q)`, script path against `bob_refund_xonly` with the control block
/// committing to `Q`).
pub fn verify_sweep(raw: &[u8], output: &TaprootOutput, lock_value: u64, t_target_refund: i64) -> Result<Transaction> {
    let tx = Transaction::parse(raw)?;
    if tx.version != 2 || tx.inputs.len() != 1 || tx.outputs.len() != 1 {
        return Err(err!(Refused, "a sweep has version 2, one input and one output"));
    }
    if tx.outputs[0].value > lock_value {
        return Err(err!(Refused, "sweep output exceeds the lock value"));
    }
    let spent = [TxOut { value: lock_value, script_pubkey: output.script_pubkey().to_vec() }];
    let i = &tx.inputs[0];
    match i.witness.len() {
        1 => {
            if i.sequence != SEQUENCE_KEY_PATH || tx.lock_time != 0 {
                return Err(err!(Refused, "key-path sweep timelocks"));
            }
            let sig: [u8; 64] =
                i.witness[0].as_slice().try_into().map_err(|_| err!(Crypto, "64-byte signature expected"))?;
            let m = taproot_sighash(&tx, 0, &spent, None)?;
            if !curve::bip340_verify(&output.output_xonly(), &m, &sig) {
                return Err(err!(Crypto, "key-path signature does not verify"));
            }
        }
        3 => {
            if i.sequence != SEQUENCE_SCRIPT_PATH || tx.lock_time as i64 != t_target_refund {
                return Err(err!(Refused, "CLTV sweep needs nLockTime = t_target_refund and nSequence = 0xFFFFFFFE"));
            }
            if i.witness[1] != output.leaf_script || !output.control_block_commits(&i.witness[2]) {
                return Err(err!(Crypto, "leaf script or control block does not commit to Q"));
            }
            let sig: [u8; 64] =
                i.witness[0].as_slice().try_into().map_err(|_| err!(Crypto, "64-byte signature expected"))?;
            let key: [u8; 32] =
                output.leaf_script[output.leaf_script.len() - 33..output.leaf_script.len() - 1].try_into().expect("32");
            let m = taproot_sighash(&tx, 0, &spent, Some(&output.leaf_hash))?;
            if !curve::bip340_verify(&key, &m, &sig) {
                return Err(err!(Crypto, "CLTV leaf signature does not verify"));
            }
        }
        _ => return Err(err!(Refused, "unexpected sweep witness")),
    }
    Ok(tx)
}

/// `true` iff a target-chain block whose predecessor has median time past
/// `mtp` accepts the CLTV sweep (BIP113 `IsFinalTx`: `nLockTime < MTP`).
pub fn cltv_final_at(mtp: i64, t_target_refund: i64) -> bool {
    mtp > t_target_refund
}
