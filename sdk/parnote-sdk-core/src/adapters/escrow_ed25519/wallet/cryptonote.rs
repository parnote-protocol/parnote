// SPDX-License-Identifier: MIT OR Apache-2.0
//! CryptoNote encodings: canonical LEB128 varints, block-base58 standard
//! addresses (`ESCROW_ED25519.md` Section 9.5) and a bounds-checked,
//! non-panicking `tx_extra` parser (Section 10.2 item 6).

use alloc::{string::String, vec::Vec};

use crate::{
    crypto::ed25519::keccak256,
    error::{Result, err},
};

/// Zephyr mainnet standard-address prefix (also used by regtest wallets).
pub const ZEPHYR_STD_PREFIX: u64 = 0x6241d18c0;
/// Monero mainnet standard-address prefix (`18`, base58 `4...`).
pub const MONERO_STD_PREFIX: u64 = 18;
/// Monero stagenet standard-address prefix (`24`, base58 `5...`).
pub const MONERO_STAGENET_STD_PREFIX: u64 = 24;
/// Monero testnet standard-address prefix (`53`, base58 `9...` or `A...`).
pub const MONERO_TESTNET_STD_PREFIX: u64 = 53;

pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Canonical CryptoNote varint: rejects overlong encodings (a final zero byte
/// after the first) and 10th-byte overflow, never panics.
pub fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for (i, &c) in b.iter().enumerate().take(10) {
        if i == 9 && c > 1 {
            return None;
        }
        v |= ((c & 0x7f) as u64) << (7 * i);
        if c & 0x80 == 0 {
            if c == 0 && i > 0 {
                return None;
            }
            return Some((v, i + 1));
        }
    }
    None
}

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENC_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn b58_encode(data: &[u8]) -> String {
    let mut out = Vec::new();
    for chunk in data.chunks(8) {
        let mut num: u128 = 0;
        for &b in chunk {
            num = (num << 8) | b as u128;
        }
        let size = ENC_BLOCK_SIZES[chunk.len()];
        let mut buf = alloc::vec![ALPHABET[0]; size];
        let mut i = size;
        while num > 0 {
            i -= 1;
            buf[i] = ALPHABET[(num % 58) as usize];
            num /= 58;
        }
        out.extend_from_slice(&buf);
    }
    String::from_utf8(out).expect("ascii")
}

fn b58_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(11) {
        let dec_len = ENC_BLOCK_SIZES.iter().position(|&x| x == chunk.len())?;
        if dec_len == 0 {
            return None;
        }
        let mut num: u128 = 0;
        for &c in chunk {
            let d = ALPHABET.iter().position(|&a| a == c)? as u128;
            num = num.checked_mul(58)?.checked_add(d)?;
        }
        if (dec_len < 8 && num >= (1u128 << (8 * dec_len))) || num > u64::MAX as u128 {
            return None;
        }
        out.extend_from_slice(&(num as u64).to_be_bytes()[8 - dec_len..]);
    }
    Some(out)
}

/// A standard address `(prefix, S, V)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StdAddress {
    pub prefix: u64,
    pub spend: [u8; 32],
    pub view: [u8; 32],
}

impl StdAddress {
    pub fn encode(&self) -> String {
        let mut data = Vec::with_capacity(80);
        write_varint(&mut data, self.prefix);
        data.extend_from_slice(&self.spend);
        data.extend_from_slice(&self.view);
        let ck = keccak256(&[&data]);
        data.extend_from_slice(&ck[..4]);
        b58_encode(&data)
    }

    /// Decodes and checksum-verifies a standard (non-integrated) address.
    pub fn decode(s: &str) -> Result<Self> {
        let raw = b58_decode(s).ok_or_else(|| err!(Encoding, "address base58"))?;
        let (prefix, n) = read_varint(&raw).ok_or_else(|| err!(Encoding, "address prefix varint"))?;
        if raw.len() != n + 64 + 4 {
            return Err(err!(Encoding, "address payload length {}", raw.len()));
        }
        if keccak256(&[&raw[..n + 64]])[..4] != raw[n + 64..] {
            return Err(err!(Encoding, "address checksum"));
        }
        Ok(StdAddress {
            prefix,
            spend: raw[n..n + 32].try_into().expect("32"),
            view: raw[n + 32..n + 64].try_into().expect("32"),
        })
    }
}

/// Parsed `tx_extra` (tags `0x00` padding, `0x01` tx public key, `0x02`
/// nonce, `0x04` additional public keys). Unknown tags, truncation, overlong
/// varints and `32 * n` overflow are errors (fail closed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxExtra {
    pub tx_pubkeys: Vec<[u8; 32]>,
    pub additional_pubkeys: Vec<[u8; 32]>,
    pub nonces: Vec<Vec<u8>>,
    /// A `0x00` padding run was followed by more data (upstream rejects this;
    /// the trailing tags are still parsed so hidden keys cannot go unnoticed).
    pub padding_followed_by_data: bool,
}

fn take<'a>(b: &'a [u8], i: &mut usize, n: usize, what: &str) -> Result<&'a [u8]> {
    let end = i.checked_add(n).ok_or_else(|| err!(Wallet, "{what}: length overflow"))?;
    let s = b.get(*i..end).ok_or_else(|| err!(Wallet, "{what}: truncated"))?;
    *i = end;
    Ok(s)
}

pub fn parse_tx_extra(extra: &[u8]) -> Result<TxExtra> {
    let mut i = 0usize;
    let mut out = TxExtra::default();
    while i < extra.len() {
        let tag = extra[i];
        i += 1;
        match tag {
            0x00 => {
                while i < extra.len() && extra[i] == 0 {
                    i += 1;
                }
                if i < extra.len() {
                    out.padding_followed_by_data = true;
                }
            }
            0x01 => out.tx_pubkeys.push(take(extra, &mut i, 32, "0x01")?.try_into().expect("32")),
            0x02 => {
                let (n, c) = read_varint(extra.get(i..).unwrap_or(&[])).ok_or_else(|| err!(Wallet, "0x02 varint"))?;
                i += c;
                if n > 255 {
                    return Err(err!(Wallet, "0x02 nonce longer than 255"));
                }
                out.nonces.push(take(extra, &mut i, n as usize, "0x02")?.to_vec());
            }
            0x04 => {
                let (n, c) = read_varint(extra.get(i..).unwrap_or(&[])).ok_or_else(|| err!(Wallet, "0x04 varint"))?;
                i += c;
                let bytes = usize::try_from(n)
                    .ok()
                    .and_then(|n| n.checked_mul(32))
                    .ok_or_else(|| err!(Wallet, "0x04 overflow"))?;
                let b = take(extra, &mut i, bytes, "0x04")?;
                out.additional_pubkeys.extend(b.chunks(32).map(|k| <[u8; 32]>::try_from(k).expect("32")));
            }
            other => return Err(err!(Wallet, "unsupported tx_extra tag {other:#04x}")),
        }
    }
    Ok(out)
}
