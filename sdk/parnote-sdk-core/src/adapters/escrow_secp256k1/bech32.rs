// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust BIP173 (Bech32, witness v0) and BIP350 (Bech32m, witness v1+)
//! segwit addresses for Bitcoin and Litecoin (`ESCROW_SECP256K1.md` Section 8.7).

use alloc::{string::String, vec::Vec};

use crate::error::{Result, err};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const MAX_LEN: usize = 90;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter().map(|c| c >> 5).chain(core::iter::once(0)).chain(hrp.iter().map(|c| c & 31))
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    for &v in data {
        if (v as u32) >> from != 0 {
            return None;
        }
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

fn valid_hrp(hrp: &str) -> bool {
    !hrp.is_empty() && hrp.len() <= 83 && hrp.bytes().all(|c| (33..=126).contains(&c) && !c.is_ascii_uppercase())
}

/// Encodes a segwit address: Bech32 for witness version `0`, Bech32m otherwise.
pub fn encode_segwit(hrp: &str, version: u8, program: &[u8]) -> Result<String> {
    if !valid_hrp(hrp) || version > 16 || !(2..=40).contains(&program.len()) {
        return Err(err!(Encoding, "invalid segwit address parameters"));
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return Err(err!(Encoding, "witness v0 programs are 20 or 32 bytes"));
    }
    let mut data = Vec::with_capacity(1 + program.len() * 8 / 5 + 7);
    data.push(version);
    data.extend(convert_bits(program, 8, 5, true).expect("8-bit input"));
    let constant = if version == 0 { BECH32_CONST } else { BECH32M_CONST };
    let pm = polymod(hrp_expand(hrp.as_bytes()).chain(data.iter().copied()).chain([0u8; 6])) ^ constant;
    let mut s = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for d in data.iter().copied().chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8)) {
        s.push(CHARSET[d as usize] as char);
    }
    Ok(s)
}

/// Decodes a segwit address strictly for `expected_hrp`: one case only, the
/// checksum variant matching the witness version (BIP350), program lengths of
/// BIP141 and the 90-character limit.
pub fn decode_segwit(expected_hrp: &str, addr: &str) -> Result<(u8, Vec<u8>)> {
    let bad = || err!(Encoding, "invalid segwit address");
    if addr.len() > MAX_LEN || !addr.bytes().all(|c| (33..=126).contains(&c)) {
        return Err(bad());
    }
    let has_lower = addr.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(bad());
    }
    let lower = addr.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or_else(bad)?;
    if pos < 1 || pos + 7 > lower.len() {
        return Err(bad());
    }
    let (hrp, rest) = (&lower[..pos], &lower.as_bytes()[pos + 1..]);
    if hrp != expected_hrp {
        return Err(err!(Encoding, "segwit address is for another network (HRP {hrp})"));
    }
    let mut data = Vec::with_capacity(rest.len());
    for c in rest {
        data.push(CHARSET.iter().position(|x| x == c).ok_or_else(bad)? as u8);
    }
    let constant = polymod(hrp_expand(hrp.as_bytes()).chain(data.iter().copied()));
    if constant != BECH32_CONST && constant != BECH32M_CONST {
        return Err(bad());
    }
    let version = data[0];
    let program = convert_bits(&data[1..data.len() - 6], 5, 8, false).ok_or_else(bad)?;
    if version > 16 || !(2..=40).contains(&program.len()) {
        return Err(bad());
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return Err(bad());
    }
    if (version == 0) != (constant == BECH32_CONST) {
        return Err(err!(Encoding, "segwit checksum variant does not match the witness version (BIP350)"));
    }
    Ok((version, program))
}

/// A sweep destination: P2TR (`v1`, 32 bytes) or P2WPKH (`v0`, 20 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destination {
    P2tr([u8; 32]),
    P2wpkh([u8; 20]),
}

impl Destination {
    /// Parses an address of exactly the two supported kinds.
    pub fn from_address(hrp: &str, addr: &str) -> Result<Self> {
        match decode_segwit(hrp, addr)? {
            (1, p) if p.len() == 32 => Ok(Destination::P2tr(p.try_into().expect("32"))),
            (0, p) if p.len() == 20 => Ok(Destination::P2wpkh(p.try_into().expect("20"))),
            _ => Err(err!(Refused, "sweep destinations are P2TR or P2WPKH only")),
        }
    }

    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            Destination::P2tr(x) => [&[0x51, 0x20][..], x].concat(),
            Destination::P2wpkh(h) => [&[0x00, 0x14][..], h].concat(),
        }
    }

    /// The relay dust floor of Section 8.7 (`330` P2TR, `294` P2WPKH).
    pub fn dust_floor(&self) -> u64 {
        match self {
            Destination::P2tr(_) => 330,
            Destination::P2wpkh(_) => 294,
        }
    }

    pub fn address(&self, hrp: &str) -> Result<String> {
        match self {
            Destination::P2tr(x) => encode_segwit(hrp, 1, x),
            Destination::P2wpkh(h) => encode_segwit(hrp, 0, h),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip350_and_bip173_vectors() {
        let gx = crate::hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        let a = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        assert_eq!(encode_segwit("bc", 1, &gx).unwrap(), a);
        assert_eq!(decode_segwit("bc", a).unwrap(), (1, gx));
        let (v, p) = decode_segwit("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap();
        assert_eq!((v, crate::hex::encode(&p)), (0, "751e76e8199196d454941c45d1b3a323f1433bd6".into()));
        for (hrp, bad) in [
            ("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh"),
            ("tb", "tb1pw508d6qejxtdg4y5r3zarqfsj6c3"),
            ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1"),
            ("tb", a),
            ("bc", "bc1P0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
        ] {
            assert!(decode_segwit(hrp, bad).is_err(), "{bad}");
        }
        assert!(Destination::from_address("bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs").is_err(), "v2 refused");
    }
}
