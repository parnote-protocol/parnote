// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compile-time deployer fee configuration (ADR-003, `ESCROW_ED25519.md` Sections 2 and 7).
//!
//! | Constant | Source | Default (reference build) |
//! | :--- | :--- | :--- |
//! | [`DEPLOYER_FEE_BPS`] | `PARNOTE_DEPLOYER_FEE_BPS` (decimal) at compile time | `0` |
//! | [`DEPLOYER_FEE_RECIPIENT`] | `PARNOTE_DEPLOYER_FEE_RECIPIENT` (base58 or 64 hex characters) at compile time | the System program ID |
//!
//! Both values are immutable once the program is built and deployed `--final`;
//! they are part of the build inputs and MUST be recorded with any verifiable
//! build. The build fails at compile time if:
//!
//! - `DEPLOYER_FEE_BPS > 200` (`MAX_DEPLOYER_FEE_BPS`, `2.00%`);
//! - `DEPLOYER_FEE_BPS > 0` while `DEPLOYER_FEE_RECIPIENT` is the System program
//!   (a fee needs a real recipient), or `DEPLOYER_FEE_BPS == 0` while a
//!   recipient is set (a forgotten fee);
//! - `DEPLOYER_FEE_BPS > 0` while `DEPLOYER_FEE_RECIPIENT` is a known program
//!   or sysvar that can never receive the fee (Gate 2 audit A-P2-3): the
//!   `parnote-pool` program ID (pinned or placeholder), the BPF loaders
//!   (upgradeable, v2, v4), `ComputeBudget`, `AddressLookupTable`, and the
//!   `Clock`, `Rent` and `Instructions` sysvars;
//! - either variable is not a valid encoding.
//!
//! With `DEPLOYER_FEE_BPS = 0` the reference build never pays a fee and accepts
//! the System program (read-only) in the `deployer_fee_recipient` position of
//! `settle_public` and `settle_to_pool`. A non-zero fee recipient MUST be a
//! wallet (system-owned or a not-yet-existing address), never an executable
//! program account, or credits to it would fail.

use pinocchio::Address;

use crate::{constants::MAX_DEPLOYER_FEE_BPS, curve::eq32};

/// The compile-time deployer fee in basis points (`0..=200`).
const DEFAULT_DEVNET_RC2_FEE_BPS: u16 = if cfg!(feature = "devnet-rc2-fee50") {
    50
} else if cfg!(feature = "devnet-rc2-fee100") {
    100
} else if cfg!(feature = "devnet-rc2-fee10") {
    10
} else {
    0
};

pub const DEPLOYER_FEE_BPS: u16 = match option_env!("PARNOTE_DEPLOYER_FEE_BPS") {
    Some(s) => parse_bps(s),
    None => DEFAULT_DEVNET_RC2_FEE_BPS,
};

/// The compile-time `DEPLOYER_FEE_RECIPIENT`.
const DEFAULT_DEVNET_RC2_RECIPIENT: [u8; 32] =
    if cfg!(any(feature = "devnet-rc2-fee50", feature = "devnet-rc2-fee100", feature = "devnet-rc2-fee10")) {
        parse_key("AEUEzpf4jVWny16Jhxn8KJKqAtcAWDAoHxkyeJyjJBVc")
    } else {
        [0u8; 32]
    };

pub const DEPLOYER_FEE_RECIPIENT: Address =
    Address::new_from_array(match option_env!("PARNOTE_DEPLOYER_FEE_RECIPIENT") {
        Some(s) => parse_key(s),
        None => DEFAULT_DEVNET_RC2_RECIPIENT,
    });

// Trivially true for the reference build (`0`); it exists for every other value.
#[allow(clippy::absurd_extreme_comparisons)]
const _: () = assert!(
    DEPLOYER_FEE_BPS <= MAX_DEPLOYER_FEE_BPS,
    "PARNOTE_DEPLOYER_FEE_BPS: DEPLOYER_FEE_BPS must be in 0..=200 (ADR-003, max 2.00%)"
);

// A recipient is set iff the fee is non-zero: a recipient with a zero fee is a
// misconfigured build (the fee was probably forgotten), and a fee without one
// would pay the System program.
const _: () = assert!(
    (DEPLOYER_FEE_BPS == 0) == is_zero(DEPLOYER_FEE_RECIPIENT.as_array()),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: set a recipient (other than the System program) iff DEPLOYER_FEE_BPS is non-zero"
);

// Compile-time denylist (Gate 2 audit A-P2-3): with a non-zero fee, the
// recipient must not be a known program or sysvar. Credits to an executable
// or sysvar account fail, so a `--final` build with such a recipient could
// never settle a `Claimed` swap that owes the fee. Each guard is trivially
// true for the reference build (`0` bps, System program recipient).
const fn recipient_allowed(key: &[u8; 32]) -> bool {
    DEPLOYER_FEE_BPS == 0 || !eq32(DEPLOYER_FEE_RECIPIENT.as_array(), key)
}

const _: () = assert!(
    recipient_allowed(parnote_cpi::POOL_PROGRAM_ID.as_array()),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the parnote-pool program ID (POOL_PROGRAM_ID)"
);
const _: () = assert!(
    recipient_allowed(&parnote_cpi::PLACEHOLDER_POOL_PROGRAM_ID),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the placeholder pool program ID"
);
const _: () = assert!(
    recipient_allowed(&parse_key("BPFLoaderUpgradeab1e11111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the upgradeable BPF loader"
);
const _: () = assert!(
    recipient_allowed(&parse_key("BPFLoader2111111111111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the BPF loader v2"
);
const _: () = assert!(
    recipient_allowed(&parse_key("LoaderV411111111111111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the loader v4"
);
const _: () = assert!(
    recipient_allowed(&parse_key("ComputeBudget111111111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the ComputeBudget program"
);
const _: () = assert!(
    recipient_allowed(&parse_key("AddressLookupTab1e1111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the AddressLookupTable program"
);
const _: () = assert!(
    recipient_allowed(&parse_key("SysvarC1ock11111111111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the Clock sysvar"
);
const _: () = assert!(
    recipient_allowed(&parse_key("SysvarRent111111111111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the Rent sysvar"
);
const _: () = assert!(
    recipient_allowed(&parse_key("Sysvar1nstructions1111111111111111111111111")),
    "PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient: the Instructions sysvar"
);

/// Parses a decimal `u16` at compile time; panics (a compile error in `const`
/// context) on anything else.
pub const fn parse_bps(s: &str) -> u16 {
    let b = s.as_bytes();
    assert!(!b.is_empty() && b.len() <= 5, "PARNOTE_DEPLOYER_FEE_BPS: expected a decimal integer");
    let mut v: u32 = 0;
    let mut i = 0;
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "PARNOTE_DEPLOYER_FEE_BPS: expected a decimal integer");
        v = v * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    assert!(v <= u16::MAX as u32, "PARNOTE_DEPLOYER_FEE_BPS: out of range");
    v as u16
}

/// Parses a public key given as 64 hex characters or as canonical base58, at
/// compile time; panics (a compile error in `const` context) on anything else.
pub const fn parse_key(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    if b.len() == 64 && all_hex(b) { decode_hex(b) } else { decode_base58(b) }
}

const fn is_zero(a: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

const fn all_hex(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_hexdigit() {
            return false;
        }
        i += 1;
    }
    true
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("PARNOTE_DEPLOYER_FEE_RECIPIENT: invalid hex digit"),
    }
}

const fn decode_hex(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn base58_digit(c: u8) -> u32 {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut i = 0;
    while i < 58 {
        if ALPHABET[i] == c {
            return i as u32;
        }
        i += 1;
    }
    panic!("PARNOTE_DEPLOYER_FEE_RECIPIENT: neither 64 hex characters nor base58")
}

/// Strict base58 decoding into exactly 32 bytes: the value must fit in 256
/// bits and the number of leading `1` characters must equal the number of
/// leading zero bytes (canonical encoding).
const fn decode_base58(b: &[u8]) -> [u8; 32] {
    assert!(!b.is_empty() && b.len() <= 44, "PARNOTE_DEPLOYER_FEE_RECIPIENT: invalid length");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < b.len() {
        let mut carry = base58_digit(b[i]);
        let mut k = 32;
        while k > 0 {
            k -= 1;
            let v = out[k] as u32 * 58 + carry;
            out[k] = v as u8;
            carry = v >> 8;
        }
        assert!(carry == 0, "PARNOTE_DEPLOYER_FEE_RECIPIENT: base58 value exceeds 32 bytes");
        i += 1;
    }
    let mut ones = 0;
    while ones < b.len() && b[ones] == b'1' {
        ones += 1;
    }
    let mut zeros = 0;
    while zeros < 32 && out[zeros] == 0 {
        zeros += 1;
    }
    assert!(ones == zeros, "PARNOTE_DEPLOYER_FEE_RECIPIENT: non-canonical base58");
    out
}
