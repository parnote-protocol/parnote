// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pinned `parnote-pool` program ID (`CPI_INTERFACE.md` Section 2).
//!
//! | Build | `POOL_PROGRAM_ID` |
//! | :--- | :--- |
//! | `--features devnet-test-id` | `PARNOTE_POOL_PROGRAM_ID` (base58 or 64 hex characters) if set at compile time, otherwise the placeholder [`PLACEHOLDER_POOL_PROGRAM_ID`] |
//! | default (mainnet) | the Phase 5 `--final` program ID; until it is committed here, the build stops with a `compile_error!` |
//!
//! This mirrors the verifying-key slot of `parnote-pool` (`vk/mainnet.rs`): a
//! mainnet build can never silently ship the placeholder, and Devnet
//! deployments need no source patch (`PARNOTE_POOL_PROGRAM_ID=<id> cargo-build-sbf --features devnet-test-id`).

use pinocchio::Address;

/// The Devnet and test placeholder: the ASCII string `parnote-pool-UNSET-PHASE5-DEPLOY`,
/// which is neither the System program nor any deployed program. Deploy tooling
/// rejects any ELF that contains these bytes (`scripts/check_elf_no_devnet_vk.py`).
pub const PLACEHOLDER_POOL_PROGRAM_ID: [u8; 32] = *b"parnote-pool-UNSET-PHASE5-DEPLOY";

#[cfg(not(feature = "devnet-test-id"))]
compile_error!(
    "parnote-cpi: the mainnet parnote-pool program ID is not provisioned yet (Phase 5 --final deployment). \
     Build with `--features devnet-test-id` for Devnet, LiteSVM and tests, optionally with \
     PARNOTE_POOL_PROGRAM_ID=<base58 or hex> set at compile time."
);

/// Mainnet slot (Phase 5). Placeholder that only exists so the `compile_error!`
/// above is the leading diagnostic. Phase 5 replaces this item with the real ID.
#[cfg(not(feature = "devnet-test-id"))]
pub const POOL_PROGRAM_ID: Address = Address::new_from_array([0u8; 32]);

// Positive guard (Gate 2 audit A-P2-4): it stays active after Phase 5 removes
// the `compile_error!` above, so a mainnet build can never pin the all-zero
// (System program) ID or the Devnet placeholder as the pool program ID.
#[cfg(not(feature = "devnet-test-id"))]
const _: () = {
    let a = POOL_PROGRAM_ID.as_array();
    let mut nonzero = false;
    let mut i = 0;
    while i < 32 {
        nonzero |= a[i] != 0;
        i += 1;
    }
    assert!(nonzero, "parnote-cpi: the mainnet POOL_PROGRAM_ID must not be the all-zero System program ID");
    assert!(!POOL_PROGRAM_ID_IS_PLACEHOLDER, "parnote-cpi: the mainnet POOL_PROGRAM_ID must not be the placeholder");
};

// A mainnet build never takes the program ID from the environment.
#[cfg(not(feature = "devnet-test-id"))]
const _: () = assert!(
    option_env!("PARNOTE_POOL_PROGRAM_ID").is_none(),
    "PARNOTE_POOL_PROGRAM_ID is only honoured with the `devnet-test-id` feature"
);

/// The pinned `parnote-pool` program ID for this build.
#[cfg(all(feature = "devnet-test-id", not(feature = "devnet-rc2-pool")))]
pub const POOL_PROGRAM_ID: Address = Address::new_from_array(match option_env!("PARNOTE_POOL_PROGRAM_ID") {
    Some(s) => parse_program_id(s),
    None => PLACEHOLDER_POOL_PROGRAM_ID,
});

#[cfg(feature = "devnet-rc2-pool")]
pub const POOL_PROGRAM_ID: Address = Address::new_from_array(match option_env!("PARNOTE_POOL_PROGRAM_ID") {
    Some(s) => parse_program_id(s),
    None => parse_program_id("3gwugYbaw7CtD1kHn4vTSo67ePhR28rvEr6JW2SEY1qG"),
});

/// Devnet sentinel (Gate 2.2 audit P1-2): every `devnet-test-id` binary
/// carries the placeholder bytes, even when `PARNOTE_POOL_PROGRAM_ID` replaces
/// the placeholder as [`POOL_PROGRAM_ID`]. Deploy tooling
/// (`scripts/check_elf_no_devnet_vk.py`) therefore refuses every Devnet build
/// for mainnet. [`retain_devnet_sentinel`] keeps it through fat LTO and linker
/// garbage collection.
#[cfg(feature = "devnet-test-id")]
#[used]
pub static DEVNET_ID_SENTINEL: [u8; 32] = PLACEHOLDER_POOL_PROGRAM_ID;

/// Makes [`DEVNET_ID_SENTINEL`] reachable from code (`#[used]` alone does not
/// survive the SBF linker's section garbage collection). A no-op without
/// `devnet-test-id`. Called by `TransactArgs::encode`,
/// `TransactAccounts::instruction_accounts`, `read_transact_return_data`, and
/// `invoke_transact_signed`, so any adapter that builds or reads `parnote-pool`
/// CPI data embeds the sentinel.
#[inline(always)]
pub fn retain_devnet_sentinel() {
    #[cfg(feature = "devnet-test-id")]
    core::hint::black_box(DEVNET_ID_SENTINEL.as_ptr());
}

/// `true` iff this build uses [`PLACEHOLDER_POOL_PROGRAM_ID`].
pub const POOL_PROGRAM_ID_IS_PLACEHOLDER: bool = {
    let a = POOL_PROGRAM_ID.as_array();
    let mut i = 0;
    let mut same = true;
    while i < 32 {
        same &= a[i] == PLACEHOLDER_POOL_PROGRAM_ID[i];
        i += 1;
    }
    same
};

/// Parses a program ID given as 64 hex characters or as canonical base58,
/// at compile time. Panics (a compile error in `const` context) on anything
/// else, and on the System program ID.
pub const fn parse_program_id(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let out = if b.len() == 64 && all_hex(b) { decode_hex(b) } else { decode_base58(b) };
    let mut nonzero = false;
    let mut i = 0;
    while i < 32 {
        nonzero |= out[i] != 0;
        i += 1;
    }
    assert!(nonzero, "PARNOTE_POOL_PROGRAM_ID must not be the System program");
    out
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
        _ => panic!("PARNOTE_POOL_PROGRAM_ID: invalid hex digit"),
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
    panic!("PARNOTE_POOL_PROGRAM_ID: neither 64 hex characters nor base58")
}

/// Strict base58 decoding into exactly 32 bytes: the value must fit in 256
/// bits and the number of leading `1` characters must equal the number of
/// leading zero bytes (canonical encoding).
const fn decode_base58(b: &[u8]) -> [u8; 32] {
    assert!(!b.is_empty() && b.len() <= 44, "PARNOTE_POOL_PROGRAM_ID: invalid length");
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
        assert!(carry == 0, "PARNOTE_POOL_PROGRAM_ID: base58 value exceeds 32 bytes");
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
    assert!(ones == zeros, "PARNOTE_POOL_PROGRAM_ID: non-canonical base58");
    out
}
