// SPDX-License-Identifier: MIT OR Apache-2.0
//! Protocol constants (`BOND.md` Sections 5 to 8).

/// `create_bond` (`0x00`).
pub const IX_CREATE_BOND: u8 = 0x00;
/// `fund_bond_from_pool` (`0x01`).
pub const IX_FUND_BOND_FROM_POOL: u8 = 0x01;
/// `close_unfunded` (`0x02`).
pub const IX_CLOSE_UNFUNDED: u8 = 0x02;
/// `update_descriptor` (`0x03`).
pub const IX_UPDATE_DESCRIPTOR: u8 = 0x03;
/// `rotate_hot_key` (`0x04`).
pub const IX_ROTATE_HOT_KEY: u8 = 0x04;
/// `request_unlock` (`0x05`).
pub const IX_REQUEST_UNLOCK: u8 = 0x05;
/// `cancel_unlock` (`0x06`).
pub const IX_CANCEL_UNLOCK: u8 = 0x06;
/// `withdraw_public` (`0x07`).
pub const IX_WITHDRAW_PUBLIC: u8 = 0x07;
/// `withdraw_to_pool` (`0x08`).
pub const IX_WITHDRAW_TO_POOL: u8 = 0x08;

/// Exact account count of each instruction, indexed by discriminator (`BOND.md` Section 7).
pub const IX_ACCOUNTS: [usize; 9] = [5, 11, 5, 2, 3, 2, 2, 7, 14];
/// The largest account count (`withdraw_to_pool`); the entrypoint sees one more.
pub const MAX_IX_ACCOUNTS: usize = 14;

/// Exact data length of `create_bond`.
pub const CREATE_BOND_DATA_LEN: usize = 65;
/// Exact data length of `update_descriptor`.
pub const UPDATE_DESCRIPTOR_DATA_LEN: usize = 41;
/// Exact data length of `fund_bond_from_pool` and `withdraw_to_pool`.
pub const POOL_IX_DATA_LEN: usize = parnote_cpi::TRANSACT_DATA_LEN;
/// `transact` fields after the discriminator (`PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to 493).
pub const TRANSACT_FIELDS_LEN: usize = parnote_cpi::TRANSACT_DATA_LEN - 1;

/// `bond_pda` seed prefix (`[b"parnote-bond-v1", cold_authority, salt]`).
pub const BOND_SEED: &[u8] = b"parnote-bond-v1";
/// `vault_pda` seed prefix (`[b"parnote-bond-vault-v1", bond_pda]`).
pub const VAULT_SEED: &[u8] = b"parnote-bond-vault-v1";
/// `adapter_data_hash` domain tag (20 bytes, no NUL).
pub const ADAPTER_HASH_TAG: &[u8; 20] = b"parnote-bond-fund-v1";
/// `adapter_data_hash` preimage length.
pub const ADAPTER_HASH_PREIMAGE_LEN: usize = 220;
/// Per-bond seed salt length.
pub const SALT_LEN: usize = 16;

/// `BondState` length.
pub const BOND_STATE_LEN: usize = 168;
/// `BondState.version`.
pub const BOND_VERSION: u8 = 1;

/// Initially assigned supported-asset bits `0..=6` (`ZPH, ZSD, ZRS, ZYS, XMR, LTC, BTC`).
/// Bits `7..=63` are permitted on chain for forward-compatible future assets.
pub const ASSETS_DEFINED: u64 = 0x7f;
/// Upper bound of the compile-time `DEPLOYER_FEE_BPS` (`2.00%`).
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;

/// The System program ID (all zero bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

const _: () = {
    assert!(ADAPTER_HASH_TAG.len() == 20);
    assert!(ADAPTER_HASH_PREIMAGE_LEN == 20 + 32 * 4 + 8 + 32 * 2);
    assert!(BOND_STATE_LEN == 168);
    assert!(TRANSACT_FIELDS_LEN == 493);
    assert!(CREATE_BOND_DATA_LEN == 1 + 8 + SALT_LEN + 32 + 8);
    assert!(UPDATE_DESCRIPTOR_DATA_LEN == 1 + 32 + 8);
    let mut max = 0;
    let mut i = 0;
    while i < IX_ACCOUNTS.len() {
        if IX_ACCOUNTS[i] > max {
            max = IX_ACCOUNTS[i];
        }
        i += 1;
    }
    assert!(max == MAX_IX_ACCOUNTS);
    assert!(MAX_IX_ACCOUNTS + 1 == 15);
};
