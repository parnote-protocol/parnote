// SPDX-License-Identifier: MIT OR Apache-2.0
//! Protocol constants (`ESCROW_SECP256K1.md` Sections 3 to 6).

/// `open_swap_public` (`0x00`).
pub const IX_OPEN_SWAP_PUBLIC: u8 = 0x00;
/// `set_ready` (`0x01`).
pub const IX_SET_READY: u8 = 0x01;
/// `claim(u_b)` (`0x02`).
pub const IX_CLAIM: u8 = 0x02;
/// `refund(u_a)` or the secretless form (`0x03`).
pub const IX_REFUND: u8 = 0x03;
/// `punish` (`0x04`): unconditionally rejected with `InvalidInstructionData`.
pub const IX_PUNISH_REJECTED: u8 = 0x04;
/// `cancel_mutual` (`0x05`).
pub const IX_CANCEL_MUTUAL: u8 = 0x05;
/// `settle_public` (`0x06`).
pub const IX_SETTLE_PUBLIC: u8 = 0x06;
/// `settle_to_pool` (`0x07`).
pub const IX_SETTLE_TO_POOL: u8 = 0x07;
/// `close_settled_state` (`0x08`).
pub const IX_CLOSE_SETTLED_STATE: u8 = 0x08;
/// `create_swap` (`0x09`).
pub const IX_CREATE_SWAP: u8 = 0x09;
/// `fund_swap_from_pool` (`0x0a`).
pub const IX_FUND_SWAP_FROM_POOL: u8 = 0x0a;
/// `close_unfunded` (`0x0b`).
pub const IX_CLOSE_UNFUNDED: u8 = 0x0b;

/// Exact account count of each instruction, indexed by discriminator (`0` for the rejected `0x04`).
pub const IX_ACCOUNTS: [usize; 12] = [4, 5, 2, 2, 0, 3, 7, 13, 3, 3, 11, 4];
/// The largest account count (`settle_to_pool`); the entrypoint sees one more.
pub const MAX_IX_ACCOUNTS: usize = 13;

/// Minimum `claim_window` (`1_200` s).
pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
/// Minimum gap between `t_ready_deadline + claim_window` and `t_target_refund` (`86_400` s = 24 hours).
pub const MIN_TARGET_REFUND_GAP_S: i64 = 86_400;
/// Secretless refund margin after `t_target_refund` (`3_600` s).
pub const SECRETLESS_REFUND_MARGIN_S: i64 = 3_600;
/// Retention of the settled layout before permissionless `close_settled_state` (30 days).
pub const RETENTION_S: i64 = 2_592_000;
/// Smallest `t_target_refund` (a unix-time `nLockTime`).
pub const MIN_T_TARGET_REFUND: i64 = 500_000_000;
/// Largest `t_target_refund` (`u32::MAX`).
pub const MAX_T_TARGET_REFUND: i64 = u32::MAX as i64;
/// Upper bound of the compile-time `DEPLOYER_FEE_BPS` (`2.00%`).
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;

/// `terms_hash` domain tag (16 bytes, no NUL).
pub const TERMS_TAG: &[u8; 16] = b"parnote-secp-v02";
/// `escrow_state` seed prefix (`[b"escrow-secp-st", terms_hash]`).
pub const ESCROW_STATE_SEED: &[u8] = b"escrow-secp-st";
/// `escrow_vault` seed prefix (`[b"escrow-secp-vt", terms_hash]`).
pub const ESCROW_VAULT_SEED: &[u8] = b"escrow-secp-vt";

/// `SwapTermsSecp256k1` length.
pub const SWAP_TERMS_LEN: usize = 312;
/// `transact` fields after the discriminator.
pub const TRANSACT_FIELDS_LEN: usize = parnote_cpi::TRANSACT_DATA_LEN - 1;
/// A revealed scalar (`claim`, `refund`), 32 bytes big-endian.
pub const SCALAR_LEN: usize = 32;
/// A SEC1 compressed point.
pub const POINT_LEN: usize = 33;

/// `EscrowStateFull` length (`kind = 1`).
pub const ESCROW_STATE_FULL_LEN: usize = 448;
/// `EscrowStateSettled` length (`kind = 2`).
pub const ESCROW_STATE_SETTLED_LEN: usize = 312;
/// `EscrowState.kind` of the full layout.
pub const KIND_FULL: u8 = 1;
/// `EscrowState.kind` of the settled layout.
pub const KIND_SETTLED: u8 = 2;
/// `EscrowState.version`.
pub const STATE_VERSION: u8 = 1;
/// `flags` bit 0: `claim_stipend` was disbursed by `set_ready`.
pub const FLAG_STIPEND_DISBURSED: u8 = 0x01;
/// `flags` bit 1: the vault was settled.
pub const FLAG_VAULT_SETTLED: u8 = 0x02;
/// All defined `flags` bits.
pub const STATE_FLAGS_DEFINED: u8 = FLAG_STIPEND_DISBURSED | FLAG_VAULT_SETTLED;

/// The System program ID (all zero bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
/// The Sysvar owner program ID (`Sysvar1111111111111111111111111111111111111`).
pub const SYSVAR_OWNER_ID: [u8; 32] = crate::config::parse_key("Sysvar1111111111111111111111111111111111111");
/// The `LastRestartSlot` sysvar ID (`SysvarLastRestartS1ot1111111111111111111111`,
/// note digit `1` in `S1ot`, `SIMD-0047` / `SIMD-0127`).
pub const LAST_RESTART_SLOT_SYSVAR_ID: [u8; 32] =
    crate::config::parse_key("SysvarLastRestartS1ot1111111111111111111111");

const _: () = {
    assert!(TERMS_TAG.len() == 16);
    assert!(TRANSACT_FIELDS_LEN == 493);
    assert!(SWAP_TERMS_LEN == 312);
    assert!(ESCROW_STATE_FULL_LEN == 448);
    assert!(ESCROW_STATE_SETTLED_LEN == 312);
    let mut max = 0;
    let mut i = 0;
    while i < IX_ACCOUNTS.len() {
        if IX_ACCOUNTS[i] > max {
            max = IX_ACCOUNTS[i];
        }
        i += 1;
    }
    assert!(max == MAX_IX_ACCOUNTS);
    assert!(MAX_IX_ACCOUNTS + 1 == 14);
};
