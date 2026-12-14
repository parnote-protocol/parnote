// SPDX-License-Identifier: MIT OR Apache-2.0
//! Protocol constants (`ESCROW_ED25519.md` Sections 2, 3, 8 and 12).

/// `open_swap_public` (`0x00`).
pub const IX_OPEN_SWAP_PUBLIC: u8 = 0x00;
/// `set_ready` (`0x01`).
pub const IX_SET_READY: u8 = 0x01;
/// `claim(s_b)` (`0x02`).
pub const IX_CLAIM: u8 = 0x02;
/// `refund(s_a)` (`0x03`).
pub const IX_REFUND: u8 = 0x03;
/// `punish` (`0x04`).
pub const IX_PUNISH: u8 = 0x04;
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

/// Exact account count of each instruction, indexed by discriminator (`ESCROW_ED25519.md` Section 12).
pub const IX_ACCOUNTS: [usize; 12] = [
    4,  // 0x00 open_swap_public
    5,  // 0x01 set_ready
    2,  // 0x02 claim
    2,  // 0x03 refund
    2,  // 0x04 punish
    3,  // 0x05 cancel_mutual
    7,  // 0x06 settle_public
    13, // 0x07 settle_to_pool
    3,  // 0x08 close_settled_state
    3,  // 0x09 create_swap
    11, // 0x0a fund_swap_from_pool
    4,  // 0x0b close_unfunded
];

/// The largest account count of any instruction (`settle_to_pool`). The
/// entrypoint sees one more, so a trailing account is visible and rejected.
pub const MAX_IX_ACCOUNTS: usize = 13;

/// Minimum `claim_window` (`1_200` s).
pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;
/// Minimum `Ready` refund window after the latest possible `t_claim_deadline` (`86_400` s, 24 h).
pub const MIN_REFUND_WINDOW_S: i64 = 86_400;
/// Post-restart slot grace delay before `punish` can execute (`216_000` slots, ~24 h at 400 ms/slot).
/// Identical on Devnet and Mainnet; fresh validators have `last_restart_slot == 0` (no delay).
pub const RESTART_PUNISH_GRACE_SLOTS: u64 = 216_000;
/// Retention of the settled layout before permissionless `close_settled_state` (30 days).
pub const RETENTION_S: i64 = 2_592_000;
/// Upper bound of the compile-time `DEPLOYER_FEE_BPS` (ADR-003, `2.00%`).
pub const MAX_DEPLOYER_FEE_BPS: u16 = 200;

/// `terms_hash` domain tag (16 bytes, no NUL terminator).
pub const TERMS_TAG: &[u8; 16] = b"parnote-terms-v3";
/// `escrow_state_pda` seed prefix (`["escrow-state", terms_hash]`).
pub const ESCROW_STATE_SEED: &[u8] = b"escrow-state";
/// `escrow_vault_pda` seed prefix (`["escrow-vault", terms_hash]`).
pub const ESCROW_VAULT_SEED: &[u8] = b"escrow-vault";

/// `SwapTermsV3` length.
pub const SWAP_TERMS_LEN: usize = 308;
/// `transact` fields after the discriminator (`PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to 493).
pub const TRANSACT_FIELDS_LEN: usize = parnote_cpi::TRANSACT_DATA_LEN - 1;
/// A revealed scalar (`claim`, `refund`), 32 bytes little-endian.
pub const SCALAR_LEN: usize = 32;

/// Full `EscrowState` layout length (`kind = 1`).
pub const ESCROW_STATE_FULL_LEN: usize = 400;
/// Settled `EscrowState` layout length (`kind = 2`).
pub const ESCROW_STATE_SETTLED_LEN: usize = 220;
/// `EscrowState.kind` of the full layout.
pub const KIND_FULL: u8 = 1;
/// `EscrowState.kind` of the settled layout.
pub const KIND_SETTLED: u8 = 2;
/// `EscrowState.version`.
pub const STATE_VERSION: u8 = 3;
/// `flags` bit 0: `claim_stipend` was disbursed by `set_ready`.
pub const FLAG_STIPEND_DISBURSED: u8 = 0x01;
/// `flags` bit 1: the vault was settled (`settle_public` / `settle_to_pool`).
pub const FLAG_VAULT_SETTLED: u8 = 0x02;
/// All defined `flags` bits.
pub const STATE_FLAGS_DEFINED: u8 = FLAG_STIPEND_DISBURSED | FLAG_VAULT_SETTLED;

/// The System program ID (all zero bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
/// The Sysvar owner program ID (`Sysvar1111111111111111111111111111111111111`).
pub const SYSVAR_OWNER_ID: [u8; 32] = crate::config::parse_key("Sysvar1111111111111111111111111111111111111");
/// The `LastRestartSlot` sysvar ID (`SysvarLastRestartS1ot1111111111111111111111`, SIMD-0047).
pub const LAST_RESTART_SLOT_SYSVAR_ID: [u8; 32] =
    crate::config::parse_key("SysvarLastRestartS1ot1111111111111111111111");

const _: () = {
    assert!(TERMS_TAG.len() == 16);
    assert!(TRANSACT_FIELDS_LEN == 493);
    let mut max = 0;
    let mut i = 0;
    while i < IX_ACCOUNTS.len() {
        if IX_ACCOUNTS[i] > max {
            max = IX_ACCOUNTS[i];
        }
        i += 1;
    }
    assert!(max == MAX_IX_ACCOUNTS);
    // The entrypoint maximum must stay within one transaction's account limit.
    assert!(MAX_IX_ACCOUNTS < 64);
};
