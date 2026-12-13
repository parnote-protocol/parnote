// SPDX-License-Identifier: MIT OR Apache-2.0
//! Custom error codes of the compiled programs. They are implementation-defined
//! (`PROTOCOL_POOL.md` Section 5 and `ESCROW_ED25519.md` Section 12); the first
//! block of each enum follows the variant order of `spec/ref-state-machine`,
//! which the differential fuzzer relies on.

/// `parnote_pool::error::PoolError`.
pub mod pool {
    pub const RESERVED_FLAGS: u32 = 0x5000;
    pub const ADAPTER_HASH_MISMATCH: u32 = 0x5001;
    pub const BOTH_PUBLIC_AMOUNTS: u32 = 0x5002;
    pub const NON_CANONICAL_INPUT: u32 = 0x5003;
    pub const DUPLICATE_NULLIFIER: u32 = 0x5004;
    pub const BAD_COMMITMENTS: u32 = 0x5005;
    pub const UNKNOWN_ROOT: u32 = 0x5006;
    pub const INVALID_PROOF: u32 = 0x5007;
    pub const NULLIFIER_SPENT: u32 = 0x5008;
    pub const INSUFFICIENT_FUNDS: u32 = 0x5009;
    pub const INSOLVENT: u32 = 0x500A;
    pub const TVL_CAP_EXCEEDED: u32 = 0x500B;
    pub const FORBIDDEN_ALIAS: u32 = 0x500C;
    pub const RECIPIENT_NOT_SIGNER: u32 = 0x500D;
    pub const INVALID_INSTRUCTION_DATA: u32 = 0x500E;
    pub const WRONG_ACCOUNT_COUNT: u32 = 0x500F;
    pub const MISSING_SIGNATURE: u32 = 0x5010;
    pub const ACCOUNT_NOT_WRITABLE: u32 = 0x5011;
    pub const INVALID_POOL_STATE: u32 = 0x5012;
    pub const INVALID_POOL_VAULT: u32 = 0x5013;
    pub const INVALID_ROOT_HISTORY: u32 = 0x5014;
    pub const INVALID_SYSTEM_PROGRAM: u32 = 0x5015;
    pub const NULLIFIER_PDA_MISMATCH: u32 = 0x5016;
    pub const INVALID_NULLIFIER_ACCOUNT: u32 = 0x5017;
    pub const ALREADY_INITIALIZED: u32 = 0x5018;
    pub const INVALID_ACCOUNT_STATE: u32 = 0x5019;
    pub const ARITHMETIC_OVERFLOW: u32 = 0x501A;
    pub const HASH_FAILED: u32 = 0x501B;
    pub const VAULT_BALANCE_MISMATCH: u32 = 0x501C;
    pub const PAYEE_BELOW_RENT: u32 = 0x501D;
}

/// `parnote_escrow_ed25519::error::EscrowError`.
pub mod escrow {
    pub const WINDOW_GUARD: u32 = 0x6000;
    pub const BAD_POINT: u32 = 0x6001;
    pub const ROGUE_KEY: u32 = 0x6002;
    pub const PAYOUT_BELOW_RENT: u32 = 0x6003;
    pub const STIPEND_BELOW_RENT: u32 = 0x6004;
    pub const OVERFLOW: u32 = 0x6005;
    pub const UNDERFUNDED: u32 = 0x6006;
    pub const PAYER_FUNDS: u32 = 0x6007;
    pub const WRONG_STATUS: u32 = 0x6008;
    pub const WINDOW_CLOSED: u32 = 0x6009;
    pub const BAD_SCALAR: u32 = 0x600A;
    pub const SCALAR_MISMATCH: u32 = 0x600B;
    pub const ALREADY_SETTLED: u32 = 0x600C;
    pub const NOT_SETTLED: u32 = 0x600D;
    pub const RETENTION_ACTIVE: u32 = 0x600E;
    pub const RECIPIENT_RENT: u32 = 0x600F;
    pub const DEPOSIT_REJECTED: u32 = 0x6010;
    pub const WITHDRAWAL_REJECTED: u32 = 0x6011;
    pub const FORBIDDEN_ALIAS: u32 = 0x6012;
    pub const DESTINATION_NOT_SYSTEM_OWNED: u32 = 0x6013;
    pub const FEE_RECIPIENT_NOT_WRITABLE: u32 = 0x6014;
    pub const ADAPTER_FLAG_FORBIDDEN: u32 = 0x6015;
    pub const INVALID_INSTRUCTION_DATA: u32 = 0x6016;
    pub const WRONG_ACCOUNT_COUNT: u32 = 0x6017;
    pub const MISSING_SIGNATURE: u32 = 0x6018;
    pub const ACCOUNT_NOT_WRITABLE: u32 = 0x6019;
    pub const INVALID_ESCROW_STATE: u32 = 0x601A;
    pub const INVALID_ESCROW_VAULT: u32 = 0x601B;
    pub const WRONG_AUTHORITY: u32 = 0x601C;
    pub const WRONG_DEPLOYER_FEE_RECIPIENT: u32 = 0x601D;
    pub const INVALID_SYSTEM_PROGRAM: u32 = 0x601E;
    pub const INVALID_POOL_PROGRAM: u32 = 0x601F;
    pub const STATE_ALREADY_EXISTS: u32 = 0x6020;
    pub const INVALID_ACCOUNT_STATE: u32 = 0x6021;
    pub const VAULT_BALANCE_MISMATCH: u32 = 0x6022;
    pub const FEE_BPS_OUT_OF_RANGE: u32 = 0x6023;
    pub const RESTART_GRACE_ACTIVE: u32 = 0x6024;
}
