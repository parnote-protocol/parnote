// SPDX-License-Identifier: MIT OR Apache-2.0
//! Program IDs, test actors, ELF builds, time constants and the fixture swaps.

use std::{path::PathBuf, sync::OnceLock};

use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::hex32;

pub const SYSTEM: Address = Address::new_from_array([0u8; 32]);
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;

/// The placeholder `POOL_PROGRAM_ID` of the `devnet-test-id` builds.
pub fn pool_id() -> Address {
    Address::new_from_array(*b"parnote-pool-UNSET-PHASE5-DEPLOY")
}

/// `spec/vectors` `constants.test_escrow_program_id_hex`.
pub fn escrow_id() -> Address {
    Address::new_from_array(hex32("78da7d90c1e8c574dc9b9f4a1ac33c9e60b0879bf19b10b5f3b1e684eed21e84"))
}

pub fn compute_budget_id() -> Address {
    "ComputeBudget111111111111111111111111111111".parse().expect("compute budget id")
}

pub fn alt_program_id() -> Address {
    "AddressLookupTab1e1111111111111111111111111".parse().expect("ALT program id")
}

/// Keypair seeds of the test actors (`Keypair::new_from_array([seed; 32])`).
pub mod seed {
    pub const DEPOSITOR: u8 = 1;
    /// `X`: plain withdrawal recipient.
    pub const RECIPIENT: u8 = 2;
    /// `R`: relayer, used as the bound pool `fee_recipient`.
    pub const RELAYER: u8 = 3;
    /// `P`: pool `payer` and escrow rent payer.
    pub const PAYER: u8 = 4;
    pub const ROOT_HISTORY: u8 = 5;
    pub const ALICE: u8 = 11;
    pub const BOB: u8 = 12;
    /// `F`: settlement `fee_payer`.
    pub const FEE_PAYER: u8 = 13;
    pub const GRIEFER: u8 = 14;
    /// `W`: a plain system wallet (settlement destination, withdrawal recipient).
    pub const WALLET: u8 = 15;
    /// Pays the transaction fees and signs nothing else, so protocol balances stay exact.
    pub const GAS: u8 = 0x40;
}

fn keypairs() -> &'static Vec<Keypair> {
    static K: OnceLock<Vec<Keypair>> = OnceLock::new();
    K.get_or_init(|| (0..=255u8).map(|s| Keypair::new_from_array([s; 32])).collect())
}

/// The test keypair with the given seed.
pub fn kp(seed: u8) -> &'static Keypair {
    &keypairs()[seed as usize]
}

/// The public key of the test keypair with the given seed.
pub fn key(seed: u8) -> Address {
    kp(seed).pubkey()
}

/// The keypair whose public key is `a`, if `a` is a test actor.
pub fn keypair_of(a: &Address) -> Option<&'static Keypair> {
    keypairs().iter().find(|k| &k.pubkey() == a)
}

/// Genesis unix time of every environment; `initialize` runs at this time.
pub const NOW0: i64 = 1_830_000_000;

/// `SHA256("parnote-gate0-test-deployer-fee-recipient-v3")`: the test recipient of
/// `chains/solana/scripts/check_escrow_fee_config.sh` (no private key exists).
pub fn test_fee_recipient() -> Address {
    Address::new_from_array(Sha256::digest(b"parnote-gate0-test-deployer-fee-recipient-v3").into())
}

/// The `parnote-escrow-ed25519` builds under test (ADR-003).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FeeBuild {
    /// Reference build: `DEPLOYER_FEE_BPS = 0`, recipient = System program.
    Bps0,
    /// `DEPLOYER_FEE_BPS = 5` with the test recipient.
    Bps5,
    /// `DEPLOYER_FEE_BPS = 200` (the cap) with the test recipient.
    Bps200,
}

impl FeeBuild {
    pub const ALL: [FeeBuild; 3] = [FeeBuild::Bps0, FeeBuild::Bps5, FeeBuild::Bps200];

    pub fn bps(self) -> u16 {
        match self {
            FeeBuild::Bps0 => 0,
            FeeBuild::Bps5 => 5,
            FeeBuild::Bps200 => 200,
        }
    }

    /// The compile-time `DEPLOYER_FEE_RECIPIENT` of this build.
    pub fn deployer_fee_recipient(self) -> Address {
        match self {
            FeeBuild::Bps0 => SYSTEM,
            _ => test_fee_recipient(),
        }
    }

    pub fn escrow_elf_path(self) -> PathBuf {
        let t = solana_target();
        match self {
            FeeBuild::Bps0 => t.join("deploy/parnote_escrow_ed25519_program.so"),
            FeeBuild::Bps5 => t.join("escrow-fee-selftest/deploy-5bps/parnote_escrow_ed25519_program.so"),
            FeeBuild::Bps200 => t.join("escrow-fee-selftest/deploy-200bps/parnote_escrow_ed25519_program.so"),
        }
    }

    pub fn fee(self, payout: u64) -> u64 {
        deployer_fee(payout, self.bps())
    }
}

/// `chains/solana/target` (override with `PARNOTE_SOLANA_TARGET`). The ELFs are
/// built by `chains/solana/scripts/check.sh`.
pub fn solana_target() -> PathBuf {
    std::env::var_os("PARNOTE_SOLANA_TARGET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../chains/solana/target")))
}

pub fn pool_elf_path() -> PathBuf {
    solana_target().join("deploy/parnote_pool_program.so")
}

/// Reads an ELF, with a hint on how to build it.
pub fn read_elf(path: &std::path::Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| {
        panic!("read {}: {e} (run chains/solana/scripts/check.sh first to build the devnet ELFs)", path.display())
    })
}

/// `ESCROW_ED25519.md` Section 3.1.
pub fn deployer_fee(payout: u64, bps: u16) -> u64 {
    ((payout as u128 * bps as u128) / 10_000) as u64
}

// Swap keys from spec/vectors `ed25519_split.v3-nowrap` (public test constants).
pub const S_A_SECRET: &str = "667338727d87d123c8567648fcc6135d7917d34599f3328b9830ae9a599fe903";
pub const S_B_SECRET: &str = "1b462e334a13579b88ad51a89b5c96cd7f2de9a36ad03fbb39b49c25ffa3ae05";
pub const S_A: &str = "54265faa772cf0afa48ef9a8035023205a2642a845035def12a5897fc90bbe57";
pub const S_B: &str = "05b7bfba62a32320922ccbaa4f635212ad963b2843037da66ac0f5f61418e9ce";
pub const U_A: &str = "ac62095c2a766c204ad10c787283200905ae18334adf18d0746c372466aea056";
pub const U_B: &str = "2eba38f681350946ff523179bac03c1083c41c06eb29f91f26bd68cdf6bea9d7";

/// `rent_min_0` of the mainnet-parity runtime (asserted at environment creation).
///
/// The KS1 `mainnet-beta` snapshot has SIMD-0437-1 and SIMD-0437-2 active, which
/// lower `lamports_per_byte` from 6,960 to 5,080: `rent_min_0 = 128 * 5,080 =
/// 650,240` (the `890,880` quoted in `ESCROW_ED25519.md` Section 2 is the
/// pre-SIMD-0437 value; the programs read `Rent` at runtime).
pub const RENT_MIN_0: u64 = 650_240;

/// Parameters of the three fixture swaps that have real funding and settlement
/// proofs (see `fixtures/gen/gen_inputs.mjs`).
pub struct SwapParams {
    pub tag: &'static str,
    pub salt: u8,
    pub payout: u64,
    pub stipend: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub claim_window: u32,
    pub t2: i64,
    pub conf: u32,
}

/// `SW0`: 2 SOL, no stipend, roomy windows.
/// `SW1`: 1.5 SOL, 0.003 SOL stipend, minimum claim and refund windows.
/// `SW2`: 2 x `rent_min_0` payout, stipend exactly `rent_min_0`, `t0 = t_ready_deadline`
/// and `t2` one second above the minimum.
pub const SWAPS: [SwapParams; 3] = [
    SwapParams {
        tag: "zephyr:ZPH",
        salt: 0xa0,
        payout: 2_000_000_000,
        stipend: 0,
        t0: NOW0 + 3_600,
        t_ready_deadline: NOW0 + 3_600 + 7_200,
        claim_window: 1_800,
        t2: NOW0 + 3_600 + 7_200 + 1_800 + 86_400 + 3_600,
        conf: 30,
    },
    SwapParams {
        tag: "monero:XMR",
        salt: 0xa1,
        payout: 1_500_000_000,
        stipend: 3_000_000,
        t0: NOW0 + 7_200,
        t_ready_deadline: NOW0 + 7_200 + 3_600,
        claim_window: 1_200,
        t2: NOW0 + 7_200 + 3_600 + 1_200 + 86_400,
        conf: 10,
    },
    SwapParams {
        tag: "zephyr:ZSD",
        salt: 0xa2,
        payout: 2 * RENT_MIN_0,
        stipend: RENT_MIN_0,
        t0: NOW0 + 600,
        t_ready_deadline: NOW0 + 600,
        claim_window: 3_600,
        t2: NOW0 + 600 + 3_600 + 86_400 + 1,
        conf: 10,
    },
];
