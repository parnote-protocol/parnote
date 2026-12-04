// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration and strict startup validation for `parnote-maker`.
//!
//! All RPC/WSS/wallet endpoints are loaded strictly from external config files
//! or environment variables (zero hardcoded API keys or hostnames).

use std::path::PathBuf;

use parnote_sdk_core::{
    consts::{LAMPORTS_PER_SOL, MAX_DEPLOYER_FEE_BPS},
    swap::oracle_memo::DEFAULT_INCLUDE_ORACLE_MEMO,
};
use serde::{Deserialize, Serialize};

use crate::error::{MakerError, Result};

/// Default aggregate sub-60-conf reorg exposure cap (`15 SOL`).
pub const DEFAULT_REORG_EXPOSURE_CAP_LAMPORTS: u64 = 15 * LAMPORTS_PER_SOL;
/// Default recovery gap limit (`MIRROR_AND_REGISTRY.md` Section 8.3).
pub const DEFAULT_GAP_LIMIT: u32 = 20;
/// Default max pending negotiations (`16 < 20`).
pub const DEFAULT_MAX_PENDING_NEGOTIATIONS: u32 = 16;
/// Maximum PoW challenge validity window (`120 s`).
pub const MAX_POW_CHALLENGE_TTL_S: i64 = 120;
/// Maximum reference feed age ceiling (`60 s`).
pub const MAX_FEED_AGE_CEILING_S: i64 = 60;
/// Item 9 mempool watchdog duration (`15 min = 900 s`).
pub const MEMPOOL_WATCHDOG_S: i64 = 900;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfTierConfig {
    pub max_payout_lamports: u64,
    pub confirmations: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MakerConfig {
    /// `"dev"` or `"prod"`.
    pub env: String,
    /// Solana cluster genesis hash (base58).
    pub cluster_genesis_hash: String,
    /// Publicly announced endpoints (HTTPS / `.onion`).
    pub announced_endpoints: Vec<String>,
    /// Local HTTP bind address (e.g. `127.0.0.1:8080`).
    pub bind_addr: String,
    /// WAL and state directory (protected by `flock` + boot-ID lease).
    pub data_dir: PathBuf,
    /// Separate WAL `.head` directory for anti-rollback protection.
    pub head_dir: PathBuf,
    /// Escrow program ID (base58; one maker instance per deployment).
    pub escrow_program_id: String,
    /// Compile-time `DEPLOYER_FEE_BPS` of this escrow deployment.
    pub deployer_fee_bps: u16,
    /// Minimum swap payout (`lamports`).
    pub min_payout_lamports: u64,
    /// Maximum swap payout (`lamports`).
    pub max_payout_lamports: u64,
    /// Global sub-60-conf reorg exposure cap (`lamports`, default `<= 15 SOL`).
    pub exposure_cap_lamports: u64,
    /// `ZPH -> SOL` cap on simultaneously locked SOL (`lamports`).
    pub max_locked_sol_lamports: u64,
    /// Maximum simultaneous open swaps.
    pub max_open_swaps: u32,
    /// Daily notional cap per direction (`lamports`).
    pub daily_notional_cap_lamports: u64,
    /// Minimum hot-wallet SOL floor (`lamports`).
    pub sol_hot_floor_lamports: u64,
    /// Minimum hot-wallet ZPH floor (atomic units).
    pub zph_hot_floor_atomic: u64,
    /// Recovery gap limit (default 20).
    pub gap_limit: u32,
    /// Max pending negotiations (`MUST be < gap_limit`, default 16).
    pub max_pending_negotiations: u32,
    /// Pending negotiation recycling TTL (`30..=60 s`, default 45 s).
    pub negotiation_ttl_s: i64,
    /// PoW difficulty bits (`0..=32`, default 16).
    pub pow_bits: u8,
    /// PoW challenge TTL (`1..=120 s`, default 90 s).
    pub pow_challenge_ttl_s: i64,
    /// Maximum upstream reference price feed age (`1..=60 s`, default 30 s).
    pub max_feed_age_s: i64,
    /// Half-spread applied around reference mid (`bps`, `0..=250`).
    pub half_spread_bps: u16,
    /// Maximum price drift tolerated between `/quote` and `/swap/init` (`bps`).
    pub quote_tolerance_bps: u16,
    /// `ADR-005`: maker default memo preference (`true`).
    pub include_oracle_memo: bool,
    /// Default `claim_stipend` (`lamports`).
    pub claim_stipend_lamports: u64,
    /// Confirmation tiers (monotonic).
    pub conf_tiers: Vec<ConfTierConfig>,
    /// Sponsorship (`NEW-3`) global cap on outstanding sponsored rent (`lamports`).
    pub sponsor_max_global_rent_lamports: u64,
    /// Sponsorship (`NEW-3`) per-requester cap on outstanding rent (`lamports`).
    pub sponsor_max_per_requester_rent_lamports: u64,
    /// Per-swap urgent fee reserve (`F_urgent_max`, default `50_000_000` lamports = `0.05 SOL`).
    pub urgent_fee_max_lamports: u64,
    /// Per-swap settle cost reserve (`lamports`).
    pub settle_cost_reserve_lamports: u64,
    /// Daily non-urgent fee budget (`lamports`). Secret retries ignore this once `SECRET_BROADCAST` is durable.
    pub daily_fee_budget_lamports: u64,
    /// Whether `http://127.0.0.1` / private URLs are allowed in dev/test mode.
    pub allow_private_urls: bool,
}

impl MakerConfig {
    /// Constructs a conservative devnet/test configuration rooted in `data_dir`.
    pub fn dev_default(
        data_dir: PathBuf,
        head_dir: PathBuf,
        escrow_program_id: String,
        deployer_fee_bps: u16,
    ) -> Self {
        MakerConfig {
            env: "dev".into(),
            cluster_genesis_hash: bs58::encode([0x11u8; 32]).into_string(),
            announced_endpoints: vec!["https://maker-dev.example.com".into()],
            bind_addr: "127.0.0.1:0".into(),
            data_dir,
            head_dir,
            escrow_program_id,
            deployer_fee_bps,
            min_payout_lamports: 100_000_000, // 0.1 SOL
            max_payout_lamports: 5 * LAMPORTS_PER_SOL,
            exposure_cap_lamports: DEFAULT_REORG_EXPOSURE_CAP_LAMPORTS,
            max_locked_sol_lamports: 10 * LAMPORTS_PER_SOL,
            max_open_swaps: 12,
            daily_notional_cap_lamports: 100 * LAMPORTS_PER_SOL,
            sol_hot_floor_lamports: 500_000_000,
            zph_hot_floor_atomic: 1_000_000_000_000,
            gap_limit: DEFAULT_GAP_LIMIT,
            max_pending_negotiations: DEFAULT_MAX_PENDING_NEGOTIATIONS,
            negotiation_ttl_s: 45,
            pow_bits: 8,
            pow_challenge_ttl_s: 90,
            max_feed_age_s: 30,
            half_spread_bps: 25,
            quote_tolerance_bps: 75,
            include_oracle_memo: DEFAULT_INCLUDE_ORACLE_MEMO,
            claim_stipend_lamports: 5_000_000,
            conf_tiers: vec![
                ConfTierConfig {
                    max_payout_lamports: 1_000_000_000,
                    confirmations: 20,
                },
                ConfTierConfig {
                    max_payout_lamports: 5_000_000_000,
                    confirmations: 30,
                },
                ConfTierConfig {
                    max_payout_lamports: 25_000_000_000,
                    confirmations: 60,
                },
            ],
            sponsor_max_global_rent_lamports: 200_000_000,
            sponsor_max_per_requester_rent_lamports: 20_000_000,
            urgent_fee_max_lamports: 50_000_000,
            settle_cost_reserve_lamports: 200_000,
            daily_fee_budget_lamports: 500_000_000,
            allow_private_urls: true,
        }
    }

    /// Loads config from a JSON file path (outside git).
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| MakerError::Config(format!("read {}: {e}", path.display())))?;
        let cfg: MakerConfig = serde_json::from_str(&raw)
            .map_err(|e| MakerError::Config(format!("parse config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all non-negotiable safety and economic invariants.
    pub fn validate(&self) -> Result<()> {
        if self.env != "dev" && self.env != "prod" {
            return Err(MakerError::Config(format!(
                "env must be 'dev' or 'prod', got {:?}",
                self.env
            )));
        }
        if self.deployer_fee_bps > MAX_DEPLOYER_FEE_BPS {
            return Err(MakerError::Config(format!(
                "deployer_fee_bps {} exceeds {MAX_DEPLOYER_FEE_BPS}",
                self.deployer_fee_bps
            )));
        }
        if self.min_payout_lamports == 0 || self.min_payout_lamports > self.max_payout_lamports {
            return Err(MakerError::Config(
                "must satisfy 0 < min_payout_lamports <= max_payout_lamports".into(),
            ));
        }
        if self.max_pending_negotiations == 0 || self.max_pending_negotiations >= self.gap_limit {
            return Err(MakerError::Config(format!(
                "max_pending_negotiations ({}) MUST be in 1..gap_limit ({})",
                self.max_pending_negotiations, self.gap_limit
            )));
        }
        if !(30..=60).contains(&self.negotiation_ttl_s) {
            return Err(MakerError::Config(
                "negotiation_ttl_s must be in 30..=60 seconds".into(),
            ));
        }
        if self.pow_bits > 32 {
            return Err(MakerError::Config("pow_bits must be <= 32".into()));
        }
        if !(1..=MAX_POW_CHALLENGE_TTL_S).contains(&self.pow_challenge_ttl_s) {
            return Err(MakerError::Config(format!(
                "pow_challenge_ttl_s must be in 1..={MAX_POW_CHALLENGE_TTL_S}"
            )));
        }
        if !(1..=MAX_FEED_AGE_CEILING_S).contains(&self.max_feed_age_s) {
            return Err(MakerError::Config(format!(
                "max_feed_age_s must be in 1..={MAX_FEED_AGE_CEILING_S}"
            )));
        }
        if self.half_spread_bps > 250 {
            return Err(MakerError::Config(
                "half_spread_bps must be <= 250 (total spread <= 500 bps)".into(),
            ));
        }
        if self.exposure_cap_lamports == 0
            || self.exposure_cap_lamports > DEFAULT_REORG_EXPOSURE_CAP_LAMPORTS
        {
            return Err(MakerError::Config(format!(
                "exposure_cap_lamports ({}) must be in 1..={DEFAULT_REORG_EXPOSURE_CAP_LAMPORTS} (15 SOL cap)",
                self.exposure_cap_lamports
            )));
        }
        if self.announced_endpoints.is_empty() {
            return Err(MakerError::Config(
                "announced_endpoints must not be empty".into(),
            ));
        }
        if self.data_dir == self.head_dir {
            return Err(MakerError::Config(
                "head_dir must be separate from data_dir for WAL anti-rollback".into(),
            ));
        }
        Ok(())
    }

    /// Selects the required confirmation count for `payout_amount`.
    pub fn confirmations_for(&self, payout_amount: u64) -> u32 {
        for t in &self.conf_tiers {
            if payout_amount <= t.max_payout_lamports {
                return t.confirmations;
            }
        }
        self.conf_tiers
            .last()
            .map(|t| t.confirmations)
            .unwrap_or(60)
    }
}
