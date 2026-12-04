// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration and strict startup validation for `parnote-maker`.
//!
//! All RPC/WSS/wallet endpoints are loaded strictly from external config files
//! or environment variables (zero hardcoded API keys or hostnames).

use std::path::PathBuf;

use parnote_sdk_core::{
    consts::{LAMPORTS_PER_SOL, MAX_DEPLOYER_FEE_BPS},
    escrow::min_conf_tier,
    keys::DEFAULT_GAP_LIMIT as SDK_DEFAULT_GAP_LIMIT,
    rpc::validate_endpoint_url,
    solana::pubkey::Pubkey,
    swap::oracle_memo::DEFAULT_INCLUDE_ORACLE_MEMO,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::{MakerError, Result},
    lease::dirs_equal_or_nested,
};

/// Default aggregate sub-60-conf reorg exposure cap (`15 SOL`).
pub const DEFAULT_REORG_EXPOSURE_CAP_LAMPORTS: u64 = 15 * LAMPORTS_PER_SOL;
/// Default recovery gap limit (`MIRROR_AND_REGISTRY.md` Section 8.3; aligned with SDK).
pub const DEFAULT_GAP_LIMIT: u32 = SDK_DEFAULT_GAP_LIMIT;
/// Default max pending negotiations (`16 < 20`).
pub const DEFAULT_MAX_PENDING_NEGOTIATIONS: u32 = 16;
/// Maximum PoW challenge validity window (`120 s`).
pub const MAX_POW_CHALLENGE_TTL_S: i64 = 120;
/// Maximum reference feed age ceiling (`60 s`).
pub const MAX_FEED_AGE_CEILING_S: i64 = 60;
/// Item 9 mempool watchdog duration (`15 min = 900 s`).
pub const MEMPOOL_WATCHDOG_S: i64 = 900;
/// Default single-sample reference feed jump cap (`10% = 1,000 bps`).
pub const DEFAULT_MAX_FEED_JUMP_BPS: u16 = 1_000;
/// Default lower sanity bound on ZPH/SOL price (`0.001 ZPH/SOL`).
pub const DEFAULT_MIN_REFERENCE_PRICE_E8: u64 = 100_000;
/// Default upper sanity bound on ZPH/SOL price (`1_000_000 ZPH/SOL`).
pub const DEFAULT_MAX_REFERENCE_PRICE_E8: u64 = 100_000_000_000_000;

fn default_max_feed_jump_bps() -> u16 {
    DEFAULT_MAX_FEED_JUMP_BPS
}
fn default_min_reference_price_e8() -> u64 {
    DEFAULT_MIN_REFERENCE_PRICE_E8
}
fn default_max_reference_price_e8() -> u64 {
    DEFAULT_MAX_REFERENCE_PRICE_E8
}
fn default_tick_interval_ms() -> u64 {
    500
}
fn default_jito_tip_lamports() -> u64 {
    10_000
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfTierConfig {
    pub max_payout_lamports: u64,
    pub confirmations: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MakerDevnetPins {
    pub pool_program_id: String,
    pub pool_elf_len: u32,
    pub pool_elf_sha256_hex: String,
    pub escrow_program_id: String,
    pub escrow_elf_len: u32,
    pub escrow_elf_sha256_hex: String,
    pub deployer_fee_bps: u16,
    pub deployer_fee_recipient: String,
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
    /// Dedicated `0600` Unix domain socket path for operator admin commands
    /// (`/admin/kill-switch`, `/admin/confirm-user`, `/admin/status`).
    #[serde(default)]
    pub admin_socket_path: Option<PathBuf>,
    /// Whether `CF-Connecting-IP` is trusted on the clearnet listener.
    #[serde(default)]
    pub trust_cloudflare_headers: bool,
    /// WAL and state directory (protected by `flock` + boot-ID lease).
    pub data_dir: PathBuf,
    /// Separate WAL `.head` directory for anti-rollback protection.
    pub head_dir: PathBuf,
    /// Escrow program ID (base58; one maker instance per deployment).
    pub escrow_program_id: String,
    /// Optional pinned pool program ID (for `NEW-3` sponsorship verification).
    #[serde(default)]
    pub pool_program_id: Option<String>,
    /// Optional explicit `DEPLOYER_FEE_RECIPIENT` pubkey (defaults to System program for 0 bps).
    #[serde(default)]
    pub deployer_fee_recipient: Option<String>,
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
    /// Recovery gap limit (must match SDK `DEFAULT_GAP_LIMIT = 20`).
    pub gap_limit: u32,
    /// Max pending negotiations (`MUST be < gap_limit`, default 16).
    pub max_pending_negotiations: u32,
    /// Pending negotiation recycling TTL (`30..=60 s`, default 45 s).
    pub negotiation_ttl_s: i64,
    /// PoW difficulty bits (`0..=32`, must be `> 0` in prod, default 16).
    pub pow_bits: u8,
    /// PoW challenge TTL (`1..=120 s`, default 90 s).
    pub pow_challenge_ttl_s: i64,
    /// Maximum upstream reference price feed age (`1..=60 s`, default 30 s).
    pub max_feed_age_s: i64,
    /// Half-spread applied around reference mid (`bps`, `0..=250`).
    pub half_spread_bps: u16,
    /// Maximum adverse price drift tolerated on a maker-signed quote (`bps`, MUST be `<= half_spread_bps`).
    pub quote_tolerance_bps: u16,
    /// Maximum single-sample reference feed jump (`bps`, default `1_000` = 10%).
    #[serde(default = "default_max_feed_jump_bps")]
    pub max_feed_jump_bps: u16,
    /// Lower sanity bound on reference mid price (`1e8`-scaled).
    #[serde(default = "default_min_reference_price_e8")]
    pub min_reference_price_e8: u64,
    /// Upper sanity bound on reference mid price (`1e8`-scaled).
    #[serde(default = "default_max_reference_price_e8")]
    pub max_reference_price_e8: u64,
    /// `ADR-005`: maker default memo preference (`true`).
    pub include_oracle_memo: bool,
    /// Default `claim_stipend` (`lamports`).
    pub claim_stipend_lamports: u64,
    /// Confirmation tiers (monotonic, >= `ESCROW_ED25519.md` Section 10.3 floors).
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
    /// Whether `http://127.0.0.1` / private URLs are allowed in dev/test mode (FORBIDDEN in prod).
    pub allow_private_urls: bool,
    /// Solana RPC quorum URLs (`>= 2` distinct operators in live daemon mode).
    #[serde(default)]
    pub solana_rpc_urls: Vec<String>,
    /// `zephyr-wallet-rpc` worker URLs (`two_phase` required).
    #[serde(default)]
    pub wallet_rpc_urls: Vec<String>,
    /// Strictly disjoint ephemeral `zephyr-wallet-rpc` URLs paired 1:1 with
    /// `wallet_rpc_urls` for `check_lock_output`/`sweep_split_output` (`R2-M2-P1-01`).
    #[serde(default)]
    pub ephemeral_wallet_rpc_urls: Vec<String>,
    /// Target-chain `zephyrd` daemon URLs (for dual-daemon verification).
    #[serde(default)]
    pub target_daemon_urls: Vec<String>,
    /// Optional external reference price feed JSON endpoint.
    #[serde(default)]
    pub reference_feed_url: Option<String>,
    /// Optional target-chain sweep destination address for live daemon mode.
    #[serde(default)]
    pub target_destination: Option<String>,
    /// Optional Solana settle destination pubkey (defaults to maker main account).
    #[serde(default)]
    pub settle_destination: Option<String>,
    /// Optional Jito atomic bundle engine URL (`None` fails closed `503 SPONSOR_UNAVAILABLE`).
    #[serde(default)]
    pub jito_bundle_url: Option<String>,
    /// Optional pinned Jito tip account pubkey for internally constructed bundle tip tx (`R2-M2-P1-02`).
    #[serde(default)]
    pub jito_tip_pubkey: Option<String>,
    /// Jito bundle tip lamports paid to `jito_tip_pubkey` (default `10_000`).
    #[serde(default = "default_jito_tip_lamports")]
    pub jito_tip_lamports: u64,
    /// Optional path to pinned pool Groth16 verifying/prover key file (`R2-M2-P1-02`).
    #[serde(default)]
    pub sponsor_vk_path: Option<PathBuf>,
    /// Optional SHA-256 hex pin for `sponsor_vk_path` when loading a `ProverKey`.
    #[serde(default)]
    pub sponsor_vk_sha256_hex: Option<String>,
    /// Optional devnet pin configuration (strictly forbidden when `env == "prod"`).
    #[serde(default)]
    pub devnet_pins: Option<MakerDevnetPins>,
    /// Background tick loop interval in milliseconds.
    #[serde(default = "default_tick_interval_ms")]
    pub tick_interval_ms: u64,
}

impl MakerConfig {
    /// Constructs a conservative devnet/test configuration rooted in `data_dir`.
    pub fn dev_default(
        data_dir: PathBuf,
        head_dir: PathBuf,
        escrow_program_id: String,
        deployer_fee_bps: u16,
    ) -> Self {
        let admin_socket_path = Some(data_dir.join("admin.sock"));
        MakerConfig {
            env: "dev".into(),
            cluster_genesis_hash: bs58::encode([0x11u8; 32]).into_string(),
            announced_endpoints: vec!["https://maker-dev.example.com".into()],
            bind_addr: "127.0.0.1:0".into(),
            admin_socket_path,
            trust_cloudflare_headers: false,
            data_dir,
            head_dir,
            escrow_program_id,
            pool_program_id: None,
            deployer_fee_recipient: None,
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
            quote_tolerance_bps: 25,
            max_feed_jump_bps: DEFAULT_MAX_FEED_JUMP_BPS,
            min_reference_price_e8: DEFAULT_MIN_REFERENCE_PRICE_E8,
            max_reference_price_e8: DEFAULT_MAX_REFERENCE_PRICE_E8,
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
            solana_rpc_urls: Vec::new(),
            wallet_rpc_urls: Vec::new(),
            ephemeral_wallet_rpc_urls: Vec::new(),
            target_daemon_urls: Vec::new(),
            reference_feed_url: None,
            target_destination: None,
            settle_destination: None,
            jito_bundle_url: None,
            jito_tip_pubkey: None,
            jito_tip_lamports: default_jito_tip_lamports(),
            sponsor_vk_path: None,
            sponsor_vk_sha256_hex: None,
            devnet_pins: None,
            tick_interval_ms: default_tick_interval_ms(),
        }
    }

    /// Returns the effective path for the dedicated `0600` operator admin UDS.
    pub fn effective_admin_socket_path(&self) -> PathBuf {
        self.admin_socket_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("admin.sock"))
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
        if self.env == "prod" {
            if cfg!(feature = "devnet") {
                return Err(MakerError::Config(
                    "env='prod' cannot run a binary compiled with the 'devnet' feature; rebuild with --no-default-features".into(),
                ));
            }
            if self.pow_bits == 0 {
                return Err(MakerError::Config("pow_bits must be > 0 in prod".into()));
            }
            if self.allow_private_urls {
                return Err(MakerError::Config(
                    "allow_private_urls must be false in prod".into(),
                ));
            }
            if self.devnet_pins.is_some() {
                return Err(MakerError::Config(
                    "devnet_pins are strictly forbidden in prod".into(),
                ));
            }
        }
        Pubkey::from_base58(&self.escrow_program_id)
            .map_err(|e| MakerError::Config(format!("invalid escrow_program_id: {e}")))?;
        if let Some(pid) = &self.pool_program_id {
            Pubkey::from_base58(pid)
                .map_err(|e| MakerError::Config(format!("invalid pool_program_id: {e}")))?;
        }
        if let Some(rec) = &self.deployer_fee_recipient {
            Pubkey::from_base58(rec)
                .map_err(|e| MakerError::Config(format!("invalid deployer_fee_recipient: {e}")))?;
        }
        let genesis_bytes = bs58::decode(&self.cluster_genesis_hash)
            .into_vec()
            .map_err(|e| MakerError::Config(format!("invalid cluster_genesis_hash: {e}")))?;
        if genesis_bytes.len() != 32 {
            return Err(MakerError::Config(
                "cluster_genesis_hash must decode to 32 bytes".into(),
            ));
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
        if self.gap_limit != DEFAULT_GAP_LIMIT {
            return Err(MakerError::Config(format!(
                "gap_limit ({}) must match SDK DEFAULT_GAP_LIMIT ({DEFAULT_GAP_LIMIT})",
                self.gap_limit
            )));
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
        if self.quote_tolerance_bps > self.half_spread_bps {
            return Err(MakerError::Config(format!(
                "quote_tolerance_bps ({}) MUST be <= half_spread_bps ({}) to prevent spread-crossing adverse selection",
                self.quote_tolerance_bps, self.half_spread_bps
            )));
        }
        if self.max_feed_jump_bps == 0 || self.max_feed_jump_bps > 5_000 {
            return Err(MakerError::Config(
                "max_feed_jump_bps must be in 1..=5000".into(),
            ));
        }
        if self.min_reference_price_e8 == 0
            || self.min_reference_price_e8 > self.max_reference_price_e8
        {
            return Err(MakerError::Config(
                "must satisfy 0 < min_reference_price_e8 <= max_reference_price_e8".into(),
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
        if self.max_open_swaps == 0
            || self.max_locked_sol_lamports == 0
            || self.daily_notional_cap_lamports == 0
            || self.daily_fee_budget_lamports == 0
        {
            return Err(MakerError::Config(
                "max_open_swaps, max_locked_sol_lamports, daily_notional_cap_lamports, and daily_fee_budget_lamports must be > 0".into(),
            ));
        }
        if self.conf_tiers.is_empty() {
            return Err(MakerError::Config("conf_tiers must not be empty".into()));
        }
        let mut prev_max = 0u64;
        let mut prev_conf = 0u32;
        for t in &self.conf_tiers {
            if t.max_payout_lamports <= prev_max {
                return Err(MakerError::Config(
                    "conf_tiers.max_payout_lamports must be strictly increasing".into(),
                ));
            }
            if t.confirmations < prev_conf {
                return Err(MakerError::Config(
                    "conf_tiers.confirmations must be monotonically non-decreasing".into(),
                ));
            }
            let floor = min_conf_tier(t.max_payout_lamports);
            if t.confirmations < floor {
                return Err(MakerError::Config(format!(
                    "conf_tier for max_payout={} has confirmations={} below Section 10.3 floor {}",
                    t.max_payout_lamports, t.confirmations, floor
                )));
            }
            prev_max = t.max_payout_lamports;
            prev_conf = t.confirmations;
        }
        let max_floor = min_conf_tier(self.max_payout_lamports);
        if self.confirmations_for(self.max_payout_lamports) < max_floor {
            return Err(MakerError::Config(format!(
                "confirmations_for(max_payout_lamports={}) is below Section 10.3 floor {max_floor}",
                self.max_payout_lamports
            )));
        }
        if self.announced_endpoints.is_empty() {
            return Err(MakerError::Config(
                "announced_endpoints must not be empty".into(),
            ));
        }
        for ep in &self.announced_endpoints {
            validate_endpoint_url(ep, self.allow_private_urls).map_err(|e| {
                MakerError::Config(format!("invalid announced_endpoint {ep:?}: {e}"))
            })?;
        }
        for ep in &self.solana_rpc_urls {
            validate_endpoint_url(ep, self.allow_private_urls)
                .map_err(|e| MakerError::Config(format!("invalid solana_rpc_url {ep:?}: {e}")))?;
        }
        if let Some(url) = &self.reference_feed_url {
            validate_endpoint_url(url, self.allow_private_urls).map_err(|e| {
                MakerError::Config(format!("invalid reference_feed_url {url:?}: {e}"))
            })?;
        }
        if let Some(url) = &self.jito_bundle_url {
            validate_endpoint_url(url, self.allow_private_urls)
                .map_err(|e| MakerError::Config(format!("invalid jito_bundle_url {url:?}: {e}")))?;
        }
        if let Some(pk) = &self.jito_tip_pubkey {
            Pubkey::from_base58(pk)
                .map_err(|e| MakerError::Config(format!("invalid jito_tip_pubkey {pk:?}: {e}")))?;
        }
        if !self.wallet_rpc_urls.is_empty() {
            if self.ephemeral_wallet_rpc_urls.is_empty()
                || self.ephemeral_wallet_rpc_urls.len() != self.wallet_rpc_urls.len()
            {
                return Err(MakerError::Config(
                    "ephemeral_wallet_rpc_urls must be non-empty and match wallet_rpc_urls 1:1 to isolate ephemeral view/sweep wallets from the main sending wallet".into(),
                ));
            }
            let norm = |s: &str| s.trim().trim_end_matches('/').to_ascii_lowercase();
            let mut main_set = std::collections::BTreeSet::new();
            for u in &self.wallet_rpc_urls {
                validate_endpoint_url(u, true).map_err(|e| {
                    MakerError::Config(format!("invalid wallet_rpc_url {u:?}: {e}"))
                })?;
                main_set.insert(norm(u));
            }
            for u in &self.ephemeral_wallet_rpc_urls {
                validate_endpoint_url(u, true).map_err(|e| {
                    MakerError::Config(format!("invalid ephemeral_wallet_rpc_url {u:?}: {e}"))
                })?;
                if main_set.contains(&norm(u)) {
                    return Err(MakerError::Config(format!(
                        "ephemeral_wallet_rpc_url {u:?} must be strictly disjoint from wallet_rpc_urls"
                    )));
                }
            }
        }
        if dirs_equal_or_nested(&self.data_dir, &self.head_dir)? {
            return Err(MakerError::Config(
                "head_dir must be separate and non-nested from data_dir for WAL anti-rollback"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Selects the required confirmation count for `payout_amount`, never below
    /// `ESCROW_ED25519.md` Section 10.3 floor.
    pub fn confirmations_for(&self, payout_amount: u64) -> u32 {
        let floor = min_conf_tier(payout_amount);
        for t in &self.conf_tiers {
            if payout_amount <= t.max_payout_lamports {
                return t.confirmations.max(floor);
            }
        }
        self.conf_tiers
            .last()
            .map(|t| t.confirmations)
            .unwrap_or(60)
            .max(floor)
    }
}
