// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration and strict startup validation for `parnote-maker`.
//!
//! All RPC/WSS/wallet endpoints are loaded strictly from external config files
//! or environment variables (zero hardcoded API keys or hostnames).

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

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
    rpc_auth::RpcEndpoint,
};

/// Largest effective half-spread (`half_spread_bps`, plus any reserve-ratio
/// `extra_half_spread_bps`) that keeps the snapped spread within `500 bps`:
/// the outward snap of bid and ask to the 50 bps tick grid can add up to one
/// tick on each side, and `(1 + h) / (1 - h) * 1.005^2 <= 1.05` holds for
/// `h <= ~194 bps` (Phase 3.5b audit R1 `P1-05`).
pub const MAX_EFFECTIVE_HALF_SPREAD_BPS: u16 = 190;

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
/// Hard absolute ceiling for consecutive-sample `RegimeShiftConfirmed` auto-resets (`25% = 2,500 bps`, `SVC-D-03`).
pub const DEFAULT_MAX_REGIME_SHIFT_BPS: u64 = 2_500;
/// Maximum allowed age of a Zephyr daemon pricing record (`pr_timestamp`) in seconds (`SVC-D-03`).
pub const DEFAULT_MAX_PR_AGE_SECS: i64 = 300;
/// Default lower sanity bound on ZPH/SOL price (`0.001 ZPH/SOL`).
pub const DEFAULT_MIN_REFERENCE_PRICE_E8: u64 = 100_000;
/// Default upper sanity bound on ZPH/SOL price (`1_000_000 ZPH/SOL`).
pub const DEFAULT_MAX_REFERENCE_PRICE_E8: u64 = 100_000_000_000_000;

fn default_max_feed_jump_bps() -> u16 {
    DEFAULT_MAX_FEED_JUMP_BPS
}
fn default_max_regime_shift_bps() -> u64 {
    DEFAULT_MAX_REGIME_SHIFT_BPS
}
fn default_max_pr_age_secs() -> i64 {
    DEFAULT_MAX_PR_AGE_SECS
}
fn default_min_reference_price_e8() -> u64 {
    DEFAULT_MIN_REFERENCE_PRICE_E8
}
fn default_max_reference_price_e8() -> u64 {
    DEFAULT_MAX_REFERENCE_PRICE_E8
}
/// Default extra PoW difficulty bits for Tor listener (`Fable S3 H1`).
pub const DEFAULT_POW_BITS_TOR: u8 = 2;
/// Default maximum concurrent pending negotiations per peer subnet bucket (`Carbon S3 M-1`).
pub const DEFAULT_MAX_PENDING_PER_BUCKET: usize = 2;
/// Default minimum SOL reserve floor protecting claim/settle fees from sponsor/quote drains (`Carbon S3 H-3`, `SVC-D-06`).
pub const DEFAULT_MIN_SOL_RESERVE_LAMPORTS: u64 = 100_000_000;
/// Default maximum Zephyr balance staleness before quoting halts (`Fable S3 M3`).
pub const DEFAULT_MAX_BALANCE_STALENESS_SECS: i64 = 60;

fn default_pow_bits_tor() -> u8 {
    DEFAULT_POW_BITS_TOR
}
fn default_max_pending_per_bucket() -> usize {
    DEFAULT_MAX_PENDING_PER_BUCKET
}
fn default_min_sol_reserve_lamports() -> u64 {
    DEFAULT_MIN_SOL_RESERVE_LAMPORTS
}
fn default_max_balance_staleness_secs() -> i64 {
    DEFAULT_MAX_BALANCE_STALENESS_SECS
}
fn default_tick_interval_ms() -> u64 {
    500
}
fn default_jito_tip_lamports() -> u64 {
    10_000
}
fn default_maker_bob_lock_margin_s() -> i64 {
    DEFAULT_MAKER_BOB_LOCK_MARGIN_S
}
fn default_ephemeral_call_timeout_s() -> u64 {
    DEFAULT_EPHEMERAL_CALL_TIMEOUT_S
}

/// Default timeout of one ephemeral-wallet call (`check_lock_output`,
/// `sweep_split_output`): restore + `refresh` + queries took up to 24.6 s live
/// for a fresh hint and longer for an old one (`G3-F19`).
pub const DEFAULT_EPHEMERAL_CALL_TIMEOUT_S: u64 = 180;

/// Default extra seconds the maker adds to `t0` when it is Bob for a
/// `SOL -> ZPH` taker (`G3-F19`). Bob may lock only while
/// `t0 >= now_hi + 3_600` (`MakerBobForSolTaker` floor), so without a margin
/// the lock window closes `negotiation_ttl_s + 120` seconds (165 s on Devnet)
/// after negotiation; the margin widens it to about 13 minutes.
pub const DEFAULT_MAKER_BOB_LOCK_MARGIN_S: i64 = 600;
/// Upper bound of `maker_bob_lock_margin_s` (it delays Alice's refund by the same amount).
pub const MAX_MAKER_BOB_LOCK_MARGIN_S: i64 = 1_800;
/// Browser origin allowed by default on the public HTTP API when `env == "dev"` (`W-3`).
pub const DEV_CORS_ORIGIN: &str = "https://wallet-dev.parnote.org";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfTierConfig {
    pub max_payout_lamports: u64,
    pub confirmations: u32,
}

/// The escrow asset tag of `ZPH`, the asset every maker quotes by default.
pub const ZPH_ASSET: &str = "zephyr:ZPH";

/// One Zephyr asset this maker quotes, announces and settles (Phase 3.5b).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetConfig {
    /// Escrow `asset_chain_tag`: `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS` or `zephyr:ZYS`.
    pub chain_tag: String,
    /// Reference feed of this asset (`mid_price_e8` = whole asset units per
    /// 1 SOL, scaled by 1e8). For `zephyr:ZPH` it defaults to the top-level
    /// `reference_feed_url`; every other asset needs its own feed to quote.
    #[serde(default)]
    pub reference_feed_url: Option<String>,
    /// Hot-wallet floor of this asset (atomic units). For `zephyr:ZPH` it
    /// defaults to `zph_hot_floor_atomic`, otherwise to `0`.
    #[serde(default)]
    pub hot_floor_atomic: Option<u64>,
    /// Per-asset sanity band of the reference `mid_price_e8` (audit R1
    /// Carbon `P2-02`). Each defaults to the top-level
    /// `min_reference_price_e8` / `max_reference_price_e8`.
    #[serde(default)]
    pub min_reference_price_e8: Option<u64>,
    #[serde(default)]
    pub max_reference_price_e8: Option<u64>,
}

fn default_reserve_ratio_assets() -> Vec<String> {
    vec![
        "zephyr:ZSD".into(),
        "zephyr:ZRS".into(),
        "zephyr:ZYS".into(),
    ]
}

/// Optional Zephyr reserve-ratio policy (Phase 3.5b): below `widen_below_bps`
/// the half-spread of the covered assets grows by `extra_half_spread_bps`;
/// below `pause_below_bps` (or when the reserve ratio is unknown) their
/// quotes and new swaps pause with `503 PAUSED`. Open swaps always continue.
/// Ratios are in basis points of the Zephyr reserve ratio (`40_000` = 400%).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReserveRatioPolicy {
    pub widen_below_bps: u64,
    pub extra_half_spread_bps: u16,
    pub pause_below_bps: u64,
    /// Covered assets (default: `zephyr:ZSD`, `zephyr:ZRS`, `zephyr:ZYS`).
    #[serde(default = "default_reserve_ratio_assets")]
    pub assets: Vec<String>,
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
    /// Explicit trusted proxy CIDR ranges (e.g. `127.0.0.1/32`, `10.0.0.0/8`) allowed
    /// to supply `CF-Connecting-IP` when `trust_cloudflare_headers == true` (`Fable S3 H1`).
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Optional dedicated Tor listener bind address (never honors `CF-Connecting-IP`,
    /// applies `+pow_bits_tor` PoW difficulty floor, `Fable S3 H1`).
    #[serde(default)]
    pub tor_bind_addr: Option<String>,
    /// Extra PoW bits required on the dedicated Tor listener (default `2`).
    #[serde(default = "default_pow_bits_tor")]
    pub pow_bits_tor: u8,
    /// Maximum unconfirmed pending negotiations per peer subnet bucket (default `2`, `Carbon S3 M-1`).
    #[serde(default = "default_max_pending_per_bucket")]
    pub max_pending_per_bucket: usize,
    /// Minimum SOL reserve floor protecting active claim/settle fees from sponsor/quote drains
    /// (default `0.1 SOL`, `Carbon S3 H-3`, `SVC-D-06`).
    #[serde(default = "default_min_sol_reserve_lamports")]
    pub min_sol_reserve_lamports: u64,
    /// Maximum age in seconds of the last successful Zephyr balance poll before quoting halts
    /// (default `60 s`, `Fable S3 M3`).
    #[serde(default = "default_max_balance_staleness_secs")]
    pub max_balance_staleness_secs: i64,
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
    /// Hard ceiling above which `RegimeShiftConfirmed` auto-reset is refused even after 3 polls (`bps`, default `2_500` = 25%, `SVC-D-03`).
    #[serde(default = "default_max_regime_shift_bps")]
    pub max_regime_shift_bps: u64,
    /// Maximum allowed age of `pr_timestamp` in reference feed documents (`s`, default `300`, `SVC-D-03`).
    #[serde(default = "default_max_pr_age_secs")]
    pub max_pr_age_secs: i64,
    /// Optional pinned Ed25519 pubkey (64 hex chars) verifying canonical JSON signatures on reference feed samples (`SVC-D-03`).
    #[serde(default)]
    pub reference_feed_signing_pubkey_hex: Option<String>,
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
    /// Extra seconds added to `t0` when the maker is Bob for a `SOL -> ZPH`
    /// taker, widening the lock window (`G3-F19`, `0..=1_800`, default `600`).
    #[serde(default = "default_maker_bob_lock_margin_s")]
    pub maker_bob_lock_margin_s: i64,
    /// Timeout in seconds of one ephemeral-wallet call (`G3-F19`,
    /// `15..=900`, default `180`); hot-wallet calls keep 15 s.
    #[serde(default = "default_ephemeral_call_timeout_s")]
    pub ephemeral_call_timeout_s: u64,
    /// Exact browser origins allowed by CORS on the public HTTP API (`W-3`).
    /// `None` means `["https://wallet-dev.parnote.org"]` when `env == "dev"`
    /// and no origin when `env == "prod"`; `*` is never accepted and
    /// credentials are never allowed.
    #[serde(default)]
    pub cors_allowed_origins: Option<Vec<String>>,
    /// Zephyr assets this maker quotes, announces and settles, each with its
    /// own reference feed, inventory and hot floor (Phase 3.5b). Empty means
    /// `zephyr:ZPH` only (the pre-3.5b behaviour).
    #[serde(default)]
    pub assets: Vec<AssetConfig>,
    /// Optional Zephyr reserve-ratio spread / pause policy (Phase 3.5b).
    #[serde(default)]
    pub reserve_ratio_policy: Option<ReserveRatioPolicy>,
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
            trusted_proxy_cidrs: Vec::new(),
            tor_bind_addr: None,
            pow_bits_tor: DEFAULT_POW_BITS_TOR,
            max_pending_per_bucket: DEFAULT_MAX_PENDING_PER_BUCKET,
            min_sol_reserve_lamports: DEFAULT_MIN_SOL_RESERVE_LAMPORTS,
            max_balance_staleness_secs: DEFAULT_MAX_BALANCE_STALENESS_SECS,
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
            max_regime_shift_bps: DEFAULT_MAX_REGIME_SHIFT_BPS,
            max_pr_age_secs: DEFAULT_MAX_PR_AGE_SECS,
            reference_feed_signing_pubkey_hex: None,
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
            maker_bob_lock_margin_s: DEFAULT_MAKER_BOB_LOCK_MARGIN_S,
            ephemeral_call_timeout_s: DEFAULT_EPHEMERAL_CALL_TIMEOUT_S,
            cors_allowed_origins: None,
            assets: Vec::new(),
            reserve_ratio_policy: None,
        }
    }

    /// The assets this maker serves, in configured order: `assets`, or
    /// `[zephyr:ZPH]` when it is empty. The `zephyr:ZPH` row inherits the
    /// top-level `reference_feed_url` and `zph_hot_floor_atomic` when unset.
    pub fn effective_assets(&self) -> Vec<AssetConfig> {
        let rows = if self.assets.is_empty() {
            vec![AssetConfig {
                chain_tag: ZPH_ASSET.into(),
                reference_feed_url: None,
                hot_floor_atomic: None,
                min_reference_price_e8: None,
                max_reference_price_e8: None,
            }]
        } else {
            self.assets.clone()
        };
        rows.into_iter()
            .map(|mut a| {
                if a.chain_tag == ZPH_ASSET {
                    if a.reference_feed_url.is_none() {
                        a.reference_feed_url = self.reference_feed_url.clone();
                    }
                    if a.hot_floor_atomic.is_none() {
                        a.hot_floor_atomic = Some(self.zph_hot_floor_atomic);
                    }
                }
                a
            })
            .collect()
    }

    /// The `(min, max)` reference `mid_price_e8` sanity band of `chain_tag`:
    /// the asset's own overrides, else the top-level bounds.
    pub fn reference_price_bounds(&self, chain_tag: &str) -> (u64, u64) {
        let row = self.assets.iter().find(|a| a.chain_tag == chain_tag);
        (
            row.and_then(|a| a.min_reference_price_e8)
                .unwrap_or(self.min_reference_price_e8),
            row.and_then(|a| a.max_reference_price_e8)
                .unwrap_or(self.max_reference_price_e8),
        )
    }

    /// The configured row of `chain_tag` (exact match), if this maker serves it.
    pub fn asset_config(&self, chain_tag: &str) -> Option<AssetConfig> {
        self.effective_assets()
            .into_iter()
            .find(|a| a.chain_tag == chain_tag)
    }

    /// `true` when this maker serves `chain_tag`.
    pub fn serves_asset(&self, chain_tag: &str) -> bool {
        self.asset_config(chain_tag).is_some()
    }

    /// Hot-wallet floor of `chain_tag` in atomic units (`0` when unset).
    pub fn hot_floor_for(&self, chain_tag: &str) -> u64 {
        self.asset_config(chain_tag)
            .and_then(|a| a.hot_floor_atomic)
            .unwrap_or(0)
    }

    /// Exact target-chain wire asset type of a served asset (`ZPH`, `ZSD`, `ZRS`, `ZYS`).
    pub fn wire_asset_for(&self, chain_tag: &str) -> Option<&'static str> {
        if !self.serves_asset(chain_tag) {
            return None;
        }
        parnote_sdk_core::adapters::escrow_ed25519::enabled_asset(chain_tag)
            .ok()
            .map(|a| a.wire_asset)
    }

    /// Effective CORS origin allowlist (`W-3`): the configured list, else the
    /// Devnet wallet origin for `env == "dev"`, else none.
    pub fn effective_cors_origins(&self) -> Vec<String> {
        match &self.cors_allowed_origins {
            Some(list) => list
                .iter()
                .map(|o| o.trim().trim_end_matches('/').to_ascii_lowercase())
                .collect(),
            None if self.env == "dev" => vec![DEV_CORS_ORIGIN.to_string()],
            None => Vec::new(),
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
        Self::from_file_with_rpc_override(path, None)
    }

    /// Loads config from `path`, replaces `solana_rpc_urls` with
    /// `solana_rpc_override` (the in-process `--rpc-file` contents, `C-P2-05`)
    /// when given, and only then validates. This keeps keyed Solana RPC URLs out
    /// of the public config file (which may carry `"solana_rpc_urls": []`).
    pub fn from_file_with_rpc_override(
        path: &std::path::Path,
        solana_rpc_override: Option<Vec<String>>,
    ) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| MakerError::Config(format!("read {}: {e}", path.display())))?;
        let mut cfg: MakerConfig = serde_json::from_str(&raw)
            .map_err(|e| MakerError::Config(format!("parse config: {e}")))?;
        if let Some(urls) = solana_rpc_override {
            cfg.solana_rpc_urls = urls;
        }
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
        if !(0..=MAX_MAKER_BOB_LOCK_MARGIN_S).contains(&self.maker_bob_lock_margin_s) {
            return Err(MakerError::Config(format!(
                "maker_bob_lock_margin_s must be in 0..={MAX_MAKER_BOB_LOCK_MARGIN_S} seconds"
            )));
        }
        if !(15..=900).contains(&self.ephemeral_call_timeout_s) {
            return Err(MakerError::Config(
                "ephemeral_call_timeout_s must be in 15..=900 seconds".into(),
            ));
        }
        for origin in self.effective_cors_origins() {
            if !valid_cors_origin(&origin, self.env == "dev") {
                return Err(MakerError::Config(format!(
                    "cors_allowed_origins entry {origin:?} must be an exact https://host[:port] origin (no path, no '*'; http://localhost only in dev)"
                )));
            }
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
        if self.pow_bits_tor > 16 {
            return Err(MakerError::Config("pow_bits_tor must be <= 16".into()));
        }
        if self.max_pending_per_bucket == 0 {
            return Err(MakerError::Config(
                "max_pending_per_bucket must be >= 1".into(),
            ));
        }
        if !(1..=3_600).contains(&self.max_balance_staleness_secs) {
            return Err(MakerError::Config(
                "max_balance_staleness_secs must be in 1..=3600".into(),
            ));
        }
        for cidr in &self.trusted_proxy_cidrs {
            if parse_cidr(cidr).is_none() {
                return Err(MakerError::Config(format!(
                    "invalid trusted_proxy_cidrs entry {cidr:?}"
                )));
            }
        }
        if self.trust_cloudflare_headers {
            let bind_is_loopback = self
                .bind_addr
                .parse::<SocketAddr>()
                .map(|sa| sa.ip().is_loopback())
                .unwrap_or(false);
            if !bind_is_loopback && self.trusted_proxy_cidrs.is_empty() {
                return Err(MakerError::Config(
                    "trust_cloudflare_headers=true requires loopback bind_addr or explicit trusted_proxy_cidrs".into(),
                ));
            }
        }
        if let Some(ref tor_bind) = self.tor_bind_addr
            && tor_bind.parse::<SocketAddr>().is_err()
        {
            return Err(MakerError::Config(format!(
                "invalid tor_bind_addr {tor_bind:?}"
            )));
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
        if self.half_spread_bps > MAX_EFFECTIVE_HALF_SPREAD_BPS {
            return Err(MakerError::Config(format!(
                "half_spread_bps must be <= {MAX_EFFECTIVE_HALF_SPREAD_BPS} (snapped total spread <= 500 bps)"
            )));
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
        if self.max_regime_shift_bps == 0
            || self.max_regime_shift_bps > 5_000
            || self.max_regime_shift_bps < u64::from(self.max_feed_jump_bps)
        {
            return Err(MakerError::Config(
                "max_regime_shift_bps must be in max_feed_jump_bps..=5000".into(),
            ));
        }
        if !(1..=3_600).contains(&self.max_pr_age_secs) {
            return Err(MakerError::Config(
                "max_pr_age_secs must be in 1..=3600".into(),
            ));
        }
        if let Some(pk_hex) = &self.reference_feed_signing_pubkey_hex {
            let raw = hex::decode(pk_hex).map_err(|_| {
                MakerError::Config("reference_feed_signing_pubkey_hex must be valid hex".into())
            })?;
            if raw.len() != 32 {
                return Err(MakerError::Config(
                    "reference_feed_signing_pubkey_hex must decode to 32 bytes".into(),
                ));
            }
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
        // C-P1-01: Solana RPC URLs may carry `#bearer=<token>`; validate the wire
        // URL and redact every error to `scheme://host[:port]/<redacted>`.
        for raw in &self.solana_rpc_urls {
            let ep = RpcEndpoint::parse(raw)
                .map_err(|e| MakerError::Config(format!("invalid solana_rpc_url: {e}")))?;
            validate_endpoint_url(ep.wire_url(), self.allow_private_urls).map_err(|e| {
                MakerError::Config(format!(
                    "invalid solana_rpc_url {}: {}",
                    ep.redacted(),
                    ep.scrub(&e.to_string())
                ))
            })?;
        }
        if let Some(url) = &self.reference_feed_url {
            self.validate_reference_feed_url("reference_feed_url", url)?;
        }
        if let Some(url) = &self.jito_bundle_url {
            validate_endpoint_url(url, self.allow_private_urls).map_err(|e| {
                MakerError::Config(redacted_url_error("jito_bundle_url", url, &e.to_string()))
            })?;
        }
        self.validate_target_daemon_urls()?;
        self.validate_assets()?;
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
                    MakerError::Config(redacted_url_error("wallet_rpc_url", u, &e.to_string()))
                })?;
                main_set.insert(norm(u));
            }
            for u in &self.ephemeral_wallet_rpc_urls {
                validate_endpoint_url(u, true).map_err(|e| {
                    MakerError::Config(redacted_url_error(
                        "ephemeral_wallet_rpc_url",
                        u,
                        &e.to_string(),
                    ))
                })?;
                if main_set.contains(&norm(u)) {
                    return Err(MakerError::Config(format!(
                        "ephemeral_wallet_rpc_url {} must be strictly disjoint from wallet_rpc_urls",
                        crate::rpc_auth::redact_url(u)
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

    /// Phase 3.5b: every served asset is an enabled row of the SDK asset
    /// table, listed once, with a valid optional feed URL; the reserve-ratio
    /// policy is ordered, keeps the total spread within `500 bps`, and covers
    /// only served Zephyr assets.
    ///
    /// `monero:XMR` (Monero stagenet soak) is served only when all of these
    /// hold: the SDK enables it (a `devnet` build; never a mainnet build),
    /// `env == "dev"`, and it is the only served asset (a Monero maker shares
    /// no wallet RPC or daemon with Zephyr). Every other case fails closed.
    pub fn validate_assets(&self) -> Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for a in &self.assets {
            let row = parnote_sdk_core::adapters::escrow_ed25519::enabled_assets()
                .find(|z| z.chain_tag == a.chain_tag);
            let Some(row) = row else {
                return Err(MakerError::Config(format!(
                    "assets entry {:?} is not an enabled asset (zephyr:ZPH, zephyr:ZSD, zephyr:ZRS, zephyr:ZYS; monero:XMR only in devnet builds)",
                    a.chain_tag
                )));
            };
            if row.single_asset {
                if self.env != "dev" {
                    return Err(MakerError::Config(format!(
                        "{} is served only with env = \"dev\" (Monero stagenet soak)",
                        a.chain_tag
                    )));
                }
                if self.assets.len() != 1 {
                    return Err(MakerError::Config(format!(
                        "{} must be the only served asset (separate wallet RPC and daemons)",
                        a.chain_tag
                    )));
                }
            }
            if !seen.insert(a.chain_tag.clone()) {
                return Err(MakerError::Config(format!(
                    "assets lists {} twice",
                    a.chain_tag
                )));
            }
            let (lo, hi) = self.reference_price_bounds(&a.chain_tag);
            if lo == 0 || lo > hi {
                return Err(MakerError::Config(format!(
                    "{}: must satisfy 0 < min_reference_price_e8 <= max_reference_price_e8",
                    a.chain_tag
                )));
            }
            if let Some(url) = &a.reference_feed_url {
                self.validate_reference_feed_url(
                    &format!("reference_feed_url of {}", a.chain_tag),
                    url,
                )?;
            }
        }
        if let Some(p) = &self.reserve_ratio_policy {
            if p.widen_below_bps == 0 || p.pause_below_bps > p.widen_below_bps {
                return Err(MakerError::Config(
                    "reserve_ratio_policy must satisfy 0 < widen_below_bps and pause_below_bps <= widen_below_bps".into(),
                ));
            }
            if u32::from(self.half_spread_bps) + u32::from(p.extra_half_spread_bps)
                > u32::from(MAX_EFFECTIVE_HALF_SPREAD_BPS)
            {
                return Err(MakerError::Config(format!(
                    "half_spread_bps + reserve_ratio_policy.extra_half_spread_bps must be <= {MAX_EFFECTIVE_HALF_SPREAD_BPS} (snapped total spread <= 500 bps)"
                )));
            }
            if p.assets.is_empty() {
                return Err(MakerError::Config(
                    "reserve_ratio_policy.assets must not be empty".into(),
                ));
            }
            for tag in &p.assets {
                if !tag.starts_with("zephyr:") {
                    return Err(MakerError::Config(format!(
                        "reserve_ratio_policy covers {tag:?}, which has no reserve ratio (Zephyr assets only)"
                    )));
                }
                if !self.serves_asset(tag) {
                    return Err(MakerError::Config(format!(
                        "reserve_ratio_policy covers {tag:?}, which this maker does not serve"
                    )));
                }
            }
        }
        Ok(())
    }

    /// `G3-F2` / `C-P1-04`: `env == "prod"` requires `>= 2` distinct target-chain
    /// daemons (independent `zephyrd` cross-verification); the single-daemon
    /// fallback is permitted only for `env == "dev"`. Duplicate endpoints are
    /// rejected in every environment. Distinctness is decided on a normalized
    /// form (lowercase scheme and host, explicit default port, no trailing `/`).
    pub fn validate_target_daemon_urls(&self) -> Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for raw in &self.target_daemon_urls {
            let key = normalize_daemon_url(raw).ok_or_else(|| {
                MakerError::Config(format!(
                    "invalid target_daemon_url {}",
                    crate::rpc_auth::redact_url(raw)
                ))
            })?;
            if !seen.insert(key) {
                return Err(MakerError::Config(format!(
                    "target_daemon_urls must be distinct: {} is listed twice",
                    crate::rpc_auth::redact_url(raw)
                )));
            }
        }
        if self.env == "prod" && seen.len() < 2 {
            return Err(MakerError::Config(format!(
                "env='prod' requires >= 2 distinct target_daemon_urls (got {}); the single-daemon fallback is dev-only",
                seen.len()
            )));
        }
        Ok(())
    }

    /// Validates a reference price feed URL (`SVC-D-03`):
    /// rejects cleartext `http://` (including `.onion`) unless the host is
    /// loopback (`127.0.0.1`/`::1`/`localhost`), `reference_feed_signing_pubkey_hex`
    /// is configured, or `env == "dev" && allow_private_urls` on a non-onion
    /// internal host.
    pub fn validate_reference_feed_url(&self, field: &str, url: &str) -> Result<()> {
        validate_endpoint_url(url, self.allow_private_urls)
            .map_err(|e| MakerError::Config(redacted_url_error(field, url, &e.to_string())))?;
        let parsed = url::Url::parse(url.trim())
            .map_err(|e| MakerError::Config(redacted_url_error(field, url, &e.to_string())))?;
        if parsed.scheme() == "http" {
            let is_loopback = match parsed.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            let is_onion = parsed
                .host_str()
                .map(|h| {
                    h.trim_end_matches('.')
                        .to_ascii_lowercase()
                        .ends_with(".onion")
                })
                .unwrap_or(false);
            let has_signing_pk = self.reference_feed_signing_pubkey_hex.is_some();
            if is_onion && !has_signing_pk {
                return Err(MakerError::Config(redacted_url_error(
                    field,
                    url,
                    "cleartext http:// .onion price feed requires reference_feed_signing_pubkey_hex",
                )));
            }
            if !is_loopback && !has_signing_pk && !(self.env == "dev" && self.allow_private_urls) {
                return Err(MakerError::Config(redacted_url_error(
                    field,
                    url,
                    "cleartext http:// price feed requires loopback host or reference_feed_signing_pubkey_hex",
                )));
            }
        }
        Ok(())
    }

    /// Parses the optional pinned Ed25519 signing pubkey for reference feeds (`SVC-D-03`).
    pub fn reference_feed_signing_pubkey(&self) -> Result<Option<Pubkey>> {
        let Some(hex_str) = &self.reference_feed_signing_pubkey_hex else {
            return Ok(None);
        };
        let raw = hex::decode(hex_str).map_err(|_| {
            MakerError::Config("reference_feed_signing_pubkey_hex must be valid hex".into())
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            MakerError::Config("reference_feed_signing_pubkey_hex must decode to 32 bytes".into())
        })?;
        Ok(Some(Pubkey(arr)))
    }

    /// Returns `true` iff `peer_ip` is permitted to supply `CF-Connecting-IP`
    /// (`Fable S3 H1`): requires `trust_cloudflare_headers == true` AND either
    /// matching an explicit `trusted_proxy_cidrs` entry or being loopback when
    /// `trusted_proxy_cidrs` is empty.
    pub fn is_trusted_proxy_peer(&self, peer_ip: IpAddr) -> bool {
        if !self.trust_cloudflare_headers {
            return false;
        }
        if self.trusted_proxy_cidrs.is_empty() {
            return peer_ip.is_loopback();
        }
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|c| parse_cidr(c))
            .any(|(net, prefix)| ip_in_cidr(peer_ip, net, prefix))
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

/// Normalized identity of a daemon URL for distinctness checks: lowercase
/// scheme and host, explicit (default) port, path without trailing `/`.
fn normalize_daemon_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") || u.fragment().is_some() {
        return None;
    }
    let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = u.port_or_known_default()?;
    let path = u.path().trim_end_matches('/');
    Some(format!("{}://{host}:{port}{path}", u.scheme()))
}

/// Parses an IPv4/IPv6 CIDR string (`ip/prefix`) or bare IP address (`Fable S3 H1`).
pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let s = raw.trim();
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: IpAddr = ip_s.parse().ok()?;
        let pfx: u8 = pfx_s.parse().ok()?;
        let max_pfx = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if pfx > max_pfx {
            return None;
        }
        Some((ip, pfx))
    } else {
        let ip: IpAddr = s.parse().ok()?;
        let pfx = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Some((ip, pfx))
    }
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V4(b)) => a
            .to_ipv4_mapped()
            .is_some_and(|v4| ip_in_cidr(IpAddr::V4(v4), IpAddr::V4(b), prefix)),
        _ => false,
    }
}

/// Config error naming a URL only as `scheme://host[:port]/<redacted>`.
fn redacted_url_error(field: &str, url: &str, err: &str) -> String {
    let shown = crate::rpc_auth::redact_url(url);
    format!("invalid {field} {shown}: {}", err.replace(url, &shown))
}

/// An exact browser origin: `https://host[:port]` (lowercase, no path, query,
/// userinfo or wildcard), or `http://localhost[:port]` / `http://127.0.0.1[:port]`
/// in dev.
fn valid_cors_origin(origin: &str, dev: bool) -> bool {
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if dev && let Some(r) = origin.strip_prefix("http://") {
        let host = r.split(':').next().unwrap_or("");
        if host != "localhost" && host != "127.0.0.1" {
            return false;
        }
        r
    } else {
        return false;
    };
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !host.starts_with('.')
        && !host.ends_with('.');
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    });
    host_ok && port_ok
}

#[cfg(test)]
mod cors_and_margin_tests {
    use super::*;

    fn base(env: &str) -> MakerConfig {
        let root = std::env::temp_dir().join(format!("parnote-maker-corst-{}", std::process::id()));
        let mut c = MakerConfig::dev_default(
            root.join("data"),
            root.join("head"),
            "11111111111111111111111111111112".into(),
            10,
        );
        c.env = env.into();
        c
    }

    #[test]
    fn w3_cors_defaults_dev_wallet_origin_and_prod_none() {
        assert_eq!(
            base("dev").effective_cors_origins(),
            vec![DEV_CORS_ORIGIN.to_string()]
        );
        assert!(base("prod").effective_cors_origins().is_empty());
        let mut c = base("prod");
        c.cors_allowed_origins = Some(vec!["https://Wallet.Example/".into()]);
        assert_eq!(
            c.effective_cors_origins(),
            vec!["https://wallet.example".to_string()]
        );
    }

    #[test]
    fn w3_cors_origin_validation() {
        for ok in ["https://wallet-dev.parnote.org", "https://a.example:8443"] {
            assert!(valid_cors_origin(ok, false), "{ok}");
        }
        assert!(valid_cors_origin("http://localhost:5173", true));
        assert!(valid_cors_origin("http://127.0.0.1:8080", true));
        for bad in [
            "*",
            "null",
            "http://localhost:5173",
            "http://wallet-dev.parnote.org",
            "https://wallet-dev.parnote.org/path",
            "https://*.parnote.org",
            "https://user@wallet.example",
            "https://wallet.example:0",
            "https://wallet.example:99999",
            "https://",
        ] {
            assert!(!valid_cors_origin(bad, false), "{bad}");
        }
        assert!(!valid_cors_origin("http://evil.example", true));
    }

    #[test]
    fn g3_f19_lock_margin_bounds() {
        let mut c = base("dev");
        assert_eq!(c.maker_bob_lock_margin_s, 600);
        for (m, ok) in [(0, true), (1_800, true), (-1, false), (1_801, false)] {
            c.maker_bob_lock_margin_s = m;
            let r = c.validate();
            if ok {
                assert!(
                    r.as_ref()
                        .err()
                        .is_none_or(|e| !e.to_string().contains("maker_bob_lock_margin_s")),
                    "{m}: {r:?}"
                );
            } else {
                assert!(
                    r.expect_err("out of range")
                        .to_string()
                        .contains("maker_bob_lock_margin_s"),
                    "{m}"
                );
            }
        }
        c.maker_bob_lock_margin_s = 600;
        c.cors_allowed_origins = Some(vec!["*".into()]);
        assert!(
            c.validate()
                .expect_err("wildcard")
                .to_string()
                .contains("cors_allowed_origins")
        );
        // Older config files without the new keys still parse with the defaults.
        let mut v = serde_json::to_value(base("dev")).expect("ser");
        v.as_object_mut()
            .expect("obj")
            .remove("maker_bob_lock_margin_s");
        v.as_object_mut()
            .expect("obj")
            .remove("cors_allowed_origins");
        v.as_object_mut()
            .expect("obj")
            .remove("ephemeral_call_timeout_s");
        let back: MakerConfig = serde_json::from_value(v).expect("de");
        assert_eq!(
            back.ephemeral_call_timeout_s,
            DEFAULT_EPHEMERAL_CALL_TIMEOUT_S
        );
        let mut c = base("dev");
        for (t, ok) in [(15, true), (900, true), (14, false), (901, false)] {
            c.ephemeral_call_timeout_s = t;
            let r = c.validate();
            assert_eq!(
                r.as_ref()
                    .err()
                    .is_some_and(|e| e.to_string().contains("ephemeral_call_timeout_s")),
                !ok,
                "{t}: {r:?}"
            );
        }
        assert_eq!(
            back.maker_bob_lock_margin_s,
            DEFAULT_MAKER_BOB_LOCK_MARGIN_S
        );
        assert!(back.cors_allowed_origins.is_none());
    }
}

#[cfg(test)]
mod daemon_and_rpc_url_tests {
    use super::*;

    fn base() -> MakerConfig {
        let root = std::env::temp_dir().join(format!("parnote-maker-cfgt-{}", std::process::id()));
        let (data, head) = (root.join("data"), root.join("head"));
        std::fs::create_dir_all(&data).expect("mkdir data");
        std::fs::create_dir_all(&head).expect("mkdir head");
        MakerConfig::dev_default(data, head, "11111111111111111111111111111112".into(), 10)
    }

    fn cfg_with(env: &str, daemons: &[&str]) -> MakerConfig {
        MakerConfig {
            env: env.into(),
            target_daemon_urls: daemons.iter().map(|s| s.to_string()).collect(),
            ..base()
        }
    }

    #[test]
    fn prod_rejects_single_daemon() {
        let e = cfg_with("prod", &["https://zephyrd-a.example:17767"])
            .validate_target_daemon_urls()
            .expect_err("prod with 1 daemon");
        assert!(e.to_string().contains(">= 2 distinct"), "{e}");
        let e = cfg_with("prod", &[])
            .validate_target_daemon_urls()
            .expect_err("prod with 0");
        assert!(e.to_string().contains(">= 2 distinct"), "{e}");
    }

    #[test]
    fn prod_rejects_duplicate_daemons_including_trivial_respellings() {
        for pair in [
            ["http://zephyrd:17767", "http://zephyrd:17767"],
            ["http://zephyrd:17767", "HTTP://ZephyrD:17767/"],
            ["https://zephyrd.example", "https://zephyrd.example:443/"],
            ["http://zephyrd.example/", " http://zephyrd.example:80 "],
        ] {
            let e = cfg_with("prod", &pair)
                .validate_target_daemon_urls()
                .expect_err("duplicate daemons");
            assert!(e.to_string().contains("distinct"), "{pair:?}: {e}");
        }
    }

    #[test]
    fn prod_accepts_two_distinct_daemons_and_dev_allows_single() {
        cfg_with(
            "prod",
            &[
                "http://maker-zephyr-gate:17767",
                "http://maker-zephyr-gate-secondary:17767",
            ],
        )
        .validate_target_daemon_urls()
        .expect("2 distinct daemons in prod");
        cfg_with("dev", &["http://maker-zephyr-gate:17767"])
            .validate_target_daemon_urls()
            .expect("dev single-daemon fallback");
        assert!(
            cfg_with("dev", &["http://a:1", "http://A:1/"])
                .validate_target_daemon_urls()
                .is_err()
        );
    }

    #[test]
    fn solana_rpc_bearer_urls_validate_and_errors_are_redacted() {
        let mut cfg = MakerConfig {
            solana_rpc_urls: vec![
                "https://sol-dev.parnote.org/a#bearer=secret-tok".into(),
                "https://rpc.second.example/?api-key=k1".into(),
            ],
            ..base()
        };
        cfg.validate().expect("bearer fragment accepted");
        for bad in [
            "https://sol-dev.parnote.org/a#bearer=",
            "https://sol-dev.parnote.org/a#token=secret-tok",
            "ftp://sol-dev.parnote.org/a?api-key=k1#bearer=secret-tok",
        ] {
            cfg.solana_rpc_urls = vec![bad.into(), "https://rpc.second.example".into()];
            let e = cfg.validate().expect_err(bad).to_string();
            assert!(
                !e.contains("secret-tok") && !e.contains("api-key") && !e.contains("/a"),
                "{e}"
            );
        }
        cfg.solana_rpc_urls = Vec::new();
        cfg.reference_feed_url = Some("ftp://feed.example/x?api-key=k1".into());
        let e = cfg.validate().expect_err("bad feed").to_string();
        assert!(!e.contains("api-key"), "{e}");
    }

    #[test]
    fn rpc_override_replaces_empty_public_list_before_validation() {
        let dir = std::env::temp_dir().join(format!("parnote-maker-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let p = dir.join("maker.json");
        let mut v = serde_json::to_value(base()).expect("ser");
        v["solana_rpc_urls"] = serde_json::json!([]);
        v["reference_feed_url"] =
            serde_json::json!("https://REFERENCE_FEED_PLACEHOLDER.invalid/sol-usd");
        std::fs::write(&p, serde_json::to_vec(&v).expect("json")).expect("write");
        let cfg = MakerConfig::from_file(&p).expect("public-only config validates");
        assert!(cfg.solana_rpc_urls.is_empty());
        let cfg = MakerConfig::from_file_with_rpc_override(
            &p,
            Some(vec![
                "https://sol-dev.parnote.org/a#bearer=secret-tok".into(),
                "https://rpc.second.example".into(),
            ]),
        )
        .expect("override validates");
        assert_eq!(cfg.solana_rpc_urls.len(), 2);
        let e = MakerConfig::from_file_with_rpc_override(
            &p,
            Some(vec!["https://sol-dev.parnote.org/a#bearer=bad tok".into()]),
        )
        .expect_err("bad override")
        .to_string();
        assert!(!e.contains("bad tok"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
