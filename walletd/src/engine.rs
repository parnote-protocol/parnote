// SPDX-License-Identifier: AGPL-3.0-or-later
//! The real swap engine: `parnote-ffi-common`'s `CommonClient` and
//! `CommonSwapSession` (the same driver as the mobile and browser wallets),
//! wired to walletd's own transport, clock, WAL and Zephyr backend.
//!
//! - HTTP: [`HttpClient`] as `HostHttpTransportCallback` (Solana RPC legs and
//!   the maker API through Tor; the SDK has no network stack of its own in
//!   this build).
//! - Escrow transactions are built, signed with a fresh `recent_blockhash`
//!   (never a durable nonce) and broadcast inside `CommonSwapSession::step`.
//! - WAL and anti-rollback head: [`FileWalStore`] under `walletd/swaps/`.
//! - Key indices and burned keys: files under `walletd/swaps/`.
//! - Zephyr: [`WalletBridge`] over the configured [`ZephyrWalletBackend`].
//! - Pins: the `v0.1.0-devnet-rc2` profile ([`crate::profile`]); the SDK
//!   verifies both program ELFs against the chain before the first swap.
//!
//! Lifecycle of one job (taker side, `MAKER_API.md` Sections 2, 3, 5, 6):
//! verify the maker's signed announcement, re-check the firm quote against
//! the confirmed summary, reserve a swap key index, build the offer, solve
//! the maker's proof of work, `POST /swap/init`, check the terms, prove the
//! swap keys, `check_agreed_terms` on the quorum clocks, `POST
//! /swap/confirm`, open the durable session, then step it to a terminal
//! outcome (open, lock, ready, claim or refund, sweep, settle). A sidecar
//! file per swap lets a restarted walletd resume the session from its WAL.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use parnote_ffi_common::callbacks::{HostClockCallback, HostHttpTransportCallback, HostWalHeadStore};
use parnote_ffi_common::client::CommonClient;
use parnote_ffi_common::error::{CommonError, CommonResult};
use parnote_ffi_common::session::CommonSwapSession;
use parnote_ffi_common::types::{
    CommonClientConfig, CommonCreateSwapParams, CommonEndpointConfig, CommonEscrowIxKind, CommonOpeningKind,
    CommonResumeSwapParams, CommonRole, CommonStepResult, CommonSwapAction, CommonSwapOutcome, CommonT0Profile,
};
use parnote_sdk_core::hex;
use parnote_sdk_core::mirror::registry::MakerAnnouncement;
use parnote_sdk_core::solana::pubkey::Pubkey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::Network;
use crate::error::ErrorCode;
use crate::executor::{EngineCtx, EngineEvent, EscrowState, ExecFailure, IxKind, Outcome, Phase, SwapEngine, SwapJob};
use crate::http::{HttpClient, HttpError};
use crate::negotiate::{self, TakerOffer};
use crate::profile;
use crate::wal::FileWalStore;
use crate::zephyr::{WalletBridge, ZephyrWalletBackend};

/// One Solana RPC leg.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaRpc {
    /// `https://<dns name>` (Devnet HTTPS over Tor) or `http://<onion>`.
    pub url: String,
    /// The organisation running it; quorum reads need two distinct operators.
    pub operator_id: String,
    #[serde(default = "default_rps")]
    pub rps_cap: u32,
    /// Optional bearer token (kept in the `0600` policy file only; wiped on
    /// drop, never printed).
    #[serde(default)]
    pub bearer_token: Option<crate::config::Secret>,
}

fn default_rps() -> u32 {
    8
}

impl core::fmt::Debug for SolanaRpc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SolanaRpc")
            .field("url", &self.url)
            .field("operator_id", &self.operator_id)
            .field("rps_cap", &self.rps_cap)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Engine inputs.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub network: Network,
    pub solana_rpc: Vec<SolanaRpc>,
    /// Maker key (base58) to its API base URL.
    pub makers: std::collections::BTreeMap<String, String>,
    /// `walletd/swaps/` (`0700`).
    pub swaps_dir: PathBuf,
    /// Pause between steps while the engine waits.
    pub step_interval: Duration,
}

impl EngineConfig {
    /// Distinct operators among the legs.
    pub fn operators(&self) -> usize {
        let mut ops: Vec<&str> = self.solana_rpc.iter().map(|e| e.operator_id.as_str()).collect();
        ops.sort_unstable();
        ops.dedup();
        ops.len()
    }
}

/// Device clock for the SDK (sleep-inclusive monotonic time is approximated
/// by `Instant`, which the SDK only uses for the refund timer floor).
#[derive(Debug)]
struct SysClock {
    origin: Instant,
}

impl HostClockCallback for SysClock {
    fn device_utc(&self) -> CommonResult<i64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .map_err(|_| CommonError::Other { message: "clock before 1970".into() })
    }

    fn monotonic_ms(&self) -> CommonResult<u64> {
        Ok(self.origin.elapsed().as_millis() as u64)
    }
}

/// The resume record next to a swap's WAL (`<swap_id>.job.json`, `0600`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    pub v: u64,
    pub intent_id: String,
    pub swap_id: String,
    pub role: String,
    pub key_index: u32,
    pub t0_profile: String,
    pub summary: Value,
    pub summary_digest: String,
    pub quote: Value,
    pub escrow_pda: String,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    pub announcement_hash: String,
    pub announcement_sig: String,
    pub done: bool,
}

/// The engine.
pub struct FfiSwapEngine {
    http: Arc<HttpClient>,
    zephyr: Option<Arc<dyn ZephyrWalletBackend>>,
    cfg: EngineConfig,
    wal: Arc<FileWalStore>,
    client: Mutex<Option<([u8; 32], Arc<CommonClient>)>>,
    clock: OnceLock<Arc<SysClock>>,
}

impl core::fmt::Debug for FfiSwapEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiSwapEngine")
            .field("cfg", &self.cfg)
            .field("zephyr", &self.zephyr.as_ref().map(|z| z.name()))
            .finish_non_exhaustive()
    }
}

fn fail(code: ErrorCode, reason: impl Into<String>) -> ExecFailure {
    ExecFailure::new(code, reason)
}

/// A short reason token for an SDK error (the message is never forwarded
/// whole: it may name endpoints).
fn sdk_reason(stage: &str, e: &CommonError) -> String {
    let kind = match e {
        CommonError::Encoding { .. } => "encoding",
        CommonError::Crypto { .. } => "crypto",
        CommonError::Refused { .. } => "refused",
        CommonError::NotYet { .. } => "not_yet",
        CommonError::Rpc { .. } => "rpc",
        CommonError::NoEndpoint { .. } => "no_endpoint",
        CommonError::Quorum { .. } => "quorum",
        CommonError::Mirror { .. } => "mirror",
        CommonError::Wal { .. } => "wal",
        CommonError::Wallet { .. } => "wallet",
        CommonError::Renegotiate { .. } => "renegotiate",
        CommonError::Prover { .. } => "prover",
        CommonError::Config { .. } => "config",
        CommonError::Other { .. } => "other",
    };
    format!("{stage}_{kind}")
}

/// Errors after which another step can succeed.
fn transient(e: &CommonError) -> bool {
    matches!(
        e,
        CommonError::Rpc { .. }
            | CommonError::NoEndpoint { .. }
            | CommonError::Quorum { .. }
            | CommonError::NotYet { .. }
            | CommonError::Wallet { .. }
            | CommonError::Mirror { .. }
    )
}

fn ix_kind(k: CommonEscrowIxKind) -> IxKind {
    match k {
        CommonEscrowIxKind::OpenSwapPublic => IxKind::OpenSwapPublic,
        CommonEscrowIxKind::SetReady => IxKind::SetReady,
        CommonEscrowIxKind::Claim => IxKind::Claim,
        CommonEscrowIxKind::Refund => IxKind::Refund,
        CommonEscrowIxKind::Punish => IxKind::Punish,
        CommonEscrowIxKind::CancelMutual => IxKind::CancelMutual,
        CommonEscrowIxKind::CloseUnfunded => IxKind::CloseUnfunded,
        CommonEscrowIxKind::SettlePublic => IxKind::SettlePublic,
        CommonEscrowIxKind::CloseSettledState => IxKind::CloseSettledState,
        _ => IxKind::Other,
    }
}

fn phase_of(k: IxKind) -> Phase {
    match k {
        IxKind::OpenSwapPublic => Phase::Opening,
        IxKind::SetReady => Phase::Waiting,
        IxKind::Claim | IxKind::Punish => Phase::Claiming,
        IxKind::Refund | IxKind::CancelMutual | IxKind::CloseUnfunded => Phase::Refunding,
        IxKind::SettlePublic | IxKind::CloseSettledState => Phase::Settling,
        IxKind::Other => Phase::Waiting,
    }
}

/// The taker's outcome of an SDK outcome; `None` keeps stepping.
fn outcome_of(o: CommonSwapOutcome, role: CommonRole) -> Option<Outcome> {
    use CommonSwapOutcome as O;
    Some(match (o, role) {
        (O::AliceGotTarget, CommonRole::Alice) | (O::BobGotSol, CommonRole::Bob) => Outcome::Completed,
        (O::AliceGotSol, CommonRole::Alice) | (O::BobSweptBack, CommonRole::Bob) => Outcome::Refunded,
        (O::BobNeverLocked, CommonRole::Alice) => Outcome::Refunded,
        (O::AlicePunished, _) => Outcome::Punished,
        (O::NeverOpened, _) | (O::Renegotiate, _) => Outcome::NeverOpened,
        // The counterparty's outcome as seen from the other role.
        (O::AliceGotTarget, CommonRole::Bob) => Outcome::Completed,
        (O::BobGotSol, CommonRole::Alice) => Outcome::Completed,
        (O::AliceGotSol, CommonRole::Bob) | (O::BobSweptBack, CommonRole::Alice) => Outcome::Refunded,
        (O::BobNeverLocked, CommonRole::Bob) => Outcome::NeverOpened,
        (O::Unknown, _) => return None,
    })
}

fn role_name(r: CommonRole) -> &'static str {
    match r {
        CommonRole::Alice => "alice",
        CommonRole::Bob => "bob",
    }
}

fn profile_name(p: CommonT0Profile) -> &'static str {
    match p {
        CommonT0Profile::Standard => "standard",
        CommonT0Profile::MakerBobForSolTaker => "maker_bob",
    }
}

impl FfiSwapEngine {
    pub fn new(
        http: Arc<HttpClient>,
        zephyr: Option<Arc<dyn ZephyrWalletBackend>>,
        cfg: EngineConfig,
        wal: Arc<FileWalStore>,
    ) -> Self {
        FfiSwapEngine { http, zephyr, cfg, wal, client: Mutex::new(None), clock: OnceLock::new() }
    }

    fn sidecar_path(&self, swap_id: &str) -> PathBuf {
        self.cfg.swaps_dir.join(format!("{swap_id}.job.json"))
    }

    fn save_sidecar(&self, s: &Sidecar) -> Result<(), ExecFailure> {
        let bytes = serde_json::to_vec_pretty(s).map_err(|_| fail(ErrorCode::Internal, "sidecar_encode"))?;
        crate::paths::write_private_atomic(&self.sidecar_path(&s.swap_id), &bytes)
            .map_err(|_| fail(ErrorCode::Internal, "sidecar_write"))
    }

    /// The SDK client for `seed` (built once per seed; verifies the pins).
    fn client(&self, seed: &[u8; 64]) -> Result<Arc<CommonClient>, ExecFailure> {
        if self.cfg.network != Network::Devnet {
            return Err(fail(ErrorCode::State, "mainnet_engine_not_available"));
        }
        if self.cfg.operators() < 2 {
            return Err(fail(ErrorCode::State, "solana_rpc_needs_two_operators"));
        }
        let fp: [u8; 32] = Sha256::digest(seed).into();
        let mut g = self.client.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((f, c)) = g.as_ref()
            && *f == fp
        {
            return Ok(c.clone());
        }
        self.http.net().require_ready().map_err(|_| fail(ErrorCode::TorDown, "tor_not_ready"))?;
        let path = |n: &str| Some(self.cfg.swaps_dir.join(n).display().to_string());
        let cfg = CommonClientConfig {
            endpoints: self
                .cfg
                .solana_rpc
                .iter()
                .map(|e| CommonEndpointConfig {
                    url: e.url.clone(),
                    wss_url: None,
                    operator_id: e.operator_id.clone(),
                    caps: vec!["quorum".into(), "bulk".into()],
                    rps_cap: e.rps_cap,
                    daily_budget: None,
                    monthly_budget: None,
                    bearer_token: e.bearer_token.as_ref().map(|t| t.expose().to_owned()),
                })
                .collect(),
            registry_url: None,
            registry_signer_pubkey: None,
            safety_allow_registry: false,
            allow_private_urls: false,
            http_timeout_ms: 60_000,
            rent_ttl_ms: 0,
            max_cache_entries: 0,
            burned_keys_path: path("burned_keys.bin"),
            key_allocator_path: path("key_allocator.json"),
        };
        let clock = self.clock.get_or_init(|| Arc::new(SysClock { origin: Instant::now() })).clone();
        let http: Arc<dyn HostHttpTransportCallback> = self.http.clone();
        if !cfg!(feature = "devnet") {
            // Refused before the seed is copied anywhere (the SDK's
            // non-Devnet stub would drop the copy without wiping it).
            return Err(fail(ErrorCode::State, "devnet_engine_not_built"));
        }
        // The one copy of the seed handed over: `parnote-ffi-common` takes the
        // Vec by value and zeroizes it (`wallet_root_from_mnemonic_or_bytes`).
        let c = CommonClient::new_devnet(
            None,
            String::new(),
            Some(seed.to_vec()),
            cfg,
            profile::devnet_pins(),
            Some(clock),
            Some(http),
            None,
            None,
        )
        .map_err(|e| match e {
            CommonError::Config { .. } if !cfg!(feature = "devnet") => {
                fail(ErrorCode::State, "devnet_engine_not_built")
            }
            other => self.net_or(ErrorCode::Internal, sdk_reason("client_init", &other)),
        })?;
        c.set_host_wal_storage(self.wal.clone()).map_err(|e| fail(ErrorCode::Internal, sdk_reason("wal", &e)))?;
        let c = Arc::new(c);
        *g = Some((fp, c.clone()));
        Ok(c)
    }

    /// `E_TOR_DOWN` when Tor dropped, else `code` with `reason`.
    fn net_or(&self, code: ErrorCode, reason: String) -> ExecFailure {
        match self.http.net().require_ready() {
            Err(_) => fail(ErrorCode::TorDown, reason),
            Ok(()) => fail(code, reason),
        }
    }

    fn maker_base(&self, maker: &str) -> Result<&str, ExecFailure> {
        self.cfg.makers.get(maker).map(String::as_str).ok_or_else(|| fail(ErrorCode::Bounds, "unknown_maker"))
    }

    fn maker_json(&self, method: &str, url: &str, body: Option<&Value>) -> Result<Value, ExecFailure> {
        let r = match body {
            Some(b) => self.http.post_json(url, b.to_string().as_bytes()),
            None => self.http.get(url),
        };
        let r = r.map_err(|e| match e {
            HttpError::Refused(w) if w.code == ErrorCode::TorDown => fail(ErrorCode::TorDown, "tor_not_ready"),
            other => fail(ErrorCode::MakerUnreachable, format!("{method}_{}", other.reason())),
        })?;
        if r.status != 200 {
            return Err(fail(ErrorCode::MakerUnreachable, format!("{method}_http_{}", r.status)));
        }
        let text = core::str::from_utf8(&r.body)
            .map_err(|_| fail(ErrorCode::MakerUnreachable, format!("{method}_not_utf8")))?;
        crate::frame::parse_strict(text)
            .map_err(|_| fail(ErrorCode::MakerUnreachable, format!("{method}_not_strict_json")))
    }

    /// Fetches and verifies the maker's signed announcement; returns its
    /// SHA-256 and signature (hex).
    fn announcement(&self, base: &str, maker: &str, now_utc: i64) -> Result<(String, String), ExecFailure> {
        let v = self.maker_json("announcement", &format!("{base}/announcement"), None)?;
        let hx = v
            .get("announcement_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail(ErrorCode::MakerUnreachable, "announcement_hex_missing"))?;
        let bytes = hex::decode(&hx.to_ascii_lowercase())
            .map_err(|_| fail(ErrorCode::MakerUnreachable, "announcement_not_hex"))?;
        let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).map_err(|_| fail(ErrorCode::Internal, "pin"))?;
        let a = MakerAnnouncement::verify(&bytes, &prog, profile::ESCROW_FEE_BPS, now_utc)
            .map_err(|_| fail(ErrorCode::QuoteStale, "announcement_does_not_verify"))?;
        if a.maker_key.to_base58() != maker {
            return Err(fail(ErrorCode::QuoteStale, "announcement_maker_key_mismatch"));
        }
        let sig = hex::encode(&bytes[bytes.len() - 64..]);
        Ok((hex::encode(&Sha256::digest(&bytes)), sig))
    }

    fn negotiate_and_open(
        &self,
        job: &SwapJob,
        seed: &[u8; 64],
        zephyr: &Arc<dyn ZephyrWalletBackend>,
        ctx: &mut dyn EngineCtx,
    ) -> Result<(Arc<CommonClient>, CommonSwapSession, CommonRole, Sidecar), ExecFailure> {
        let now_s = ctx.now_ms() / 1000;
        let cx = crate::quote::QuoteSigContext::for_network(self.cfg.network)
            .ok_or_else(|| fail(ErrorCode::State, "mainnet_engine_not_available"))?;
        let q =
            negotiate::check_quote(&job.quote, &job.summary, now_s, &cx).map_err(|r| fail(ErrorCode::QuoteStale, r))?;
        let base = self.maker_base(&q.maker_key)?.to_owned();
        ctx.event(EngineEvent::Phase(Phase::Negotiating, "maker_announcement".into()));
        let (ann_hash, ann_sig) = self.announcement(&base, &q.maker_key, now_s as i64)?;
        ctx.event(EngineEvent::Phase(Phase::Negotiating, "solana_client".into()));
        let client = self.client(seed)?;
        let (role, profile_, opening) = match q.role {
            "alice" => {
                (CommonRole::Alice, CommonT0Profile::MakerBobForSolTaker, Some(CommonOpeningKind::OpenSwapPublic))
            }
            _ => (CommonRole::Bob, CommonT0Profile::Standard, None),
        };
        let key_index =
            client.allocate_swap_key_index(role).map_err(|e| fail(ErrorCode::Internal, sdk_reason("key_index", &e)))?;
        let abandon = |c: &CommonClient| {
            let _ = c.mark_swap_key_abandoned(role, key_index);
        };
        let r = (|| {
            let auth = client.wallet_swap_auth_address(role, key_index);
            let offer = client.new_swap_offer(role).map_err(|e| fail(ErrorCode::Internal, sdk_reason("offer", &e)))?;
            let tip = zephyr
                .chain_tip()
                .map_err(|e| self.net_or(ErrorCode::NodeUnreachable, format!("zephyr_tip_{}", e.0)))?;
            let o = TakerOffer {
                auth,
                spend_pub_hex: offer.spend_pub_hex.clone(),
                view_pub_hex: offer.view_pub_hex.clone(),
                salt_hex: offer.salt_hex.clone(),
                zeph_height_hint: tip,
                include_oracle_memo: false,
            };
            let (mut body, rh) = negotiate::init_body(&q, &o).map_err(|r| fail(ErrorCode::Internal, r))?;
            ctx.event(EngineEvent::Phase(Phase::Negotiating, "maker_proof_of_work".into()));
            let sol = negotiate::solve_pow(&q.maker_key, &q.pow_nonce_hex, &rh, q.pow_bits)
                .map_err(|r| fail(ErrorCode::Internal, r))?;
            body["pow"]["solution_hex"] = json!(sol);
            ctx.event(EngineEvent::Phase(Phase::Negotiating, "maker_swap_init".into()));
            let init = self.maker_json("swap_init", &format!("{base}/swap/init"), Some(&body))?;
            let now_utc = i64::try_from(ctx.now_ms() / 1000).unwrap_or(i64::MAX);
            let agreed = negotiate::check_init(&init, &q, &o, now_utc).map_err(|r| {
                // Timelocks outside the confirmed offsets are E_DEADLINE,
                // a price outside max_slippage_bps or min_out E_BOUNDS.
                let code = if r.starts_with("terms_t") || r == "terms_windows_not_disjoint" {
                    ErrorCode::Deadline
                } else if r.starts_with("terms_slippage") || r == "terms_output_below_min_out" {
                    ErrorCode::Bounds
                } else {
                    ErrorCode::QuoteStale
                };
                fail(code, r)
            })?;
            let poks = client
                .prove_swap_keys(role, agreed.terms.clone())
                .map_err(|e| fail(ErrorCode::Internal, sdk_reason("prove_keys", &e)))?;
            let token = client
                .check_agreed_terms(role, agreed.terms.clone(), agreed.maker_poks.clone(), profile_, tip)
                .map_err(|e| self.net_or(ErrorCode::Deadline, sdk_reason("check_agreed_terms", &e)))?;
            ctx.event(EngineEvent::Phase(Phase::Negotiating, "maker_swap_confirm".into()));
            let cbody = negotiate::confirm_body(&agreed, &poks).map_err(|r| fail(ErrorCode::Internal, r))?;
            self.maker_json("swap_confirm", &format!("{base}/swap/confirm"), Some(&cbody))?;
            let settle = client.wallet_public_solana_address();
            let target =
                zephyr.receive_address().map_err(|e| fail(ErrorCode::Internal, format!("zephyr_address_{}", e.0)))?;
            let params = CommonCreateSwapParams {
                role,
                terms: agreed.terms.clone(),
                key_index,
                opening,
                t0_profile: profile_,
                target_destination: target,
                settle_destination: settle,
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: None,
                checked_terms_token: token,
                include_oracle_memo: agreed.include_oracle_memo,
                oracle_memo: agreed.oracle_memo.clone(),
            };
            let head: Arc<dyn HostWalHeadStore> = self.wal.clone();
            let session = client
                .open_swap_session(params, Some(head), None)
                .map_err(|e| fail(ErrorCode::Internal, sdk_reason("open_session", &e)))?;
            Ok((session, agreed))
        })();
        let (session, agreed) = match r {
            Ok(x) => x,
            Err(e) => {
                abandon(&client);
                return Err(e);
            }
        };
        let sc = Sidecar {
            v: 1,
            intent_id: job.intent_id.clone(),
            swap_id: agreed.swap_id_hex.clone(),
            role: role_name(role).into(),
            key_index,
            t0_profile: profile_name(profile_).into(),
            summary: job.summary.clone(),
            summary_digest: job.summary_digest.clone(),
            quote: job.quote.clone(),
            escrow_pda: agreed.state_pda.clone(),
            t_ready_deadline: agreed.terms.t_ready_deadline,
            t2: agreed.terms.t2,
            claim_window: agreed.terms.claim_window,
            announcement_hash: ann_hash,
            announcement_sig: ann_sig,
            done: false,
        };
        self.save_sidecar(&sc)?;
        Ok((client, session, role, sc))
    }

    fn resume(
        &self,
        job: &SwapJob,
        seed: &[u8; 64],
    ) -> Result<(Arc<CommonClient>, CommonSwapSession, CommonRole, Sidecar), ExecFailure> {
        let id = job.resume_swap_id.as_deref().unwrap_or("");
        let text =
            std::fs::read_to_string(self.sidecar_path(id)).map_err(|_| fail(ErrorCode::NotFound, "sidecar_missing"))?;
        let sc: Sidecar = serde_json::from_str(&text).map_err(|_| fail(ErrorCode::Internal, "sidecar_schema"))?;
        let zephyr = self.zephyr.clone().ok_or_else(|| fail(ErrorCode::State, "zephyr_backend_unconfigured"))?;
        let client = self.client(seed)?;
        let (role, p) = match sc.role.as_str() {
            "alice" => (CommonRole::Alice, CommonT0Profile::MakerBobForSolTaker),
            _ => (CommonRole::Bob, CommonT0Profile::Standard),
        };
        let params = CommonResumeSwapParams {
            swap_id_hex: sc.swap_id.clone(),
            target_destination: zephyr
                .receive_address()
                .map_err(|e| fail(ErrorCode::Internal, format!("zephyr_address_{}", e.0)))?,
            settle_destination: client.wallet_public_solana_address(),
            t0_profile: p,
            wal_path: String::new(),
            head_path: None,
            settle_shielded: false,
            forbid_main_account_linkage: None,
        };
        let head: Arc<dyn HostWalHeadStore> = self.wal.clone();
        let session = client
            .resume_swap_session(params, Some(head), None)
            .map_err(|e| fail(ErrorCode::Internal, sdk_reason("resume_session", &e)))?;
        Ok((client, session, role, sc))
    }

    /// Steps `session` to a terminal outcome.
    fn drive(
        &self,
        session: &CommonSwapSession,
        role: CommonRole,
        zephyr: &Arc<dyn ZephyrWalletBackend>,
        ctx: &mut dyn EngineCtx,
    ) -> Result<Outcome, ExecFailure> {
        let bridge = WalletBridge(zephyr.clone());
        let mut lock_txid: Option<String> = None;
        let mut errors = 0u32;
        loop {
            let r: CommonResult<CommonStepResult> =
                session.step(Arc::new(bridge.clone()), Some(Arc::new(bridge.clone())));
            let res = match r {
                Ok(res) => {
                    errors = 0;
                    res
                }
                Err(e) if transient(&e) => {
                    errors = errors.saturating_add(1);
                    ctx.event(EngineEvent::Phase(Phase::Waiting, sdk_reason("step_retry", &e)));
                    let backoff = self.cfg.step_interval * errors.min(6);
                    if !ctx.sleep(backoff) {
                        return Err(fail(ErrorCode::Internal, "shutdown_resume_on_restart"));
                    }
                    continue;
                }
                Err(e) => return Err(fail(ErrorCode::Internal, sdk_reason("step", &e))),
            };
            if let Some(t) = &res.lock_tx_hash {
                lock_txid = Some(t.clone());
                ctx.event(EngineEvent::ZephyrLock(t.clone()));
            }
            if let Some(t) = &lock_txid
                && let Ok(Some(c)) = zephyr.tx_confirmations(t)
            {
                ctx.event(EngineEvent::Confirmations(c));
            }
            let mut wait = false;
            match res.action {
                CommonSwapAction::Escrow { kind } => {
                    let k = ix_kind(kind);
                    ctx.event(EngineEvent::Phase(phase_of(k), k.as_str().into()));
                    if let Some(sig) = res.tx_signature_b58 {
                        ctx.event(EngineEvent::EscrowTx(k, sig));
                    }
                }
                CommonSwapAction::Lock | CommonSwapAction::RelayLock => {
                    // The engine locks only once it saw the escrow open.
                    ctx.event(EngineEvent::Inferred(EscrowState::Open));
                    ctx.event(EngineEvent::Phase(Phase::Locking, "zephyr_lock".into()));
                }
                CommonSwapAction::ReconcileLock => {
                    ctx.event(EngineEvent::Phase(Phase::Locking, "reconcile_lock".into()));
                }
                CommonSwapAction::Sweep => {
                    // Alice sweeps after Bob's claim revealed s_b; Bob sweeps
                    // back after Alice's refund revealed s_a.
                    ctx.event(EngineEvent::Inferred(match role {
                        CommonRole::Alice => EscrowState::Claimed,
                        CommonRole::Bob => EscrowState::Refunded,
                    }));
                    ctx.event(EngineEvent::Phase(Phase::Sweeping, "sweep_joint_output".into()));
                    if let Some(t) = res.sweep_tx_hashes.first() {
                        ctx.event(EngineEvent::ZephyrSweep(t.clone()));
                    }
                }
                CommonSwapAction::Done { outcome } => {
                    if let Some(o) = outcome_of(outcome, role) {
                        ctx.event(EngineEvent::Finished(o));
                        return Ok(o);
                    }
                    wait = true;
                }
                CommonSwapAction::NeedsUser { reason } => {
                    return Err(fail(ErrorCode::State, format!("needs_operator_{reason}")));
                }
                CommonSwapAction::Wait { reason } => {
                    ctx.event(EngineEvent::Phase(Phase::Waiting, reason));
                    wait = true;
                }
                CommonSwapAction::Rebroadcast { .. } => {
                    ctx.event(EngineEvent::Phase(Phase::Waiting, "rebroadcast".into()));
                    wait = true;
                }
                CommonSwapAction::Unknown { .. } => wait = true,
            }
            if wait && !ctx.sleep(self.cfg.step_interval) {
                return Err(fail(ErrorCode::Internal, "shutdown_resume_on_restart"));
            }
        }
    }

    fn finish_sidecar(&self, mut sc: Sidecar) {
        sc.done = true;
        let _ = self.save_sidecar(&sc);
    }
}

impl SwapEngine for FfiSwapEngine {
    fn name(&self) -> &'static str {
        "parnote-ffi-common"
    }

    fn execute(&self, job: &SwapJob, seed: &[u8; 64], ctx: &mut dyn EngineCtx) -> Result<Outcome, ExecFailure> {
        let zephyr = self.zephyr.clone().ok_or_else(|| fail(ErrorCode::State, "zephyr_backend_unconfigured"))?;
        let (_client, session, role, sc) = match job.resume_swap_id {
            Some(_) => self.resume(job, seed)?,
            None => self.negotiate_and_open(job, seed, &zephyr, ctx)?,
        };
        ctx.event(EngineEvent::Negotiated {
            swap_id: sc.swap_id.clone(),
            escrow_pda: sc.escrow_pda.clone(),
            t_ready_deadline: sc.t_ready_deadline,
            t2: sc.t2,
            claim_window: sc.claim_window,
            announcement_hash: sc.announcement_hash.clone(),
            announcement_sig: sc.announcement_sig.clone(),
        });
        let r = self.drive(&session, role, &zephyr, ctx);
        if r.is_ok() {
            self.finish_sidecar(sc);
        }
        r
    }

    fn sol_balance(&self, seed: &[u8; 64]) -> Result<(String, u64), String> {
        let c = self.client(seed).map_err(|f| f.reason)?;
        let lamports = c.public_sol_balance(None).map_err(|e| sdk_reason("sol_balance", &e))?;
        Ok((c.wallet_public_solana_address(), lamports))
    }

    fn pending_jobs(&self) -> Vec<SwapJob> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&self.cfg.swaps_dir) else { return out };
        let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        names.sort();
        for p in names {
            let Some(n) = p.file_name().and_then(|n| n.to_str()) else { continue };
            if !n.ends_with(".job.json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            let Ok(sc) = serde_json::from_str::<Sidecar>(&text) else { continue };
            if sc.done || sc.v != 1 {
                continue;
            }
            out.push(SwapJob {
                intent_id: sc.intent_id.clone(),
                summary: sc.summary.clone(),
                summary_digest: sc.summary_digest.clone(),
                quote: sc.quote.clone(),
                resume_swap_id: Some(sc.swap_id.clone()),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_mapping_covers_both_roles() {
        use CommonSwapOutcome as O;
        assert_eq!(outcome_of(O::AliceGotTarget, CommonRole::Alice), Some(Outcome::Completed));
        assert_eq!(outcome_of(O::BobGotSol, CommonRole::Bob), Some(Outcome::Completed));
        assert_eq!(outcome_of(O::AliceGotSol, CommonRole::Alice), Some(Outcome::Refunded));
        assert_eq!(outcome_of(O::BobSweptBack, CommonRole::Bob), Some(Outcome::Refunded));
        assert_eq!(outcome_of(O::AlicePunished, CommonRole::Alice), Some(Outcome::Punished));
        assert_eq!(outcome_of(O::NeverOpened, CommonRole::Bob), Some(Outcome::NeverOpened));
        assert_eq!(outcome_of(O::Unknown, CommonRole::Bob), None);
    }

    #[test]
    fn errors_are_reduced_to_tokens_and_classified() {
        let e = CommonError::Rpc { message: "https://secret.example/?token=x failed".into() };
        assert_eq!(sdk_reason("step", &e), "step_rpc");
        assert!(transient(&e));
        assert!(!transient(&CommonError::Wal { message: String::new() }));
        assert_eq!(phase_of(ix_kind(CommonEscrowIxKind::Claim)), Phase::Claiming);
        assert_eq!(ix_kind(CommonEscrowIxKind::FundSwapFromPool), IxKind::Other);
    }

    #[test]
    fn engine_refuses_mainnet_and_a_single_operator_before_any_network() {
        let t = tempfile::tempdir().unwrap();
        let net = crate::tor::NetMonitor::new(None, Arc::new(crate::clock::ManualClock::new(1)));
        let http = HttpClient::new(net);
        let mk = |network, legs: Vec<SolanaRpc>| {
            FfiSwapEngine::new(
                http.clone(),
                None,
                EngineConfig {
                    network,
                    solana_rpc: legs,
                    makers: Default::default(),
                    swaps_dir: t.path().to_path_buf(),
                    step_interval: Duration::from_millis(1),
                },
                Arc::new(FileWalStore::new(t.path().to_path_buf())),
            )
        };
        let leg = |op: &str| SolanaRpc {
            url: "https://api.devnet.solana.com".into(),
            operator_id: op.into(),
            rps_cap: 8,
            bearer_token: Some(crate::config::Secret::new("t")),
        };
        assert_eq!(
            mk(Network::Mainnet, vec![leg("a"), leg("b")]).sol_balance(&[1; 64]).unwrap_err(),
            "mainnet_engine_not_available"
        );
        assert_eq!(
            mk(Network::Devnet, vec![leg("a"), leg("a")]).sol_balance(&[1; 64]).unwrap_err(),
            "solana_rpc_needs_two_operators"
        );
        // Two operators but Tor not READY: refused before the SDK client exists.
        assert_eq!(mk(Network::Devnet, vec![leg("a"), leg("b")]).sol_balance(&[1; 64]).unwrap_err(), "tor_not_ready");
        assert_eq!(http.request_count(), 0);
        assert!(!format!("{:?}", leg("a")).contains("\"t\""));
        // A job without a Zephyr backend fails closed.
        struct Ctx;
        impl EngineCtx for Ctx {
            fn event(&mut self, _e: EngineEvent) {}
            fn sleep(&mut self, _d: Duration) -> bool {
                false
            }
            fn now_ms(&self) -> u64 {
                0
            }
        }
        let job = SwapJob {
            intent_id: "00".repeat(16),
            summary: json!({}),
            summary_digest: String::new(),
            quote: json!({}),
            resume_swap_id: None,
        };
        let e = mk(Network::Devnet, vec![leg("a"), leg("b")]).execute(&job, &[1; 64], &mut Ctx).unwrap_err();
        assert_eq!(e.reason, "zephyr_backend_unconfigured");
    }

    #[test]
    fn pending_jobs_reads_unfinished_sidecars_only() {
        let t = tempfile::tempdir().unwrap();
        let net = crate::tor::NetMonitor::new(None, Arc::new(crate::clock::ManualClock::new(1)));
        let e = FfiSwapEngine::new(
            HttpClient::new(net),
            None,
            EngineConfig {
                network: Network::Devnet,
                solana_rpc: vec![],
                makers: Default::default(),
                swaps_dir: t.path().to_path_buf(),
                step_interval: Duration::from_millis(1),
            },
            Arc::new(FileWalStore::new(t.path().to_path_buf())),
        );
        let mut sc = Sidecar {
            v: 1,
            intent_id: "01".repeat(16),
            swap_id: "ab".repeat(32),
            role: "alice".into(),
            key_index: 0,
            t0_profile: "maker_bob".into(),
            summary: json!({"pair": "zephyr:ZPH"}),
            summary_digest: "cd".repeat(32),
            quote: json!({}),
            escrow_pda: "x".into(),
            t_ready_deadline: 1,
            t2: 2,
            claim_window: 3,
            announcement_hash: String::new(),
            announcement_sig: String::new(),
            done: false,
        };
        e.save_sidecar(&sc).unwrap();
        let jobs = e.pending_jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].resume_swap_id.as_deref(), Some(sc.swap_id.as_str()));
        sc.done = true;
        e.save_sidecar(&sc).unwrap();
        assert!(e.pending_jobs().is_empty());
    }
}
