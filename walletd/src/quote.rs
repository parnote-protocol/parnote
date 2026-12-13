// SPDX-License-Identifier: AGPL-3.0-or-later
//! Firm quote re-fetch over Tor (`MAKER_API.md` Section 3, `GET /quote`).
//!
//! `swap.prepare` never trusts the quote the GUI saw: walletd fetches the
//! maker's quote itself, through [`NetMonitor::connect_endpoint`] (Tor only;
//! onion, or HTTPS over Tor on Devnet), and checks it against the request
//! and the policy.
//!
//! Fee semantics (`ESCROW_ED25519.md` Sections 2 and 7.2, `ORACLE_AND_MEMO.md`
//! Section 4, `maker/src/pricing.rs`): `deployer_fee =
//! floor(payout_amount * deployer_fee_bps / 10_000)`, paid by Alice (the SOL
//! locker) and only on `Claimed` (refunded to Alice otherwise, to Bob on
//! `Punished`); `claim_stipend` is funded by Alice and disbursed to Bob's
//! claim key inside `set_ready` for his claim fees. Alice's vault therefore
//! holds `payout_amount + deployer_fee + claim_stipend`.
//!
//! Maker authenticity (`Razzer R2 N3`): transport authentication (the onion
//! address, or TLS over Tor on Devnet) is not the only check. Every quote
//! answer carries a `signed_quote` echo, and [`verify_signed_quote`] checks
//! the maker's Ed25519 signature over it with the pinned `maker_key`, binds
//! every echoed field to the quote walletd acts on, and binds the signature
//! to walletd's own pinned deployment ([`QuoteSigContext`]). It runs at
//! `swap.prepare` ([`check_quote`], before the user is asked) and again in
//! the executor (`negotiate::check_quote`, before anything is signed or
//! funded). Any failure is `E_QUOTE_STALE` with a stable reason.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use parnote_sdk_core::consts::MAX_DEPLOYER_FEE_BPS;
use parnote_sdk_core::escrow::deployer_fee;

use crate::config::{Network, Policy};
use crate::endpoint::{self, Endpoint};
use crate::error::{ErrorCode, WireError};
use crate::proto::parse_dec_u64;
use crate::tor::{NetError, NetMonitor};

/// Swap direction (`MAKER_API.md` names; `zph` denotes the target asset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Taker locks `SOL`, receives the asset.
    SolToZph,
    /// Taker sends the asset, receives `SOL`.
    ZphToSol,
}

impl Direction {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sol_to_zph" => Some(Direction::SolToZph),
            "zph_to_sol" => Some(Direction::ZphToSol),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Direction::SolToZph => "sol_to_zph",
            Direction::ZphToSol => "zph_to_sol",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteRequest {
    pub asset: String,
    pub direction: Direction,
    pub amount_in: u64,
    pub maker_key: String,
}

/// The fields of a maker quote walletd relies on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmQuote {
    pub quote_id: String,
    pub maker_key: String,
    pub asset: String,
    pub direction: Direction,
    /// Lamports.
    pub payout_amount: u64,
    /// Target asset atomic units.
    pub target_amount: u64,
    /// Unix seconds.
    pub expires_at: u64,
    pub t0_offset_s: u64,
    pub claim_window_s: u64,
    pub t2_offset_s: u64,
    /// The adapter's compile-time fee tier (`0..=200`); checked by
    /// [`check_quote`].
    pub deployer_fee_bps: u64,
    pub deployer_fee_lamports: u64,
    pub claim_stipend_lamports: u64,
    pub target_min_conf: u64,
    /// The whole strict-parsed answer (the executor needs its PoW challenge
    /// and signed quote echo); `null` for quotes built in tests.
    pub raw: Value,
}

/// Who the taker is in the escrow, and what crosses its SOL account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeSummary {
    /// `payout_amount + deployer_fee + claim_stipend`: what Alice's vault holds.
    pub vault_required: u64,
    /// `"alice"` (`sol_to_zph`, the taker locks SOL) or `"bob"` (`zph_to_sol`).
    pub taker_role: &'static str,
    /// SOL leaving the taker: Alice locks the whole vault.
    pub taker_sol_debit: u64,
    /// SOL reaching the taker: Bob gets `payout_amount` on `Claimed` and the
    /// `claim_stipend` at `set_ready`.
    pub taker_sol_credit: u64,
}

impl FirmQuote {
    /// The fee breakdown, or `None` if `vault_required` overflows `u64`.
    pub fn fee_summary(&self) -> Option<FeeSummary> {
        let vault_required =
            self.payout_amount.checked_add(self.deployer_fee_lamports)?.checked_add(self.claim_stipend_lamports)?;
        Some(match self.direction {
            Direction::SolToZph => {
                FeeSummary { vault_required, taker_role: "alice", taker_sol_debit: vault_required, taker_sol_credit: 0 }
            }
            Direction::ZphToSol => FeeSummary {
                vault_required,
                taker_role: "bob",
                taker_sol_debit: 0,
                // <= vault_required, so it cannot overflow.
                taker_sol_credit: self.payout_amount + self.claim_stipend_lamports,
            },
        })
    }

    pub fn amount_in(&self) -> u64 {
        match self.direction {
            Direction::SolToZph => self.payout_amount,
            Direction::ZphToSol => self.target_amount,
        }
    }

    pub fn amount_out(&self) -> u64 {
        match self.direction {
            Direction::SolToZph => self.target_amount,
            Direction::ZphToSol => self.payout_amount,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "quote_id": self.quote_id,
            "maker_key": self.maker_key,
            "asset": self.asset,
            "direction": self.direction.as_str(),
            "payout_amount": self.payout_amount.to_string(),
            "target_amount": self.target_amount.to_string(),
            "expires_at": self.expires_at,
            "t0_offset_s": self.t0_offset_s,
            "claim_window_s": self.claim_window_s,
            "t2_offset_s": self.t2_offset_s,
            "deployer_fee_bps": self.deployer_fee_bps,
            "deployer_fee_lamports": self.deployer_fee_lamports.to_string(),
            "claim_stipend_lamports": self.claim_stipend_lamports.to_string(),
            "target_min_conf": self.target_min_conf,
        })
    }
}

/// Where firm quotes come from.
pub trait QuoteSource: Send + Sync + core::fmt::Debug {
    fn firm_quote(&self, req: &QuoteRequest) -> Result<FirmQuote, WireError>;
}

/// `GET /quote` against the maker's endpoint, through the Tor gate.
#[derive(Debug)]
pub struct MakerHttpQuoteSource {
    net: Arc<NetMonitor>,
    makers: BTreeMap<String, Endpoint>,
}

/// Largest maker response read (headers plus body).
pub const MAX_RESPONSE: usize = 80 * 1024;

impl MakerHttpQuoteSource {
    /// `makers` comes from [`Policy::maker_endpoints`], already validated
    /// against the network flags.
    pub fn new(net: Arc<NetMonitor>, makers: BTreeMap<String, Endpoint>) -> Self {
        MakerHttpQuoteSource { net, makers }
    }

    /// The path and query of the request (pure, for tests).
    pub fn path_and_query(req: &QuoteRequest) -> String {
        let amount_key = match req.direction {
            Direction::SolToZph => "payout_amount",
            Direction::ZphToSol => "target_amount",
        };
        let asset = req.asset.replace(':', "%3A");
        format!("/quote?direction={}&asset={}&{}={}", req.direction.as_str(), asset, amount_key, req.amount_in)
    }

    /// The request bytes (pure, for tests).
    pub fn request_bytes(ep: &Endpoint, req: &QuoteRequest) -> Vec<u8> {
        endpoint::get_request(ep, &Self::path_and_query(req))
    }
}

impl QuoteSource for MakerHttpQuoteSource {
    fn firm_quote(&self, req: &QuoteRequest) -> Result<FirmQuote, WireError> {
        let ep = self
            .makers
            .get(&req.maker_key)
            .ok_or_else(|| WireError::bounds("maker_id", "unknown_maker", Value::Null))?;
        let mut s = self.net.connect_endpoint(ep).map_err(|e| match e {
            NetError::Refused(w) => w,
            NetError::Unreachable(r) => WireError::new(ErrorCode::MakerUnreachable).with("reason", r),
        })?;
        let unreachable = |r: &str| WireError::new(ErrorCode::MakerUnreachable).with("reason", r);
        s.write_all(&Self::request_bytes(ep, req)).map_err(|_| self.io_failure("write"))?;
        s.flush().map_err(|_| self.io_failure("write"))?;
        // Bounded in size and in total wall-clock time, not only per read.
        let deadline = std::time::Instant::now() + crate::http::TOR_REQUEST_DEADLINE;
        let buf = crate::http::read_bounded(&mut s, MAX_RESPONSE, deadline).map_err(|e| match e {
            crate::http::ReadLimit::TooLarge => unreachable("response_too_large"),
            crate::http::ReadLimit::Deadline => unreachable("deadline_exceeded"),
            crate::http::ReadLimit::Io => self.io_failure("read"),
        })?;
        parse_http_quote(&buf)
    }
}

impl MakerHttpQuoteSource {
    /// An I/O failure is `E_TOR_DOWN` if Tor dropped meanwhile, else
    /// `E_MAKER_UNREACHABLE`.
    fn io_failure(&self, stage: &str) -> WireError {
        match self.net.require_ready() {
            Err(e) => e,
            Ok(()) => WireError::new(ErrorCode::MakerUnreachable).with("reason", format!("{stage}_failed")),
        }
    }
}

#[derive(Deserialize)]
struct WireQuote {
    quote_id: String,
    maker_key: String,
    asset: String,
    direction: String,
    payout_amount: String,
    target_amount: String,
    expires_at: u64,
    t0_offset_s: u64,
    claim_window_s: u64,
    t2_offset_s: u64,
    deployer_fee_bps: u64,
    deployer_fee_lamports: String,
    claim_stipend_lamports: String,
    target_min_conf: u64,
}

/// Parses a raw HTTP/1.1 response holding a `GET /quote` answer.
pub fn parse_http_quote(raw: &[u8]) -> Result<FirmQuote, WireError> {
    let bad = |r: &str| WireError::new(ErrorCode::MakerUnreachable).with("reason", r);
    let (code, body) = endpoint::split_response(raw).map_err(bad)?;
    if code != 200 {
        // 503 (PRICE_STALE, PAUSED) means "no valid quote right now".
        let maker_code = crate::frame::parse_strict(core::str::from_utf8(body).unwrap_or(""))
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.get("code")).cloned().or_else(|| v.get("code").cloned()))
            .unwrap_or(Value::Null);
        let e = if code == 503 {
            WireError::new(ErrorCode::QuoteStale).with("reason", "maker_unavailable")
        } else {
            bad("http_status")
        };
        return Err(e.with("http_status", code as u64).with("maker_code", maker_code));
    }
    let text = core::str::from_utf8(body).map_err(|_| bad("body_not_utf8"))?;
    let v = crate::frame::parse_strict(text).map_err(|_| bad("body_not_strict_json"))?;
    let w: WireQuote = serde_json::from_value(v.clone()).map_err(|_| bad("quote_schema"))?;
    let dec = |s: &str, f: &str| parse_dec_u64(s).ok_or_else(|| bad(&format!("quote_{f}_not_base10")));
    let direction = Direction::parse(&w.direction).ok_or_else(|| bad("quote_direction"))?;
    Ok(FirmQuote {
        quote_id: w.quote_id,
        maker_key: w.maker_key,
        asset: w.asset,
        direction,
        payout_amount: dec(&w.payout_amount, "payout_amount")?,
        target_amount: dec(&w.target_amount, "target_amount")?,
        expires_at: w.expires_at,
        t0_offset_s: w.t0_offset_s,
        claim_window_s: w.claim_window_s,
        t2_offset_s: w.t2_offset_s,
        deployer_fee_bps: w.deployer_fee_bps,
        deployer_fee_lamports: dec(&w.deployer_fee_lamports, "deployer_fee_lamports")?,
        claim_stipend_lamports: dec(&w.claim_stipend_lamports, "claim_stipend_lamports")?,
        target_min_conf: w.target_min_conf,
        raw: v,
    })
}

/// Domain prefix of the maker's quote signature (`maker/src/pricing.rs`
/// `MAKER_QUOTE_DOMAIN`).
pub const MAKER_QUOTE_DOMAIN: &[u8] = b"parnote-maker-quote-v1\x00";

/// Solana Devnet genesis hash (base58).
pub const DEVNET_GENESIS_HASH: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

/// The deployment a maker's quote signature commits to, besides the quote
/// itself. walletd fills it from its own pins, never from the maker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteSigContext {
    /// The maker's `env` (`"dev"` or `"prod"`).
    pub env: &'static str,
    pub cluster_genesis_hash: &'static str,
    pub escrow_program_id: &'static str,
    pub deployer_fee_bps: u16,
}

impl QuoteSigContext {
    /// The pinned context of `network`; `None` on Mainnet, which has no
    /// profile yet (a quote is then refused, never accepted unverified).
    pub fn for_network(network: Network) -> Option<Self> {
        match network {
            Network::Devnet => Some(QuoteSigContext {
                env: "dev",
                cluster_genesis_hash: DEVNET_GENESIS_HASH,
                escrow_program_id: crate::profile::ESCROW_PROGRAM_ID,
                deployer_fee_bps: crate::profile::ESCROW_FEE_BPS,
            }),
            Network::Mainnet => None,
        }
    }
}

/// Verifies the maker's Ed25519 signature (`verify_strict`) over the
/// `signed_quote` echo of a strict-parsed `GET /quote` answer `raw`, with
/// the pinned `maker_key` (base58), exactly as `maker/src/pricing.rs`
/// `sign_quote` builds it: `MAKER_QUOTE_DOMAIN || JCS({ask_e8, asset,
/// bid_e8, cluster_genesis_hash, deployer_fee_bps, direction, env,
/// escrow_program_id, expires_at, maker_key, payout_amount, price_e8,
/// quote_id, target_amount})`, the deployment fields from `cx`.
///
/// Before the signature, every echoed field walletd relies on must equal the
/// answer's own (`quote_id`, `direction`, `asset`, `payout_amount`,
/// `target_amount`, `expires_at`, and `bid_e8` / `ask_e8` / `price_e8` when
/// the answer has them), and the answer's `maker_key`, `escrow_program_id`
/// and `deployer_fee_bps` must match the pins, so an unsigned field can never
/// steer the swap. Returns a stable reason token on failure.
pub fn verify_signed_quote(raw: &Value, maker_key: &str, cx: &QuoteSigContext) -> Result<(), &'static str> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let echo = raw.get("signed_quote").filter(|v| v.is_object()).ok_or("signed_quote_missing")?;
    let es = |k: &str| echo.get(k).and_then(Value::as_str);
    let rs = |k: &str| raw.get(k).and_then(Value::as_str);
    if rs("maker_key") != Some(maker_key) {
        return Err("signed_quote_maker_key_mismatch");
    }
    if rs("escrow_program_id").is_some_and(|p| p != cx.escrow_program_id)
        || raw.get("deployer_fee_bps").and_then(Value::as_u64) != Some(u64::from(cx.deployer_fee_bps))
    {
        return Err("signed_quote_deployment_mismatch");
    }
    for k in ["quote_id", "direction", "asset", "payout_amount", "target_amount"] {
        if es(k).is_none() || es(k) != rs(k) {
            return Err("signed_quote_fields_differ");
        }
    }
    for k in ["bid_e8", "ask_e8", "price_e8"] {
        if es(k).is_none() || raw.get(k).is_some_and(|_| es(k) != rs(k)) {
            return Err("signed_quote_fields_differ");
        }
    }
    let expires_at = echo.get("expires_at").and_then(Value::as_i64).ok_or("signed_quote_fields_differ")?;
    if raw.get("expires_at").and_then(Value::as_i64) != Some(expires_at) {
        return Err("signed_quote_fields_differ");
    }
    let sig: [u8; 64] = es("signature_hex")
        .and_then(|h| parnote_sdk_core::hex::decode_n(h).ok())
        .ok_or("signed_quote_bad_signature")?;
    let pk = parnote_sdk_core::solana::pubkey::Pubkey::from_base58(maker_key)
        .ok()
        .and_then(|k| VerifyingKey::from_bytes(&k.0).ok())
        .ok_or("signed_quote_bad_maker_key")?;
    let payload = json!({
        "ask_e8": es("ask_e8"),
        "asset": es("asset"),
        "bid_e8": es("bid_e8"),
        "cluster_genesis_hash": cx.cluster_genesis_hash,
        "deployer_fee_bps": cx.deployer_fee_bps,
        "direction": es("direction"),
        "env": cx.env,
        "escrow_program_id": cx.escrow_program_id,
        "expires_at": expires_at,
        "maker_key": maker_key,
        "payout_amount": es("payout_amount"),
        "price_e8": es("price_e8"),
        "quote_id": es("quote_id"),
        "target_amount": es("target_amount"),
    });
    let jcs = crate::jcs::to_jcs(&payload).map_err(|_| "signed_quote_not_canonical")?;
    let mut msg = Vec::with_capacity(MAKER_QUOTE_DOMAIN.len() + jcs.len());
    msg.extend_from_slice(MAKER_QUOTE_DOMAIN);
    msg.extend_from_slice(jcs.as_bytes());
    pk.verify_strict(&msg, &Signature::from_bytes(&sig)).map_err(|_| "signed_quote_signature_invalid")
}

/// Test maker key (a fixed seed) and its signer: the counterpart of
/// `maker/src/pricing.rs` `sign_quote`, for unit tests only.
#[cfg(test)]
pub(crate) fn test_maker_sk() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32])
}

/// Base58 of [`test_maker_sk`]'s public key.
#[cfg(test)]
pub(crate) const TEST_MAKER_KEY: &str = "uY46ibBrA5pEsx4z8iiQ6BpNeBuMR6weo4u2ubREB9q";

/// Writes a `signed_quote` echo of `raw` signed by `sk` (Devnet context),
/// as the maker does. `raw` keeps its own fields; the echo copies them.
#[cfg(test)]
pub(crate) fn sign_test_quote(raw: &mut Value, sk: &ed25519_dalek::SigningKey) {
    use ed25519_dalek::Signer;
    let cx = QuoteSigContext::for_network(Network::Devnet).expect("devnet");
    let g = |k: &str, d: &str| raw.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
    let maker_key = parnote_sdk_core::solana::pubkey::Pubkey(sk.verifying_key().to_bytes()).to_base58();
    let mut echo = json!({
        "quote_id": g("quote_id", ""), "direction": g("direction", ""), "asset": g("asset", ""),
        "bid_e8": g("bid_e8", "4966224481"), "ask_e8": g("ask_e8", "5041090935"),
        "price_e8": g("price_e8", "4966224481"), "payout_amount": g("payout_amount", ""),
        "target_amount": g("target_amount", ""), "expires_at": raw["expires_at"].as_i64().unwrap_or(0),
    });
    let payload = json!({
        "ask_e8": echo["ask_e8"], "asset": echo["asset"], "bid_e8": echo["bid_e8"],
        "cluster_genesis_hash": cx.cluster_genesis_hash, "deployer_fee_bps": cx.deployer_fee_bps,
        "direction": echo["direction"], "env": cx.env, "escrow_program_id": cx.escrow_program_id,
        "expires_at": echo["expires_at"], "maker_key": maker_key, "payout_amount": echo["payout_amount"],
        "price_e8": echo["price_e8"], "quote_id": echo["quote_id"], "target_amount": echo["target_amount"],
    });
    let mut msg = MAKER_QUOTE_DOMAIN.to_vec();
    msg.extend_from_slice(crate::jcs::to_jcs(&payload).unwrap().as_bytes());
    echo["signature_hex"] = json!(parnote_sdk_core::hex::encode(&sk.sign(&msg).to_bytes()));
    raw["signed_quote"] = echo;
}

/// Checks a firm quote against the request and the policy, in a fixed order:
/// the maker's signature over the quote ([`verify_signed_quote`], for every
/// quote parsed from a maker answer; `E_QUOTE_STALE`), terms, amount and
/// quote id (`E_QUOTE_STALE`), fee math (`E_QUOTE_STALE`
/// `fee_mismatch` then `fee_overflow`), remaining validity (`E_QUOTE_STALE`),
/// output floor (`E_BOUNDS`), timelock windows (`E_DEADLINE`).
pub fn check_quote(
    req: &QuoteRequest,
    min_out: u64,
    q: &FirmQuote,
    now_ms: u64,
    policy: &Policy,
) -> Result<(), WireError> {
    let stale = |reason: &str| WireError::new(ErrorCode::QuoteStale).with("reason", reason);
    // `raw` is `Value::Null` only for quotes built in-process by unit tests;
    // `parse_http_quote`, the only production constructor, always fills it.
    // The skip exists only in test builds: a non-test build verifies every
    // quote, and a null `raw` fails `verify_signed_quote` there.
    if !(cfg!(test) && q.raw.is_null()) {
        let cx = QuoteSigContext::for_network(policy.network).ok_or_else(|| stale("signed_quote_no_profile"))?;
        verify_signed_quote(&q.raw, &req.maker_key, &cx).map_err(stale)?;
    }
    if q.maker_key != req.maker_key || q.asset != req.asset || q.direction != req.direction {
        return Err(stale("terms_mismatch"));
    }
    if q.amount_in() != req.amount_in {
        return Err(stale("amount_mismatch").with("quoted_in", q.amount_in().to_string()));
    }
    if !is_hex32(&q.quote_id) {
        return Err(stale("bad_quote_id"));
    }
    let expected_fee = u16::try_from(q.deployer_fee_bps)
        .ok()
        .filter(|b| *b <= MAX_DEPLOYER_FEE_BPS)
        .and_then(|b| deployer_fee(q.payout_amount, b).ok());
    if expected_fee != Some(q.deployer_fee_lamports) {
        return Err(stale("fee_mismatch")
            .with("deployer_fee_bps", q.deployer_fee_bps)
            .with("deployer_fee_lamports", q.deployer_fee_lamports.to_string())
            .with("expected_lamports", expected_fee.map(|f| Value::String(f.to_string())).unwrap_or(Value::Null))
            .with("max_bps", MAX_DEPLOYER_FEE_BPS));
    }
    if q.fee_summary().is_none() {
        return Err(stale("fee_overflow"));
    }
    let expires_ms = q.expires_at.saturating_mul(1000);
    if expires_ms < now_ms.saturating_add(policy.quote_min_remaining_ms) {
        return Err(stale("expiring")
            .with("expires_at", q.expires_at)
            .with("now_ms", now_ms)
            .with("min_remaining_ms", policy.quote_min_remaining_ms));
    }
    if q.amount_out() < min_out {
        return Err(WireError::bounds("min_out", "quote_below_min_out", min_out.to_string())
            .with("quoted_out", q.amount_out().to_string()));
    }
    let deadline = |reason: &str| WireError::new(ErrorCode::Deadline).with("reason", reason);
    if q.t0_offset_s < policy.min_t0_offset_s {
        return Err(deadline("t0_too_short").with("t0_offset_s", q.t0_offset_s).with("min", policy.min_t0_offset_s));
    }
    // Never below `SDK_CLAIM_WINDOW_FLOOR` (`1_800` s), whatever the policy says:
    // a maker quoting the bare on-chain `MIN_CLAIM_WINDOW` (`1_200` s) is refused.
    let min_claim_window_s = policy.min_claim_window_s.max(u64::from(parnote_sdk_core::consts::SDK_CLAIM_WINDOW_FLOOR));
    if q.claim_window_s < min_claim_window_s {
        return Err(deadline("claim_window_too_short")
            .with("claim_window_s", q.claim_window_s)
            .with("min", min_claim_window_s));
    }
    let min_t2_offset_s = parnote_sdk_core::swap::rules::min_t2_offset_for_policy(
        q.direction == Direction::ZphToSol,
        i64::try_from(q.t0_offset_s).unwrap_or(i64::MAX),
        u32::try_from(q.target_min_conf).unwrap_or(u32::MAX),
        u32::try_from(q.claim_window_s).unwrap_or(u32::MAX),
    ) as u64;
    if q.t2_offset_s < min_t2_offset_s {
        return Err(deadline("t2_below_policy_minimum")
            .with("t0_offset_s", q.t0_offset_s)
            .with("claim_window_s", q.claim_window_s)
            .with("t2_offset_s", q.t2_offset_s)
            .with("min_t2_offset_s", min_t2_offset_s));
    }
    Ok(())
}

pub fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Serves one programmable quote, but only through the Tor gate, so a
    /// fetch while Tor is down fails exactly as the real source does.
    #[derive(Debug)]
    pub struct GatedQuotes {
        pub net: Arc<NetMonitor>,
        pub next: Mutex<Result<FirmQuote, WireError>>,
        pub fetches: AtomicUsize,
    }

    impl GatedQuotes {
        pub fn new(net: Arc<NetMonitor>, q: FirmQuote) -> Self {
            GatedQuotes { net, next: Mutex::new(Ok(q)), fetches: AtomicUsize::new(0) }
        }

        pub fn set(&self, q: Result<FirmQuote, WireError>) {
            *self.next.lock().unwrap() = q;
        }

        pub fn edit(&self, f: impl FnOnce(&mut FirmQuote)) {
            if let Ok(q) = &mut *self.next.lock().unwrap() {
                f(q);
            }
        }
    }

    impl QuoteSource for GatedQuotes {
        fn firm_quote(&self, _req: &QuoteRequest) -> Result<FirmQuote, WireError> {
            // Same gate as production: no READY, no fetch.
            self.net.require_ready()?;
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.next.lock().unwrap().clone()
        }
    }
}

#[cfg(test)]
pub(crate) fn sample_quote(now_ms: u64) -> FirmQuote {
    FirmQuote {
        quote_id: "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0".into(),
        maker_key: "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(),
        asset: "zephyr:ZPH".into(),
        direction: Direction::SolToZph,
        payout_amount: 1_000_000_000,
        target_amount: 49_786_400_422_025,
        expires_at: now_ms / 1000 + 60,
        t0_offset_s: 3_600,
        claim_window_s: 1_800,
        t2_offset_s: 604_800,
        deployer_fee_bps: 50,
        deployer_fee_lamports: 5_000_000,
        claim_stipend_lamports: 5_000_000,
        target_min_conf: 10,
        raw: Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::tor::RawStatus;
    use crate::tor::mock::MockTor;

    const NOW: u64 = 1_796_350_000_000;
    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    fn req() -> QuoteRequest {
        QuoteRequest {
            asset: "zephyr:ZPH".into(),
            direction: Direction::SolToZph,
            amount_in: 1_000_000_000,
            maker_key: "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(),
        }
    }

    fn http(code: u16, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
            .into_bytes()
    }

    fn quote_body(expires_at: u64) -> String {
        json!({
            "ask_e8": "5041090935", "asset": "zephyr:ZPH", "asset_status": "OK", "bid_e8": "4966224481",
            "claim_stipend_lamports": "5000000", "claim_window_s": 1800, "deployer_fee_bps": 50,
            "deployer_fee_lamports": "5000000", "direction": "sol_to_zph", "escrow_program_id": "x",
            "expires_at": expires_at, "include_oracle_memo_default": true,
            "maker_key": "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4", "payout_amount": "1000000000",
            "price_e8": "4966224481", "quote_id": "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
            "t0_offset_s": 3600, "t2_offset_s": 604800, "target_amount": "49786400422025", "target_min_conf": 10
        })
        .to_string()
    }

    #[test]
    fn test_maker_key_matches_its_seed() {
        let pk = parnote_sdk_core::solana::pubkey::Pubkey(test_maker_sk().verifying_key().to_bytes());
        assert_eq!(pk.to_base58(), TEST_MAKER_KEY);
    }

    #[test]
    fn parses_the_spec_example_response() {
        let q = parse_http_quote(&http(200, &quote_body(1_796_350_120))).unwrap();
        assert_eq!(q.amount_in(), 1_000_000_000);
        assert_eq!(q.amount_out(), 49_786_400_422_025);
        assert_eq!(q.t2_offset_s, 604_800);
    }

    #[test]
    fn http_error_mapping() {
        let e = parse_http_quote(&http(503, r#"{"error":{"code":"PRICE_STALE"}}"#)).unwrap_err();
        assert_eq!((e.code, e.detail["maker_code"].as_str()), (ErrorCode::QuoteStale, Some("PRICE_STALE")));
        let e = parse_http_quote(&http(400, "{}")).unwrap_err();
        assert_eq!(e.code, ErrorCode::MakerUnreachable);
        let e = parse_http_quote(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").unwrap_err();
        assert_eq!(e.detail["reason"], "unsupported_transfer_encoding");
        let e = parse_http_quote(&http(200, &quote_body(1).replace("\"1000000000\"", "\"01\""))).unwrap_err();
        assert_eq!(e.code, ErrorCode::MakerUnreachable);
        let e = parse_http_quote(&http(200, "{\"a\":1,\"a\":2}")).unwrap_err();
        assert_eq!(e.detail["reason"], "body_not_strict_json");
    }

    /// A maker answer signed by the test maker, as `parse_http_quote` sees it.
    fn signed_answer() -> (QuoteRequest, Value) {
        let mut v: Value = serde_json::from_str(&quote_body(1_796_350_120)).unwrap();
        v["maker_key"] = json!(TEST_MAKER_KEY);
        v["escrow_program_id"] = json!(crate::profile::ESCROW_PROGRAM_ID);
        sign_test_quote(&mut v, &test_maker_sk());
        (QuoteRequest { maker_key: TEST_MAKER_KEY.into(), ..req() }, v)
    }

    /// `Razzer R2 N3`: the maker's Ed25519 signature over the quote echo is
    /// verified with the pinned key at `swap.prepare`; a forged, tampered,
    /// foreign-key or missing signature is refused before the user is asked.
    #[test]
    fn check_quote_verifies_the_maker_signature() {
        let p = Policy::default();
        assert_eq!(p.network, Network::Devnet);
        let (r, v) = signed_answer();
        let reason = |v: &Value, r: &QuoteRequest, p: &Policy| {
            let q = parse_http_quote(&http(200, &v.to_string())).unwrap();
            check_quote(r, 1, &q, NOW, p).err().map(|e| (e.code, e.detail["reason"].as_str().unwrap().to_owned()))
        };
        assert_eq!(reason(&v, &r, &p), None, "a genuine signed quote passes");
        let stale = |s: &str| Some((ErrorCode::QuoteStale, s.to_owned()));

        // Tampered signature bytes.
        let mut t = v.clone();
        let mut sig = t["signed_quote"]["signature_hex"].as_str().unwrap().to_owned();
        sig.replace_range(0..2, if &sig[0..2] == "00" { "01" } else { "00" });
        t["signed_quote"]["signature_hex"] = json!(sig);
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_signature_invalid"));
        // Malformed signature.
        t["signed_quote"]["signature_hex"] = json!("zz");
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_bad_signature"));
        // A price the maker never signed, consistently in the answer and the echo.
        let mut t = v.clone();
        t["bid_e8"] = json!("1");
        t["signed_quote"]["bid_e8"] = json!("1");
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_signature_invalid"));
        // An answer field that differs from the signed echo.
        let mut t = v.clone();
        t["target_amount"] = json!("49786400422026");
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_fields_differ"));
        // Signed by another key but claiming the pinned maker.
        let mut t = v.clone();
        sign_test_quote(&mut t, &ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]));
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_signature_invalid"));
        // Missing echo.
        let mut t = v.clone();
        t.as_object_mut().unwrap().remove("signed_quote");
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_missing"));
        // Another escrow deployment or fee tier than the pins.
        let mut t = v.clone();
        t["escrow_program_id"] = json!(crate::profile::POOL_PROGRAM_ID);
        assert_eq!(reason(&t, &r, &p), stale("signed_quote_deployment_mismatch"));
        // A maker other than the one requested (pinned).
        let r2 = QuoteRequest { maker_key: "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(), ..req() };
        assert_eq!(reason(&v, &r2, &p), stale("signed_quote_maker_key_mismatch"));
        // Mainnet has no pinned context: refused, never accepted unverified.
        let pm = Policy { network: Network::Mainnet, ..Policy::default() };
        assert_eq!(reason(&v, &r, &pm), stale("signed_quote_no_profile"));
    }

    #[test]
    fn check_quote_order_and_codes() {
        let p = Policy::default();
        let r = req();
        let good = sample_quote(NOW);
        assert!(check_quote(&r, 1, &good, NOW, &p).is_ok());

        let mut q = good.clone();
        q.maker_key = "x".into();
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "terms_mismatch");
        let mut q = good.clone();
        q.payout_amount += 1;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "amount_mismatch");
        let mut q = good.clone();
        q.expires_at = (NOW + p.quote_min_remaining_ms) / 1000 - 1;
        let e = check_quote(&r, 1, &q, NOW, &p).unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::QuoteStale, Some("expiring")));
        let e = check_quote(&r, good.target_amount + 1, &good, NOW, &p).unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::Bounds, Some("quote_below_min_out")));
        let mut q = good.clone();
        q.t0_offset_s = 60;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().code, ErrorCode::Deadline);
        let mut q = good.clone();
        q.claim_window_s = 10;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "claim_window_too_short");
        // The bare on-chain minimum (1,200 s) is refused even under a laxer policy:
        // SDK_CLAIM_WINDOW_FLOOR (1,800 s) always applies.
        let mut lax = p.clone();
        lax.min_claim_window_s = 600;
        let mut q = good.clone();
        q.claim_window_s = 1_200;
        let e = check_quote(&r, 1, &q, NOW, &lax).unwrap_err();
        assert_eq!(
            (e.detail["reason"].as_str(), e.detail["min"].as_u64()),
            (Some("claim_window_too_short"), Some(1_800))
        );
        q.claim_window_s = 1_800;
        q.t2_offset_s = good.t2_offset_s;
        assert!(check_quote(&r, 1, &q, NOW, &lax).is_ok());
        let mut q = good.clone();
        q.t2_offset_s = q.t0_offset_s + q.claim_window_s;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "t2_below_policy_minimum");
        // Bare-floor quote below the direction-aware policy minimum (7 d for Taker=Alice,
        // 72 h for Maker=Alice) is refused!
        let mut q = good.clone();
        q.t2_offset_s = q.t0_offset_s + q.claim_window_s + parnote_sdk_core::consts::MIN_REFUND_WINDOW as u64;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "t2_below_policy_minimum");
        let mut q_maker_alice = good.clone();
        q_maker_alice.direction = Direction::ZphToSol;
        let r_maker_alice =
            QuoteRequest { direction: Direction::ZphToSol, amount_in: q_maker_alice.target_amount, ..r.clone() };
        q_maker_alice.t2_offset_s = 259_199;
        assert_eq!(
            check_quote(&r_maker_alice, 1, &q_maker_alice, NOW, &p).unwrap_err().detail["reason"],
            "t2_below_policy_minimum"
        );
        q_maker_alice.t2_offset_s = 259_200;
        assert!(check_quote(&r_maker_alice, 1, &q_maker_alice, NOW, &p).is_ok());
    }

    #[test]
    fn http_source_goes_through_the_gate_only() {
        let t = Arc::new(MockTor::default());
        *t.response.lock().unwrap() = http(200, &quote_body(NOW / 1000 + 60));
        let net = NetMonitor::new(Some(t.clone()), Arc::new(ManualClock::new(NOW)));
        net.start();
        let mut makers = BTreeMap::new();
        makers.insert(req().maker_key, Endpoint::onion(ONION, 80).unwrap());
        let src = MakerHttpQuoteSource::new(net.clone(), makers);

        // Not READY: E_TOR_DOWN and zero connection attempts.
        assert_eq!(src.firm_quote(&req()).unwrap_err().code, ErrorCode::TorDown);
        assert_eq!(t.connect_count(), 0);

        t.report(RawStatus::Ready);
        let q = src.firm_quote(&req()).unwrap();
        assert_eq!(q.quote_id, "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0");
        let sent = String::from_utf8(t.written.lock().unwrap()[0].clone()).unwrap();
        assert!(
            sent.starts_with(
                "GET /quote?direction=sol_to_zph&asset=zephyr%3AZPH&payout_amount=1000000000 HTTP/1.1\r\n"
            )
        );
        assert!(sent.contains(&format!("Host: {ONION}\r\n")));

        // Tor dropped mid-lifecycle: refused again, no new attempt.
        t.report(RawStatus::Blocked);
        assert_eq!(src.firm_quote(&req()).unwrap_err().code, ErrorCode::TorDown);
        assert_eq!(t.connect_count(), 1);

        // Unknown maker never reaches the network.
        let mut r = req();
        r.maker_key = "11111111111111111111111111111111".into();
        t.report(RawStatus::Ready);
        assert_eq!(src.firm_quote(&r).unwrap_err().code, ErrorCode::Bounds);
        assert_eq!(t.connect_count(), 1);
    }

    #[test]
    fn fee_math_matches_the_maker_and_the_escrow() {
        let p = Policy::default();
        let r = req();
        // MAKER_API.md Section 3 example: payout 1e9 lamports, 50 bps, fee 5e6.
        let good = sample_quote(NOW);
        assert_eq!(deployer_fee(1_000_000_000, 50).unwrap(), 5_000_000);
        check_quote(&r, 1, &good, NOW, &p).unwrap();
        let f = good.fee_summary().unwrap();
        assert_eq!(
            f,
            FeeSummary {
                vault_required: 1_010_000_000,
                taker_role: "alice",
                taker_sol_debit: 1_010_000_000,
                taker_sol_credit: 0
            }
        );

        // Bob side: the taker receives payout plus the stipend.
        let mut z = good.clone();
        z.direction = Direction::ZphToSol;
        let f = z.fee_summary().unwrap();
        assert_eq!((f.taker_role, f.taker_sol_debit, f.taker_sol_credit), ("bob", 0, 1_005_000_000));
        assert_eq!(f.vault_required, 1_010_000_000);

        // A fee that disagrees with floor(payout * bps / 10000) is stale.
        let mut q = good.clone();
        q.deployer_fee_lamports += 1;
        let e = check_quote(&r, 1, &q, NOW, &p).unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::QuoteStale, Some("fee_mismatch")));
        assert_eq!(e.detail["expected_lamports"], "5000000");
        // So is a tier above the protocol cap, even with matching math.
        let mut q = good.clone();
        q.deployer_fee_bps = 201;
        q.deployer_fee_lamports = deployer_fee(q.payout_amount, 200).unwrap() * 201 / 200;
        assert_eq!(check_quote(&r, 1, &q, NOW, &p).unwrap_err().detail["reason"], "fee_mismatch");
        // Zero fee tier is valid.
        let mut q = good.clone();
        q.deployer_fee_bps = 0;
        q.deployer_fee_lamports = 0;
        check_quote(&r, 1, &q, NOW, &p).unwrap();
        // Floor rounding: 999 lamports at 50 bps is a 4 lamport fee.
        assert_eq!(deployer_fee(999, 50).unwrap(), 4);

        // vault_required overflow.
        let mut q = good.clone();
        q.payout_amount = u64::MAX - 1;
        q.deployer_fee_bps = 0;
        q.deployer_fee_lamports = 0;
        q.claim_stipend_lamports = 2;
        let r2 = QuoteRequest { amount_in: q.payout_amount, ..req() };
        assert_eq!(check_quote(&r2, 1, &q, NOW, &p).unwrap_err().detail["reason"], "fee_overflow");
        assert!(q.fee_summary().is_none());
    }

    #[test]
    fn https_maker_is_reached_over_tor_with_tls() {
        use crate::tor::{NetPolicy, mock::RecordingTls};
        let t = Arc::new(MockTor::default());
        *t.response.lock().unwrap() = http(200, &quote_body(NOW / 1000 + 60));
        let tls = Arc::new(RecordingTls::default());
        let net = NetMonitor::with_policy(
            Some(t.clone()),
            Arc::new(ManualClock::new(NOW)),
            NetPolicy::DevnetHttpsOverTor,
            tls.clone(),
        );
        net.start();
        t.report(RawStatus::Ready);
        let mut makers = BTreeMap::new();
        makers.insert(req().maker_key, Endpoint::parse_url("https://maker-api-dev.parnote.org", true).unwrap());
        let q = MakerHttpQuoteSource::new(net, makers).firm_quote(&req()).unwrap();
        assert_eq!(q.deployer_fee_bps, 50);
        assert_eq!(t.targets.lock().unwrap()[0], ("maker-api-dev.parnote.org".to_owned(), 443));
        assert_eq!(tls.names.lock().unwrap()[0], "maker-api-dev.parnote.org");
        let sent = String::from_utf8(t.written.lock().unwrap()[0].clone()).unwrap();
        assert!(sent.contains("Host: maker-api-dev.parnote.org\r\n"));
    }

    #[test]
    fn oversized_maker_response_is_refused() {
        let t = Arc::new(MockTor::default());
        *t.response.lock().unwrap() = vec![b'a'; MAX_RESPONSE + 10];
        let net = NetMonitor::new(Some(t.clone()), Arc::new(ManualClock::new(NOW)));
        net.start();
        t.report(RawStatus::Ready);
        let mut makers = BTreeMap::new();
        makers.insert(req().maker_key, Endpoint::onion(ONION, 80).unwrap());
        let e = MakerHttpQuoteSource::new(net, makers).firm_quote(&req()).unwrap_err();
        assert_eq!(e.detail["reason"], "response_too_large");
    }
}
