// SPDX-License-Identifier: MIT OR Apache-2.0
//! Stateless helpers exposed to the Worker. Each one forwards to
//! `parnote-sdk-core`, `parnote-ffi-common` (the exact functions the mobile
//! bindings use) or `parnote-oracle-verify`; this module only converts
//! between JSON / bytes and those Rust types.

use parnote_ffi_common::types::{
    CommonLockVerdict, CommonNetwork, CommonSplitAddress, CommonSwapTerms, derive_external_signer_root_checked,
    evaluate_lock_verdict_dual,
};
use parnote_oracle_verify::snapshot::{OracleEnv, PrevSnapshotState, VerificationPolicy, verify_snapshot_raw};
use parnote_sdk_core::{
    keys::external::{DerivationSignatureKind, Network, classify_derivation_signature, derivation_message},
    rpc::max_diverse_legs,
    solana::{
        build::system_transfer_ix,
        message::{Message, Transaction, verify_strict},
        pubkey::Pubkey,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::profile;

/// `ADR-004` chain tag for Zephyr (`"ZPH"`): only for the one-way seed
/// bridges, distinct from the escrow asset tag `"zephyr:ZPH"`.
pub const ADR004_CHAIN_TAG_ZPH: &str = "ZPH";

/// Domain prefix of the signed web build manifest.
pub const MANIFEST_DOMAIN: &[u8] = b"parnote-web-manifest-v1\x00";

fn pk(s: &str) -> Result<Pubkey, String> {
    Pubkey::from_base58(s).map_err(|e| format!("invalid base58 public key: {e}"))
}

// ---------------------------------------------------------------- 8.1 ------

/// The exact Section 8.1 message for `wallet` on the pinned Devnet pool.
pub fn derivation_message_for(wallet_b58: &str) -> Result<Vec<u8>, String> {
    Ok(derivation_message(&pk(wallet_b58)?, Network::Devnet, &pk(profile::POOL_PROGRAM_ID)?))
}

/// Classifies one `signMessage` result: `"raw"`, `"offchain_envelope"` or
/// `"invalid"`.
pub fn classify_signature(wallet_b58: &str, sig: &[u8]) -> Result<&'static str, String> {
    let sig: [u8; 64] = sig.try_into().map_err(|_| "an Ed25519 signature has 64 bytes".to_string())?;
    Ok(match classify_derivation_signature(&pk(wallet_b58)?, &sig, Network::Devnet, &pk(profile::POOL_PROGRAM_ID)?) {
        DerivationSignatureKind::Raw => "raw",
        DerivationSignatureKind::OffchainEnvelope => "offchain_envelope",
        _ => "invalid",
    })
}

/// Outcome of a Section 8.1 root derivation attempt.
#[derive(Debug)]
pub enum ExternalRoot {
    /// The 64-byte root (kept in Rust by the caller, never handed to JS).
    Root(Zeroizing<Vec<u8>>),
    /// Refusal with a machine code and a human explanation.
    Refused { code: &'static str, message: String },
}

/// Section 8.1 setup from two `signMessage` results: off-chain envelope
/// detection first (local-seed fallback), then the shared mobile path
/// (`derive_external_signer_root_checked`: two identical signatures, strict
/// verification, mandatory scrypt passphrase unless the phishable
/// signature-only opt-in is set).
pub fn external_root(
    wallet_b58: &str,
    sig1: &[u8],
    sig2: &[u8],
    passphrase: Option<String>,
    allow_signature_only: bool,
) -> ExternalRoot {
    for s in [sig1, sig2] {
        match classify_signature(wallet_b58, s) {
            Ok("offchain_envelope") => {
                return ExternalRoot::Refused {
                    code: "OFFCHAIN_ENVELOPE",
                    message: "this wallet signs messages inside the Solana off-chain envelope (typical for hardware \
                              wallets), so it cannot hold a Parnote root; create a local recovery phrase instead"
                        .into(),
                };
            }
            Ok("raw") => {}
            Ok(_) => {
                return ExternalRoot::Refused {
                    code: "BAD_SIGNATURE",
                    message: "the wallet signature does not verify for this wallet and message".into(),
                };
            }
            Err(e) => return ExternalRoot::Refused { code: "BAD_SIGNATURE", message: e },
        }
    }
    let pass = passphrase.filter(|p| !p.is_empty());
    if pass.is_none() && !allow_signature_only {
        return ExternalRoot::Refused {
            code: "PASSPHRASE_REQUIRED",
            message: "a wallet-derived root needs a passphrase: a signature alone can be phished by any website".into(),
        };
    }
    match derive_external_signer_root_checked(
        wallet_b58.into(),
        CommonNetwork::Devnet,
        profile::POOL_PROGRAM_ID.into(),
        sig1.to_vec(),
        sig2.to_vec(),
        pass,
        allow_signature_only,
    ) {
        Ok(root) => ExternalRoot::Root(Zeroizing::new(root)),
        Err(e) => {
            let message = e.to_string();
            let code = if sig1 != sig2 { "NON_DETERMINISTIC" } else { "REFUSED" };
            ExternalRoot::Refused { code, message }
        }
    }
}

// ------------------------------------------------------------- quorum ------

/// Fail-closed quorum gate over the endpoints the Worker currently considers
/// live (`[{ "operator_id", "url" }]`): swaps and shielded spends need `>= 2`
/// legs with distinct operators **and** distinct host keys.
pub fn quorum_gate(active_json: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(active_json).map_err(|e| format!("endpoints: {e}"))?;
    let arr = v.as_array().ok_or("endpoints must be an array")?;
    let mut legs = Vec::with_capacity(arr.len());
    let mut host_keys = Vec::new();
    for e in arr {
        let op = e.get("operator_id").and_then(Value::as_str).ok_or("endpoint without operator_id")?;
        let url = e.get("url").and_then(Value::as_str).ok_or("endpoint without url")?;
        parnote_sdk_core::rpc::validate_endpoint_url(url, profile::ALLOW_PRIVATE_URLS).map_err(|e| e.to_string())?;
        host_keys.push(parnote_sdk_core::rpc::host_key(url).map_err(|e| e.to_string())?);
        legs.push((op.to_string(), url.to_string()));
    }
    let diverse = max_diverse_legs(&legs).map_err(|e| e.to_string())?;
    let allowed = diverse >= 2;
    Ok(json!({
        "diverse_legs": diverse,
        "host_keys": host_keys,
        "swaps_allowed": allowed,
        "shielded_spends_allowed": allowed,
        "reason": if allowed { Value::Null } else { Value::String(
            "fewer than 2 RPC legs with distinct operators and distinct registrable domains are active: viewing stays \
             available, every swap and shielded spend is blocked until you add a second independent RPC endpoint".into()) },
    }))
}

/// Splits `https://host/path#bearer=<token>` into the URL and the token (the
/// token is sent only as an `Authorization: Bearer` header, never in a query
/// string); refuses `http://` outside the local end-to-end build.
pub fn split_bearer_url(raw: &str) -> Result<(String, Option<String>), String> {
    let (url, token) = match raw.split_once('#') {
        Some((u, frag)) => {
            let tok = frag.strip_prefix("bearer=").ok_or("the only URL fragment accepted is #bearer=<token>")?;
            if tok.is_empty() {
                return Err("empty bearer token".into());
            }
            (u.to_string(), Some(tok.to_string()))
        }
        None => (raw.to_string(), None),
    };
    // No query string at all: `?token=`, `?api-key=`, `?apikey=`, `?key=`
    // and every other query-string credential would leak into logs,
    // referrers and the router's cache keys.
    if url.contains('?') {
        return Err("RPC URLs take no query string (credentials such as ?token=, ?api-key= or ?key= are refused); \
                    put a token in #bearer=<token>, which is sent only as an Authorization header"
            .into());
    }
    parnote_sdk_core::rpc::validate_endpoint_url(&url, profile::ALLOW_PRIVATE_URLS).map_err(|e| e.to_string())?;
    Ok((url, token))
}

// ------------------------------------------------------------- oracle ------

/// Verifies a `parnote-oracle-v1` snapshot against the compiled Devnet policy
/// (pinned root, `env = dev`, Devnet genesis, TTL, expiry, hash chain) and
/// summarises it with every non-`OK` status surfaced.
pub fn verify_oracle(raw: &str, prev_seq: Option<u64>, prev_sha: Option<String>, now_utc: i64) -> Value {
    let policy = VerificationPolicy::pinned(OracleEnv::Dev);
    let prev = match (prev_seq, prev_sha) {
        (Some(sequence), Some(payload_sha256_hex)) => Some(PrevSnapshotState { sequence, payload_sha256_hex }),
        _ => None,
    };
    match verify_snapshot_raw(raw, &policy, prev.as_ref(), now_utc) {
        Err(e) => json!({ "verified": false, "error": e }),
        Ok(v) => {
            let p = &v.payload;
            let mut alerts = Vec::new();
            let mut assets = Vec::new();
            for a in p.get("assets").and_then(Value::as_array).cloned().unwrap_or_default() {
                let status = a.get("status").and_then(Value::as_str).unwrap_or("UNKNOWN").to_string();
                if status != "OK" {
                    alerts.push(format!("{}: {}", a.get("asset").and_then(Value::as_str).unwrap_or("?"), status));
                }
                assets.push(json!({
                    "asset": a.get("asset"),
                    "status": status,
                    "spot_sol_e8": a.get("spot_sol_e8"),
                    "ma_24h_sol_e8": a.get("ma_24h_sol_e8"),
                    "memo_coverage_bps": a.get("memo_coverage_bps"),
                    "adapter_divergence_bps": a.get("adapter_divergence_bps"),
                    "sol_drift_since_last_swap": a.get("sol_drift_since_last_swap"),
                }));
            }
            let sol_status = p.pointer("/sol_usd/status").and_then(Value::as_str).unwrap_or("UNKNOWN").to_string();
            if sol_status != "OK" {
                alerts.push(format!("SOL/USD: {sol_status}"));
            }
            json!({
                "verified": true,
                "sequence": v.sequence,
                "timestamp": v.timestamp,
                "expires_at": v.expires_at,
                "finalized_slot": v.finalized_slot,
                "payload_sha256": v.payload_sha256_hex,
                "delegated_pubkey": v.delegated_pubkey_b58,
                "assets": assets,
                "sol_usd_status": sol_status,
                "alerts": alerts,
            })
        }
    }
}

// --------------------------------------------------------------- memo ------

/// `CommonSwapTerms` from the JSON field names of `ffi-common`.
pub fn terms_from_json(v: &Value) -> Result<CommonSwapTerms, String> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(String::from).ok_or(format!("terms.{k} missing"));
    let u = |k: &str| v.get(k).and_then(Value::as_u64).ok_or(format!("terms.{k} missing"));
    let i = |k: &str| v.get(k).and_then(Value::as_i64).ok_or(format!("terms.{k} missing"));
    Ok(CommonSwapTerms {
        asset_chain_tag: s("asset_chain_tag")?,
        alice_refund_auth: s("alice_refund_auth")?,
        bob_claim_auth: s("bob_claim_auth")?,
        s_a_hex: s("s_a_hex")?,
        s_b_hex: s("s_b_hex")?,
        u_a_hex: s("u_a_hex")?,
        u_b_hex: s("u_b_hex")?,
        alice_salt_hex: s("alice_salt_hex")?,
        bob_salt_hex: s("bob_salt_hex")?,
        zeph_height_hint: u("zeph_height_hint")?,
        payout_amount: u("payout_amount")?,
        claim_stipend: u("claim_stipend")?,
        target_amount: u("target_amount")?,
        t0: i("t0")?,
        t_ready_deadline: i("t_ready_deadline")?,
        t2: i("t2")?,
        claim_window: u32::try_from(u("claim_window")?).map_err(|_| "claim_window")?,
        target_min_conf: u32::try_from(u("target_min_conf")?).map_err(|_| "target_min_conf")?,
    })
}

/// The bilateral `ADR-005` negotiation with a human-readable outcome.
pub fn negotiate_memo(
    local_opt_in: bool,
    peer_opt_in: bool,
    memo: Option<String>,
    terms_json: &str,
) -> Result<Value, String> {
    let terms = terms_from_json(&serde_json::from_str(terms_json).map_err(|e| format!("terms: {e}"))?)?;
    let cfg = parnote_ffi_common::negotiate_oracle_memo(
        Some(local_opt_in),
        peer_opt_in,
        memo,
        terms,
        profile::ESCROW_PROGRAM_ID.into(),
        profile::ESCROW_FEE_BPS,
    )
    .map_err(|e| e.to_string())?;
    let outcome = match (local_opt_in, peer_opt_in, cfg.include_oracle_memo) {
        (_, _, true) => "on: both parties publish the same signed quote memo",
        (true, false, false) => "off because the counterparty opted out (neither side publishes a memo)",
        (false, true, false) => "off because you opted out (neither side publishes a memo)",
        _ => "off: both parties opted out",
    };
    Ok(json!({
        "include_oracle_memo": cfg.include_oracle_memo,
        "oracle_memo": cfg.oracle_memo,
        "outcome": outcome,
    }))
}

/// Whether the first `claim` may still carry the memo (`ADR-005` addendum 3:
/// omitted when `now > tcd - 900`, and on every re-sign).
pub fn claim_memo_allowed(now_utc: i64, t_claim_deadline: i64, is_resign: bool) -> bool {
    use parnote_sdk_core::swap::oracle_memo::CLAIM_MEMO_CUTOFF_S;
    !is_resign && now_utc <= t_claim_deadline.saturating_sub(CLAIM_MEMO_CUTOFF_S)
}

// --------------------------------------------------------------- lock ------

/// Swap assets of the browser wallet (the SDK's enabled Zephyr rows), as
/// `(asset_chain_tag, wire_asset)` pairs in table order.
pub fn swap_assets() -> Vec<(&'static str, &'static str)> {
    parnote_sdk_core::adapters::escrow_ed25519::enabled_zephyr_assets().map(|a| (a.chain_tag, a.wire_asset)).collect()
}

/// Dual-daemon lock verdict (the mobile `evaluate_lock_verdict_dual`): both
/// daemons' raw `/get_transactions` and block-header answers must agree, and
/// the Section 10.2 predicate rejects `unlock_time != 0` and any asset other
/// than the exact wire tag of the swap's `asset_chain_tag` (`Neg-2`: a
/// `zephyr:ZSD` swap accepts only `ZSD` outputs).
#[allow(clippy::too_many_arguments)]
pub fn lock_verdict_dual(
    asset_chain_tag: &str,
    incoming_json: &str,
    a_txs: &str,
    b_txs: &str,
    a_headers: &str,
    b_headers: &str,
    split_json: &str,
    view_key_hex: String,
    target_amount: u64,
    min_conf: u32,
) -> Result<Value, String> {
    let sv: Value = serde_json::from_str(split_json).map_err(|e| format!("split: {e}"))?;
    let split = CommonSplitAddress {
        prefix: sv.get("prefix").and_then(Value::as_u64).ok_or("split.prefix")?,
        spend_hex: sv.get("spend_hex").and_then(Value::as_str).ok_or("split.spend_hex")?.into(),
        view_hex: sv.get("view_hex").and_then(Value::as_str).ok_or("split.view_hex")?.into(),
        address: sv.get("address").and_then(Value::as_str).ok_or("split.address")?.into(),
    };
    // The wire asset type comes from the SDK's asset table for the swap's
    // `asset_chain_tag` (an enabled Zephyr row), never from a page string.
    let wire = parnote_sdk_core::adapters::escrow_ed25519::enabled_asset(asset_chain_tag)
        .ok()
        .filter(|a| a.chain_tag.starts_with("zephyr:"))
        .ok_or_else(|| format!("asset {asset_chain_tag:?} is not an enabled Zephyr swap asset"))?
        .wire_asset;
    let v = evaluate_lock_verdict_dual(
        incoming_json.into(),
        a_txs.into(),
        b_txs.into(),
        a_headers.into(),
        b_headers.into(),
        split,
        view_key_hex,
        wire.into(),
        target_amount,
        min_conf,
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    Ok(match v {
        CommonLockVerdict::NotFound => json!({ "verdict": "NotFound" }),
        CommonLockVerdict::Pending { tx_hash, confirmations } => {
            json!({ "verdict": "Pending", "tx_hash": tx_hash, "confirmations": confirmations })
        }
        CommonLockVerdict::Confirmed { tx_hash, output_key, amount } => {
            json!({ "verdict": "Confirmed", "tx_hash": tx_hash, "output_key": output_key, "amount": amount })
        }
        CommonLockVerdict::Rejected { reasons } => json!({ "verdict": "Rejected", "reasons": reasons }),
    })
}

// ----------------------------------------------------------- manifest ------

/// Verifies the detached build-manifest signature against the pinned signer
/// of this build and returns the parsed manifest. The manifest must also
/// declare exactly this build's features (`"none"` for a published build,
/// `"e2e-local"` for the local harness build).
pub fn verify_manifest(manifest: &[u8], sig_hex: &str) -> Result<Value, String> {
    verify_manifest_with(manifest, sig_hex, profile::MANIFEST_SIGNER_PUBKEY, profile::BUILD_FEATURES)
}

/// [`verify_manifest`] with an explicit signer and expected feature set.
pub fn verify_manifest_with(
    manifest: &[u8],
    sig_hex: &str,
    signer_b58: &str,
    expected_features: &str,
) -> Result<Value, String> {
    let sig = parnote_sdk_core::hex::decode(sig_hex.trim()).map_err(|e| format!("signature hex: {e}"))?;
    let sig: [u8; 64] = sig.as_slice().try_into().map_err(|_| "manifest signature must be 64 bytes")?;
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + manifest.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(manifest);
    if !verify_strict(&pk(signer_b58)?, &msg, &sig) {
        return Err("the build manifest signature does not verify against the pinned signer".into());
    }
    let v: Value = serde_json::from_slice(manifest).map_err(|e| format!("manifest JSON: {e}"))?;
    if v.get("version").and_then(Value::as_u64) != Some(1) || v.get("network").and_then(Value::as_str) != Some("devnet")
    {
        return Err("unsupported manifest version or network".into());
    }
    let features = v.get("features").and_then(Value::as_str).unwrap_or("<missing>");
    if features != expected_features {
        return Err(format!(
            "the build manifest declares features {features:?}, but this .wasm was built with {expected_features:?}"
        ));
    }
    Ok(v)
}

/// Checks `bytes` against the manifest entry for `path` (every load,
/// including Cache API hits).
pub fn check_artifact(manifest: &Value, path: &str, bytes: &[u8]) -> Result<(), String> {
    let want = manifest
        .pointer(&format!("/files/{}/sha256", path.replace('~', "~0").replace('/', "~1")))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path} is not listed in the signed manifest"))?;
    let got = sha256_hex(bytes);
    if got != want {
        return Err(format!("{path}: SHA-256 {got} does not match the signed manifest"));
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    parnote_sdk_core::hex::encode(&Sha256::digest(bytes))
}

// ------------------------------------------------------------ amounts ------

/// Parses a `u64` amount (lamports, atomic ZPH units) from its canonical
/// decimal string. JavaScript numbers lose integer precision above `2^53`
/// (about 9,007 ZPH in atomic units), so every amount crosses the Worker
/// boundary as a string: digits only, no sign, no exponent, no fraction, no
/// leading zero, and nothing above `u64::MAX`.
pub fn parse_u64_amount(s: &str) -> Result<u64, String> {
    let ok =
        !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(format!("amount {s:?} must be a decimal integer string without sign, exponent or leading zero"));
    }
    s.parse::<u64>().map_err(|_| format!("amount {s:?} does not fit in u64"))
}

// ---------------------------------------------------------- broadcast ------

/// The outcome of a broadcast: an error unless at least one endpoint
/// acknowledged the transaction (a zero-ack broadcast never reports success).
pub fn broadcast_outcome(acks: usize, failed: usize, mismatched: usize) -> Result<Value, String> {
    if acks == 0 {
        return Err(format!(
            "no endpoint accepted the transaction ({failed} failed, {mismatched} answered a different signature)"
        ));
    }
    Ok(json!({ "acks": acks, "failed": failed, "mismatched": mismatched }))
}

// ---------------------------------------------------------------- pow ------

/// Faucet proof of work: the first decimal counter in
/// `[start, start + max_iters)` whose `SHA-256(nonce || counter)` has
/// `bits` leading zero bits.
pub fn solve_pow(nonce: &str, bits: u32, start: u64, max_iters: u64) -> Option<String> {
    if bits > 40 {
        return None;
    }
    let base = Sha256::new().chain_update(nonce.as_bytes());
    let end = start.saturating_add(max_iters);
    let mut n = start;
    while n < end {
        let s = n.to_string();
        let d = base.clone().chain_update(s.as_bytes()).finalize();
        if leading_zero_bits(&d) >= bits {
            return Some(s);
        }
        n += 1;
    }
    None
}

fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut z = 0;
    for b in d {
        if *b == 0 {
            z += 8;
        } else {
            return z + b.leading_zeros();
        }
    }
    z
}

// ----------------------------------------------------- funding (wallet std) -

/// The only message a connected external wallet is asked to sign: a
/// `SystemProgram::Transfer` from the wallet to a derived account (fee payer
/// or the derived main account that then deposits locally).
pub fn funding_message(from_b58: &str, to_b58: &str, lamports: u64, blockhash_b58: &str) -> Result<Vec<u8>, String> {
    let from = pk(from_b58)?;
    let ix = system_transfer_ix(&from, &pk(to_b58)?, lamports).map_err(|e| e.to_string())?;
    let bh = pk(blockhash_b58)?.0;
    let msg = Message::compile_legacy(&from, &[ix], bh).map_err(|e| e.to_string())?;
    Ok(msg.serialize())
}

/// Attaches the external wallet's signature after re-deriving the message
/// and verifying the signature strictly (a wallet that altered the message
/// is refused).
pub fn attach_funding_signature(
    from_b58: &str,
    to_b58: &str,
    lamports: u64,
    blockhash_b58: &str,
    sig: &[u8],
) -> Result<Vec<u8>, String> {
    let msg_bytes = funding_message(from_b58, to_b58, lamports, blockhash_b58)?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| "signature must be 64 bytes")?;
    let from = pk(from_b58)?;
    if !verify_strict(&from, &msg_bytes, &sig) {
        return Err("the wallet's signature does not cover the funding message".into());
    }
    let msg = Message::decode(&msg_bytes).map_err(|e| e.to_string())?;
    let mut tx = Transaction::unsigned(msg);
    tx.attach_signature(&from, sig).map_err(|e| e.to_string())?;
    Ok(tx.serialize())
}

// -------------------------------------------------------- swap timing ------

/// Latest safe return time for a party whose tab may be closed (a closed tab
/// cannot claim or refund): Alice must be back to refund before `t2` (after
/// which Bob may `punish`); Bob must be back to claim before `tcd`
/// (`set_ready + claim_window`, at most `t_ready_deadline + claim_window`).
/// `margin_s` leaves room for confirmation and fee escalation.
pub fn latest_safe_return(
    role: &str,
    t_ready_deadline: i64,
    claim_window: u32,
    t2: i64,
    t_claim_deadline: Option<i64>,
    margin_s: i64,
) -> Result<Value, String> {
    let (deadline, why) = match role {
        "alice" => (t2, "refund before t2; from t2 the counterparty may punish and take the SOL"),
        "bob" => (
            t_claim_deadline.unwrap_or_else(|| t_ready_deadline.saturating_add(claim_window as i64)),
            "claim before the claim deadline; afterwards only the refund path remains",
        ),
        _ => return Err("role must be alice or bob".into()),
    };
    Ok(json!({ "deadline": deadline, "latest_safe_return": deadline.saturating_sub(margin_s), "why": why }))
}

/// The Zephyr standard address of a private spend key (the `ADR-004` key of
/// the root): `S = k G`, `v = H_s(k)`, `V = v G` (the CryptoNote rule the
/// browser Zephyr library applies to the same key).
pub fn zephyr_primary_address(spend_key: &[u8]) -> Result<String, String> {
    let hex_key = Zeroizing::new(parnote_sdk_core::hex::encode(spend_key));
    let spend = parnote_ffi_common::types::scalar_from_hex(&hex_key).map_err(|e| e.to_string())?;
    let spend_pub = parnote_sdk_core::crypto::ed25519::mul_base(&spend);
    let view = parnote_sdk_core::crypto::ed25519::h_s(&[spend_key]);
    parnote_sdk_core::wallet::SplitAddress::new(spend_pub, &view).map(|a| a.address).map_err(|e| e.to_string())
}

/// Devnet per-swap size cap of the web wallet.
pub fn devnet_swap_cap_ok(payout_lamports: u64) -> bool {
    payout_lamports > 0 && payout_lamports <= profile::DEVNET_SWAP_CAP_LAMPORTS
}
