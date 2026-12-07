// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 3.5 Hard Gate unit and integration tests of `parnote-sdk-wasm`,
//! run natively (`cargo test`) against the same Rust code the `.wasm` ships:
//!
//! - Section 8.1 external root (divergent signatures refused, passphrase
//!   enforced, network / pool binding, off-chain envelope -> local seed);
//! - single-RPC fail closed (quorum gate and the shared client's pin quorum);
//! - `ADR-005` memo default, bilateral negotiation and snapshot verification;
//! - adversarial Zephyr lock rejection (`unlock_time != 0`, non-ZPH asset);
//! - the Wallet Standard funding message, faucet proof of work, vault.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use parnote_ffi_common::{
    callbacks::{HostClockCallback, HostHttpTransportCallback},
    client::CommonClient,
    error::CommonResult,
    types::{CommonClientConfig, CommonEndpointConfig, CommonHttpHeader, CommonHttpResponse, CommonSplitAddress},
};
use parnote_sdk_core::{
    keys::external::{OFFCHAIN_SIGNING_DOMAIN, offchain_envelope_candidates},
    solana::pubkey::Pubkey,
    wallet::SplitAddress,
};
use parnote_sdk_wasm::{
    profile,
    pure::{self, ExternalRoot},
};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

fn wallet_key(seed: u8) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = bs58::encode(sk.verifying_key().to_bytes()).into_string();
    (sk, pk)
}

// ------------------------------------------------------------ Section 8.1 --

#[test]
fn s81_message_binds_network_and_pool() {
    let (_, pk) = wallet_key(1);
    let msg = String::from_utf8(pure::derivation_message_for(&pk).unwrap()).unwrap();
    assert!(msg.starts_with("Parnote wallet key derivation\n\n"));
    assert!(msg.contains(&format!("Wallet: {pk}\n")));
    assert!(msg.contains("\nNetwork: devnet\n"));
    assert!(msg.contains(&format!("\nPool: {}\n", profile::POOL_PROGRAM_ID)));
    assert!(msg.ends_with("Domain: parnote-derive-v3"));
}

#[test]
fn s81_deterministic_signatures_with_passphrase_derive_a_root() {
    let (sk, pk) = wallet_key(2);
    let msg = pure::derivation_message_for(&pk).unwrap();
    let sig = sk.sign(&msg).to_bytes();
    assert_eq!(pure::classify_signature(&pk, &sig).unwrap(), "raw");
    let r1 = match pure::external_root(&pk, &sig, &sig, Some("correct horse".into()), false) {
        ExternalRoot::Root(r) => r,
        ExternalRoot::Refused { code, message } => panic!("{code}: {message}"),
    };
    assert_eq!(r1.len(), 64);
    // Deterministic: the same inputs give the same root.
    let r2 = match pure::external_root(&pk, &sig, &sig, Some("correct horse".into()), false) {
        ExternalRoot::Root(r) => r,
        ExternalRoot::Refused { .. } => panic!("second derivation refused"),
    };
    assert_eq!(*r1, *r2);
    // The passphrase is mixed in: another passphrase gives another root.
    let r3 = match pure::external_root(&pk, &sig, &sig, Some("another phrase".into()), false) {
        ExternalRoot::Root(r) => r,
        ExternalRoot::Refused { .. } => panic!("third derivation refused"),
    };
    assert_ne!(*r1, *r3);
}

#[test]
fn s81_divergent_signatures_are_refused() {
    let (sk, pk) = wallet_key(3);
    let msg = pure::derivation_message_for(&pk).unwrap();
    let good = sk.sign(&msg).to_bytes();
    // A non-deterministic signer: a second, different but valid-looking
    // signature (here: the strict signature of a different message would not
    // verify, so emulate a randomized-nonce signer by re-signing with an
    // altered `R`; the SDK must refuse before verifying anything else).
    let mut other = good;
    other[0] ^= 0x01;
    match pure::external_root(&pk, &good, &other, Some("correct horse".into()), false) {
        ExternalRoot::Refused { code, .. } => assert!(code == "BAD_SIGNATURE" || code == "NON_DETERMINISTIC"),
        ExternalRoot::Root(_) => panic!("divergent signatures must be refused"),
    }
    // Two individually valid but different signatures (randomized signer)
    // are refused as non-deterministic by the shared mobile path.
    let r = parnote_ffi_common::types::derive_external_signer_root_checked(
        pk.clone(),
        parnote_ffi_common::types::CommonNetwork::Devnet,
        profile::POOL_PROGRAM_ID.into(),
        good.to_vec(),
        other.to_vec(),
        Some("correct horse".into()),
        false,
    );
    assert!(r.is_err());
}

/// An RFC 8032 Ed25519 signature with a caller-chosen nonce `r` instead of
/// the deterministic `SHA-512(prefix || M)`: what a randomized-nonce signer
/// (some hardware and MPC wallets) produces. Every such signature verifies,
/// yet two of them over the same message differ.
fn randomized_nonce_signature(seed: [u8; 32], msg: &[u8], nonce_seed: u8) -> [u8; 64] {
    use sha2::Sha512;
    let h = Sha512::digest(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let a = Scalar::from_bytes_mod_order(a);
    let big_a = (&a * ED25519_BASEPOINT_TABLE).compress();
    let r = Scalar::from_bytes_mod_order_wide(
        &Sha512::digest([b"parnote-test-nonce".as_slice(), &[nonce_seed]].concat()).into(),
    );
    let big_r = (&r * ED25519_BASEPOINT_TABLE).compress();
    let k = Scalar::from_bytes_mod_order_wide(
        &Sha512::new()
            .chain_update(big_r.as_bytes())
            .chain_update(big_a.as_bytes())
            .chain_update(msg)
            .finalize()
            .into(),
    );
    let s = r + k * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(big_r.as_bytes());
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

const NONDET_SEED: [u8; 32] = [41u8; 32];
const NONDET_FIXTURE: &str = "tests/fixtures/s81_nondeterministic_signer.json";

#[test]
fn s81_two_valid_distinct_signatures_are_refused_as_non_deterministic() {
    let sk = SigningKey::from_bytes(&NONDET_SEED);
    let pk = bs58::encode(sk.verifying_key().to_bytes()).into_string();
    let msg = pure::derivation_message_for(&pk).unwrap();
    let sig1 = randomized_nonce_signature(NONDET_SEED, &msg, 1);
    let sig2 = randomized_nonce_signature(NONDET_SEED, &msg, 2);
    assert_ne!(sig1, sig2);
    // Both are individually valid, strict, raw (not enveloped) signatures.
    let signer = Pubkey::from_base58(&pk).unwrap();
    for s in [&sig1, &sig2] {
        assert!(parnote_sdk_core::solana::message::verify_strict(&signer, &msg, s));
        assert_eq!(pure::classify_signature(&pk, s).unwrap(), "raw");
    }
    match pure::external_root(&pk, &sig1, &sig2, Some("correct horse".into()), false) {
        ExternalRoot::Refused { code, .. } => assert_eq!(code, "NON_DETERMINISTIC"),
        ExternalRoot::Root(_) => panic!("a randomized-nonce signer must be refused"),
    }
    // The same fixture drives the browser test (the mock wallet returns
    // these two signatures for its fixed key).
    let fixture = json!({
        "wallet": pk,
        "seed_hex": parnote_sdk_core::hex::encode(&NONDET_SEED),
        "sig1_hex": parnote_sdk_core::hex::encode(&sig1),
        "sig2_hex": parnote_sdk_core::hex::encode(&sig2),
    });
    let text = format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(NONDET_FIXTURE);
    if std::env::var_os("PARNOTE_WRITE_FIXTURES").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "regenerate with PARNOTE_WRITE_FIXTURES=1");
}

#[test]
fn s81_passphrase_is_enforced_and_signature_only_needs_opt_in() {
    let (sk, pk) = wallet_key(4);
    let sig = sk.sign(&pure::derivation_message_for(&pk).unwrap()).to_bytes();
    for pass in [None, Some(String::new())] {
        match pure::external_root(&pk, &sig, &sig, pass, false) {
            ExternalRoot::Refused { code, .. } => assert_eq!(code, "PASSPHRASE_REQUIRED"),
            ExternalRoot::Root(_) => panic!("a passphrase-free root needs the explicit opt-in"),
        }
    }
    let phishable = match pure::external_root(&pk, &sig, &sig, None, true) {
        ExternalRoot::Root(r) => r,
        ExternalRoot::Refused { code, message } => panic!("{code}: {message}"),
    };
    let strong = match pure::external_root(&pk, &sig, &sig, Some("correct horse".into()), false) {
        ExternalRoot::Root(r) => r,
        ExternalRoot::Refused { .. } => panic!("refused"),
    };
    assert_ne!(*phishable, *strong);
}

#[test]
fn s81_offchain_envelope_falls_back_to_local_seed() {
    let (sk, pk) = wallet_key(5);
    let msg = pure::derivation_message_for(&pk).unwrap();
    let signer = Pubkey::from_base58(&pk).unwrap();
    let envs = offchain_envelope_candidates(&msg, &signer);
    assert_eq!(envs.len(), 6);
    for env in envs {
        assert_eq!(&env[..16], OFFCHAIN_SIGNING_DOMAIN);
        let sig = sk.sign(&env).to_bytes();
        assert_eq!(pure::classify_signature(&pk, &sig).unwrap(), "offchain_envelope");
        match pure::external_root(&pk, &sig, &sig, Some("correct horse".into()), false) {
            ExternalRoot::Refused { code, message } => {
                assert_eq!(code, "OFFCHAIN_ENVELOPE");
                assert!(message.contains("local recovery phrase"));
            }
            ExternalRoot::Root(_) => panic!("an envelope signature must never become a root"),
        }
    }
}

#[test]
fn s81_wrong_wallet_or_mainnet_message_is_refused() {
    let (sk, pk) = wallet_key(6);
    let (_, other_pk) = wallet_key(7);
    let sig = sk.sign(&pure::derivation_message_for(&pk).unwrap()).to_bytes();
    assert_eq!(pure::classify_signature(&other_pk, &sig).unwrap(), "invalid");
    // A signature over the mainnet message is useless on Devnet.
    let mainnet = parnote_sdk_core::keys::external::derivation_message(
        &Pubkey::from_base58(&pk).unwrap(),
        parnote_sdk_core::keys::external::Network::MainnetBeta,
        &Pubkey::from_base58(profile::POOL_PROGRAM_ID).unwrap(),
    );
    let msig = sk.sign(&mainnet).to_bytes();
    assert_eq!(pure::classify_signature(&pk, &msig).unwrap(), "invalid");
    match pure::external_root(&pk, &msig, &msig, Some("correct horse".into()), false) {
        ExternalRoot::Refused { code, .. } => assert_eq!(code, "BAD_SIGNATURE"),
        ExternalRoot::Root(_) => panic!("mainnet signature accepted on devnet"),
    }
}

// --------------------------------------------------------- fail closed ------

fn gate(eps: Value) -> Value {
    pure::quorum_gate(&eps.to_string()).unwrap()
}

#[test]
fn quorum_gate_blocks_swaps_and_spends_below_two_diverse_legs() {
    let one = gate(json!([{ "operator_id": "parnote-devnet", "url": "https://sol-dev.parnote.org/a" }]));
    assert_eq!(one["diverse_legs"], 1);
    assert_eq!(one["swaps_allowed"], false);
    assert_eq!(one["shielded_spends_allowed"], false);
    assert!(one["reason"].as_str().unwrap().contains("second independent RPC endpoint"));

    // Two URLs of one gateway: one host key, even under two operator labels.
    let same_host = gate(json!([
        { "operator_id": "parnote-devnet", "url": "https://sol-dev.parnote.org/a" },
        { "operator_id": "someone-else", "url": "https://sol-dev.parnote.org/b" }
    ]));
    assert_eq!(same_host["diverse_legs"], 1);
    assert_eq!(same_host["swaps_allowed"], false);

    // Two hosts, one operator.
    let same_op = gate(json!([
        { "operator_id": "op", "url": "https://sol-dev.parnote.org/a" },
        { "operator_id": "op", "url": "https://api.devnet.solana.com" }
    ]));
    assert_eq!(same_op["diverse_legs"], 1);
    assert_eq!(same_op["shielded_spends_allowed"], false);

    // The Devnet default pair: distinct operators and registrable domains.
    let ok = gate(json!([
        { "operator_id": "parnote-devnet", "url": "https://sol-dev.parnote.org/a" },
        { "operator_id": "solana-foundation-devnet", "url": "https://api.devnet.solana.com" }
    ]));
    assert_eq!(ok["diverse_legs"], 2);
    assert_eq!(ok["swaps_allowed"], true);
    assert_eq!(ok["shielded_spends_allowed"], true);

    // A leg that went 410 / 403 is removed by the Worker: back to blocked.
    let after_410 =
        gate(json!([{ "operator_id": "solana-foundation-devnet", "url": "https://api.devnet.solana.com" }]));
    assert_eq!(after_410["swaps_allowed"], false);
    assert_eq!(gate(json!([]))["swaps_allowed"], false);
}

#[test]
fn quorum_gate_matching_is_maximal() {
    // Greedy pairing would take (A, h1) and then fail; the matching finds
    // (A, h2), (B, h1).
    let v = gate(json!([
        { "operator_id": "A", "url": "https://rpc.one.example" },
        { "operator_id": "A", "url": "https://rpc.two.example" },
        { "operator_id": "B", "url": "https://rpc.one.example" }
    ]));
    assert_eq!(v["diverse_legs"], 2);
}

#[test]
fn endpoint_policy_https_only_and_header_tokens() {
    // Published builds refuse plain HTTP and loopback legs; only the local
    // end-to-end build (`e2e-local`) admits them.
    let http = pure::quorum_gate(&json!([{ "operator_id": "x", "url": "http://rpc.example.org" }]).to_string());
    assert_eq!(http.is_err(), !profile::ALLOW_PRIVATE_URLS);
    assert_eq!(pure::split_bearer_url("http://sol-dev.parnote.org/a").is_err(), !profile::ALLOW_PRIVATE_URLS);
    assert_eq!(pure::split_bearer_url("https://127.0.0.1:8899").is_err(), !profile::ALLOW_PRIVATE_URLS);
    // Tokens never travel in a query string, in every build: no query string
    // is accepted at all (`?token=`, `?api-key=`, `?apikey=`, `?key=`, any).
    for q in ["?token=abc", "?api-key=abc", "?apikey=abc", "?key=abc", "?API-KEY=abc", "?cluster=devnet", "?"] {
        let e = pure::split_bearer_url(&format!("https://sol-dev.parnote.org/a{q}")).unwrap_err();
        assert!(e.contains("query string"), "{q}: {e}");
    }
    let (u, t) = pure::split_bearer_url("https://sol-dev.parnote.org/a#bearer=tok-123").unwrap();
    assert_eq!(u, "https://sol-dev.parnote.org/a");
    assert_eq!(t.as_deref(), Some("tok-123"));
    assert!(pure::split_bearer_url("https://sol-dev.parnote.org/a#frag").is_err());
}

/// Mock JSON-RPC: `ok` URLs answer an empty account, `gone` URLs answer
/// `410 Gone` (a revoked soak token).
struct MockRpc {
    gone: Vec<String>,
    calls: AtomicU64,
}

impl HostHttpTransportCallback for MockRpc {
    fn post(&self, url: String, _h: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.gone.iter().any(|g| url.starts_with(g)) {
            return Ok(CommonHttpResponse { status: 410, retry_after_s: None, body: b"gone".to_vec() });
        }
        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let id = req.get("id").cloned().unwrap_or(json!(1));
        let resp = json!({ "jsonrpc": "2.0", "id": id, "result": { "context": { "slot": 100 }, "value": null } });
        Ok(CommonHttpResponse { status: 200, retry_after_s: None, body: resp.to_string().into_bytes() })
    }

    fn get(&self, _url: String, _h: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        Ok(CommonHttpResponse { status: 404, retry_after_s: None, body: Vec::new() })
    }
}

struct FixedClock;
impl HostClockCallback for FixedClock {
    fn device_utc(&self) -> CommonResult<i64> {
        Ok(1_796_437_905)
    }
    fn monotonic_ms(&self) -> CommonResult<u64> {
        Ok(1_000)
    }
}

fn client_err(endpoints: Vec<(&str, &str)>, gone: Vec<&str>) -> String {
    let cfg = CommonClientConfig {
        endpoints: endpoints
            .into_iter()
            .map(|(url, op)| CommonEndpointConfig {
                url: url.into(),
                wss_url: None,
                operator_id: op.into(),
                caps: vec!["quorum".into(), "bulk".into()],
                rps_cap: 50,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            })
            .collect(),
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        allow_private_urls: false,
        http_timeout_ms: 1_000,
        rent_ttl_ms: 600_000,
        max_cache_entries: 16,
        burned_keys_path: None,
        key_allocator_path: None,
    };
    let rpc = Arc::new(MockRpc { gone: gone.into_iter().map(String::from).collect(), calls: AtomicU64::new(0) });
    CommonClient::new_devnet(
        None,
        String::new(),
        Some(vec![9u8; 64]),
        cfg,
        profile::devnet_pins(),
        Some(Arc::new(FixedClock)),
        Some(rpc),
        None,
        None,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_else(|| panic!("the client started without a quorum"))
}

#[test]
fn single_rpc_fails_closed_in_the_shared_client() {
    // One configured leg: the client refuses to start (pins need a quorum),
    // so no swap and no shielded spend can ever be built.
    let e = client_err(vec![("https://api.devnet.solana.com", "solana-foundation-devnet")], vec![]);
    assert!(e.contains("operator") || e.contains("quorum") || e.contains("Quorum"), "{e}");

    // Two diverse legs, but the gateway token was revoked (410 Gone): the
    // single remaining leg is never enough.
    let e = client_err(
        vec![
            ("https://sol-dev.parnote.org/a", "parnote-devnet"),
            ("https://api.devnet.solana.com", "solana-foundation-devnet"),
        ],
        vec!["https://sol-dev.parnote.org"],
    );
    assert!(e.contains("operator") || e.contains("quorum") || e.contains("Quorum"), "{e}");

    // Two legs of one operator: refused as well.
    let e =
        client_err(vec![("https://sol-dev.parnote.org/a", "same"), ("https://api.devnet.solana.com", "same")], vec![]);
    assert!(e.contains("operator") || e.contains("quorum") || e.contains("Quorum"), "{e}");
}

// ---------------------------------------------------------------- ADR-005 --

fn point(k: u8) -> String {
    parnote_sdk_core::hex::encode(&(ED25519_BASEPOINT_TABLE * &Scalar::from(k as u64)).compress().to_bytes())
}

fn terms() -> Value {
    let (_, alice) = wallet_key(11);
    let (_, bob) = wallet_key(12);
    json!({
        "asset_chain_tag": "zephyr:ZPH",
        "alice_refund_auth": alice,
        "bob_claim_auth": bob,
        "s_a_hex": point(3), "s_b_hex": point(5), "u_a_hex": point(7), "u_b_hex": point(9),
        "alice_salt_hex": "11".repeat(16), "bob_salt_hex": "22".repeat(16),
        "zeph_height_hint": 480_000u64,
        "payout_amount": 500_000_000u64,
        "claim_stipend": 0u64,
        "target_amount": 390_000_000_000u64,
        "t0": 1_796_441_505i64, "t_ready_deadline": 1_796_445_105i64, "t2": 1_797_042_705i64,
        "claim_window": 7_200u32, "target_min_conf": 10u32,
    })
}

#[test]
fn adr005_default_on_and_bilateral_negotiation() {
    assert!(parnote_ffi_common::default_include_oracle_memo());
    let t = terms();
    let core_terms = pure::terms_from_json(&t).unwrap();
    let price = parnote_ffi_common::compute_realized_price_e8(
        "zephyr:ZPH".into(),
        core_terms.target_amount,
        core_terms.payout_amount,
        profile::ESCROW_FEE_BPS,
    )
    .unwrap();
    let memo = parnote_ffi_common::build_oracle_memo(
        core_terms,
        profile::ESCROW_PROGRAM_ID.into(),
        profile::ESCROW_FEE_BPS,
        price,
        price,
    )
    .unwrap()
    .canonical_memo;
    assert!(memo.starts_with("PNQ1:ZPH:"));

    let on = pure::negotiate_memo(true, true, Some(memo.clone()), &t.to_string()).unwrap();
    assert_eq!(on["include_oracle_memo"], true);
    assert_eq!(on["oracle_memo"], memo);

    let peer_off = pure::negotiate_memo(true, false, None, &t.to_string()).unwrap();
    assert_eq!(peer_off["include_oracle_memo"], false);
    assert!(peer_off["outcome"].as_str().unwrap().contains("counterparty opted out"));

    let me_off = pure::negotiate_memo(false, true, None, &t.to_string()).unwrap();
    assert_eq!(me_off["include_oracle_memo"], false);
    assert!(me_off["outcome"].as_str().unwrap().contains("you opted out"));
    // A memo string next to an opt-out is a unilateral memo: refused.
    assert!(pure::negotiate_memo(false, true, Some(memo), &t.to_string()).is_err());

    // A memo whose quote does not bracket the realized ratio is refused.
    let far = parnote_ffi_common::build_oracle_memo(
        pure::terms_from_json(&t).unwrap(),
        profile::ESCROW_PROGRAM_ID.into(),
        profile::ESCROW_FEE_BPS,
        price / 2,
        price / 2,
    );
    assert!(far.is_err());
}

#[test]
fn adr005_claim_memo_omitted_near_deadline_and_on_resign() {
    let tcd = 1_796_450_000;
    assert!(pure::claim_memo_allowed(tcd - 901, tcd, false));
    assert!(pure::claim_memo_allowed(tcd - 900, tcd, false));
    assert!(!pure::claim_memo_allowed(tcd - 899, tcd, false));
    assert!(!pure::claim_memo_allowed(tcd - 5_000, tcd, true));
}

const SNAPSHOT: &str = include_str!("fixtures/oracle_dev_snapshot_seq147.json");

#[test]
fn adr005_live_devnet_snapshot_verifies_against_the_pinned_root() {
    let v: Value = serde_json::from_str(SNAPSHOT).unwrap();
    let ts = v["payload"]["timestamp"].as_i64().unwrap();
    let r = pure::verify_oracle(SNAPSHOT, None, None, ts + 5);
    assert_eq!(r["verified"], true, "{r}");
    assert_eq!(r["sequence"], 147);
    // Non-OK statuses are surfaced, never hidden.
    let alerts: Vec<String> = serde_json::from_value(r["alerts"].clone()).unwrap();
    assert!(alerts.iter().any(|a| a.contains("STALE")), "{alerts:?}");
}

#[test]
fn adr005_snapshot_rejections() {
    let v: Value = serde_json::from_str(SNAPSHOT).unwrap();
    let ts = v["payload"]["timestamp"].as_i64().unwrap();
    let exp = v["payload"]["expires_at"].as_i64().unwrap();
    // Expired.
    assert_eq!(pure::verify_oracle(SNAPSHOT, None, None, exp + 1)["verified"], false);
    // Tampered payload.
    let mut t = v.clone();
    t["payload"]["min_payout_lamports"] = json!(1);
    assert_eq!(pure::verify_oracle(&t.to_string(), None, None, ts + 5)["verified"], false);
    // Wrong environment.
    let mut p = v.clone();
    p["payload"]["env"] = json!("prod");
    assert_eq!(pure::verify_oracle(&p.to_string(), None, None, ts + 5)["verified"], false);
    // Rollback: a previously seen higher sequence.
    let r = pure::verify_oracle(SNAPSHOT, Some(500), Some("00".repeat(32)), ts + 5);
    assert_eq!(r["verified"], false);
    // A float anywhere is refused.
    let float = SNAPSHOT.replacen("\"memo_coverage_bps\": 0", "\"memo_coverage_bps\": 0.5", 1);
    if float != SNAPSHOT {
        assert_eq!(pure::verify_oracle(&float, None, None, ts + 5)["verified"], false);
    }
}

// ------------------------------------------------------------- Zephyr lock -

struct LockFixture {
    incoming: Value,
    split: CommonSplitAddress,
    vk_hex: String,
    amount: u64,
    out_key: [u8; 32],
    extra: Vec<u8>,
    enc_amt: [u8; 8],
}

fn lock_fixture(asset: &str) -> LockFixture {
    let s = Scalar::from_bytes_mod_order([0x17u8; 32]);
    let v = Scalar::from_bytes_mod_order([0x29u8; 32]);
    let s_pub = (ED25519_BASEPOINT_TABLE * &s).compress().to_bytes();
    let split = SplitAddress::for_prefix(parnote_sdk_core::wallet::cryptonote::ZEPHYR_STD_PREFIX, s_pub, &v).unwrap();
    let r_scalar = Scalar::from_bytes_mod_order([0x51u8; 32]);
    let r_pub = (ED25519_BASEPOINT_TABLE * &r_scalar).compress().to_bytes();
    let shared = (r_scalar * Scalar::from(8u64) * (ED25519_BASEPOINT_TABLE * &v)).compress().to_bytes();
    let mut h = Keccak256::new();
    h.update(shared);
    h.update([0u8]);
    let hs = Scalar::from_bytes_mod_order(h.finalize().into());
    let mut hm = Keccak256::new();
    hm.update(b"amount");
    hm.update(hs.to_bytes());
    let mask: [u8; 32] = hm.finalize().into();
    let amount = 390_000_000_000u64;
    let mut enc_amt = amount.to_le_bytes();
    for i in 0..8 {
        enc_amt[i] ^= mask[i];
    }
    let out_key = ((ED25519_BASEPOINT_TABLE * &hs) + (ED25519_BASEPOINT_TABLE * &s)).compress().to_bytes();
    let mut extra = vec![0x01u8];
    extra.extend_from_slice(&r_pub);
    let incoming = json!([{
        "tx_hash": "ab".repeat(32), "pubkey": parnote_sdk_core::hex::encode(&out_key), "amount": amount,
        "asset_type": asset, "key_image": "00".repeat(32), "global_index": 1,
        "subaddr_index": { "major": 0, "minor": 0 }, "frozen": false, "unlocked": true
    }]);
    LockFixture {
        incoming,
        split: CommonSplitAddress::from_core(&split),
        vk_hex: parnote_sdk_core::hex::encode(&v.to_bytes()),
        amount,
        out_key,
        extra,
        enc_amt,
    }
}

fn daemon_pair(f: &LockFixture, unlock_time: u64, wire_asset: &str) -> (String, String) {
    let tx = json!({
        "status": "OK",
        "txs": [{
            "tx_hash": "ab".repeat(32), "in_pool": false, "double_spend_seen": false,
            "block_height": 1000, "confirmations": 30,
            "as_json": serde_json::to_string(&json!({
                "version": 3, "unlock_time": unlock_time, "extra": f.extra,
                "vout": [{ "amount": 0, "target": { "tagged_key": {
                    "key": parnote_sdk_core::hex::encode(&f.out_key), "asset_type": wire_asset } } }],
                "rct_signatures": { "type": 6, "ecdhInfo": [{ "amount": parnote_sdk_core::hex::encode(&f.enc_amt) }] }
            })).unwrap()
        }]
    })
    .to_string();
    let hdr = json!([{ "result": { "status": "OK", "block_header": {
        "height": 1000, "hash": "11".repeat(32), "depth": 29, "orphan_status": false } } }])
    .to_string();
    (tx, hdr)
}

fn split_json(s: &CommonSplitAddress) -> String {
    json!({ "prefix": s.prefix, "spend_hex": s.spend_hex, "view_hex": s.view_hex, "address": s.address }).to_string()
}

fn verdict(f: &LockFixture, unlock_time: u64, wire_asset: &str) -> Value {
    verdict_for("zephyr:ZPH", f, unlock_time, wire_asset)
}

fn verdict_for(asset_chain_tag: &str, f: &LockFixture, unlock_time: u64, wire_asset: &str) -> Value {
    let (tx, hdr) = daemon_pair(f, unlock_time, wire_asset);
    pure::lock_verdict_dual(
        asset_chain_tag,
        &f.incoming.to_string(),
        &tx,
        &tx,
        &hdr,
        &hdr,
        &split_json(&f.split),
        f.vk_hex.clone(),
        f.amount,
        10,
    )
    .unwrap()
}

#[test]
fn zephyr_lock_valid_zph_is_confirmed() {
    let f = lock_fixture("ZPH");
    let v = verdict(&f, 0, "ZPH");
    assert_eq!(v["verdict"], "Confirmed", "{v}");
    assert_eq!(v["amount"], f.amount);
}

#[test]
fn zephyr_lock_nonzero_unlock_time_is_rejected() {
    let f = lock_fixture("ZPH");
    for ut in [1u64, 1_000_000, u64::MAX] {
        let v = verdict(&f, ut, "ZPH");
        assert_eq!(v["verdict"], "Rejected", "{v}");
        assert!(v["reasons"].to_string().contains("unlock_time != 0"), "{v}");
    }
}

#[test]
fn zephyr_lock_non_zph_asset_is_rejected() {
    for asset in ["ZSD", "ZRS", "ZYS", "XMR"] {
        // The wallet and the wire both carry the other asset.
        let f = lock_fixture(asset);
        let v = verdict(&f, 0, asset);
        assert_eq!(v["verdict"], "Rejected", "{asset}: {v}");
        assert!(v["reasons"].to_string().contains("asset_type is not exactly"), "{asset}: {v}");
        // A ZPH wallet entry over a non-ZPH wire output is rejected too.
        let f = lock_fixture("ZPH");
        let v = verdict(&f, 0, asset);
        assert_eq!(v["verdict"], "Rejected", "{asset} wire: {v}");
    }
}

/// Phase 3.5b `Neg-2` matrix through the browser binding: for each of the 4
/// Zephyr swap assets, a lock in that asset is Confirmed and a lock in each
/// of the 3 others (wallet and wire agreeing) is Rejected: 4 valid, 12
/// rejected. One-sided spoofs (wallet and wire disagree) are rejected too.
#[test]
fn zephyr_lock_neg2_matrix_all_four_assets() {
    let assets = ["ZPH", "ZSD", "ZRS", "ZYS"];
    let (mut ok, mut rejected) = (0, 0);
    for expected in assets {
        let tag = format!("zephyr:{expected}");
        for actual in assets {
            let f = lock_fixture(actual);
            let v = verdict_for(&tag, &f, 0, actual);
            if expected == actual {
                assert_eq!(v["verdict"], "Confirmed", "{tag}: {v}");
                assert_eq!(v["amount"], f.amount);
                ok += 1;
            } else {
                assert_eq!(v["verdict"], "Rejected", "{tag} <- {actual}: {v}");
                assert!(v["reasons"].to_string().contains("asset_type is not exactly"), "{tag} <- {actual}: {v}");
                rejected += 1;
                // Wallet entry claims the expected asset, wire output carries another.
                let f = lock_fixture(expected);
                assert_eq!(verdict_for(&tag, &f, 0, actual)["verdict"], "Rejected", "{tag}: wire {actual}");
                // Wire output carries the expected asset, wallet entry another.
                let f = lock_fixture(actual);
                assert_eq!(verdict_for(&tag, &f, 0, expected)["verdict"], "Rejected", "{tag}: wallet {actual}");
            }
        }
        // `unlock_time != 0` stays rejected for every asset.
        let f = lock_fixture(expected);
        assert_eq!(verdict_for(&tag, &f, 0, expected)["verdict"], "Confirmed");
        assert_eq!(verdict_for(&tag, &f, 7, expected)["verdict"], "Rejected", "{tag} unlock_time");
    }
    assert_eq!((ok, rejected), (4, 12));
}

/// The asset tag comes from the swap terms and must be an enabled Zephyr row:
/// a wire tag, a disabled chain, or a malformed tag never selects an asset.
#[test]
fn zephyr_lock_unknown_swap_asset_is_refused() {
    let f = lock_fixture("ZPH");
    let (tx, hdr) = daemon_pair(&f, 0, "ZPH");
    for bad in ["ZPH", "monero:XMR", "zephyr:zph", "zephyr:ZEPH", "", "zephyr:ZPH "] {
        let r = pure::lock_verdict_dual(
            bad,
            &f.incoming.to_string(),
            &tx,
            &tx,
            &hdr,
            &hdr,
            &split_json(&f.split),
            f.vk_hex.clone(),
            f.amount,
            10,
        );
        assert!(r.is_err(), "{bad:?}: {r:?}");
    }
}

#[test]
fn zephyr_lock_daemon_disagreement_fails_closed() {
    let f = lock_fixture("ZPH");
    let (tx_a, hdr_a) = daemon_pair(&f, 0, "ZPH");
    let (tx_b, _) = daemon_pair(&f, 5, "ZPH");
    let r = pure::lock_verdict_dual(
        "zephyr:ZPH",
        &f.incoming.to_string(),
        &tx_a,
        &tx_b,
        &hdr_a,
        &hdr_a,
        &split_json(&f.split),
        f.vk_hex.clone(),
        f.amount,
        10,
    );
    assert!(r.is_err(), "two daemons that disagree must fail closed: {r:?}");
}

// ------------------------------------------------- funding, PoW, manifest --

#[test]
fn funding_message_is_a_plain_transfer_and_signature_is_checked() {
    let (sk, from) = wallet_key(21);
    let (_, to) = wallet_key(22);
    let bh = bs58::encode([7u8; 32]).into_string();
    let msg = pure::funding_message(&from, &to, 5_000_000, &bh).unwrap();
    let sig = sk.sign(&msg).to_bytes();
    let wire = pure::attach_funding_signature(&from, &to, 5_000_000, &bh, &sig).unwrap();
    assert!(wire.len() > msg.len());
    // A wallet that signed another amount is refused.
    let other = pure::funding_message(&from, &to, 6_000_000, &bh).unwrap();
    let bad = sk.sign(&other).to_bytes();
    assert!(pure::attach_funding_signature(&from, &to, 5_000_000, &bh, &bad).is_err());
    assert!(pure::funding_message(&from, &from, 1, &bh).is_err());
    assert!(pure::funding_message(&from, &to, 0, &bh).is_err());
}

#[test]
fn faucet_pow_meets_difficulty() {
    let s = pure::solve_pow("1796437905.abcdef.0123456789abcdef", 12, 0, 5_000_000).unwrap();
    let d = sha2::Sha256::digest(format!("1796437905.abcdef.0123456789abcdef{s}").as_bytes());
    let zeros =
        d.iter().take_while(|b| **b == 0).count() * 8 + d.iter().find(|b| **b != 0).unwrap().leading_zeros() as usize;
    assert!(zeros >= 12);
    assert!(pure::solve_pow("x", 64, 0, 10).is_none());
}

#[test]
fn manifest_signer_and_features_are_bound_to_the_build() {
    // Published builds pin the Devnet key and features "none"; the local
    // end-to-end build pins its own ephemeral test key and "e2e-local".
    if cfg!(feature = "e2e-local") {
        assert_eq!(profile::BUILD_FEATURES, "e2e-local");
        assert_eq!(profile::MANIFEST_SIGNER_PUBKEY, "4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo");
    } else {
        assert_eq!(profile::BUILD_FEATURES, "none");
        assert_eq!(profile::MANIFEST_SIGNER_PUBKEY, "2sqrNxSPxWFDpkTadTzKjLYgYgB7g87vDBn9Tqcf1waM");
    }
    assert_eq!(profile::profile_json()["build_features"], profile::BUILD_FEATURES);
    // With an explicit signer: the features field must match exactly.
    let (sk, signer) = wallet_key(31);
    let sign = |m: &[u8]| {
        let mut msg = pure::MANIFEST_DOMAIN.to_vec();
        msg.extend_from_slice(m);
        parnote_sdk_core::hex::encode(&sk.sign(&msg).to_bytes())
    };
    let prod = br#"{"features":"none","files":{},"network":"devnet","version":1}"#;
    let e2e = br#"{"features":"e2e-local","files":{},"network":"devnet","version":1}"#;
    let none = br#"{"files":{},"network":"devnet","version":1}"#;
    assert!(pure::verify_manifest_with(prod, &sign(prod), &signer, "none").is_ok());
    assert!(pure::verify_manifest_with(e2e, &sign(e2e), &signer, "e2e-local").is_ok());
    let e = pure::verify_manifest_with(e2e, &sign(e2e), &signer, "none").unwrap_err();
    assert!(e.contains("features"), "{e}");
    assert!(pure::verify_manifest_with(prod, &sign(prod), &signer, "e2e-local").is_err());
    assert!(pure::verify_manifest_with(none, &sign(none), &signer, "none").is_err());
    // A manifest signed by any other key is refused by this build's pin.
    assert!(pure::verify_manifest(prod, &sign(prod)).is_err());
}

#[test]
fn amounts_cross_the_boundary_as_exact_u64_strings() {
    // 2^53 + 1 atomic units (about 9,007 ZPH): a JavaScript number would
    // silently round it; the decimal string parses exactly.
    assert_eq!(pure::parse_u64_amount("9007199254740993").unwrap(), 9_007_199_254_740_993);
    assert_eq!(pure::parse_u64_amount("18446744073709551615").unwrap(), u64::MAX);
    assert_eq!(pure::parse_u64_amount("0").unwrap(), 0);
    for bad in ["", "18446744073709551616", "1e21", "-1", "+1", "01", "1.5", " 1", "1 ", "0x10", "NaN", "Infinity"] {
        assert!(pure::parse_u64_amount(bad).is_err(), "{bad:?} must be refused");
    }
    // The Devnet cap check works on the exact value.
    assert!(pure::devnet_swap_cap_ok(pure::parse_u64_amount("1000000000").unwrap()));
    assert!(!pure::devnet_swap_cap_ok(pure::parse_u64_amount("1000000001").unwrap()));
}

#[test]
fn zero_ack_broadcast_is_an_error() {
    let e = pure::broadcast_outcome(0, 2, 0).unwrap_err();
    assert!(e.contains("no endpoint accepted"), "{e}");
    assert!(pure::broadcast_outcome(0, 0, 1).is_err());
    assert_eq!(pure::broadcast_outcome(1, 1, 0).unwrap()["acks"], 1);
}

#[test]
fn a_locked_wallet_fails_closed() {
    let mut w = parnote_sdk_wasm::WasmWallet::create("correct horse battery staple".into()).unwrap();
    assert!(!w.is_locked());
    w.lock();
    assert!(w.is_locked());
    // Every secret-bearing call now refuses (`LOCKED`). Natively a `JsError`
    // cannot be constructed, so the refusal surfaces as a panic there.
    let kind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.kind().is_ok()));
    assert!(!matches!(kind, Ok(true)), "a locked wallet must not answer");
    let sealed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.sealed().is_ok()));
    assert!(!matches!(sealed, Ok(true)), "a locked wallet must not hand out its vault");
}

#[test]
fn manifest_signature_is_pinned() {
    let m = br#"{"version":1,"network":"devnet","files":{}}"#;
    assert!(pure::verify_manifest(m, &"00".repeat(64)).is_err());
    assert!(pure::verify_manifest(m, "zz").is_err());
    let manifest = json!({ "files": { "prover/transact_pk.ark": { "sha256": pure::sha256_hex(b"abc") } } });
    assert!(pure::check_artifact(&manifest, "prover/transact_pk.ark", b"abc").is_ok());
    assert!(pure::check_artifact(&manifest, "prover/transact_pk.ark", b"abd").is_err());
    assert!(pure::check_artifact(&manifest, "other.bin", b"abc").is_err());
}

#[test]
fn swap_ux_latest_safe_return_and_devnet_cap() {
    let a = pure::latest_safe_return("alice", 1_000, 7_200, 100_000, None, 1_800).unwrap();
    assert_eq!(a["latest_safe_return"], 98_200);
    let b = pure::latest_safe_return("bob", 1_000, 7_200, 100_000, None, 1_800).unwrap();
    assert_eq!(b["deadline"], 8_200);
    let b2 = pure::latest_safe_return("bob", 1_000, 7_200, 100_000, Some(5_000), 1_800).unwrap();
    assert_eq!(b2["latest_safe_return"], 3_200);
    assert!(pure::latest_safe_return("carol", 0, 0, 0, None, 0).is_err());
    assert!(pure::devnet_swap_cap_ok(profile::DEVNET_SWAP_CAP_LAMPORTS));
    assert!(!pure::devnet_swap_cap_ok(profile::DEVNET_SWAP_CAP_LAMPORTS + 1));
    assert!(!pure::devnet_swap_cap_ok(0));
}

#[test]
fn profile_matches_live_devnet() {
    let p = profile::profile_json();
    assert_eq!(p["pool"]["program_id"], "E7bCK8KNgiTyDQ1aMBSYLN13PqtMRi6U9epGm1FbPiVX");
    assert_eq!(p["pool"]["pool_state"], "8JQTpyJgEzEi3Z5vVXLLDtEUZGHXLSFJ7wXA3YXrfaHW");
    assert_eq!(p["escrow"]["program_id"], "DctaTSeR4Mpeo46h13qbo9jVvKeG3oYLFBdmnpsaNkEy");
    assert_eq!(p["escrow"]["secondary"]["program_id"], "H6ckXLTtyA3CKiZNwNHqYktyWS3NzhbXbzY7biuxte98");
    assert_eq!(p["oracle_root_pubkey"], "Dbwbot2XH6J9JDhvgBZT7iJsxxMupQj1Dq5g7qHiD1zp");
    assert_eq!(p["directory_pubkey"], "CkLMJoAbPg5yLcuaKUVQKwFW573bmGwzwhHRxAP8roaq");
    assert_eq!(p["asset_tags"]["adr004_chain_tag"], "ZPH");
    assert_eq!(p["asset_tags"]["escrow_asset_tag"], "zephyr:ZPH");
    assert_eq!(p["asset_tags"]["swap_enabled"], json!(["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]));
    assert_eq!(p["asset_tags"]["swap_wire_assets"], json!(["ZPH", "ZSD", "ZRS", "ZYS"]));
    assert_eq!(p["asset_tags"]["view_transfer_only"], json!([]));
    assert_eq!(p["e2e_local_build"], cfg!(feature = "e2e-local"));
    // PoolState PDA is the one the SDK derives.
    let pool = Pubkey::from_base58(profile::POOL_PROGRAM_ID).unwrap();
    assert_eq!(parnote_sdk_core::pool::pool_state_pda(&pool).0.to_base58(), profile::POOL_STATE_PDA);
}

// ---------------------------------------------- default legs, wallet file --

#[test]
fn default_legs_meet_the_quorum_with_zero_manual_entry() {
    let legs = profile::default_legs();
    let legs = legs.as_array().unwrap();
    assert_eq!(legs.len(), 2);
    assert_eq!(legs[0]["url"], "/rpc/a", "Leg 1 is the same-origin proxy path");
    assert_eq!(legs[0]["same_origin"], true);
    assert_eq!(legs[1]["operator_id"], "solana-public");
    assert_ne!(legs[0]["operator_id"], legs[1]["operator_id"]);
    // The Worker resolves the path against its own origin.
    let origin = if cfg!(feature = "e2e-local") { "http://127.0.0.1:8412" } else { "https://wallet-dev.parnote.org" };
    if !cfg!(feature = "e2e-local") {
        assert_eq!(legs[1]["url"], "https://api.devnet.solana.com");
    }
    let resolved = json!([
        { "operator_id": legs[0]["operator_id"], "url": format!("{origin}/rpc/a") },
        { "operator_id": legs[1]["operator_id"], "url": legs[1]["url"] },
    ]);
    let g = pure::quorum_gate(&resolved.to_string()).unwrap();
    assert_eq!(g["diverse_legs"], 2, "{g}");
    assert_eq!(g["shielded_spends_allowed"], true);
    // Either leg alone stays below the quorum (never downgraded to 1 leg).
    for one in resolved.as_array().unwrap() {
        let g = pure::quorum_gate(&json!([one]).to_string()).unwrap();
        assert_eq!(g["shielded_spends_allowed"], false);
    }
    // A published build refuses a plain-HTTP or loopback proxy origin.
    if !cfg!(feature = "e2e-local") {
        assert!(
            pure::quorum_gate(
                &json!([{ "operator_id": "parnote-devnet", "url": "http://127.0.0.1:8411/rpc/a" }]).to_string()
            )
            .is_err()
        );
    }
}

#[test]
fn wallet_file_refuses_external_wallets_both_ways() {
    use parnote_sdk_wasm::{vault, wallet_file};
    let password = "correct horse battery staple";
    // Export: an external-wallet vault has no local phrase to put in a file.
    assert_eq!(
        wallet_file::export_allowed(vault::SecretKind::ExternalRoot, password).unwrap_err().code(),
        "NO_FILE_EXPORT"
    );
    // Import: a file (validly encrypted under the password) whose inner
    // record is an external-wallet vault is refused with the single
    // post-decryption error.
    let root = [5u8; 64];
    let inner = vault::seal(&mut rand_core::OsRng, password, vault::SecretKind::ExternalRoot, "", &root).unwrap();
    let file = wallet_file::seal(&mut rand_core::OsRng, password, &inner, &wallet_file::address_of(&root)).unwrap();
    let e = wallet_file::import(&file, password).unwrap_err();
    assert_eq!(e.code(), "FILE_DECRYPT");
    assert_eq!(e.message(), wallet_file::DECRYPT_ERROR);
    // A local phrase vault round-trips and keeps its recovery phrase.
    let phrase = parnote_sdk_core::keys::generate_mnemonic(&mut rand_core::OsRng);
    let root = parnote_sdk_core::keys::WalletRoot::from_mnemonic(&phrase, "").unwrap();
    let inner =
        vault::seal(&mut rand_core::OsRng, password, vault::SecretKind::Mnemonic, &phrase, root.as_bytes()).unwrap();
    let address = wallet_file::address_of(root.as_bytes());
    let file = wallet_file::seal(&mut rand_core::OsRng, password, &inner, &address).unwrap();
    let im = wallet_file::import(&file, password).unwrap();
    assert_eq!(im.address, address);
    assert_eq!(im.opened.phrase.as_str(), phrase.as_str());
    assert!(file.len() <= wallet_file::MAX_FILE_BYTES);
}
