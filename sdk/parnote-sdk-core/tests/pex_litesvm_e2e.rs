// SPDX-License-Identifier: MIT OR Apache-2.0
//! SDK-to-SBPFv3 end-to-end fixtures (`tests/litesvm/tests/sdk_e2e.rs`).
//!
//! `pex_e2e_fixture_is_current` builds every Solana instruction of the
//! Scenario A to D lifecycles with this SDK (`escrow_secp256k1::ix`,
//! `bond`), the SDK's prediction of every `EscrowState` the ELF must write,
//! and the target-chain lock and sweep transactions the SDK signs after
//! seed-only recovery. `tests/litesvm` executes those exact bytes against the
//! compiled `parnote-pool`, `parnote-escrow-secp256k1` and `parnote-bond`
//! ELFs, asserts the predicted states byte for byte, verifies every sweep
//! with its own independent BIP341 / BIP340 code, and records the observed
//! account bytes in `sdk_pex_e2e_observed.json`.
//!
//! `observed_states_decode_and_recover` closes the loop: the SDK strictly
//! decodes the bytes the ELFs actually wrote and re-runs seed-only recovery
//! and sweep signing from them.
//!
//! Regenerate with `PARNOTE_WRITE_FIXTURES=1 cargo test --test pex_litesvm_e2e`
//! (this file), then `PARNOTE_WRITE_FIXTURES=1 cargo test --release --test
//! sdk_e2e` in `tests/litesvm` (the observed file).

use ed25519_dalek::SigningKey;
use parnote_sdk_core::{
    adapters::escrow_secp256k1::{
        bech32::Destination,
        btc::{self, LockUtxo, OutPoint, Transaction, TxIn, TxOut},
        curve::{self, TaprootOutput},
        derive::{self, SecpKeyContext},
        ix::{self, SecpDeployment, SettleContext},
        recovery::{RecoveryAction, recover},
        rules::Party,
        state::{EscrowStateFull, EscrowStateSecp, EscrowStateSettled, Status},
        terms::{SecpAssetTag, SwapTermsSecp256k1, deployer_fee},
    },
    bond::{self, BondCluster, BondDeployment, BondSpec, BondState, BondStatus},
    hex,
    keys::WalletRoot,
    pool::{PoolAccounts, TransactArgs},
    solana::{
        message::Instruction,
        pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/litesvm/fixtures/sdk_pex_e2e.json");
const OBSERVED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/litesvm/fixtures/sdk_pex_e2e_observed.json");
const PROOFS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/litesvm/fixtures/pex_proofs.json");

/// `tests/litesvm` genesis time and the mainnet-parity `rent_min(0)`.
const NOW0: i64 = 1_830_000_000;
const RENT_MIN_0: u64 = 650_240;
const SWEEP_FEE_RATE: u64 = 3;

/// `tests/litesvm` actor seeds (`Keypair::new_from_array([seed; 32])`).
mod seed {
    pub const RELAYER: u8 = 3;
    pub const PAYER: u8 = 4;
    pub const ROOT_HISTORY: u8 = 5;
    pub const ALICE: u8 = 11;
    pub const BOB: u8 = 12;
    pub const FEE_PAYER: u8 = 13;
    pub const WALLET: u8 = 15;
    pub const COLD: u8 = 21;
    pub const HOT: u8 = 22;
    pub const RENT: u8 = 26;
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn actor(s: u8) -> Pubkey {
    Pubkey(*SigningKey::from_bytes(&[s; 32]).verifying_key().as_bytes())
}

fn secp_id() -> Pubkey {
    Pubkey(sha(&[b"parnote-pex-litesvm-escrow-secp256k1-program-id"]))
}
fn bond_id() -> Pubkey {
    Pubkey(sha(&[b"parnote-pex-litesvm-bond-program-id"]))
}
fn pool_id() -> Pubkey {
    Pubkey(*b"parnote-pool-UNSET-PHASE5-DEPLOY")
}
fn pool() -> PoolAccounts {
    PoolAccounts::new(pool_id(), actor(seed::ROOT_HISTORY))
}
fn dfr(bps: u16) -> Pubkey {
    if bps == 0 { SYSTEM_PROGRAM } else { Pubkey(sha(&[b"parnote-gate0-test-deployer-fee-recipient-v3"])) }
}
fn secp_dep(bps: u16) -> SecpDeployment {
    SecpDeployment::new(secp_id(), bps, dfr(bps)).unwrap()
}
fn bond_dep() -> BondDeployment {
    BondDeployment::new(bond_id(), pool_id(), BondCluster::Devnet)
}

/// A `pex_proofs.json` fixture proof as `TransactArgs`.
fn proof(name: &str) -> TransactArgs {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(PROOFS).unwrap()).unwrap();
    let p = v["proofs"].as_array().unwrap().iter().find(|p| p["name"] == name).unwrap_or_else(|| panic!("{name}"));
    let pubs: Vec<[u8; 32]> = p["publics_be_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex::decode_n::<32>(x.as_str().unwrap()).unwrap())
        .collect();
    let u = |k: &str| p[k].as_str().unwrap().parse::<u64>().unwrap();
    TransactArgs {
        proof: hex::decode(p["proof_128_hex"].as_str().unwrap()).unwrap().try_into().unwrap(),
        root: pubs[0],
        nf_0: pubs[1],
        nf_1: pubs[2],
        cm_0: pubs[3],
        cm_1: pubs[4],
        public_in: u("public_in"),
        public_out: u("public_out"),
        fee: u("fee"),
        root_index: p["root_index"].as_u64().unwrap() as u16,
        flags: p["flags"].as_u64().unwrap() as u8,
        ct_0: hex::decode(p["ct_0_hex"].as_str().unwrap()).unwrap().try_into().unwrap(),
        ct_1: hex::decode(p["ct_1_hex"].as_str().unwrap()).unwrap().try_into().unwrap(),
        adapter_data_hash: p["adapter_data_hash_hex"].as_str().map(|h| hex::decode_n::<32>(h).unwrap()),
    }
}

fn ix_json(i: &Instruction) -> Value {
    json!({
        "program_id": hex::encode(&i.program_id.0),
        "accounts": i.accounts.iter().map(|m| json!({
            "pubkey": hex::encode(&m.pubkey.0), "is_signer": m.is_signer, "is_writable": m.is_writable
        })).collect::<Vec<_>>(),
        "data_hex": hex::encode(&i.data),
    })
}

/// One step: an optional clock warp (`at`) or slot advance, the SDK-built
/// instruction, the expected outcome and the account to record afterwards.
fn step(
    label: &str,
    at: Option<i64>,
    advance_slots: u64,
    i: &Instruction,
    expect: Option<u32>,
    record: Option<&Pubkey>,
) -> Value {
    json!({
        "label": label,
        "at": at,
        "advance_slots": advance_slots,
        "ix": ix_json(i),
        "expect_custom": expect,
        "record": record.map(|p| hex::encode(&p.0)),
    })
}

fn scalar_label(label: &[u8], i: u8) -> [u8; 32] {
    let b = sha(&[label, &[i]]);
    assert!(curve::scalar_is_canonical(&b));
    b
}

fn tag16(s: &str) -> SecpAssetTag {
    SecpAssetTag::new(s).unwrap()
}

/// `tests/litesvm` fixture swap `i` (`pex::secp_swap`): the only terms the
/// committed Groth16 proofs bind (`terms_hash` is the funding `adapter_data_hash`).
fn fixture_swap(i: u8) -> (SwapTermsSecp256k1, [u8; 32], [u8; 32]) {
    let u_a = scalar_label(b"parnote-pex-litesvm-u_a", i);
    let u_b = scalar_label(b"parnote-pex-litesvm-u_b", i);
    let r = scalar_label(b"parnote-pex-litesvm-bob-refund", i);
    let (tag, payout, stipend, cw) = if i == 0 {
        ("litecoin:LTC", 1_500_000_000, 0, 1_800u32)
    } else {
        ("bitcoin:BTC", 1_000_000_000, RENT_MIN_0, 3_600u32)
    };
    let t0 = NOW0 + 3_600;
    let t_rd = NOW0 + 7_200;
    let t = SwapTermsSecp256k1 {
        asset_chain_tag: tag16(tag),
        alice_refund_auth: actor(seed::ALICE),
        bob_claim_auth: actor(seed::BOB),
        U_a: curve::public_compressed(&u_a).unwrap(),
        U_b: curve::public_compressed(&u_b).unwrap(),
        bob_refund_xonly: curve::public_xonly(&r).unwrap(),
        alice_salt: [0x5a + i; 16],
        bob_salt: [0x6b + i; 16],
        target_height_hint: 2_900_000 + i as u64,
        payout_amount: payout,
        claim_stipend: stipend,
        target_amount: 100_000,
        t0,
        t_ready_deadline: t_rd,
        t_target_refund: t_rd + cw as i64 + 86_400,
        claim_window: cw,
        target_min_conf: 2,
        target_network_id: sha(&[b"genesis", tag.as_bytes()]),
        // As `pex::secp_swap`: swap 0 has no integrator, the others carry a
        // non-zero opaque ID with the top bit set.
        integrator_id: if i == 0 { 0 } else { 0x8001_E240 },
    };
    (t, u_a, u_b)
}

/// The two wallets of a seed-only scenario (roots derived from a label).
struct Wallets {
    alice: WalletRoot,
    bob: WalletRoot,
}

impl Wallets {
    fn new(label: &str) -> Self {
        let r = |who: &str| {
            let mut b = [0u8; 64];
            b[..32].copy_from_slice(&sha(&[label.as_bytes(), who.as_bytes(), b"root-lo"]));
            b[32..].copy_from_slice(&sha(&[label.as_bytes(), who.as_bytes(), b"root-hi"]));
            WalletRoot::from_bytes(b)
        };
        Wallets { alice: r("alice"), bob: r("bob") }
    }
}

/// Seed-derived terms (roles 5 / 6) on an enabled network row; both parties'
/// SDK policy accepts them.
fn seed_terms(w: &Wallets, label: &str, tag: &str, network_hex: &str, payout: u64, cw: u32) -> SwapTermsSecp256k1 {
    let network_id = hex::decode_n::<32>(network_hex).unwrap();
    let t16 = tag16(tag);
    let alice_salt: [u8; 16] = sha(&[label.as_bytes(), b"alice-salt"])[..16].try_into().unwrap();
    let bob_salt: [u8; 16] = sha(&[label.as_bytes(), b"bob-salt"])[..16].try_into().unwrap();
    let ctx = SecpKeyContext { escrow_program_id: &secp_id(), asset_chain_tag: &t16.0, target_network_id: &network_id };
    let a = derive::alice_keys(&w.alice.swap_seed(), &ctx, &alice_salt).unwrap();
    let b = derive::bob_keys(&w.bob.swap_seed(), &ctx, &bob_salt).unwrap();
    let t0 = NOW0 + 3_600;
    let t_rd = NOW0 + 7_200;
    let t = SwapTermsSecp256k1 {
        asset_chain_tag: t16,
        alice_refund_auth: Pubkey(*derive::alice_refund_auth(&w.alice, 0).verifying_key().as_bytes()),
        bob_claim_auth: Pubkey(*derive::bob_claim_auth(&w.bob, 0).verifying_key().as_bytes()),
        U_a: a.share_public,
        U_b: b.share_public,
        bob_refund_xonly: b.refund.as_ref().unwrap().0,
        alice_salt,
        bob_salt,
        target_height_hint: 120_000,
        payout_amount: payout,
        claim_stipend: 0,
        target_amount: 250_000,
        t0,
        t_ready_deadline: t_rd,
        t_target_refund: t_rd + cw as i64 + 172_800,
        claim_window: cw,
        target_min_conf: 2,
        target_network_id: network_id,
        integrator_id: 0,
    };
    // Both parties' SDK policy accepts the terms at the litesvm clock (after the pool prefix).
    t.check_policy(&secp_id(), NOW0 + 6, 0, RENT_MIN_0).unwrap();
    // The negotiation proofs verify.
    let ctx210 = t.pok_context(&secp_id());
    let pa = curve::pok_sign(&a.share.secret, curve::POK_ROLE_ALICE, &ctx210, &[1; 32]).unwrap();
    let pb = curve::pok_sign(&b.share.secret, curve::POK_ROLE_BOB, &ctx210, &[2; 32]).unwrap();
    curve::pok_verify(curve::POK_ROLE_ALICE, &ctx210, &pa).unwrap();
    curve::pok_verify(curve::POK_ROLE_BOB, &ctx210, &pb).unwrap();
    t
}

/// The full layout the ELF writes at opening (`Open`, nothing revealed).
fn predict_open(t: &SwapTermsSecp256k1, bps: u16) -> EscrowStateFull {
    let a = t.addresses(&secp_id());
    EscrowStateFull {
        status: Status::Open,
        stipend_disbursed: false,
        state_bump: a.state_bump,
        vault_bump: a.vault_bump,
        terms_hash: a.terms_hash,
        alice_refund_auth: t.alice_refund_auth,
        bob_claim_auth: t.bob_claim_auth,
        U_a: t.U_a,
        U_b: t.U_b,
        bob_refund_xonly: t.bob_refund_xonly,
        alice_salt: t.alice_salt,
        bob_salt: t.bob_salt,
        revealed_secret: [0; 32],
        payout_amount: t.payout_amount,
        deployer_fee: deployer_fee(t.payout_amount, bps).unwrap(),
        claim_stipend: t.claim_stipend,
        target_amount: t.target_amount,
        target_height_hint: t.target_height_hint,
        t0: t.t0,
        t_ready_deadline: t.t_ready_deadline,
        t_claim_deadline: 0,
        t_target_refund: t.t_target_refund,
        settled_at: 0,
        claim_window: t.claim_window,
        target_min_conf: t.target_min_conf,
        asset_chain_tag: t.asset_chain_tag,
        target_network_id: t.target_network_id,
        integrator_id: t.integrator_id,
    }
}

/// Bob's synthetic target-chain lock (an unsigned funding input; only its
/// `txid` and output are referenced) and Alice's SDK lock check of it.
fn lock_for(label: &str, out: &TaprootOutput, target_amount: u64) -> (Vec<u8>, LockUtxo) {
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid_le: sha(&[label.as_bytes(), b"funding"]), vout: 1 },
            script_sig: vec![],
            sequence: btc::SEQUENCE_KEY_PATH,
            witness: vec![],
        }],
        outputs: vec![TxOut { value: target_amount, script_pubkey: out.script_pubkey().to_vec() }],
        lock_time: 0,
    };
    let raw = tx.serialize(true);
    let utxo = btc::check_lock_output(&raw, 0, out, target_amount).unwrap();
    assert!(btc::check_lock_output(&raw, 0, out, target_amount + 1).is_err());
    (raw, utxo)
}

fn dest(label: &str, p2tr: bool) -> Destination {
    let h = sha(&[label.as_bytes(), b"destination"]);
    if p2tr {
        Destination::P2tr(curve::public_xonly(&h).unwrap())
    } else {
        Destination::P2wpkh(h[..20].try_into().unwrap())
    }
}

fn sweep_json(path: &str, s: &btc::SignedSweep) -> Value {
    json!({
        "path": path, "tx_hex": hex::encode(&s.raw), "txid_hex": s.txid_hex, "vsize": s.vsize, "fee": s.fee,
        "sighash_hex": hex::encode(&s.sighash), "sig_hex": hex::encode(&s.signature),
    })
}

fn secp_json(t: &SwapTermsSecp256k1, out: &TaprootOutput, lock_raw: &[u8]) -> Value {
    json!({
        "terms_hex": hex::encode(&t.to_bytes()),
        "terms_hash_hex": hex::encode(&t.terms_hash(&secp_id())),
        "state_hex": hex::encode(&t.addresses(&secp_id()).state.0),
        "vault_hex": hex::encode(&t.addresses(&secp_id()).vault.0),
        "output_key_xonly_hex": hex::encode(&out.output_xonly()),
        "lock_tx_hex": hex::encode(lock_raw),
        "target_amount": t.target_amount,
        "t_target_refund": t.t_target_refund,
    })
}

/// Scenario A: pool-funded happy path over the committed Groth16 fixtures.
fn scenario_a(i: u8, bps: u16, fund: &str, settle: &str) -> Value {
    let (t, u_a, u_b) = fixture_swap(i);
    let d = secp_dep(bps);
    let a = t.addresses(&secp_id());
    // These on-chain-only fixture terms (24 h gap, synthetic network id) pass the
    // program's rules, while the SDK policy (48 h, known networks) refuses them.
    assert!(t.validate_open(NOW0 + 6, bps, RENT_MIN_0).is_ok());
    assert!(t.check_policy(&secp_id(), NOW0 + 6, bps, RENT_MIN_0).is_err());
    let fund_args = proof(fund);
    assert_eq!(fund_args.adapter_data_hash, Some(a.terms_hash), "{fund} binds the fixture terms");
    let out = t.taproot(&secp_id()).unwrap();
    let (lock_raw, lock) = lock_for(&format!("A{i}"), &out, t.target_amount);
    let ready_at = t.t0 + 10;
    let claim_at = t.t0 + 20;
    let settle_at = t.t0 + 30;
    let mut steps = vec![
        step("create_swap", None, 0, &ix::create_swap(&d, &actor(seed::PAYER), &t), None, Some(&a.state)),
        step(
            "fund_swap_from_pool",
            None,
            0,
            &ix::fund_swap_from_pool(&d, &pool(), &actor(seed::PAYER), &a, &fund_args, &actor(seed::RELAYER)).unwrap(),
            None,
            Some(&a.state),
        ),
        step("set_ready", Some(ready_at), 0, &ix::set_ready(&d, &t, false), None, Some(&a.state)),
        step(
            "claim",
            Some(claim_at),
            0,
            &ix::claim(&d, &a.state, &t.bob_claim_auth, &u_b).unwrap(),
            None,
            Some(&a.state),
        ),
    ];
    let full_claimed = {
        let mut f = predict_open(&t, bps);
        f.status = Status::Claimed;
        f.stipend_disbursed = t.claim_stipend > 0;
        f.t_claim_deadline = ready_at + t.claim_window as i64;
        f.revealed_secret = u_b;
        f
    };
    let settle_args = proof(settle);
    assert_eq!(settle_args.public_in, t.payout_amount, "Claimed: winner_amount = payout_amount");
    let ctx = SettleContext { status: Status::Claimed, deployer_fee: full_claimed.deployer_fee, dfr_unpayable: false };
    steps.push(step(
        "settle_to_pool",
        Some(settle_at),
        0,
        &ix::settle_to_pool(
            &d,
            &pool(),
            &a,
            &t.bob_claim_auth,
            &actor(seed::FEE_PAYER),
            &settle_args,
            &actor(seed::RELAYER),
            &ctx,
        )
        .unwrap(),
        None,
        Some(&a.state),
    ));
    let settled = EscrowStateSettled::from_full(&full_claimed, settle_at).unwrap();
    // Alice reads u_b from the settled record and sweeps with her own u_a.
    assert_eq!(settled.revealed_secret, u_b);
    let d_q = out.spend_key(&u_a, &settled.revealed_secret).unwrap();
    let sweep = btc::sweep_key_path(
        &out,
        &d_q,
        &btc::SweepParams { lock, destination: dest(&format!("A{i}"), i == 0), fee_rate: SWEEP_FEE_RATE },
        &[0; 32],
    )
    .unwrap();
    btc::verify_sweep(&sweep.raw, &out, t.target_amount, t.t_target_refund).unwrap();
    let mut predicted = serde_json::Map::new();
    let open = predict_open(&t, bps);
    let mut unfunded = open.clone();
    unfunded.status = Status::Unfunded;
    let mut ready = open.clone();
    ready.status = Status::Ready;
    ready.stipend_disbursed = t.claim_stipend > 0;
    ready.t_claim_deadline = ready_at + t.claim_window as i64;
    predicted.insert("create_swap".into(), json!(hex::encode(&unfunded.encode())));
    predicted.insert("fund_swap_from_pool".into(), json!(hex::encode(&open.encode())));
    predicted.insert("set_ready".into(), json!(hex::encode(&ready.encode())));
    predicted.insert("claim".into(), json!(hex::encode(&full_claimed.encode())));
    predicted.insert("settle_to_pool".into(), json!(hex::encode(&settled.encode())));
    json!({
        "name": format!("A_{}_pool_claim_settle_to_pool_{}bps", if i == 0 { "ltc" } else { "btc" }, bps),
        "kind": "secp",
        "fee_bps": bps,
        "signers": {},
        "secp": secp_json(&t, &out, &lock_raw),
        "sweeper": "alice",
        "own_share_hex": hex::encode(&u_a),
        "steps": steps,
        "predicted": predicted,
        "sweep": sweep_json("key", &sweep),
    })
}

/// Seed-only scenarios: A2 (claim, `settle_public` by Bob), B (cooperative
/// timeout, `settle_public` by Alice), C (secretless refund, CLTV sweep).
fn scenario_seed(
    name: &str,
    outcome: Status,
    secretless: bool,
    bps: u16,
    tag: &str,
    network_hex: &str,
    hrp_p2tr: bool,
) -> Value {
    let w = Wallets::new(name);
    let cw = if tag.starts_with("bitcoin:") { 3_600 } else { 1_800 };
    let t = seed_terms(&w, name, tag, network_hex, 1_000_000_000, cw);
    let d = secp_dep(bps);
    let a = t.addresses(&secp_id());
    let alice_sk = derive::alice_refund_auth(&w.alice, 0);
    let bob_sk = derive::bob_claim_auth(&w.bob, 0);
    let t16 = t.asset_chain_tag;
    let ctx = SecpKeyContext {
        escrow_program_id: &secp_id(),
        asset_chain_tag: &t16.0,
        target_network_id: &t.target_network_id,
    };
    let u_a = derive::derive_u_a(&w.alice.swap_seed(), &ctx, &t.alice_salt).unwrap().secret;
    let u_b = derive::derive_u_b(&w.bob.swap_seed(), &ctx, &t.bob_salt).unwrap().secret;
    let out = t.taproot(&secp_id()).unwrap();
    let (lock_raw, lock) = lock_for(name, &out, t.target_amount);
    let mut steps = vec![step(
        "open_swap_public",
        None,
        0,
        &ix::open_swap_public(&d, &actor(seed::PAYER), &t),
        None,
        Some(&a.state),
    )];
    let mut predicted = serde_json::Map::new();
    let open = predict_open(&t, bps);
    predicted.insert("open_swap_public".into(), json!(hex::encode(&open.encode())));
    let mut full = open.clone();
    let event_at;
    if secretless {
        let at = t.t_target_refund + 3_600;
        steps.push(step(
            "refund_secretless_early",
            Some(at - 1),
            0,
            &ix::refund_secretless(&d, &a.state, &t.alice_refund_auth),
            Some(0x7009),
            None,
        ));
        steps.push(step(
            "refund_secretless",
            Some(at),
            0,
            &ix::refund_secretless(&d, &a.state, &t.alice_refund_auth),
            None,
            Some(&a.state),
        ));
        full.status = Status::Refunded;
        event_at = at;
        predicted.insert("refund_secretless".into(), json!(hex::encode(&full.encode())));
    } else {
        let ready_at = t.t0 + 5;
        steps.push(step("set_ready", Some(ready_at), 0, &ix::set_ready(&d, &t, false), None, Some(&a.state)));
        full.status = Status::Ready;
        full.t_claim_deadline = ready_at + t.claim_window as i64;
        predicted.insert("set_ready".into(), json!(hex::encode(&full.encode())));
        let tcd = full.t_claim_deadline;
        if outcome == Status::Claimed {
            event_at = tcd - 900;
            steps.push(step(
                "claim",
                Some(event_at),
                0,
                &ix::claim(&d, &a.state, &t.bob_claim_auth, &u_b).unwrap(),
                None,
                Some(&a.state),
            ));
            full.status = Status::Claimed;
            full.revealed_secret = *u_b;
            predicted.insert("claim".into(), json!(hex::encode(&full.encode())));
        } else {
            // Disjoint windows: refund(u_a) one second before tcd fails; from tcd + 60 it lands.
            steps.push(step(
                "refund_early",
                Some(tcd - 1),
                0,
                &ix::refund(&d, &a.state, &t.alice_refund_auth, &u_a).unwrap(),
                Some(0x7009),
                None,
            ));
            event_at = tcd + 60;
            steps.push(step(
                "refund",
                Some(event_at),
                0,
                &ix::refund(&d, &a.state, &t.alice_refund_auth, &u_a).unwrap(),
                None,
                Some(&a.state),
            ));
            full.status = Status::Refunded;
            full.revealed_secret = *u_a;
            predicted.insert("refund".into(), json!(hex::encode(&full.encode())));
        }
    }
    // Deadline-free public settlement by the SOL winner.
    let settle_at = event_at + 120;
    let (winner, destination) = if full.status == Status::Claimed {
        (t.bob_claim_auth, t.bob_claim_auth)
    } else {
        (t.alice_refund_auth, actor(seed::WALLET))
    };
    let sctx = SettleContext { status: full.status, deployer_fee: full.deployer_fee, dfr_unpayable: false };
    steps.push(step(
        "settle_public",
        Some(settle_at),
        0,
        &ix::settle_public(&d, &a, &winner, &destination, &actor(seed::FEE_PAYER), &sctx).unwrap(),
        None,
        Some(&a.state),
    ));
    let settled = EscrowStateSettled::from_full(&full, settle_at).unwrap();
    predicted.insert("settle_public".into(), json!(hex::encode(&settled.encode())));
    // Seed-only recovery of the sweeper from the settled record alone.
    let (sweeper, seed) = if full.status == Status::Claimed {
        (Party::Alice, w.alice.swap_seed())
    } else {
        (Party::Bob, w.bob.swap_seed())
    };
    let plan = recover(&seed, &secp_id(), sweeper, &EscrowStateSecp::Settled(settled.clone())).unwrap();
    let path = match (&plan.action, secretless) {
        (RecoveryAction::SweepKeyPath { .. }, false) => "key",
        (RecoveryAction::SweepScriptPath { .. }, true) => "script",
        (a, _) => panic!("{name}: unexpected recovery action {a:?}"),
    };
    let sweep = plan.sweep(lock, dest(name, hrp_p2tr), SWEEP_FEE_RATE, &[0; 32]).unwrap();
    btc::verify_sweep(&sweep.raw, &out, t.target_amount, t.t_target_refund).unwrap();
    let signers = json!({
        hex::encode(&t.alice_refund_auth.0): hex::encode(&alice_sk.to_bytes()),
        hex::encode(&t.bob_claim_auth.0): hex::encode(&bob_sk.to_bytes()),
    });
    json!({
        "name": name,
        "kind": "secp",
        "fee_bps": bps,
        "signers": signers,
        "secp": secp_json(&t, &out, &lock_raw),
        "sweeper": if sweeper == Party::Alice { "alice" } else { "bob" },
        "seed_hex": hex::encode(&seed.0),
        "steps": steps,
        "predicted": predicted,
        "sweep": sweep_json(path, &sweep),
    })
}

/// `tests/litesvm` bond A (`pex::bond_a`).
fn bond_a() -> BondSpec {
    BondSpec {
        bonded_lamports: 1_000_000_000,
        cold_authority: actor(seed::COLD),
        hot_pubkey: actor(seed::HOT),
        salt: [0xa5; 16],
        onion_v3_pubkey: [0x0a; 32],
        supported_assets_bitmask: 0b110_0000,
    }
}

/// Scenario D: the zero-fee `parnote-bond` lifecycle (`BOND-D12`).
fn scenario_d() -> Value {
    let d = bond_dep();
    let b = bond_a();
    let a = b.addresses(&d);
    let fund = proof("bfund_a");
    assert_eq!(
        fund.adapter_data_hash,
        Some(d.adapter_data_hash(&a, b.bonded_lamports, &b.cold_authority, &b.hot_pubkey))
    );
    let dep = proof("bdep_a_0");
    let steps = vec![
        step("create_bond", None, 0, &bond::create_bond(&d, &actor(seed::PAYER), &b).unwrap(), None, Some(&a.bond)),
        step(
            "fund_bond_from_pool",
            None,
            1,
            &bond::fund_bond_from_pool(&d, &pool(), &actor(seed::PAYER), &b, &fund, &actor(seed::RELAYER)).unwrap(),
            None,
            Some(&a.bond),
        ),
        step(
            "update_descriptor_soft_pause",
            None,
            3,
            &bond::update_descriptor(&d, &b.hot_pubkey, &a.bond, &[0x0d; 32], 0).unwrap(),
            None,
            Some(&a.bond),
        ),
        step("request_unlock", None, 2, &bond::request_unlock(&d, &b.cold_authority, &a.bond), None, Some(&a.bond)),
        step(
            "withdraw_to_pool_early",
            None,
            BondCluster::Devnet.unbonding_delay_slots() - 1,
            &bond::withdraw_to_pool(
                &d,
                &pool(),
                &actor(seed::PAYER),
                &b,
                &actor(seed::RENT),
                &dep,
                &actor(seed::RELAYER),
            )
            .unwrap(),
            Some(0x1011),
            None,
        ),
        step(
            "withdraw_to_pool",
            None,
            1,
            &bond::withdraw_to_pool(
                &d,
                &pool(),
                &actor(seed::PAYER),
                &b,
                &actor(seed::RENT),
                &dep,
                &actor(seed::RELAYER),
            )
            .unwrap(),
            None,
            Some(&a.bond),
        ),
    ];
    json!({
        "name": "D_bond_lifecycle",
        "kind": "bond",
        "signers": {},
        "bond": {
            "bond_pda_hex": hex::encode(&a.bond.0), "vault_pda_hex": hex::encode(&a.vault.0),
            "bonded_lamports": b.bonded_lamports, "onion_address": bond::onion_v3_address(&b.onion_v3_pubkey),
            "paused_onion_address": bond::onion_v3_address(&[0x0d; 32]),
        },
        "steps": steps,
    })
}

fn fixture() -> Value {
    let tbtc4 = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
    let tltc_reg = "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9";
    let signet = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
    json!({
        "description": "SDK-built PEX lifecycles for tests/litesvm/tests/sdk_e2e.rs (generated by sdk/parnote-sdk-core/tests/pex_litesvm_e2e.rs)",
        "program_ids": {
            "pool_hex": hex::encode(&pool_id().0), "secp_hex": hex::encode(&secp_id().0), "bond_hex": hex::encode(&bond_id().0),
        },
        "scenarios": [
            scenario_a(0, 0, "sfund0", "ssettle0"),
            scenario_a(1, 200, "sfund1", "ssettle1"),
            scenario_seed("A2_tltc_seed_claim_settle_public_5bps", Status::Claimed, false, 5, "litecoin:tLTC", tltc_reg, false),
            scenario_seed("B_tbtc_seed_refund_settle_public_200bps", Status::Refunded, false, 200, "bitcoin:tBTC", tbtc4, true),
            scenario_seed("C_sbtc_seed_secretless_cltv_0bps", Status::Refunded, true, 0, "bitcoin:sBTC", signet, false),
            scenario_d(),
        ],
    })
}

#[test]
fn pex_e2e_fixture_is_current() {
    let text = serde_json::to_string_pretty(&fixture()).unwrap() + "\n";
    if std::env::var_os("PARNOTE_WRITE_FIXTURES").is_some() {
        std::fs::write(FIXTURE, &text).unwrap();
    }
    let committed = std::fs::read_to_string(FIXTURE).expect("tests/litesvm/fixtures/sdk_pex_e2e.json");
    assert!(committed == text, "sdk_pex_e2e.json is stale: regenerate with PARNOTE_WRITE_FIXTURES=1");
}

/// Decodes the bytes the ELFs wrote with the SDK's strict decoders and
/// re-runs recovery and sweep signing from them.
#[test]
fn observed_states_decode_and_recover() {
    let fx = fixture();
    let obs: Value = serde_json::from_str(
        &std::fs::read_to_string(OBSERVED).expect("run tests/litesvm sdk_e2e with PARNOTE_WRITE_FIXTURES=1 first"),
    )
    .unwrap();
    let mut checked = 0;
    for sc in fx["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let o = &obs["scenarios"][name];
        assert!(o.is_object(), "{name}: no observed states");
        match sc["kind"].as_str().unwrap() {
            "secp" => {
                for (label, want) in sc["predicted"].as_object().unwrap() {
                    let got = hex::decode(o[label].as_str().unwrap_or_else(|| panic!("{name}/{label}"))).unwrap();
                    assert_eq!(
                        hex::encode(&got),
                        want.as_str().unwrap(),
                        "{name}/{label}: ELF bytes == SDK prediction"
                    );
                    let st = EscrowStateSecp::decode_strict(&got).unwrap();
                    checked += 1;
                    if let EscrowStateSecp::Settled(s) = &st {
                        let sweep = &sc["sweep"];
                        let t = SwapTermsSecp256k1::from_bytes(
                            &hex::decode(sc["secp"]["terms_hex"].as_str().unwrap()).unwrap(),
                        )
                        .unwrap();
                        let out = t.taproot(&secp_id()).unwrap();
                        let lock_raw = hex::decode(sc["secp"]["lock_tx_hex"].as_str().unwrap()).unwrap();
                        let lock = btc::check_lock_output(&lock_raw, 0, &out, t.target_amount).unwrap();
                        let i = if name.starts_with("A_ltc") { 0 } else { 1 };
                        let re_signed = if let Some(seed_hex) = sc["seed_hex"].as_str() {
                            let seed = parnote_sdk_core::keys::SwapSeed(hex::decode_n::<32>(seed_hex).unwrap());
                            let party = if sc["sweeper"] == "alice" { Party::Alice } else { Party::Bob };
                            let plan = recover(&seed, &secp_id(), party, &st).unwrap();
                            plan.sweep(lock, dest(name, name.starts_with('B')), SWEEP_FEE_RATE, &[0; 32]).unwrap()
                        } else {
                            let u_a = hex::decode_n::<32>(sc["own_share_hex"].as_str().unwrap()).unwrap();
                            let d_q = out.spend_key(&u_a, &s.revealed_secret).unwrap();
                            let p = btc::SweepParams {
                                lock,
                                destination: dest(&format!("A{i}"), i == 0),
                                fee_rate: SWEEP_FEE_RATE,
                            };
                            btc::sweep_key_path(&out, &d_q, &p, &[0; 32]).unwrap()
                        };
                        assert_eq!(
                            hex::encode(&re_signed.raw),
                            sweep["tx_hex"].as_str().unwrap(),
                            "{name}: sweep from the observed record"
                        );
                    }
                }
            }
            "bond" => {
                let b = bond_a();
                let mut last: Option<BondState> = None;
                for label in ["create_bond", "fund_bond_from_pool", "update_descriptor_soft_pause", "request_unlock"] {
                    let st = BondState::decode_strict(&hex::decode(o[label].as_str().unwrap()).unwrap()).unwrap();
                    assert_eq!(
                        (st.bonded_lamports, st.cold_authority, st.salt),
                        (b.bonded_lamports, b.cold_authority, b.salt)
                    );
                    match label {
                        "create_bond" => {
                            assert_eq!((st.state, st.descriptor_rev, st.funded_slot), (BondStatus::Unfunded, 1, 0));
                            assert_eq!(st.onion_address(), sc["bond"]["onion_address"].as_str().unwrap());
                        }
                        "fund_bond_from_pool" => {
                            assert_eq!(st.state, BondStatus::Active);
                            assert!(st.funded_slot > 0 && st.descriptor_updated_slot == st.funded_slot);
                            assert!(st.serves("litecoin:LTC", st.funded_slot + 150, BondCluster::Devnet));
                        }
                        "update_descriptor_soft_pause" => {
                            let prev = last.as_ref().unwrap();
                            assert_eq!(
                                (st.state, st.supported_assets_bitmask, st.funded_slot),
                                (BondStatus::Active, 0, prev.funded_slot)
                            );
                            assert_eq!(st.descriptor_rev, prev.descriptor_rev + 1);
                            assert_eq!(st.onion_address(), sc["bond"]["paused_onion_address"].as_str().unwrap());
                            assert!(!st.serves("litecoin:LTC", u64::MAX, BondCluster::Devnet), "BOND-D11 soft-pause");
                        }
                        _ => {
                            let prev = last.as_ref().unwrap();
                            assert_eq!(st.state, BondStatus::Unlocking);
                            assert!(st.unlock_requested_slot > prev.descriptor_updated_slot);
                            assert_eq!(st.funded_slot, prev.funded_slot);
                        }
                    }
                    last = Some(st);
                    checked += 1;
                }
                assert_eq!(o["withdraw_to_pool"].as_str(), Some(""), "bond_pda closed after withdraw_to_pool");
            }
            k => panic!("{k}"),
        }
    }
    assert!(checked >= 20, "{checked}");
}
