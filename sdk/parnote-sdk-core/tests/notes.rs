// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frozen `89 B` note encryption (`ND-25`) and the Read-Only Origin Receipt v1:
//! deterministic vector files, negative cases, and the independent Python
//! (standard library only) and Node (built-in crypto plus circomlibjs)
//! cross-verification.

mod common;

use std::{collections::BTreeMap, process::Command};

use common::*;
use parnote_sdk_core::{
    consts::R_BN254_BE,
    keys::WalletRoot,
    note::{
        address::ShieldedAddress,
        commitment, dummy_nullifier,
        encryption::{self, decrypt, disclosure_key, filler, view_public},
        owner_pk, real_nullifier,
        receipt::{
            self, DisclosedDummy, DisclosedNote, EventAuth, OriginReceipt, ReceiptChainView, TransactEvent,
            VerifyContext,
        },
    },
    solana::Pubkey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::StaticSecret;

const NOTE_VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/note_encryption_v1.json");
const RECEIPT_VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/origin_receipt_v1.json");

fn h32(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

fn h64(label: &str) -> [u8; 64] {
    Sha512::digest(label.as_bytes()).into()
}

/// A canonical blind (`< r`) derived from a label.
fn blind(label: &str) -> [u8; 32] {
    let mut b = h32(label);
    b[0] &= 0x0f;
    b
}

fn r_minus_1() -> [u8; 32] {
    let mut b = R_BN254_BE;
    b[31] -= 1;
    b
}

fn write_or_compare(path: &str, v: &Value) {
    let text = serde_json::to_string_pretty(v).unwrap() + "\n";
    if std::env::var_os("PARNOTE_REGEN_VECTORS").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    let on_disk =
        std::fs::read_to_string(path).unwrap_or_else(|_| panic!("{path} missing: run with PARNOTE_REGEN_VECTORS=1"));
    assert_eq!(on_disk, text, "{path} is stale: regenerate with PARNOTE_REGEN_VECTORS=1 and review the diff");
}

fn note_vectors() -> Value {
    let cases: Vec<(&str, u64, [u8; 32])> = vec![
        ("zero_amount_zero_blind", 0, [0u8; 32]),
        ("one_lamport", 1, blind("b1")),
        ("two_sol", 2_000_000_000, blind("b2")),
        ("u64_max", u64::MAX, blind("b3")),
        ("blind_r_minus_1", 123_456_789, r_minus_1()),
        ("rent_min_0_today", 650_240, blind("b5")),
    ];
    let vectors: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, (id, amount, b))| {
            let view_secret = h32(&format!("parnote-note-vector-view-{i}"));
            let vs = StaticSecret::from(view_secret);
            let view_pub = view_public(&vs);
            let esk = h32(&format!("parnote-note-vector-esk-{i}"));
            let ct = encrypt_esk(&esk, &view_pub, *amount, b).unwrap();
            let shared = disclosure_key(&vs, &ct).unwrap();
            // Recompute the KDF outputs for the vector file.
            let hk = hkdf::Hkdf::<Sha256>::new(Some(b"parnote-note-v3"), &shared);
            let mut info = ct[..32].to_vec();
            info.extend_from_slice(&view_pub);
            let mut okm = [0u8; 45];
            hk.expand(&info, &mut okm).unwrap();
            assert_eq!(decrypt(&vs, &ct), Some((*amount, *b)));
            json!({
                "id": id,
                "input": {
                    "view_secret_hex": hx(&view_secret),
                    "view_pub_hex": hx(&view_pub),
                    "esk_hex": hx(&esk),
                    "amount": amount.to_string(),
                    "blind_hex": hx(b),
                },
                "expected": {
                    "ct_hex": hx(&ct),
                    "shared_hex": hx(&shared),
                    "key_hex": hx(&okm[..32]),
                    "nonce_hex": hx(&okm[32..44]),
                    "view_tag": okm[44],
                }
            })
        })
        .collect();
    json!({
        "scheme": "parnote-note-v3",
        "status": "FROZEN (Phase 3.1 Round-1 remediation, MIRROR_AND_REGISTRY.md Section 7)",
        "license": "MIT OR Apache-2.0",
        "layout": "epk[32] || view_tag[1] || ChaCha20-Poly1305(key, nonce, u64_le(amount) || blind[32], aad = \"parnote-note-v3\" || epk || view_tag)[56] = 89 bytes",
        "kdf": "okm = HKDF-SHA256(salt = \"parnote-note-v3\", ikm = X25519(esk, view_pub), info = epk || view_pub, L = 45); key = okm[0..32], nonce = okm[32..44], view_tag = okm[44]",
        "generated_by": "parnote-sdk-core tests/notes.rs (deterministic esk for vectors only)",
        "verified_by": ["sdk/parnote-sdk-core/xcheck/note_xcheck.py (CPython standard library only)", "sdk/parnote-sdk-core/xcheck/note_xcheck.mjs (Node built-in crypto)"],
        "vectors": vectors,
        "negative": negative_note_vectors(),
    })
}

/// Ciphertexts every implementation MUST reject.
fn negative_note_vectors() -> Vec<Value> {
    use chacha20poly1305::{
        ChaCha20Poly1305, Key, Nonce,
        aead::{Aead, KeyInit, Payload},
    };
    let view_secret = h32("parnote-note-vector-view-neg");
    let vs = StaticSecret::from(view_secret);
    let vp = view_public(&vs);
    let good = encrypt_esk(&h32("parnote-note-vector-esk-neg"), &vp, 77, &blind("neg")).unwrap();
    let mut low_order = good;
    low_order[..32].fill(0);
    let mut wrong_tag = good;
    wrong_tag[32] ^= 0xff;
    let mut flipped_mac = good;
    flipped_mac[88] ^= 0x01;
    let other = encrypt_esk(
        &h32("parnote-note-vector-esk-neg2"),
        &view_public(&StaticSecret::from(h32("other"))),
        77,
        &blind("neg"),
    )
    .unwrap();
    // A correctly encrypted plaintext whose blind is R_BN254 (not canonical).
    let esk = h32("parnote-note-vector-esk-neg3");
    let esk_s = StaticSecret::from(esk);
    let epk = view_public(&esk_s);
    let shared = esk_s.diffie_hellman(&x25519_dalek::PublicKey::from(vp));
    let hk = hkdf::Hkdf::<Sha256>::new(Some(b"parnote-note-v3"), shared.as_bytes());
    let mut info = epk.to_vec();
    info.extend_from_slice(&vp);
    let mut okm = [0u8; 45];
    hk.expand(&info, &mut okm).unwrap();
    let mut pt = 5u64.to_le_bytes().to_vec();
    pt.extend_from_slice(&R_BN254_BE);
    let mut aad = b"parnote-note-v3".to_vec();
    aad.extend_from_slice(&epk);
    aad.push(okm[44]);
    let body = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]))
        .encrypt(Nonce::from_slice(&okm[32..44]), Payload { msg: &pt, aad: &aad })
        .unwrap();
    let mut blind_r = epk.to_vec();
    blind_r.push(okm[44]);
    blind_r.extend_from_slice(&body);
    let blind_r: [u8; 89] = blind_r.try_into().unwrap();
    let cases: Vec<(&str, [u8; 89], &str)> = vec![
        ("low_order_epk", low_order, "all-zero epk: the X25519 output is non-contributory"),
        ("wrong_view_tag", wrong_tag, "view tag mismatch"),
        ("flipped_mac", flipped_mac, "Poly1305 tag mismatch"),
        ("other_recipient", other, "addressed to another view key"),
        ("blind_equals_r", blind_r, "decrypted blind is not below R_BN254"),
    ];
    cases
        .into_iter()
        .map(|(id, ct, reason)| {
            assert_eq!(decrypt(&vs, &ct), None, "{id} must be rejected");
            json!({
                "id": id,
                "input": { "view_secret_hex": hx(&view_secret), "ct_hex": hx(&ct) },
                "expected": { "result": "reject", "reason": reason },
            })
        })
        .collect()
}

#[test]
fn note_encryption_vectors_are_reproducible() {
    write_or_compare(NOTE_VECTORS, &note_vectors());
}

#[test]
fn note_encryption_negative_cases() {
    let mut rng = TestRng::new("notes");
    let vs = StaticSecret::from(h32("view"));
    let vp = view_public(&vs);
    let b = blind("x");
    let ct = encryption::encrypt(&mut rng, &vp, 42, &b).unwrap();
    assert_eq!(ct.len(), 89);
    assert_eq!(decrypt(&vs, &ct), Some((42, b)));
    // Another key never decrypts.
    assert_eq!(decrypt(&StaticSecret::from(h32("other")), &ct), None);
    // Any single-bit flip in tag, body or MAC fails; a flipped epk bit fails too.
    for i in [0usize, 31, 32, 33, 60, 72, 73, 88] {
        let mut bad = ct;
        bad[i] ^= 0x01;
        assert_eq!(decrypt(&vs, &bad), None, "byte {i}");
    }
    // Low-order (all-zero) epk is rejected without panicking.
    let mut low = ct;
    low[..32].fill(0);
    assert_eq!(decrypt(&vs, &low), None);
    // Encrypting to a low-order view key fails closed.
    assert!(encrypt_esk(&h32("e"), &[0u8; 32], 1, &b).is_err());
    // A non-canonical blind is refused.
    assert!(encrypt_esk(&h32("e"), &vp, 1, &R_BN254_BE).is_err());
    // C-I-2: a zero shared secret never decrypts.
    assert_eq!(encryption::decrypt_with_shared(&[0u8; 32], &vp, &ct), None);
    // Filler ciphertexts decrypt under no wallet key.
    let f = filler(&mut rng);
    assert_eq!(f.len(), 89);
    assert_eq!(decrypt(&vs, &f), None);
    // Fresh esk: the same note encrypts differently each time.
    assert_ne!(encryption::encrypt(&mut rng, &vp, 42, &b).unwrap(), ct);
}

#[test]
fn shielded_address_round_trip() {
    let root = WalletRoot::from_bytes(h64("root"));
    let a = ShieldedAddress {
        owner_pk: owner_pk(&root.pool_sk(0).unwrap()).unwrap(),
        view_pub: view_public(&root.note_view_secret()),
    };
    let s = a.encode();
    assert_eq!(ShieldedAddress::decode(&s).unwrap(), a);
    let mut chars: Vec<char> = s.chars().collect();
    chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
    assert!(ShieldedAddress::decode(&chars.into_iter().collect::<String>()).is_err(), "checksum");
}

/// A traced history: events by signature plus a receipt over them.
struct Scenario {
    events: BTreeMap<[u8; 64], Vec<TransactEvent>>,
    receipt: OriginReceipt,
    auth: EventAuth,
}

impl ReceiptChainView for Scenario {
    fn events(&self, s: &[u8; 64]) -> Option<Vec<TransactEvent>> {
        self.events.get(s).cloned()
    }
    fn authentication(&self) -> EventAuth {
        self.auth
    }
}

const SOL: u64 = 1_000_000_000;

fn pool() -> Pubkey {
    Pubkey(h32("pool"))
}

fn challenge() -> [u8; 32] {
    h32("verifier-challenge")
}

fn cx() -> (Pubkey, VerifyContext<'static>) {
    static POOL: std::sync::OnceLock<Pubkey> = std::sync::OnceLock::new();
    let p = POOL.get_or_init(pool);
    (*p, VerifyContext { pool_program: p, challenge: Some(challenge()) })
}

struct Keys {
    sk: Vec<[u8; 32]>,
    pk: Vec<[u8; 32]>,
    vs: StaticSecret,
    vp: [u8; 32],
}

fn keys(label: &str, n: u32) -> Keys {
    let root = WalletRoot::from_bytes(h64(label));
    let vs = root.note_view_secret();
    let vp = view_public(&vs);
    let sk: Vec<[u8; 32]> = (0..n).map(|j| *root.pool_sk(j).unwrap()).collect();
    let pk = sk.iter().map(|s| owner_pk(s).unwrap()).collect();
    Keys { sk, pk, vs, vp }
}

fn throwaway(l: &str) -> [u8; 32] {
    commitment(0, &blind(l), &blind(&format!("{l}-b"))).unwrap()
}

fn sign_attestation(r: &mut OriginReceipt, k: &ed25519_dalek::SigningKey) {
    use ed25519_dalek::Signer;
    r.challenge = challenge();
    r.attestation = Some((Pubkey(k.verifying_key().to_bytes()), k.sign(&r.binding()).to_bytes()));
}

/// Basic history: deposit D (3 SOL into N1 = 2 SOL and N2 = 1 SOL), transfer
/// T (N1 to N3), withdrawal W (N3 + N2).
fn scenario() -> Scenario {
    let k = keys("parnote-receipt-vector-root", 3);
    let mut rng = TestRng::new("receipt-filler");
    let (d_sig, t_sig, w_sig) = (h64("tx-D"), h64("tx-T"), h64("tx-W"));
    let depositor_key = ed25519_dalek::SigningKey::from_bytes(&h32("depositor"));
    let depositor = Pubkey(depositor_key.verifying_key().to_bytes());
    let notes = [(2 * SOL, 0usize, blind("n1"), 0u64), (SOL, 1, blind("n2"), 1), (2 * SOL - 5_000, 2, blind("n3"), 2)];
    let cm: Vec<[u8; 32]> = notes.iter().map(|(a, j, b, _)| commitment(*a, &k.pk[*j], b).unwrap()).collect();
    let nf: Vec<[u8; 32]> =
        notes.iter().enumerate().map(|(i, (_, j, _, l))| real_nullifier(&k.sk[*j], &cm[i], *l).unwrap()).collect();
    let ct: Vec<[u8; 89]> = notes
        .iter()
        .enumerate()
        .map(|(i, (a, _, b, _))| encrypt_esk(&h32(&format!("esk-{i}")), &k.vp, *a, b).unwrap())
        .collect();
    let dn: Vec<[u8; 32]> = (0..3).map(|i| blind(&format!("dummy-{i}"))).collect();
    let dnf: Vec<[u8; 32]> = dn.iter().map(|n| dummy_nullifier(n).unwrap()).collect();
    let d = TransactEvent {
        signature: d_sig,
        slot: 100,
        leaf_idx: Some(0),
        cm: [cm[0], cm[1]],
        nf: [dnf[0], dnf[1]],
        ct: [ct[0], ct[1]],
        public_in: 3 * SOL,
        public_out: 0,
        fee: 0,
        depositor: Some(depositor),
        recipient: None,
    };
    let t = TransactEvent {
        signature: t_sig,
        slot: 101,
        leaf_idx: Some(2),
        cm: [cm[2], throwaway("t-out")],
        nf: [nf[0], dnf[2]],
        ct: [ct[2], filler(&mut rng)],
        public_in: 0,
        public_out: 0,
        fee: 5_000,
        depositor: None,
        recipient: None,
    };
    let w = TransactEvent {
        signature: w_sig,
        slot: 102,
        leaf_idx: Some(4),
        cm: [throwaway("w-0"), throwaway("w-1")],
        nf: [nf[2], nf[1]],
        ct: [filler(&mut rng), filler(&mut rng)],
        public_in: 0,
        public_out: 3 * SOL - 10_000,
        fee: 5_000,
        depositor: None,
        recipient: Some(Pubkey(h32("recipient"))),
    };
    let disclosed = |i: usize, created_in: [u8; 64]| {
        let (a, j, b, l) = notes[i];
        DisclosedNote {
            created_in,
            leaf_index: l,
            amount: a,
            blind: b,
            sk: k.sk[j],
            ct_disclosure: Some((k.vp, disclosure_key(&k.vs, &ct[i]).unwrap())),
        }
    };
    let mut receipt = OriginReceipt {
        pool_program: pool(),
        target: w_sig,
        target_event: 0,
        challenge: [0u8; 32],
        notes: vec![disclosed(2, t_sig), disclosed(1, d_sig), disclosed(0, d_sig)],
        dummies: vec![
            DisclosedDummy { spent_in: t_sig, nonce: dn[2] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[0] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[1] },
        ],
        attestation: None,
    };
    sign_attestation(&mut receipt, &depositor_key);
    let mut events = BTreeMap::new();
    for e in [d, t, w] {
        events.insert(e.signature, vec![e]);
    }
    Scenario { events, receipt, auth: EventAuth::QuorumTransactions }
}

/// F-P0-02 / C-P0-1: a clean dust deposit D1 (0.001 SOL, depositor A), then
/// M spends that real note **and deposits 100 SOL** from depositor B (a
/// top-up the pool allows), then W withdraws everything. The 100 SOL deposit
/// MUST be reported as an origin.
fn mixed_scenario() -> Scenario {
    let k = keys("parnote-receipt-mixed-root", 2);
    let mut rng = TestRng::new("receipt-mixed-filler");
    let (d_sig, m_sig, w_sig) = (h64("tx-D1"), h64("tx-M"), h64("tx-W2"));
    let clean = ed25519_dalek::SigningKey::from_bytes(&h32("clean-depositor"));
    let a = Pubkey(clean.verifying_key().to_bytes());
    let b = Pubkey(h32("tainted-depositor"));
    let dust = 1_000_000u64;
    let notes = [(dust, 0usize, blind("m1"), 0u64), (100 * SOL + dust, 1, blind("m2"), 2)];
    let cm: Vec<[u8; 32]> = notes.iter().map(|(x, j, bl, _)| commitment(*x, &k.pk[*j], bl).unwrap()).collect();
    let nf: Vec<[u8; 32]> =
        notes.iter().enumerate().map(|(i, (_, j, _, l))| real_nullifier(&k.sk[*j], &cm[i], *l).unwrap()).collect();
    let ct: Vec<[u8; 89]> = notes
        .iter()
        .enumerate()
        .map(|(i, (x, _, bl, _))| encrypt_esk(&h32(&format!("mixed-esk-{i}")), &k.vp, *x, bl).unwrap())
        .collect();
    let dn: Vec<[u8; 32]> = (0..4).map(|i| blind(&format!("mixed-dummy-{i}"))).collect();
    let dnf: Vec<[u8; 32]> = dn.iter().map(|n| dummy_nullifier(n).unwrap()).collect();
    let d1 = TransactEvent {
        signature: d_sig,
        slot: 200,
        leaf_idx: Some(0),
        cm: [cm[0], throwaway("d1-out")],
        nf: [dnf[0], dnf[1]],
        ct: [ct[0], filler(&mut rng)],
        public_in: dust,
        public_out: 0,
        fee: 0,
        depositor: Some(a),
        recipient: None,
    };
    let m = TransactEvent {
        signature: m_sig,
        slot: 201,
        leaf_idx: Some(2),
        cm: [cm[1], throwaway("m-out")],
        nf: [nf[0], dnf[2]],
        ct: [ct[1], filler(&mut rng)],
        public_in: 100 * SOL,
        public_out: 0,
        fee: 0,
        depositor: Some(b),
        recipient: None,
    };
    let w = TransactEvent {
        signature: w_sig,
        slot: 202,
        leaf_idx: Some(4),
        cm: [throwaway("w2-0"), throwaway("w2-1")],
        nf: [nf[1], dnf[3]],
        ct: [filler(&mut rng), filler(&mut rng)],
        public_in: 0,
        public_out: 100 * SOL + dust - 5_000,
        fee: 5_000,
        depositor: None,
        recipient: Some(Pubkey(h32("mixed-recipient"))),
    };
    let disclosed = |i: usize, created_in: [u8; 64]| {
        let (x, j, bl, l) = notes[i];
        DisclosedNote {
            created_in,
            leaf_index: l,
            amount: x,
            blind: bl,
            sk: k.sk[j],
            ct_disclosure: Some((k.vp, disclosure_key(&k.vs, &ct[i]).unwrap())),
        }
    };
    let mut receipt = OriginReceipt {
        pool_program: pool(),
        target: w_sig,
        target_event: 0,
        challenge: [0u8; 32],
        notes: vec![disclosed(1, m_sig), disclosed(0, d_sig)],
        dummies: vec![
            DisclosedDummy { spent_in: w_sig, nonce: dn[3] },
            DisclosedDummy { spent_in: m_sig, nonce: dn[2] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[0] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[1] },
        ],
        attestation: None,
    };
    // The clean depositor attests; the attestation cannot speak for B.
    sign_attestation(&mut receipt, &clean);
    let mut events = BTreeMap::new();
    for e in [d1, m, w] {
        events.insert(e.signature, vec![e]);
    }
    Scenario { events, receipt, auth: EventAuth::QuorumTransactions }
}

#[test]
fn origin_receipt_verifies_and_rejects_tampering() {
    let sc = scenario();
    let (_, c) = cx();
    let rep = receipt::verify(&sc.receipt, &sc, &c).unwrap();
    assert!(rep.fully_covered && rep.totals.conservation_checked);
    assert_eq!(rep.origins.len(), 1);
    assert_eq!(rep.origins[0].public_in, 3_000_000_000);
    assert_eq!(rep.totals.origins_public_in, 3_000_000_000);
    assert_eq!(rep.totals.target_public_out, 3 * SOL - 10_000);
    assert_eq!(rep.totals.traced_fees, 10_000);
    assert!(rep.attested_by.is_some() && rep.attestation_covers_all);
    // Wire round trip.
    assert_eq!(OriginReceipt::decode(&sc.receipt.encode()).unwrap(), sc.receipt);
    let plain = |f: &dyn Fn(&mut OriginReceipt)| {
        let mut r = sc.receipt.clone();
        r.attestation = None;
        r.challenge = [0u8; 32];
        f(&mut r);
        r
    };
    // Tampered amount: the commitment no longer matches the creating transaction.
    assert!(receipt::verify(&plain(&|r| r.notes[1].amount += 1), &sc, &c).is_err());
    // Wrong disclosure key.
    assert!(
        receipt::verify(
            &plain(&|r| r.notes[0].ct_disclosure = Some((r.notes[0].ct_disclosure.unwrap().0, [9u8; 32]))),
            &sc,
            &c
        )
        .is_err()
    );
    // Attestation over another body fails; and without the verifier's challenge.
    let mut bad = sc.receipt.clone();
    bad.dummies.pop();
    assert!(receipt::verify(&bad, &sc, &c).is_err());
    assert!(
        receipt::verify(&sc.receipt, &sc, &VerifyContext { challenge: Some(h32("other")), ..c }).is_err(),
        "replayed to another verifier"
    );
    assert!(receipt::verify(&sc.receipt, &sc, &VerifyContext { challenge: None, ..c }).is_err());
    // F-P2-12: another pool, another target event, unused or duplicate dummies.
    assert!(receipt::verify(&plain(&|r| r.pool_program = Pubkey([3; 32])), &sc, &c).is_err(), "pool_program checked");
    assert!(receipt::verify(&plain(&|r| r.target_event = 1), &sc, &c).is_err(), "target bound to the event index");
    assert!(
        receipt::verify(&plain(&|r| r.dummies.push(DisclosedDummy { spent_in: r.target, nonce: [7; 32] })), &sc, &c)
            .is_err(),
        "unused dummy"
    );
    assert!(
        receipt::verify(
            &plain(&|r| {
                let d = r.dummies[0];
                r.dummies.push(d)
            }),
            &sc,
            &c
        )
        .is_err(),
        "duplicate dummy"
    );
    // Unauthenticated events (a single RPC) are refused.
    let single = Scenario { events: sc.events.clone(), receipt: sc.receipt.clone(), auth: EventAuth::Unauthenticated };
    assert!(receipt::verify(&sc.receipt, &single, &c).is_err(), "single-RPC events refused");
    // Withholding N1 leaves the deposit branch undisclosed (partial receipt).
    let partial = plain(&|r| {
        r.notes.pop();
        r.dummies.remove(0);
    });
    let rep = receipt::verify(&partial, &sc, &c).unwrap();
    assert!(!rep.fully_covered && !rep.totals.conservation_checked);
    assert_eq!(rep.undisclosed.len(), 2, "N1 and the transfer's dummy are not opened");
    // R2-C-I-1: an unattested receipt with a non-zero challenge is rejected by both decode and verify.
    let mut bad_ch = sc.receipt.clone();
    bad_ch.attestation = None;
    assert!(bad_ch.challenge != [0u8; 32]);
    assert!(OriginReceipt::decode(&bad_ch.encode()).is_err(), "decode rejects non-zero challenge without attestation");
    assert!(receipt::verify(&bad_ch, &sc, &c).is_err(), "verify rejects non-zero challenge without attestation");
    // A key that still owns an unspent (or not finalized spent) note is never disclosed; disclosure burns it.
    let mut burned = parnote_sdk_core::note::burned::BurnedKeys::new();
    assert!(receipt::check_disclosable(4, &[1; 32], &[([1; 32], true), ([2; 32], false)], &mut burned).is_err());
    assert!(!burned.is_burned(4));
    // R2-C-I-1: empty slice or missing target_cm is rejected so callers cannot bypass the spend check.
    assert!(receipt::check_disclosable(2, &[1; 32], &[], &mut burned).is_err());
    assert!(receipt::check_disclosable(2, &[9; 32], &[([1; 32], true)], &mut burned).is_err());
    assert!(!burned.is_burned(2));
    assert!(receipt::check_disclosable(2, &[1; 32], &[([1; 32], true)], &mut burned).is_ok());
    assert!(burned.is_burned(2) && burned.check_issue(2).is_err());
    assert!(OriginReceipt::decode(&sc.receipt.encode()[..50]).is_err(), "truncated receipt never panics");
}

/// F-P0-02 / C-P0-1: the mixed deposit is reported, with value accounting.
#[test]
fn origin_receipt_reports_every_deposit_on_the_path() {
    let sc = mixed_scenario();
    let (_, c) = cx();
    let rep = receipt::verify(&sc.receipt, &sc, &c).unwrap();
    assert!(rep.fully_covered && rep.totals.conservation_checked);
    let depositors: Vec<Pubkey> = rep.origins.iter().map(|o| o.depositor).collect();
    assert_eq!(rep.origins.len(), 2, "the 100 SOL top-up deposit is an origin");
    assert!(depositors.contains(&Pubkey(h32("tainted-depositor"))));
    assert_eq!(rep.totals.origins_public_in, (100 * SOL + 1_000_000) as u128);
    assert!(rep.attested_by.is_some());
    assert!(!rep.attestation_covers_all, "the clean depositor's attestation does not cover the tainted origin");
    // A forged event claiming more output than its inputs fails conservation.
    let mut bad = mixed_scenario();
    let m = bad.events.get_mut(&h64("tx-M")).unwrap();
    m[0].public_in = 50 * SOL;
    assert!(receipt::verify(&bad.receipt, &bad, &c).is_err(), "value conservation");
}

fn events_json(sc: &Scenario) -> Vec<Value> {
    sc.events
        .values()
        .flatten()
        .map(|e| {
            json!({
                "signature_hex": hx(&e.signature),
                "slot": e.slot,
                "leaf_idx": e.leaf_idx.unwrap().to_string(),
                "cm_hex": [hx(&e.cm[0]), hx(&e.cm[1])],
                "nf_hex": [hx(&e.nf[0]), hx(&e.nf[1])],
                "ct_hex": [hx(&e.ct[0]), hx(&e.ct[1])],
                "public_in": e.public_in.to_string(),
                "public_out": e.public_out.to_string(),
                "fee": e.fee.to_string(),
                "depositor_hex": e.depositor.map(|d| hx(&d.0)),
                "recipient_hex": e.recipient.map(|d| hx(&d.0)),
            })
        })
        .collect()
}

fn receipt_json(id: &str, sc: &Scenario) -> Value {
    let (_, c) = cx();
    let rep = receipt::verify(&sc.receipt, sc, &c).unwrap();
    let notes: Vec<Value> = sc
        .receipt
        .notes
        .iter()
        .map(|n| {
            let (v, s) = n.ct_disclosure.unwrap();
            json!({
                "created_in_hex": hx(&n.created_in),
                "leaf_index": n.leaf_index.to_string(),
                "amount": n.amount.to_string(),
                "blind_hex": hx(&n.blind),
                "sk_hex": hx(&n.sk),
                "disclosure_view_pub_hex": hx(&v),
                "disclosure_shared_hex": hx(&s),
            })
        })
        .collect();
    json!({
        "id": id,
        "receipt_hex": hx(&sc.receipt.encode()),
        "binding_hex": hx(&sc.receipt.binding()),
        "challenge_hex": hx(&sc.receipt.challenge),
        "target_event": sc.receipt.target_event,
        "notes": notes,
        "events": events_json(sc),
        "expected": {
            "origins": rep.origins.iter().map(|o| json!({
                "deposit_hex": hx(&o.deposit),
                "depositor_hex": hx(&o.depositor.0),
                "public_in": o.public_in.to_string(),
            })).collect::<Vec<_>>(),
            "fully_covered": rep.fully_covered,
            "origins_public_in": rep.totals.origins_public_in.to_string(),
            "traced_fees": rep.totals.traced_fees.to_string(),
            "target_public_out": rep.totals.target_public_out.to_string(),
            "attested_by_hex": rep.attested_by.map(|k| hx(&k.0)),
            "attestation_covers_all": rep.attestation_covers_all,
        }
    })
}

/// Receipts every verifier MUST reject. `check` names the independent
/// detection: `disclosure` (ciphertext disclosure fails to decrypt),
/// `linkage` (the Poseidon commitment is not created by the cited event),
/// `structure` (binding / path rules, verified by the Rust verifier).
fn negative_receipts() -> Vec<Value> {
    let sc = scenario();
    let (_, c) = cx();
    let mk = |id: &str, check: &str, reason: &str, f: &dyn Fn(&mut OriginReceipt)| {
        let mut r = sc.receipt.clone();
        r.attestation = None;
        r.challenge = [0u8; 32];
        f(&mut r);
        assert!(receipt::verify(&r, &sc, &c).is_err(), "{id} must be rejected");
        json!({ "id": id, "base": "basic", "receipt_hex": hx(&r.encode()), "check": check, "reason": reason })
    };
    vec![
        mk("tampered_amount", "linkage", "the disclosed opening does not reproduce the cited commitment", &|r| {
            r.notes[1].amount += 1
        }),
        mk("wrong_disclosure_key", "disclosure", "the ciphertext disclosure does not decrypt", &|r| {
            r.notes[0].ct_disclosure = Some((r.notes[0].ct_disclosure.unwrap().0, [9u8; 32]))
        }),
        mk("unused_dummy", "structure", "a dummy off the traced path", &|r| {
            r.dummies.push(DisclosedDummy { spent_in: r.target, nonce: [7; 32] })
        }),
        mk("target_event_out_of_range", "structure", "the target event index names no event", &|r| r.target_event = 3),
        mk("other_pool_program", "structure", "the receipt names another pool program", &|r| {
            r.pool_program = Pubkey([3; 32])
        }),
        mk("unattested_nonzero_challenge", "structure", "an unattested receipt carries a non-zero challenge", &|r| {
            r.challenge = challenge()
        }),
    ]
}

#[test]
fn origin_receipt_vector_is_reproducible() {
    let v = json!({
        "scheme": "parnote-receipt-v1",
        "status": "FROZEN (Phase 3.1 revision 4, MIRROR_AND_REGISTRY.md Section 9)",
        "license": "MIT OR Apache-2.0",
        "generated_by": "parnote-sdk-core tests/notes.rs",
        "verified_by": ["sdk/parnote-sdk-core/xcheck/note_xcheck.py (layout, binding, ciphertext disclosures, origins)", "sdk/parnote-sdk-core/xcheck/note_xcheck.mjs (ciphertext disclosures, Poseidon linkage with circomlibjs)"],
        "receipts": [receipt_json("basic", &scenario()), receipt_json("mixed_deposit", &mixed_scenario())],
        "negative": negative_receipts(),
    });
    write_or_compare(RECEIPT_VECTORS, &v);
}

fn run_xcheck(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap_or_else(|e| panic!("{cmd} not available: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{cmd} failed:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.trim_end().ends_with("PASS"), "{cmd}: {stdout}");
    stdout
}

#[test]
fn independent_python_cross_check() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/xcheck/note_xcheck.py");
    let out = run_xcheck("python3", &["-I", script, NOTE_VECTORS, RECEIPT_VECTORS]);
    println!("{out}");
}

#[test]
fn independent_node_cross_check() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/xcheck/note_xcheck.mjs");
    let out = run_xcheck("node", &[script, NOTE_VECTORS, RECEIPT_VECTORS]);
    println!("{out}");
    if std::env::var_os("PARNOTE_XCHECK_ALLOW_SKIP").is_none() {
        assert!(
            out.contains("poseidon-linkage PASS"),
            "receipt Poseidon linkage must run (npm ci in spec/vectors/gen): {out}"
        );
    }
}
