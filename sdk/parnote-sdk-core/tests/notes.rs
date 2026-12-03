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
        encryption::{self, decrypt, disclosure_key, encrypt_with_esk, filler, view_public},
        owner_pk, real_nullifier,
        receipt::{self, DisclosedDummy, DisclosedNote, OriginReceipt, ReceiptChainView, TransactEvent},
    },
    solana::Pubkey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::StaticSecret;

const NOTE_VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/note_encryption_v1.json");
const RECEIPT_VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/origin_receipt_v1.json");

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
            let ct = encrypt_with_esk(&esk, &view_pub, *amount, b).unwrap();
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
        "status": "FROZEN (Phase 3, MIRROR_AND_REGISTRY.md Section 7)",
        "license": "MIT OR Apache-2.0",
        "layout": "epk[32] || view_tag[1] || ChaCha20-Poly1305(key, nonce, u64_le(amount) || blind[32], aad = \"parnote-note-v3\" || epk || view_tag)[56] = 89 bytes",
        "kdf": "okm = HKDF-SHA256(salt = \"parnote-note-v3\", ikm = X25519(esk, view_pub), info = epk || view_pub, L = 45); key = okm[0..32], nonce = okm[32..44], view_tag = okm[44]",
        "generated_by": "parnote-sdk-core tests/notes.rs (deterministic esk for vectors only)",
        "verified_by": ["xcheck/note_xcheck.py (CPython standard library only)", "xcheck/note_xcheck.mjs (Node built-in crypto)"],
        "vectors": vectors,
    })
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
    assert!(encrypt_with_esk(&h32("e"), &[0u8; 32], 1, &b).is_err());
    // A non-canonical blind is refused.
    assert!(encrypt_with_esk(&h32("e"), &vp, 1, &R_BN254_BE).is_err());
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

/// A three-transaction history: deposit D, transfer T, withdrawal W.
struct Scenario {
    events: BTreeMap<[u8; 64], Vec<TransactEvent>>,
    receipt: OriginReceipt,
    depositor_key: ed25519_dalek::SigningKey,
    view_pub: [u8; 32],
}

impl ReceiptChainView for Scenario {
    fn events(&self, s: &[u8; 64]) -> Option<Vec<TransactEvent>> {
        self.events.get(s).cloned()
    }
}

fn scenario() -> Scenario {
    let root = WalletRoot::from_bytes(h64("parnote-receipt-vector-root"));
    let vs = root.note_view_secret();
    let vp = view_public(&vs);
    let sk: Vec<[u8; 32]> = (0..3).map(|j| root.pool_sk(j).unwrap()).collect();
    let pk: Vec<[u8; 32]> = sk.iter().map(|s| owner_pk(s).unwrap()).collect();
    let mut rng = TestRng::new("receipt-filler");
    let (d_sig, t_sig, w_sig) = (h64("tx-D"), h64("tx-T"), h64("tx-W"));
    let depositor_key = ed25519_dalek::SigningKey::from_bytes(&h32("depositor"));
    let depositor = Pubkey(depositor_key.verifying_key().to_bytes());
    let recipient = Pubkey(h32("recipient"));
    let sol = 1_000_000_000u64;
    // Notes: N1 (2 SOL, sk0, leaf 0), N2 (1 SOL, sk1, leaf 1), N3 (2 SOL - 5,000, sk2, leaf 2).
    let notes = [(2 * sol, 0usize, blind("n1"), 0u64), (sol, 1, blind("n2"), 1), (2 * sol - 5_000, 2, blind("n3"), 2)];
    let cm: Vec<[u8; 32]> = notes.iter().map(|(a, j, b, _)| commitment(*a, &pk[*j], b).unwrap()).collect();
    let nf: Vec<[u8; 32]> =
        notes.iter().enumerate().map(|(i, (_, j, _, l))| real_nullifier(&sk[*j], &cm[i], *l).unwrap()).collect();
    let ct: Vec<[u8; 89]> = notes
        .iter()
        .enumerate()
        .map(|(i, (a, _, b, _))| encrypt_with_esk(&h32(&format!("esk-{i}")), &vp, *a, b).unwrap())
        .collect();
    let dn: Vec<[u8; 32]> = (0..3).map(|i| blind(&format!("dummy-{i}"))).collect();
    let dnf: Vec<[u8; 32]> = dn.iter().map(|n| dummy_nullifier(n).unwrap()).collect();
    let throwaway = |l: &str| commitment(0, &blind(l), &blind(&format!("{l}-b"))).unwrap();
    let d = TransactEvent {
        signature: d_sig,
        slot: 100,
        leaf_idx: Some(0),
        cm: [cm[0], cm[1]],
        nf: [dnf[0], dnf[1]],
        ct: [ct[0], ct[1]],
        public_in: 3 * sol,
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
        public_out: 3 * sol - 10_000,
        fee: 5_000,
        depositor: None,
        recipient: Some(recipient),
    };
    let disclosed = |i: usize, created_in: [u8; 64]| {
        let (a, j, b, l) = notes[i];
        DisclosedNote {
            created_in,
            leaf_index: l,
            amount: a,
            blind: b,
            sk: sk[j],
            ct_disclosure: Some((vp, disclosure_key(&vs, &ct[i]).unwrap())),
        }
    };
    let mut receipt = OriginReceipt {
        pool_program: Pubkey(h32("pool")),
        target: w_sig,
        notes: vec![disclosed(2, t_sig), disclosed(1, d_sig), disclosed(0, d_sig)],
        dummies: vec![
            DisclosedDummy { spent_in: t_sig, nonce: dn[2] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[0] },
            DisclosedDummy { spent_in: d_sig, nonce: dn[1] },
        ],
        attestation: None,
    };
    use ed25519_dalek::Signer;
    receipt.attestation = Some((depositor, depositor_key.sign(&receipt.binding()).to_bytes()));
    let mut events = BTreeMap::new();
    for e in [d, t, w] {
        events.insert(e.signature, vec![e]);
    }
    Scenario { events, receipt, depositor_key, view_pub: vp }
}

#[test]
fn origin_receipt_verifies_and_rejects_tampering() {
    let sc = scenario();
    let rep = receipt::verify(&sc.receipt, &sc).unwrap();
    assert!(rep.fully_covered);
    assert_eq!(rep.origins.len(), 1);
    assert_eq!(rep.origins[0].public_in, 3_000_000_000);
    assert_eq!(rep.attested_by, Some(Pubkey(sc.depositor_key.verifying_key().to_bytes())));
    // Wire round trip.
    assert_eq!(OriginReceipt::decode(&sc.receipt.encode()).unwrap(), sc.receipt);
    // Tampered amount: the commitment no longer matches the creating transaction.
    let mut bad = sc.receipt.clone();
    bad.notes[1].amount += 1;
    bad.attestation = None;
    assert!(receipt::verify(&bad, &sc).is_err());
    // Wrong disclosure key.
    let mut bad = sc.receipt.clone();
    bad.notes[0].ct_disclosure = Some((sc.view_pub, [9u8; 32]));
    bad.attestation = None;
    assert!(receipt::verify(&bad, &sc).is_err());
    // Attestation over another body fails.
    let mut bad = sc.receipt.clone();
    bad.dummies.pop();
    assert!(receipt::verify(&bad, &sc).is_err());
    // Withholding N1 leaves the deposit branch undisclosed (partial receipt).
    let mut partial = sc.receipt.clone();
    partial.notes.pop();
    partial.dummies.remove(0);
    partial.attestation = None;
    let rep = receipt::verify(&partial, &sc).unwrap();
    assert!(!rep.fully_covered);
    assert_eq!(rep.undisclosed.len(), 2, "N1 and the transfer's dummy are not opened");
    // A key that still owns an unspent note is never disclosed.
    assert!(receipt::check_disclosable(4, &[([1; 32], true), ([2; 32], false)]).is_err());
    assert!(receipt::check_disclosable(2, &[([1; 32], true)]).is_ok());
    assert!(OriginReceipt::decode(&sc.receipt.encode()[..50]).is_err(), "truncated receipt never panics");
}

#[test]
fn origin_receipt_vector_is_reproducible() {
    let sc = scenario();
    let ev_json: Vec<Value> = sc
        .events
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
            })
        })
        .collect();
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
    let v = json!({
        "scheme": "parnote-receipt-v1",
        "status": "FROZEN (Phase 3, MIRROR_AND_REGISTRY.md Section 9)",
        "license": "MIT OR Apache-2.0",
        "generated_by": "parnote-sdk-core tests/notes.rs",
        "verified_by": ["xcheck/note_xcheck.py (binding hash, ciphertext disclosures)", "xcheck/note_xcheck.mjs (ciphertext disclosures, Poseidon linkage with circomlibjs)"],
        "receipt_hex": hx(&sc.receipt.encode()),
        "binding_hex": hx(&sc.receipt.binding()),
        "notes": notes,
        "events": ev_json,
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
