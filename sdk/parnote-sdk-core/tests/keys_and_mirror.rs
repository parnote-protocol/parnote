// SPDX-License-Identifier: MIT OR Apache-2.0
//! Key derivation (`ND-24`, external signer), compute-budget and rent rules
//! (SIMD-0553, SIMD-0437 / `E-2`, SIMD-0392 / `E-3`), the plain-`transact`
//! guards, profile floors, mirror chunks and tail verification against
//! `>= 2`-operator accumulator observations, root selection and the
//! signed `MakerAnnouncementV1`.

mod common;

use common::*;
use parnote_sdk_core::{
    Error,
    consts::TREE_CAPACITY,
    crypto::ed25519::scalar_canonical,
    escrow::{self, AssetChainTag, ProfileCheck, SwapTerms, T0Profile},
    keys::{WalletRoot, address, derive_bip39_mnemonic_from_external, external, generate_mnemonic},
    mirror::{
        Chunk, ReplayHead, SyncRecord,
        chunk::{CHUNK_EVENTS, CHUNK_LEN},
        registry::MakerAnnouncement,
        roots::select_root,
        tail::{AccObservation, Verified, verify_head},
    },
    pool::{self, PayeeBalances, PoolState, TransactArgs, TransactKeys, check_plain_transact},
    solana::{
        Pubkey,
        compute_budget::{PriorityFeePolicy, choose_unit_price, default_limit, tight_limit},
        rent::{RentFloor, check_credit},
    },
};

#[test]
fn bip39_and_slip10_reference_vectors() {
    // BIP-39 reference vector (24 words, passphrase "TREZOR").
    let r = WalletRoot::from_mnemonic(&("abandon ".repeat(23) + "art"), "TREZOR").unwrap();
    assert_eq!(
        hx(r.as_bytes()),
        "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
    );
    assert!(WalletRoot::from_mnemonic(&("abandon ".repeat(11) + "about"), "").is_err(), "24 words only");
    assert!(WalletRoot::from_mnemonic("abandon ".repeat(24).trim_end(), "").is_err(), "checksum");
    // SLIP-0010 Ed25519 test vector 2 (64-byte seed): m and m/0'.
    let seed: [u8; 64] = parnote_sdk_core::hex::decode_n("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
    let r = WalletRoot::from_bytes(seed);
    assert_eq!(
        hx(&r.slip10_ed25519(&[]).to_bytes()),
        "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012"
    );
    assert_eq!(
        hx(&r.slip10_ed25519(&[0]).to_bytes()),
        "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635"
    );
    // Phantom-compatible main account of the 12-word "abandon ... about" seed.
    let seed12: [u8; 64] = parnote_sdk_core::hex::decode_n("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4").unwrap();
    assert_eq!(
        address(&WalletRoot::from_bytes(seed12).solana_main_account()).to_base58(),
        "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
    );
}

#[test]
fn wallet_keys_are_domain_separated() {
    let mut rng = TestRng::new("mnemonic");
    let phrase = generate_mnemonic(&mut rng);
    assert_eq!(phrase.split_whitespace().count(), 24);
    let r = WalletRoot::from_mnemonic(&phrase, "").unwrap();
    let keys = [
        address(&r.alice_refund_auth(0)),
        address(&r.alice_refund_auth(1)),
        address(&r.bob_claim_auth(0)),
        address(&r.maker_key()),
        address(&r.solana_main_account()),
    ];
    let set: std::collections::BTreeSet<_> = keys.iter().collect();
    assert_eq!(set.len(), keys.len(), "distinct keys per role and index");
    assert_ne!(r.pool_sk(0).unwrap(), r.pool_sk(1).unwrap());
    assert!(parnote_sdk_core::crypto::bn254::is_canonical(&r.pool_sk(7).unwrap()));
    assert_ne!(r.swap_seed().0, *r.wal_key());
    // View personas: account 0 is the default, other accounts have their own view key.
    let v0 = parnote_sdk_core::note::encryption::view_public(&r.note_view_secret());
    let v0b = parnote_sdk_core::note::encryption::view_public(&r.note_view_secret_for(0));
    let v1 = parnote_sdk_core::note::encryption::view_public(&r.note_view_secret_for(1));
    assert_eq!(v0, v0b);
    assert_ne!(v0, v1, "personas do not share view_pub");
    // Deterministic.
    assert_eq!(WalletRoot::from_mnemonic(&phrase, "").unwrap().swap_seed().0, r.swap_seed().0);
    assert_ne!(WalletRoot::from_mnemonic(&phrase, "p").unwrap().swap_seed().0, r.swap_seed().0, "passphrase matters");
}

#[test]
fn adr004_seed_bridging_deterministic_vectors_and_guards() {
    // Canonical CryptoNote scalar (< L): high byte 0x0f < 0x10.
    let mut ext_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
    ext_secret[31] = 0x0f;
    let non_canonical_secret: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);

    // Direction 1: external 32-byte secret -> 24-word English BIP-39 mnemonic.
    // Known-answer vectors independently verified via Python ADR-004 (HMAC-SHA512 + BIP-39 + SLIP-10 Ed25519).
    let zph_mnemonic = derive_bip39_mnemonic_from_external("ZPH", &ext_secret).unwrap();
    let xmr_mnemonic = derive_bip39_mnemonic_from_external("XMR", &ext_secret).unwrap();
    assert_eq!(
        &*zph_mnemonic,
        "town happy camera usage actual remind country lyrics supreme knife join canyon can purse airport adult field basket hover cattle earth meadow gate opera"
    );
    assert_eq!(
        &*xmr_mnemonic,
        "husband chronic pumpkin join help end era present shine limit mail puzzle text toy occur rude travel hint rare cloud invest hobby satisfy twist"
    );
    assert_ne!(&*zph_mnemonic, &*xmr_mnemonic, "domain separation between ZPH and XMR");

    // P32-F-I-03: non-canonical CryptoNote scalars (>= L) are refused for ZPH/XMR,
    // while arbitrary non-zero 32-byte secrets remain accepted for non-CryptoNote tags.
    assert!(matches!(derive_bip39_mnemonic_from_external("ZPH", &non_canonical_secret), Err(Error::Refused(_))));
    assert!(matches!(derive_bip39_mnemonic_from_external("XMR", &non_canonical_secret), Err(Error::Refused(_))));
    assert!(derive_bip39_mnemonic_from_external("BTC", &non_canonical_secret).is_ok());

    // Cross-check derived mnemonics parse via WalletRoot::from_mnemonic and yield
    // the exact known-answer m/44'/501'/0'/0' Solana main accounts.
    let zph_root = WalletRoot::from_mnemonic(&zph_mnemonic, "").unwrap();
    let xmr_root = WalletRoot::from_mnemonic(&xmr_mnemonic, "").unwrap();
    let zph_sol = address(&zph_root.solana_main_account()).to_base58();
    let xmr_sol = address(&xmr_root.solana_main_account()).to_base58();
    assert_eq!(zph_sol, "FdCDDkirRBdrjinrfMyZxF8pxq7DWL2LHZzYYiXe6x6v");
    assert_eq!(xmr_sol, "Ch3eN6KGUoFhNJtWmR4RQ8Cjx6fbbiNBCk9tYaz23L11");
    assert_ne!(zph_sol, xmr_sol);

    // Deterministic repeatability for canonical ext_secret ([1..=31, 0x0f]).
    assert_eq!(&*zph_mnemonic, &*derive_bip39_mnemonic_from_external("ZPH", &ext_secret).unwrap());
    assert_eq!(&*xmr_mnemonic, &*derive_bip39_mnemonic_from_external("XMR", &ext_secret).unwrap());

    // Direction 2: WalletRoot -> target wallet seed & CryptoNote spend key.
    let root_a = WalletRoot::from_mnemonic(&("abandon ".repeat(23) + "art"), "").unwrap();
    let zph_seed = root_a.derive_target_wallet_seed("ZPH").unwrap();
    let xmr_seed = root_a.derive_target_wallet_seed("XMR").unwrap();
    let zph_spend = root_a.derive_cryptonote_spend_key("ZPH").unwrap();
    let xmr_spend = root_a.derive_cryptonote_spend_key("XMR").unwrap();

    assert_eq!(hx(&*zph_seed), "972f39675c54a898bf52b0a745cc0ef438a7f75f5174a924c767c82dc8a43a70");
    assert_eq!(hx(&*xmr_seed), "0133379deff872a31422f0ef0660a2a02bc1b38aac3eed85e9ddf1c83ff9a789");
    assert_eq!(hx(&*zph_spend), "3dd457c4d00d6bc5987b294b15cb6ed183992f7f024992149241c5df803a620c");
    assert_eq!(hx(&*xmr_spend), "724d8010485bc8cdc8539888be916c2d32dbe79a2af0752009fc4ccf7f2f0c05");
    assert_ne!(&*zph_seed, &*xmr_seed, "target seed domain separation");
    assert_ne!(&*zph_spend, &*xmr_spend, "spend key domain separation");
    assert!(scalar_canonical(&zph_spend), "ZPH spend key must be canonical 1 <= s < L");
    assert!(scalar_canonical(&xmr_spend), "XMR spend key must be canonical 1 <= s < L");

    // Non-cyclicality: bridging Root A's derived ZPH spend key back yields Root B != Root A.
    let bridged_back = derive_bip39_mnemonic_from_external("ZPH", &zph_spend).unwrap();
    let root_b = WalletRoot::from_mnemonic(&bridged_back, "").unwrap();
    assert_ne!(root_b.as_bytes(), root_a.as_bytes(), "ADR-004 bridging is strictly non-cyclical");

    // Negative cases: invalid chain tags and all-zero external secret must return Err(Error::Refused).
    for bad_tag in ["", "zph", "Zph", "ZPH ", " ZPH", "ZPH\0", "ZPH-1", "ZPH_1", "ZPH\u{00e9}", "ABCDEFGHIJKLMNOPQ"] {
        assert!(
            matches!(derive_bip39_mnemonic_from_external(bad_tag, &ext_secret), Err(Error::Refused(_))),
            "Direction 1 must refuse bad tag {bad_tag:?}"
        );
        assert!(
            matches!(root_a.derive_target_wallet_seed(bad_tag), Err(Error::Refused(_))),
            "derive_target_wallet_seed must refuse bad tag {bad_tag:?}"
        );
        assert!(
            matches!(root_a.derive_cryptonote_spend_key(bad_tag), Err(Error::Refused(_))),
            "derive_cryptonote_spend_key must refuse bad tag {bad_tag:?}"
        );
    }
    assert!(
        matches!(derive_bip39_mnemonic_from_external("ZPH", &[0u8; 32]), Err(Error::Refused(_))),
        "all-zero external secret must be refused"
    );
    // Max-length (16-byte) alphanumeric tag is accepted.
    assert!(derive_bip39_mnemonic_from_external("CHAIN0123456789A", &ext_secret).is_ok());
}

/// R3-F-P2-04 (C2): deterministic key-index allocation recycles abandoned
/// negotiations (and Bob `close_unfunded` indices) and refuses allocation
/// `>= gap_limit` past the highest on-chain-evidenced index.
#[test]
fn key_index_allocator_recycles_abandoned_and_enforces_gap_limit() {
    use parnote_sdk_core::keys::KeyIndexAllocator;

    assert!(matches!(KeyIndexAllocator::new(0), Err(Error::Refused(_))));
    let mut alloc = KeyIndexAllocator::new(4).unwrap();
    assert_eq!(alloc.max_allocatable(), 3);
    assert_eq!(alloc.allocate().unwrap(), 0);
    assert_eq!(alloc.allocate().unwrap(), 1);
    assert_eq!(alloc.allocate().unwrap(), 2);
    assert_eq!(alloc.allocate().unwrap(), 3);
    // 5th concurrent unconfirmed negotiation would exceed gap_limit (4) -> refused!
    assert!(matches!(alloc.allocate(), Err(Error::Refused(_))));

    // Abandoned negotiations recycle deterministically in ascending order.
    alloc.mark_abandoned(3);
    alloc.mark_abandoned(1);
    assert_eq!(alloc.allocate().unwrap(), 1);
    assert_eq!(alloc.allocate().unwrap(), 3);
    assert!(matches!(alloc.allocate(), Err(Error::Refused(_))));

    // Recording on-chain evidence on index 2 permanently retires it and slides the window to 2 + 3 = 5.
    alloc.record_on_chain_evidence(2);
    alloc.mark_abandoned(2); // evidenced index must never be recycled
    assert_eq!(alloc.highest_evidenced(), Some(2));
    assert_eq!(alloc.max_allocatable(), 5);
    assert_eq!(alloc.allocate().unwrap(), 4);
    assert_eq!(alloc.allocate().unwrap(), 5);
    assert!(matches!(alloc.allocate(), Err(Error::Refused(_))));
    assert!(matches!(alloc.reserve_explicit(6), Err(Error::Refused(_))));
    // P32-F-P2-02: reserve_explicit refuses indices already in_use or evidenced.
    assert!(matches!(alloc.reserve_explicit(0), Err(Error::Refused(_))), "in_use index must be refused");
    assert!(matches!(alloc.reserve_explicit(2), Err(Error::Refused(_))), "evidenced index must be refused");
}

#[test]
fn external_signer_root_is_verified_and_deterministic() {
    use ed25519_dalek::Signer;
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    use external::{ExternalRootPolicy, Network};
    let pk = Pubkey(wallet.verifying_key().to_bytes());
    let pool = Pubkey([0x70; 32]);
    let net = Network::MainnetBeta;
    let pass = ExternalRootPolicy { passphrase: Some("correct horse"), allow_signature_only: false };
    let msg = external::derivation_message(&pk, net, &pool);
    let text = std::str::from_utf8(&msg).unwrap();
    assert!(
        text.contains(&pk.to_base58()) && text.contains("Network: mainnet-beta") && text.contains(&pool.to_base58())
    );
    let sig = wallet.sign(&msg).to_bytes();
    let a =
        external::root_from_signatures_checked(&pk, &sig, &wallet.sign(&msg).to_bytes(), net, &pool, &pass).unwrap();
    let b = external::root_from_signature(&pk, &sig, net, &pool, &pass).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes(), "Ed25519 and scrypt are deterministic: same root every time");
    // F-P1-09: the signature alone derives nothing without an explicit opt-in,
    // and the passphrase changes the root.
    let none = ExternalRootPolicy { passphrase: None, allow_signature_only: false };
    assert!(external::root_from_signature(&pk, &sig, net, &pool, &none).is_err(), "signature-only needs an opt-in");
    let opt_in = ExternalRootPolicy { passphrase: None, allow_signature_only: true };
    let c = external::root_from_signature(&pk, &sig, net, &pool, &opt_in).unwrap();
    assert_ne!(c.as_bytes(), a.as_bytes());
    let other_pass = ExternalRootPolicy { passphrase: Some("other"), allow_signature_only: false };
    assert_ne!(external::root_from_signature(&pk, &sig, net, &pool, &other_pass).unwrap().as_bytes(), a.as_bytes());
    // C-P1-7: a devnet signature never verifies for mainnet, and another pool's neither.
    let dev_sig = wallet.sign(&external::derivation_message(&pk, Network::Devnet, &pool)).to_bytes();
    assert!(external::root_from_signature(&pk, &dev_sig, net, &pool, &pass).is_err(), "network bound");
    assert!(external::root_from_signature(&pk, &sig, net, &Pubkey([0x71; 32]), &pass).is_err(), "pool bound");
    let mut bad = sig;
    bad[0] ^= 1;
    assert!(external::root_from_signature(&pk, &bad, net, &pool, &pass).is_err(), "unverified signature refused");
    assert!(
        external::root_from_signatures_checked(&pk, &sig, &bad, net, &pool, &pass).is_err(),
        "non-deterministic signer refused"
    );
    // A signature by another wallet over this wallet's message is refused.
    let other = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
    assert!(external::root_from_signature(&pk, &other.sign(&msg).to_bytes(), net, &pool, &pass).is_err());
    // C-P1-7: the identity key with the trivial (R = I, S = 0) signature verifies
    // under non-strict Ed25519 for any message; strict verification refuses it.
    let mut id = [0u8; 32];
    id[0] = 1;
    let mut trivial = [0u8; 64];
    trivial[0] = 1;
    let idk = Pubkey(id);
    assert!(
        external::root_from_signatures_checked(&idk, &trivial, &trivial, net, &pool, &opt_in).is_err(),
        "weak identity key refused"
    );
    assert!(!parnote_sdk_core::solana::message::verify_strict(&idk, b"anything", &trivial));
}

#[test]
fn compute_limits_and_priority_fees_are_tight_and_bounded() {
    assert_eq!(default_limit(169_899).unwrap(), 190_287, "12 % headroom, rounded up");
    assert_eq!(tight_limit(100_000, 10).unwrap(), 110_000);
    assert_eq!(tight_limit(100_000, 15).unwrap(), 115_000);
    assert!(tight_limit(100_000, 20).is_err() && tight_limit(100_000, 5).is_err(), "headroom 10..=15 %");
    assert!(default_limit(0).is_err(), "a zero simulation is never trusted");
    assert!(default_limit(1_300_000).is_err(), "never request the 1.4M maximum");
    let p = PriorityFeePolicy::default();
    assert_eq!(choose_unit_price(&[], 200_000, &p), 0);
    assert_eq!(choose_unit_price(&[0, 0, 0], 200_000, &p), 0, "all-zero samples");
    let samples: Vec<u64> = (1..=100).collect();
    assert_eq!(choose_unit_price(&samples, 200_000, &p), 76, "75th percentile");
    assert_eq!(choose_unit_price(&[10_000_000], 200_000, &p), 100_000, "per-CU price cap");
    assert_eq!(choose_unit_price(&[10_000_000], 1_000_000, &p), 50_000, "total priority fee capped at 50,000 lamports");
    let total = |price: u64, cu: u64| (price * cu).div_ceil(1_000_000);
    assert!(total(choose_unit_price(&[u64::MAX / 2], 280_000, &p), 280_000) <= p.max_total_lamports);
}

fn rent() -> RentFloor {
    RentFloor::from_rpc(650_240, 900).unwrap()
}

#[test]
fn rent_rules_e2_and_e3() {
    assert!(RentFloor::from_rpc(0, 1).is_err());
    assert_eq!(rent().for_len(400), 2_682_240, "400-byte EscrowState rent at 5,080 lamports per byte (Gate 2 E-2)");
    // C-P2-7: a rent_min_0 that is not a multiple of 128 is never underestimated.
    let odd = parnote_sdk_core::solana::rent::RentFloor::from_rpc(89_000, 1).unwrap();
    assert_eq!(odd.for_len(400), 367_125, "ceil(528 * 89,000 / 128)");
    // SIMD-0392: paying 10,000 lamports to an empty account fails; to an existing one it is fine.
    assert!(check_credit("fee", 0, 10_000, &rent()).is_err());
    assert!(check_credit("fee", 1, 10_000, &rent()).is_ok(), "existing sub-rent accounts may be credited");
    assert!(check_credit("fee", 0, 650_240, &rent()).is_ok());
    assert!(check_credit("fee", 0, 0, &rent()).is_ok());
    // A lower floor after a further SIMD-0437 step changes the decision: never a constant.
    let later = RentFloor::from_rpc(89_088, 2_000).unwrap();
    assert!(check_credit("fee", 0, 100_000, &later).is_ok() && check_credit("fee", 0, 100_000, &rent()).is_err());
}

fn args(public_out: u64, fee: u64, flags: u8) -> TransactArgs {
    let mut cm = [0u8; 32];
    cm[31] = 1;
    let mut cm2 = cm;
    cm2[31] = 2;
    let mut nf2 = cm;
    nf2[31] = 3;
    TransactArgs {
        proof: [0; 128],
        root: cm,
        nf_0: cm,
        nf_1: nf2,
        cm_0: cm,
        cm_1: cm2,
        public_in: 0,
        public_out,
        fee,
        root_index: 3,
        flags,
        ct_0: [0; 89],
        ct_1: [0; 89],
        adapter_data_hash: (flags & 2 != 0).then_some([9; 32]),
    }
}

#[test]
fn plain_transact_guards() {
    let wallet = Pubkey(ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes());
    let pda = Pubkey::find_program_address(&[b"escrow-vault", &[0u8; 32]], &Pubkey([0x78; 32])).0;
    let relayer = Pubkey(ed25519_dalek::SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes());
    let k = TransactKeys { recipient: wallet, fee_recipient: relayer, ..TransactKeys::payer_only(relayer) };
    let funded = PayeeBalances { recipient: 1, fee_recipient: 1 };
    assert!(check_plain_transact(&args(2_000_000_000, 5_000, 0), &k, &funded, &rent()).is_ok());
    // CPI_INTERFACE.md Section 3 item 4: no flags & 0x02 == 0 proof to an adapter-controlled account.
    let kp = TransactKeys { recipient: pda, ..k };
    assert!(check_plain_transact(&args(2_000_000_000, 0, 0), &kp, &funded, &rent()).is_err());
    // E-3: a sub-rent withdrawal or fee to an empty account is refused.
    let empty = PayeeBalances { recipient: 0, fee_recipient: 0 };
    assert!(check_plain_transact(&args(10_000, 0, 0), &k, &empty, &rent()).is_err());
    assert!(
        check_plain_transact(&args(2_000_000_000, 5_000, 0), &k, &empty, &rent()).is_err(),
        "5,000-lamport fee to an empty relayer"
    );
    // Fee to the recipient itself after a large withdrawal is fine (live balance).
    let ks = TransactKeys { fee_recipient: wallet, ..k };
    assert!(check_plain_transact(&args(2_000_000_000, 5_000, 0), &ks, &empty, &rent()).is_ok());
    // Static pool checks run before encoding.
    let mut both = args(1, 0, 0);
    both.public_in = 1;
    assert!(both.encode().is_err());
    let mut reserved = args(1, 0, 0);
    reserved.flags = 0x04;
    assert!(reserved.encode().is_err());
    let mut dup = args(1, 0, 0);
    dup.nf_1 = dup.nf_0;
    assert!(dup.encode().is_err());
    let mut nc = args(1, 0, 0);
    nc.cm_0 = parnote_sdk_core::consts::R_BN254_BE;
    assert!(nc.encode().is_err(), "non-canonical public input");
    // Round trip of both lengths.
    for a in [args(1, 0, 0), args(1, 0, 2)] {
        let d = a.encode().unwrap();
        assert_eq!(d.len(), if a.flags & 2 != 0 { 526 } else { 494 });
        assert_eq!(TransactArgs::decode(&d).unwrap(), a);
    }
}

fn floor_terms(now: i64) -> SwapTerms {
    let s = |n: u8| parnote_sdk_core::crypto::ed25519::mul_base(&curve25519_dalek::scalar::Scalar::from(n as u64 + 7));
    SwapTerms {
        asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
        alice_refund_auth: Pubkey([1; 32]),
        bob_claim_auth: Pubkey([2; 32]),
        S_a: s(1),
        S_b: s(2),
        U_a: s(3),
        U_b: s(4),
        alice_salt: [5; 16],
        bob_salt: [6; 16],
        zeph_height_hint: 1_000,
        payout_amount: 5_000_000_000,
        claim_stipend: 0,
        target_amount: 1,
        t0: now + 900,
        t_ready_deadline: now + 900 + 7_200,
        t2: now + 900 + 7_200 + 1_800 + 86_400,
        claim_window: 1_800,
        target_min_conf: 30,
        integrator_id: 0,
    }
}

#[test]
fn profile_floors_refuse_and_never_fix_up() {
    let now = 1_900_000_000;
    let c = ProfileCheck {
        now_hi: now,
        target_tip: 1_010,
        profile: T0Profile::Standard,
        deployer_fee_bps: 5,
        rent_min_0: 650_240,
    };
    let t = floor_terms(now);
    escrow::check_profile_floors(&t, &c).unwrap();
    type M = fn(&mut SwapTerms);
    let bad: Vec<(&str, M)> = vec![
        ("t0 floor", |t| t.t0 -= 1),
        ("conf tier", |t| t.target_min_conf = 29),
        ("ready deadline coupling", |t| t.t_ready_deadline = t.t0 + 7_199),
        ("claim window floor", |t| t.claim_window = 1_799),
        ("refund window", |t| t.t2 -= 1),
        ("hint above tip", |t| t.zeph_height_hint = 1_011),
        ("hint too old", |t| t.zeph_height_hint = 979),
        ("rogue key", |t| {
            t.S_b = (-curve25519_dalek::edwards::CompressedEdwardsY(t.S_a).decompress().unwrap()).compress().to_bytes()
        }),
        ("torsion", |t| t.U_a = curve25519_dalek::constants::EIGHT_TORSION[2].compress().to_bytes()),
        ("unsupported asset", |t| t.asset_chain_tag = AssetChainTag::new(AssetChainTag::MONERO_XMR).unwrap()),
        ("stipend below rent", |t| t.claim_stipend = 1),
        ("payout below rent", |t| t.payout_amount = 1),
    ];
    for (label, m) in bad {
        let mut x = t.clone();
        m(&mut x);
        assert!(escrow::check_profile_floors(&x, &c).is_err(), "{label} must be refused");
    }
    let maker = ProfileCheck { profile: T0Profile::MakerBobForSolTaker, ..c };
    assert!(escrow::check_profile_floors(&t, &maker).is_err(), "a maker Bob for a SOL taker needs t0 >= now + 3,600");
}

fn record(head: &ReplayHead, i: u64) -> SyncRecord {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&(i + 1).to_be_bytes());
    let mut c = b;
    c[0] = 1;
    let mut nf0 = b;
    nf0[1] = 2;
    let mut nf1 = b;
    nf1[1] = 3;
    let ct = [i as u8; 89];
    let inserted = head.next_leaf_index < TREE_CAPACITY;
    SyncRecord {
        slot: 1_000 + i / 3,
        signature: [i as u8; 64],
        inserted,
        leaf_idx: head.next_leaf_index,
        cm_0: b,
        cm_1: c,
        nf_0: nf0,
        nf_1: nf1,
        ct_0: ct,
        ct_1: ct,
        acc_after: pool::sync_step_raw(&head.acc, inserted, &b, &c, &nf0, &nf1, &ct, &ct),
    }
}

#[test]
fn chunks_and_tail_verify_against_two_operators() {
    let program = Pubkey([0x11; 32]);
    let mut head = ReplayHead::genesis();
    let mut records = Vec::new();
    for i in 0..CHUNK_EVENTS as u64 + 5 {
        let r = record(&head, i);
        head.apply(&r).unwrap();
        records.push(r);
    }
    let chunk = Chunk {
        pool_program: program,
        index: 0,
        first_slot: records[0].slot,
        last_slot: records[CHUNK_EVENTS as usize - 1].slot,
        acc_before: [0; 32],
        acc_after: records[CHUNK_EVENTS as usize - 1].acc_after,
        records: records[..CHUNK_EVENTS as usize].to_vec(),
    };
    let bytes = chunk.encode();
    assert_eq!(bytes.len(), CHUNK_LEN);
    assert_eq!(CHUNK_LEN, 858_288, "about 0.86 MB per 4,096-note chunk");
    let mut h = ReplayHead::genesis();
    assert_eq!(Chunk::decode_and_replay(&bytes, &program, &mut h).unwrap(), chunk);
    assert_eq!(h.events, CHUNK_EVENTS as u64);
    // Tampering anywhere is detected.
    for at in [10usize, 176 + 72, 176 + 81 + 5, 176 + 300, CHUNK_LEN - 1] {
        let mut t = bytes.clone();
        t[at] ^= 1;
        assert!(Chunk::decode_and_replay(&t, &program, &mut ReplayHead::genesis()).is_err(), "byte {at}");
    }
    // A chunk replayed from the wrong head is refused.
    assert!(Chunk::decode_and_replay(&bytes, &program, &mut h.clone()).is_err());
    // Tail verification against PoolState observations.
    let tail = &records[CHUNK_EVENTS as usize..];
    let head_acc = tail.last().unwrap().acc_after;
    let last_slot = tail.last().unwrap().slot;
    let ob = |op: &str, url: &str, slot: u64, acc: [u8; 32]| AccObservation {
        operator_id: op.into(),
        url: url.into(),
        slot,
        acc,
        next_leaf_index: 0,
    };
    let two = [
        ob("a", "https://a.one.example", last_slot, head_acc),
        ob("b", "https://b.two.example", last_slot + 3, head_acc),
    ];
    assert_eq!(verify_head(&h, tail, &two).unwrap(), Verified::Head);
    let one = [ob("a", "https://a.one.example", last_slot, head_acc)];
    assert_eq!(verify_head(&h, tail, &one).unwrap(), Verified::Prefix(0), "one operator authenticates nothing");
    let same_host =
        [ob("a", "https://x.one.example", last_slot, head_acc), ob("b", "https://y.one.example", last_slot, head_acc)];
    assert!(
        matches!(verify_head(&h, tail, &same_host).unwrap(), Verified::Prefix(_)),
        "two operators on one host are not two"
    );
    let lagging = [
        ob("a", "https://a.one.example", last_slot, tail[2].acc_after),
        ob("b", "https://b.two.example", last_slot, head_acc),
    ];
    assert_eq!(verify_head(&h, tail, &lagging).unwrap(), Verified::Prefix(3));
    let forged =
        [ob("a", "https://a.one.example", last_slot, [7; 32]), ob("b", "https://b.two.example", last_slot, head_acc)];
    assert!(
        verify_head(&h, tail, &forged).is_err(),
        "an accumulator matching no prefix at or before our slot fails closed"
    );
    // C-P1-5 / F-P2-04: one operator matching an older prefix while the other
    // is ahead authenticates nothing beyond the start.
    let single_prefix = [
        ob("evil", "https://a.one.example", last_slot, tail[2].acc_after),
        ob("honest", "https://b.two.example", last_slot + 100, [5; 32]),
    ];
    assert_eq!(verify_head(&h, tail, &single_prefix).unwrap(), Verified::Prefix(0), "one operator supports no prefix");
    // Empty tail: a forged chunk head is caught through the head's own last slot.
    assert_eq!(h.last_slot, records[CHUNK_EVENTS as usize - 1].slot, "ReplayHead tracks the last applied slot");
    let behind = [
        ob("a", "https://a.one.example", h.last_slot, [6; 32]),
        ob("b", "https://b.two.example", h.last_slot, [6; 32]),
    ];
    assert!(verify_head(&h, &[], &behind).is_err(), "a forged chunk head with an empty tail fails closed");
    // R2-C-P1-3: 1 hostile contradicting leg out of 3 NEVER vetoes 2 honest agreeing operators;
    // 2 diverse contradicting operators (2-vs-2) DO fail closed.
    let two_honest_one_hostile = [
        ob("a", "https://a.one.example", last_slot, head_acc),
        ob("b", "https://b.two.example", last_slot, head_acc),
        ob("c", "https://c.three.example", last_slot, [7; 32]),
    ];
    assert_eq!(verify_head(&h, tail, &two_honest_one_hostile).unwrap(), Verified::Head);
    let two_vs_two = [
        ob("a", "https://a.one.example", last_slot, head_acc),
        ob("b", "https://b.two.example", last_slot, head_acc),
        ob("c", "https://c.three.example", last_slot, [7; 32]),
        ob("d", "https://d.four.example", last_slot, [8; 32]),
    ];
    assert!(verify_head(&h, tail, &two_vs_two).is_err(), "2 diverse contradicting operators fail closed");
    // A missed event: dropping one tail record breaks the replay.
    let mut hh = h;
    assert!(hh.apply(&tail[1]).is_err());
}

#[test]
fn root_selection_uses_finalized_roots_only() {
    let mut d = vec![0u8; 1_144];
    d[0] = 1;
    d[1] = 3;
    d[16..24].copy_from_slice(&4u64.to_le_bytes());
    d[72..74].copy_from_slice(&5u16.to_le_bytes());
    let root = [0x0au8; 32];
    d[88..120].copy_from_slice(&root);
    let st = PoolState::decode(&d).unwrap();
    assert_eq!(select_root(&root, &st, None).unwrap(), (root, 5), "current root at root_head");
    let mut hist = vec![0u8; 131_072];
    let older = [0x0bu8; 32];
    hist[32 * 4..32 * 5].copy_from_slice(&older);
    assert_eq!(select_root(&older, &st, Some(&hist)).unwrap(), (older, 4));
    assert!(select_root(&[0x0c; 32], &st, Some(&hist)).is_err(), "unknown root: sync further");
    assert!(select_root(&older, &st, None).is_err());
    let mut bad = d.clone();
    bad[16] = 3;
    assert!(PoolState::decode(&bad).is_err(), "odd next_leaf_index rejected");
}

#[test]
fn maker_announcement_canonical_signature() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    let program = Pubkey([0x78; 32]);
    let a = MakerAnnouncement {
        maker_key: Pubkey(key.verifying_key().to_bytes()),
        endpoints: vec!["http://maker.onion".into(), "https://maker.example".into()],
        assets: vec![AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap().0],
        escrow_program_id: program,
        deployer_fee_bps: 5,
        min_payout: 100_000_000,
        max_payout: 25_000_000_000,
        exposure_cap: 15_000_000_000,
        timelock_profiles: vec![(0, 900, 7_200, 259_200), (1, 3_600, 1_800, 604_800)],
        conf_tiers: vec![(500_000_000, 10), (u64::MAX, 90)],
        pow_bits: 18,
        sequence: 3,
        expires_at: 1_900_000_000,
    };
    let signed = a.sign(&key).unwrap();
    assert_eq!(MakerAnnouncement::verify(&signed, &program, 5, 1_899_999_999).unwrap(), a);
    assert!(
        MakerAnnouncement::verify(&signed, &program, 0, 1_899_999_999).is_err(),
        "fee must match the pinned deployment"
    );
    assert!(MakerAnnouncement::verify(&signed, &Pubkey([1; 32]), 5, 1_899_999_999).is_err(), "other escrow");
    assert!(MakerAnnouncement::verify(&signed, &program, 5, 1_900_000_000).is_err(), "expired");
    let mut t = signed.clone();
    t[40] ^= 1;
    assert!(MakerAnnouncement::verify(&t, &program, 5, 0).is_err(), "tampered");
    assert!(a.sign(&ed25519_dalek::SigningKey::from_bytes(&[0x34; 32])).is_err(), "only maker_key signs");
}
