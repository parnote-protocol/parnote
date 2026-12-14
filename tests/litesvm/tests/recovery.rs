// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seed-only phone-loss recovery (`ESCROW_ED25519.md` Sections 8.2, 9 and 11;
//! E-8, E-11): swaps whose keys are derived from two wallet seeds (Section 9.2)
//! are driven into live, terminal and settled states on the compiled ELF; then
//! all local state is dropped and each party recovers from its seed alone:
//! `getProgramAccounts` discovery with the `dataSize` / `memcmp` filters (400 B
//! at offsets 40 / 72, 220 B at offsets 24 / 56) over a gap-limit scan of its
//! authority keys, the recovery tuple read from the 400-byte and 220-byte
//! layouts (`asset_chain_tag`, own salt, `counterparty_U`, `counterparty_S`,
//! `zeph_height_hint`, `status`, `revealed_scalar`), and the role / status
//! dispatch, ending in a verified sweep key `s = s_self + revealed mod l` with
//! `s * G == S_self + counterparty_S` and an agreeing View-ECDH key.

use parnote_litesvm_tests::{
    consts::{FeeBuild, NOW0, escrow_id, key, seed},
    curve,
    escrow::{self, CANCELLED, CLAIMED, OPEN, PUNISHED, READY, REFUNDED, Terms, tag},
    hex32,
    svm::{Env, Opts},
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

/// Stand-in for the BIP-44 authority derivation (deferred to Phase 3, Section 9.2):
/// `Keypair(SHA256("parnote-test-auth-v3" || seed || u32_le(index)))`.
fn auth(seed: &[u8; 32], index: u32) -> Keypair {
    let s: [u8; 32] = Sha256::new()
        .chain_update(b"parnote-test-auth-v3")
        .chain_update(seed)
        .chain_update(index.to_le_bytes())
        .finalize()
        .into();
    Keypair::new_from_array(s)
}

const GAP_LIMIT: u32 = 20;
const SUPPORTED_TAGS: [&str; 4] = ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "monero:XMR"];

fn seeds() -> ([u8; 32], [u8; 32]) {
    let v = curve::vectors()["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "ed25519_split.v3-nowrap")
        .unwrap()
        .clone();
    (hex32(v["input"]["seed_a_hex"].as_str().unwrap()), hex32(v["input"]["seed_b_hex"].as_str().unwrap()))
}

/// Section 9.2 against the frozen `ed25519_split.v3-nowrap` vector.
#[test]
fn swap_scalar_derivation_matches_the_frozen_vector() {
    let v = curve::vectors()["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "ed25519_split.v3-nowrap")
        .unwrap()
        .clone();
    let h = |k: &str| hex32(v["input"][k].as_str().unwrap());
    let x = |k: &str| hex32(v["expected"][k].as_str().unwrap());
    let salt =
        |k: &str| -> [u8; 16] { parnote_litesvm_tests::hex(v["input"][k].as_str().unwrap()).try_into().unwrap() };
    let (sa, ua) = curve::swap_scalars(true, &h("seed_a_hex"), &h("program_id_hex"), &salt("alice_salt_hex"));
    let (sb, ub) = curve::swap_scalars(false, &h("seed_b_hex"), &h("program_id_hex"), &salt("bob_salt_hex"));
    assert_eq!((sa, ua, sb, ub), (x("s_a_le_hex"), x("u_a_le_hex"), x("s_b_le_hex"), x("u_b_le_hex")));
    assert_eq!(curve::mul_base(&sa), x("S_a_hex"));
    assert_eq!(curve::mul_base(&ub), x("U_b_hex"));
    // View-ECDH agreement (Section 9.3): u_a * U_b == u_b * U_a.
    assert_eq!(curve::mul(&ua, &x("U_b_hex")), curve::mul(&ub, &x("U_a_hex")));
}

/// Terms of one seed-derived swap (fresh salts per swap).
fn seeded_terms(i: u8, alice: &Address, bob: &Address, asset: &str) -> Terms {
    let (seed_a, seed_b) = seeds();
    let pid = escrow_id().to_bytes();
    let (alice_salt, bob_salt) = ([0x40 + i; 16], [0x80 + i; 16]);
    let (sa, ua) = curve::swap_scalars(true, &seed_a, &pid, &alice_salt);
    let (sb, ub) = curve::swap_scalars(false, &seed_b, &pid, &bob_salt);
    Terms {
        tag: tag(asset),
        alice: *alice,
        bob: *bob,
        s_a: curve::mul_base(&sa),
        s_b: curve::mul_base(&sb),
        u_a: curve::mul_base(&ua),
        u_b: curve::mul_base(&ub),
        alice_salt,
        bob_salt,
        hint: 500_000 + i as u64,
        payout: 1_000_000_000 + i as u64,
        stipend: 1_000_000,
        target: 7_000_000_000_000,
        t0: NOW0 + 900,
        t_ready_deadline: NOW0 + 4_500,
        t2: NOW0 + 4_500 + 1_800 + 86_400 + 600,
        claim_window: 1_800,
        conf: 15,
        // Opaque integrator_id: zero for the first swap, non-zero for the others.
        integrator: (i as u32) * 0x0101_0101,
    }
}

/// What a party reads back from chain.
#[derive(Debug)]
struct Found {
    state: Address,
    alice_role: bool,
    settled: bool,
    status: u8,
    tag: [u8; 16],
    own_salt: [u8; 16],
    hint: u64,
    revealed: [u8; 32],
    /// `integrator_id` (offset 332 full, 216 settled).
    integrator: u32,
    /// Full layout only: the four keys.
    keys: Option<[[u8; 32]; 4]>,
    /// Settled layout only: counterparty U and S.
    counterparty: Option<([u8; 32], [u8; 32])>,
    auth: Address,
}

/// Seed-only discovery (Section 11 step 1) and the tuple read (step 2).
fn discover(env: &Env, seed: &[u8; 32]) -> Vec<Found> {
    let accounts = env.svm.get_program_accounts(&escrow_id());
    let mut out = Vec::new();
    for idx in 0..GAP_LIMIT {
        let pk = auth(seed, idx).pubkey();
        for (addr, acc) in &accounts {
            let d = &acc.data;
            let b32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
            let b16 = |o: usize| -> [u8; 16] { d[o..o + 16].try_into().unwrap() };
            match d.len() {
                // dataSize = 400, memcmp at 40 (Alice) or 72 (Bob).
                400 if d[40..72] == *pk.as_ref() || d[72..104] == *pk.as_ref() => {
                    let alice_role = d[40..72] == *pk.as_ref();
                    out.push(Found {
                        state: *addr,
                        alice_role,
                        settled: false,
                        status: d[2],
                        tag: b16(384),
                        own_salt: if alice_role { b16(232) } else { b16(248) },
                        hint: escrow::u64_at(d, 264),
                        revealed: b32(344),
                        integrator: u32::from_le_bytes(d[332..336].try_into().unwrap()),
                        keys: Some([b32(104), b32(136), b32(168), b32(200)]),
                        counterparty: None,
                        auth: pk,
                    });
                }
                // dataSize = 220, memcmp at 24 (Alice) or 56 (Bob).
                220 if d[24..56] == *pk.as_ref() || d[56..88] == *pk.as_ref() => {
                    let alice_role = d[24..56] == *pk.as_ref();
                    out.push(Found {
                        state: *addr,
                        alice_role,
                        settled: true,
                        status: d[2],
                        tag: b16(168),
                        own_salt: b16(88),
                        hint: escrow::u64_at(d, 16),
                        revealed: b32(136),
                        integrator: u32::from_le_bytes(d[216..220].try_into().unwrap()),
                        keys: None,
                        counterparty: Some((b32(104), b32(184))),
                        auth: pk,
                    });
                }
                _ => {}
            }
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    /// Target-chain sweep with this key `s`.
    Sweep([u8; 32]),
    /// Continue the Solana transitions (live state).
    Live,
    /// SOL winner: settle if the vault is not yet settled.
    Settle,
    None,
}

/// Steps 3 to 5: chain selection, role / status dispatch and the sweep checks.
fn dispatch(f: &Found, seed: &[u8; 32]) -> Action {
    let tag_str = std::str::from_utf8(&f.tag).unwrap().trim_end_matches('\0');
    assert!(SUPPORTED_TAGS.contains(&tag_str), "unknown asset_chain_tag aborts");
    let (s_self, u_self) = curve::swap_scalars(f.alice_role, seed, &escrow_id().to_bytes(), &f.own_salt);
    let (big_s_self, big_u_self) = (curve::mul_base(&s_self), curve::mul_base(&u_self));
    if let Some(k) = f.keys {
        let (sk, uk) = if f.alice_role { (k[0], k[2]) } else { (k[1], k[3]) };
        assert_eq!((sk, uk), (big_s_self, big_u_self), "the stored own keys equal the seed-derived ones");
    }
    let sweeper = (f.alice_role && f.status == CLAIMED) || (!f.alice_role && f.status == REFUNDED);
    if sweeper {
        let (cp_u, cp_s) = match (f.counterparty, f.keys) {
            (Some(c), _) => c,
            (None, Some(k)) => {
                if f.alice_role {
                    (k[3], k[1])
                } else {
                    (k[2], k[0])
                }
            }
            _ => unreachable!(),
        };
        assert!(curve::point_check(&cp_u) && curve::point_check(&cp_s));
        assert!(curve::scalar_canonical(&f.revealed), "revealed != 0 and < l");
        assert_eq!(curve::mul_base(&f.revealed), cp_s, "revealed * G == counterparty_S");
        assert!(cp_s != big_s_self && cp_s != curve::neg(&big_s_self), "rogue-key rule");
        let s = curve::scalar_add(&s_self, &f.revealed);
        assert_eq!(curve::mul_base(&s), curve::add(&big_s_self, &cp_s), "s * G == S_self + counterparty_S");
        // View-ECDH from the recovered material alone.
        let z = curve::mul(&u_self, &cp_u);
        let (ua, ub) = if f.alice_role { (big_u_self, cp_u) } else { (cp_u, big_u_self) };
        let v = curve::h_s(&[b"parnote-view-v3", &z, &ua, &ub]);
        assert!(v != [0u8; 32]);
        return Action::Sweep(s);
    }
    match (f.alice_role, f.status) {
        (_, OPEN) | (_, READY) => {
            assert_eq!(f.revealed, [0u8; 32], "nothing revealed in a live state");
            Action::Live
        }
        (false, CLAIMED) | (true, REFUNDED) | (false, PUNISHED) | (true, CANCELLED) => {
            if f.settled {
                Action::None
            } else {
                Action::Settle
            }
        }
        _ => {
            assert_eq!(f.revealed, [0u8; 32], "no sweep branch without a counterparty secret");
            Action::None
        }
    }
}

#[test]
fn phone_loss_recovery_from_seed_alone() {
    let (seed_a, seed_b) = seeds();
    let mut env = Env::fresh(FeeBuild::Bps0, Opts::default());
    let payer = key(seed::PAYER);
    // Authority keys sit at non-zero indices to exercise the gap-limit scan.
    let (alice, bob) = (auth(&seed_a, 3), auth(&seed_b, 7));
    let (a, b) = (alice.pubkey(), bob.pubkey());
    let scalars = |t: &Terms| -> ([u8; 32], [u8; 32]) {
        let pid = escrow_id().to_bytes();
        (
            curve::swap_scalars(true, &seed_a, &pid, &t.alice_salt).0,
            curve::swap_scalars(false, &seed_b, &pid, &t.bob_salt).0,
        )
    };
    let names = [
        "live-open",
        "live-ready",
        "claimed-settled",
        "refunded-settled",
        "claimed-unsettled",
        "punished-settled",
        "cancelled-unsettled",
    ];
    let assets = ["zephyr:ZPH", "monero:XMR", "zephyr:ZPH", "zephyr:ZSD", "zephyr:ZPH", "monero:XMR", "zephyr:ZRS"];
    let swaps: Vec<Terms> = (0..names.len()).map(|i| seeded_terms(i as u8, &a, &b, assets[i])).collect();
    for t in &swaps {
        env.send(&[escrow::open_public(&payer, t)]).expect("open_swap_public");
    }
    // A decoy swap between unrelated keys must never be discovered.
    let decoy = seeded_terms(99, &key(seed::ALICE), &key(seed::BOB), "zephyr:ZPH");
    env.send(&[escrow::open_public(&payer, &decoy)]).expect("decoy");
    // Drive the swaps (Alice and Bob still have their devices here).
    for i in [1usize, 2, 4] {
        env.send_with(&[escrow::set_ready(&swaps[i])], &[&alice]).expect("set_ready");
    }
    for i in [2usize, 4] {
        env.send_with(&[escrow::claim(&swaps[i], &scalars(&swaps[i]).1)], &[&bob]).expect("claim");
    }
    env.send_with(&[escrow::cancel(&swaps[6])], &[&alice, &bob]).expect("cancel_mutual");
    let fee_payer = key(seed::FEE_PAYER);
    let dfr = escrow::dfr_meta(FeeBuild::Bps0);
    env.send_with(&[escrow::settle_public(&swaps[2], &b, &key(seed::WALLET), &fee_payer, dfr.clone())], &[&bob])
        .expect("settle Claimed");
    env.warp(swaps[3].t0);
    env.send_with(&[escrow::refund(&swaps[3], &scalars(&swaps[3]).0)], &[&alice]).expect("refund");
    env.send_with(&[escrow::settle_public(&swaps[3], &a, &key(seed::WALLET), &fee_payer, dfr.clone())], &[&alice])
        .expect("settle Refunded");
    env.warp(swaps[5].t2);
    env.send_with(&[escrow::punish(&swaps[5])], &[&bob]).expect("punish");
    env.send_with(&[escrow::settle_public(&swaps[5], &b, &key(seed::WALLET), &fee_payer, dfr.clone())], &[&bob])
        .expect("settle Punished");

    // ---- Phone loss: every device secret except the two seeds is dropped (the
    // terms below serve only as the test oracle). ----
    drop((alice, bob));
    let expected: [(Option<Action>, Option<Action>); 7] = [
        (Some(Action::Live), Some(Action::Live)),
        (Some(Action::Live), Some(Action::Live)),
        (None, Some(Action::None)),   // Alice sweeps (checked below); Bob already settled
        (Some(Action::None), None),   // Alice already settled; Bob sweeps
        (None, Some(Action::Settle)), // Alice sweeps from the full layout; Bob may still settle
        (Some(Action::None), Some(Action::None)),
        (Some(Action::Settle), Some(Action::None)),
    ];
    for (seed, alice_role) in [(&seed_a, true), (&seed_b, false)] {
        let found = discover(&env, seed);
        assert_eq!(found.len(), names.len(), "every swap of this party is discovered, the decoy is not");
        assert!(found.iter().all(|f| f.state != decoy.state()));
        for (i, t) in swaps.iter().enumerate() {
            let f = found.iter().find(|f| f.state == t.state()).unwrap_or_else(|| panic!("{} not found", names[i]));
            assert_eq!(f.alice_role, alice_role, "the matching offset gives the role");
            assert_eq!(f.tag, t.tag, "asset_chain_tag");
            assert_eq!(f.hint, t.hint, "zeph_height_hint (scan from hint - 10)");
            assert_eq!(f.integrator, t.integrator, "{}: integrator_id in both layouts", names[i]);
            // The recovered Alice settles the cancelled swap during her pass, before Bob's.
            assert_eq!(f.settled, [2usize, 3, 5].contains(&i) || (!alice_role && i == 6), "{}: layout", names[i]);
            assert_eq!(f.auth, auth(seed, if alice_role { 3 } else { 7 }).pubkey(), "found at gap index 3 / 7");
            let act = dispatch(f, seed);
            let want = if alice_role { &expected[i].0 } else { &expected[i].1 };
            match want {
                Some(w) => assert_eq!(&act, w, "{} ({})", names[i], if alice_role { "Alice" } else { "Bob" }),
                None => {
                    let (sa, sb) = scalars(t);
                    let s = curve::scalar_add(&sa, &sb);
                    assert_eq!(act, Action::Sweep(s), "{}: sweep key s_a + s_b", names[i]);
                }
            }
            let shown = match &act {
                Action::Sweep(s) => format!("Sweep(s = {}..)", parnote_litesvm_tests::to_hex(&s[..6])),
                other => format!("{other:?}"),
            };
            println!(
                "{:<20} {:<5} {:<6} status {} -> {shown}",
                names[i],
                if alice_role { "Alice" } else { "Bob" },
                if f.settled { "220 B" } else { "400 B" },
                f.status
            );
        }
        // The recovered authority keys still control the remaining Solana transitions.
        let recovered = auth(seed, if alice_role { 3 } else { 7 });
        if alice_role {
            env.send_with(
                &[escrow::settle_public(&swaps[6], &recovered.pubkey(), &key(seed::WALLET), &fee_payer, dfr.clone())],
                &[&recovered],
            )
            .expect("recovered Alice settles Cancelled");
        } else {
            env.send_with(
                &[escrow::settle_public(&swaps[4], &recovered.pubkey(), &key(seed::WALLET), &fee_payer, dfr.clone())],
                &[&recovered],
            )
            .expect("recovered Bob settles Claimed");
        }
    }
}
