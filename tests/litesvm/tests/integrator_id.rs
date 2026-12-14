// SPDX-License-Identifier: MIT OR Apache-2.0
//! The opaque `integrator_id` (`ESCROW_ED25519.md` Sections 3.2, 8.1 and 8.2;
//! `ESCROW_SECP256K1.md` Sections 4, 5 and `SECP-D16`) on the compiled
//! SBPFv3 ELFs of both escrows: every value opens a swap, a different value
//! is a different `terms_hash` (hence different PDAs), the value is stored
//! byte for byte in the full layout and survives the shrink to the settled
//! layout, it cannot be changed in instruction data against the derived
//! accounts, and a real `DEVNET_TEST_ONLY` pool proof bound to one
//! `integrator_id` cannot fund the same terms with another one.

use std::collections::BTreeSet;

use parnote_litesvm_tests::{
    consts::{FeeBuild, key, seed},
    escrow::{self, CANCELLED, FullFields, OPEN, Terms, UNFUNDED, encode_full, encode_settled, fixture_swap, i64_at},
    pex::{self, SecpFullView, SecpSettledView, SecpTerms, pex_proof, secp_swap},
    pool,
    svm::{Env, Opts, cu_limit_ix, cu_price_ix},
};
use solana_instruction::Instruction;

const IDS: [u32; 4] = [0, 1, 0x0001_e240, u32::MAX];

fn ed_terms(id: u32) -> Terms {
    Terms { integrator: id, ..fixture_swap(0) }
}

#[test]
fn ed25519_integrator_id_is_bound_and_persisted() {
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let (payer, wallet, fee_payer) = (key(seed::PAYER), key(seed::WALLET), key(seed::FEE_PAYER));
    let mut hashes = BTreeSet::new();
    let mut states = BTreeSet::new();
    for id in IDS {
        let t = ed_terms(id);
        let bytes = t.bytes();
        assert_eq!(bytes.len(), 308);
        assert_eq!(&bytes[304..], &id.to_le_bytes(), "integrator_id is the trailing u32 at 304");
        assert!(hashes.insert(t.hash()), "integrator_id {id:#x} changes terms_hash");
        assert!(states.insert(t.state()), "integrator_id {id:#x} changes the state PDA");

        env.send(&[escrow::open_public(&payer, &t)]).unwrap_or_else(|f| panic!("{id:#x}: open {:?}", f.err));
        let d = env.data(&t.state());
        assert_eq!(d.len(), escrow::FULL_LEN);
        assert_eq!(&d[332..336], &id.to_le_bytes(), "{id:#x}: full layout offset 332");
        let f = FullFields { status: OPEN, open_ts: i64_at(&d, 296), ..Default::default() };
        assert_eq!(d, encode_full(&t, &f).to_vec(), "{id:#x}: full layout byte for byte");

        env.send(&[escrow::cancel(&t)]).expect("cancel_mutual");
        env.send(&[escrow::settle_public(&t, &t.alice, &wallet, &fee_payer, escrow::dfr_meta(FeeBuild::Bps0))])
            .expect("settle_public (Cancelled, winner Alice)");
        let d = env.data(&t.state());
        assert_eq!(d.len(), escrow::SETTLED_LEN);
        assert_eq!(d.len(), 220);
        assert_eq!(&d[216..220], &id.to_le_bytes(), "{id:#x}: settled layout offset 216");
        assert_eq!(d, encode_settled(&t, CANCELLED, false, i64_at(&d, 8), &[0; 32]).to_vec());
        println!("ed25519 integrator_id {id:#010x}: terms_hash {}..", parnote_litesvm_tests::to_hex(&t.hash()[..6]));
    }

    // Instruction data carrying another integrator_id than the derived accounts is rejected.
    let (t7, t8) = (ed_terms(7), ed_terms(8));
    let mut ix = escrow::open_public(&payer, &t7);
    ix.data[1 + 304..1 + 308].copy_from_slice(&8u32.to_le_bytes());
    assert!(env.send(&[ix]).is_err(), "integrator_id swapped in instruction data");
    assert!(env.account(&t7.state()).is_none_or(|a| a.data.is_empty()));
    assert!(env.account(&t8.state()).is_none_or(|a| a.data.is_empty()));
}

#[test]
fn ed25519_pool_proof_binds_integrator_id() {
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.root_history();
    let (payer, relayer) = (key(seed::PAYER), key(seed::RELAYER));
    let t = fixture_swap(1);
    assert_eq!(t.integrator, 0x0001_e240, "fixture SW1 carries a non-zero integrator_id");
    let p = pool::proof("fund1");
    assert_eq!(p.adapter_data_hash, Some(t.hash()), "fund1 binds terms_hash of SW1");

    // The same terms with integrator_id = 0: a valid Unfunded state, but the proof cannot fund it.
    let forged = Terms { integrator: 0, ..t.clone() };
    env.send(&[escrow::create(&payer, &forged)]).expect("create_swap (forged integrator_id)");
    assert!(env.send(&[escrow::fund(&forged, &payer, p, &rh, &relayer)]).is_err(), "proof reused for 0");
    assert_eq!(env.data(&forged.state())[2], UNFUNDED);
    assert_eq!(env.lamports(&forged.vault()), 0);

    // The agreed terms fund with the same proof and store the agreed integrator_id.
    env.send(&[escrow::create(&payer, &t)]).expect("create_swap");
    env.send(&[escrow::fund(&t, &payer, p, &rh, &relayer)])
        .unwrap_or_else(|f| panic!("fund_swap_from_pool: {:?}\n{}", f.err, f.logs.join("\n")));
    let d = env.data(&t.state());
    assert_eq!(d[2], OPEN);
    assert_eq!(&d[332..336], &0x0001_e240u32.to_le_bytes());
}

fn secp_with(id: u32) -> SecpTerms {
    SecpTerms { integrator: id, ..secp_swap(0).terms }
}

#[test]
fn secp256k1_integrator_id_is_bound_and_persisted() {
    let mut env = pex::env(FeeBuild::Bps0);
    let (payer, wallet, fee_payer) = (key(seed::PAYER), key(seed::WALLET), key(seed::FEE_PAYER));
    let dfr = FeeBuild::Bps0.deployer_fee_recipient();
    let mut hashes = BTreeSet::new();
    for id in IDS {
        let t = secp_with(id);
        let bytes = t.bytes();
        assert_eq!(bytes.len(), 316);
        assert_eq!(&bytes[312..], &id.to_le_bytes(), "integrator_id is the trailing u32 at 312");
        assert!(hashes.insert(t.hash()), "integrator_id {id:#x} changes terms_hash");

        env.send(&[pex::secp_open_public(&payer, &t)]).unwrap_or_else(|f| panic!("{id:#x}: open {:?}", f.err));
        let d = env.data(&t.state());
        assert_eq!(d.len(), pex::SECP_FULL_LEN);
        assert_eq!(&d[408..412], &id.to_le_bytes(), "{id:#x}: full layout offset 408");
        let v = SecpFullView::parse(&d);
        assert_eq!((v.integrator, v.terms_hash), (id, t.hash()));

        env.send(&[pex::secp_cancel(&t)]).expect("cancel_mutual");
        env.send(&[pex::secp_settle_public(&t, &t.alice, &wallet, &dfr, false, &fee_payer)])
            .expect("settle_public (Cancelled, winner Alice)");
        let d = env.data(&t.state());
        assert_eq!(d.len(), pex::SECP_SETTLED_LEN);
        assert_eq!(&d[296..300], &id.to_le_bytes(), "{id:#x}: settled layout offset 296");
        let s = SecpSettledView::parse(&d);
        assert_eq!((s.integrator, s.terms_hash, s.status), (id, t.hash(), 5));
        println!("secp256k1 integrator_id {id:#010x}: terms_hash {}..", parnote_litesvm_tests::to_hex(&t.hash()[..6]));
    }

    // Instruction data carrying another integrator_id than the derived accounts is rejected.
    let (t7, t8) = (secp_with(7), secp_with(8));
    let mut ix = pex::secp_open_public(&payer, &t7);
    ix.data[1 + 312..1 + 316].copy_from_slice(&8u32.to_le_bytes());
    assert!(env.send(&[ix]).is_err(), "integrator_id swapped in instruction data");
    assert!(env.account(&t7.state()).is_none_or(|a| a.data.is_empty()));
    assert!(env.account(&t8.state()).is_none_or(|a| a.data.is_empty()));
}

#[test]
fn secp256k1_pool_proof_binds_integrator_id() {
    let mut env = pex::env(FeeBuild::Bps0);
    let (payer, relayer) = (key(seed::PAYER), key(seed::RELAYER));
    let s = secp_swap(1);
    let t = &s.terms;
    assert_eq!(t.integrator, 0x8001_e240, "fixture S1 carries a non-zero integrator_id");
    let p = pex_proof("sfund1");
    assert_eq!(p.adapter_data_hash, Some(t.hash()), "sfund1 binds terms_hash of S1");

    let forged = SecpTerms { integrator: 0, ..t.clone() };
    env.send(&[pex::secp_create(&payer, &forged)]).expect("create_swap (forged integrator_id)");
    assert!(env.send(&[pex::secp_fund(&payer, &forged, p, &relayer)]).is_err(), "proof reused for 0");
    assert_eq!(SecpFullView::parse(&env.data(&forged.state())).status, 7, "still Unfunded");
    assert_eq!(env.lamports(&forged.vault()), 0);

    env.send(&[pex::secp_create(&payer, t)]).expect("create_swap");
    env.send(&[pex::secp_fund(&payer, t, p, &relayer)])
        .unwrap_or_else(|f| panic!("fund_swap_from_pool: {:?}\n{}", f.err, f.logs.join("\n")));
    let v = SecpFullView::parse(&env.data(&t.state()));
    assert_eq!((v.status, v.integrator), (0, 0x8001_e240));
}

/// Legacy (no address lookup table) wire size of `[SetComputeUnitLimit,
/// SetComputeUnitPrice, ix]` signed by every signer of `ix` plus a separate
/// transaction fee payer when `fee_payer_seed` is not already one of them.
fn legacy_size(env: &Env, ix: Instruction, fee_payer_seed: u8) -> (usize, usize) {
    let tx = env.legacy_tx(&[cu_limit_ix(1_400_000), cu_price_ix(1), ix], fee_payer_seed);
    (bincode::serialize(&tx).unwrap().len(), tx.signatures.len())
}

/// The worst-case legacy packets of both escrows stay strictly within the
/// 1,232-byte limit with both ComputeBudget instructions and a separate
/// transaction fee payer: the terms-carrying `open_swap_public` and
/// `create_swap` (each 4 bytes larger with `integrator_id`), and the largest
/// instructions, `fund_swap_from_pool` and `settle_to_pool` with a writable
/// pool relayer and a writable deployer fee recipient (5 bps builds).
#[test]
fn worst_case_legacy_packets_both_escrows() {
    const LIMIT: usize = 1_232;
    let (payer, bob, fee_payer, relayer) = (key(seed::PAYER), key(seed::BOB), key(seed::FEE_PAYER), key(seed::RELAYER));
    let mut rows: Vec<(&str, usize, usize, usize)> = Vec::new();

    let env = Env::prefixed(FeeBuild::Bps5, Opts::default());
    let rh = env.root_history();
    let t = Terms { integrator: u32::MAX, ..fixture_swap(0) };
    let dfr = escrow::dfr_meta(FeeBuild::Bps5);
    for (label, ix) in [
        ("ed25519 open_swap_public", escrow::open_public(&payer, &t)),
        ("ed25519 create_swap", escrow::create(&payer, &t)),
        ("ed25519 fund_swap_from_pool", escrow::fund(&t, &payer, pool::proof("fund0"), &rh, &relayer)),
        (
            "ed25519 settle_to_pool",
            escrow::settle_to_pool(&t, &bob, &fee_payer, dfr.clone(), pool::proof("settle0_f5"), &rh, &relayer),
        ),
    ] {
        let data = ix.data.len();
        let (size, sigs) = legacy_size(&env, ix, seed::FEE_PAYER);
        rows.push((label, size, sigs, data));
    }

    let env = pex::env(FeeBuild::Bps5);
    let s = SecpTerms { integrator: u32::MAX, ..secp_swap(0).terms };
    let dfr = FeeBuild::Bps5.deployer_fee_recipient();
    for (label, ix) in [
        ("secp256k1 open_swap_public", pex::secp_open_public(&payer, &s)),
        ("secp256k1 create_swap", pex::secp_create(&payer, &s)),
        ("secp256k1 fund_swap_from_pool", pex::secp_fund(&payer, &s, pex_proof("sfund0"), &relayer)),
        (
            "secp256k1 settle_to_pool",
            pex::secp_settle_to_pool(&s, &bob, &dfr, true, &fee_payer, pex_proof("ssettle0_f5"), &relayer),
        ),
    ] {
        let data = ix.data.len();
        let (size, sigs) = legacy_size(&env, ix, seed::FEE_PAYER);
        rows.push((label, size, sigs, data));
    }

    for (label, size, sigs, data) in &rows {
        println!("{label:<32} legacy packet {size:>5} B (limit 1,232), {sigs} signatures, ix data {data} B");
        assert!(*size <= LIMIT, "{label}: {size} B over the 1,232 B packet limit");
    }
    let get = |l: &str| rows.iter().find(|r| r.0 == l).unwrap();
    assert_eq!(get("ed25519 open_swap_public").3, 1 + 308);
    assert_eq!(get("ed25519 create_swap").3, 1 + 308);
    assert_eq!(get("secp256k1 open_swap_public").3, 1 + 316);
    assert_eq!(get("secp256k1 create_swap").3, 1 + 316);
}
