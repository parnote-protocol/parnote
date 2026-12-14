// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-sdk-core` against the Gate 2 ELFs, re-pinned for the v2.3 `integrator_id` builds (308-byte `SwapTermsV3`).
//!
//! 1. Pins the four ELFs by SHA-256 (the v2.3 `check.sh` builds of the pool and the 0, 5 and 200 bps escrow).
//! 2. Static wire identity: every SDK instruction encoder equals the
//!    independent Gate 2 harness encoder (program, every account meta with its
//!    signer and writable flags, every data byte) for the three fixture swaps
//!    and the three fee builds.
//! 3. Execution: full lifecycles built only from SDK encoders run on the ELFs
//!    (shielded and public openings, `set_ready`, `claim`, `refund`, `punish`,
//!    `cancel_mutual`, `settle_public`, `settle_to_pool`, the 3-account /
//!    1-byte `close_settled_state`, `close_unfunded`, top-level `transact`),
//!    with SDK tight compute limits from simulation, SDK `EscrowState` and
//!    `PoolState` decoding of the ELF-written accounts, the `A-P2-1`
//!    `StateAlreadyExists` path, and the SDK tail parser reproducing
//!    `PoolState.sync_accumulator` from top-level and CPI inner instructions.
//! 4. Tx v0 with the frozen lookup table compiled and signed by the SDK is
//!    byte-identical to the harness transaction and lands; sizes match
//!    `CPI_INTERFACE.md` Section 7.
//! 5. Writes `parnote-sdk-core/tests/fixtures/elf_conformance.json`.

use std::collections::BTreeMap;

use litesvm::types::SimulatedTransactionInfo;
use parnote_litesvm_tests::{
    consts::{FeeBuild, S_A_SECRET, S_B_SECRET, escrow_id, key, kp, pool_id, seed},
    escrow::{self as h, Terms, fixture_swap},
    hex32,
    pool::{self as hp, Proof},
    svm::{Env, Opts},
    wire as hw,
};
use parnote_sdk_core::{
    self as sdk,
    escrow::{SwapTerms, ix as eix, state as est},
    pool::{PoolAccounts, PoolState, TransactArgs, TransactKeys},
    solana::{Pubkey, message as sm},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

const ELF_PINS: [(&str, &str); 4] = [
    ("deploy/parnote_pool_program.so", "ac4a73c429f0a5a34fc9cc1ee5bce8846e783f7c76de79abdb8d69828ecd5c73"),
    ("deploy/parnote_escrow_ed25519_program.so", "47bc095c2911b33aa4389384f2572a4b6dd8287b1d0af968d0aaef2d22b331e6"),
    ("escrow-fee-selftest/deploy-5bps/parnote_escrow_ed25519_program.so", "8215ee5e22b073e67fd9261b1ac5f502af9ca1bc86d9f10d1689181e2dc09fb0"),
    ("escrow-fee-selftest/deploy-200bps/parnote_escrow_ed25519_program.so", "84f346564b9cc9dbeec98150f9e9876d66353f9d9a8b64db841db131eeee88bd"),
];

fn sp(a: &Address) -> Pubkey {
    Pubkey(a.to_bytes())
}

fn to_sol(ix: &sm::Instruction) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(ix.program_id.0),
        accounts: ix
            .accounts
            .iter()
            .map(|m| AccountMeta { pubkey: Address::new_from_array(m.pubkey.0), is_signer: m.is_signer, is_writable: m.is_writable })
            .collect(),
        data: ix.data.clone(),
    }
}

fn sdk_terms(t: &Terms) -> SwapTerms {
    SwapTerms::from_bytes(&t.bytes()).expect("fixture terms decode")
}

fn sdk_args(p: &Proof, flags: u8) -> TransactArgs {
    let mut d = vec![0x01];
    d.extend(p.fields(flags));
    let mut a = TransactArgs::decode_fields(&d[1..]).expect("fields");
    if flags & 0x02 != 0 {
        a.adapter_data_hash = p.adapter_data_hash;
    }
    a
}

fn dep(build: FeeBuild) -> eix::EscrowDeployment {
    eix::EscrowDeployment::new(sp(&escrow_id()), build.bps(), sp(&build.deployer_fee_recipient())).expect("deployment")
}

fn pool_accts(env: &Env) -> PoolAccounts {
    PoolAccounts::new(sp(&pool_id()), sp(&env.root_history()))
}

#[derive(Default)]
struct Golden {
    entries: Vec<Value>,
    checked: usize,
}

impl Golden {
    /// Asserts SDK == harness and records the instruction.
    fn same(&mut self, label: &str, sdk_ix: &sm::Instruction, harness: &Instruction, inputs: Value) {
        let a = to_sol(sdk_ix);
        assert_eq!(a.program_id, harness.program_id, "{label}: program");
        assert_eq!(a.accounts.len(), harness.accounts.len(), "{label}: account count");
        for (i, (x, y)) in a.accounts.iter().zip(&harness.accounts).enumerate() {
            assert_eq!((x.pubkey, x.is_signer, x.is_writable), (y.pubkey, y.is_signer, y.is_writable), "{label}: meta {i}");
        }
        assert_eq!(a.data, harness.data, "{label}: data");
        self.checked += 1;
        self.entries.push(json!({
            "label": label,
            "inputs": inputs,
            "program_id": sdk_ix.program_id.to_base58(),
            "accounts": sdk_ix.accounts.iter().map(|m| json!([m.pubkey.to_base58(), m.is_signer, m.is_writable])).collect::<Vec<_>>(),
            "data_hex": sdk::hex::encode(&sdk_ix.data),
        }));
    }
}

fn static_identity(g: &mut Golden) {
    let proofs = hp::proofs();
    for build in FeeBuild::ALL {
        let d = dep(build);
        let env = Env::fresh(build, Opts::default());
        let pa = pool_accts(&env);
        let rh = env.root_history();
        let (payer, fee_payer, relayer, wallet) = (key(seed::PAYER), key(seed::FEE_PAYER), key(seed::RELAYER), key(seed::WALLET));
        for i in 0..3 {
            let t = fixture_swap(i);
            let st = sdk_terms(&t);
            let a = st.addresses(&d.program_id);
            assert_eq!(a.terms_hash, t.hash(), "terms_hash");
            assert_eq!((sp(&t.state()), sp(&t.vault())), (a.state, a.vault), "PDAs");
            let inp = |extra: Value| json!({"build_bps": build.bps(), "terms_hex": sdk::hex::encode(&st.to_bytes()), "extra": extra});
            let tag = |n: &str| format!("{n}/sw{i}/bps{}", build.bps());
            g.same(&tag("open_swap_public"), &eix::open_swap_public(&d, &sp(&payer), &st, &a), &h::open_public(&payer, &t), inp(json!({"payer": sp(&payer).to_base58()})));
            g.same(&tag("create_swap"), &eix::create_swap(&d, &sp(&payer), &st, &a), &h::create(&payer, &t), inp(json!({"payer": sp(&payer).to_base58()})));
            let mut h_sr = h::set_ready(&t);
            h_sr.accounts[3].is_writable = t.stipend > 0;
            g.same(&tag("set_ready"), &eix::set_ready(&d, &st, &a), &h_sr, inp(json!({})));
            g.same(&tag("claim"), &eix::claim(&d, &st, &a, &hex32(S_B_SECRET)), &h::claim(&t, &hex32(S_B_SECRET)), inp(json!({"scalar": S_B_SECRET})));
            g.same(&tag("refund"), &eix::refund(&d, &st, &a, &hex32(S_A_SECRET)), &h::refund(&t, &hex32(S_A_SECRET)), inp(json!({"scalar": S_A_SECRET})));
            g.same(&tag("punish"), &eix::punish(&d, &st, &a), &h::punish(&t), inp(json!({})));
            g.same(&tag("cancel_mutual"), &eix::cancel_mutual(&d, &st, &a), &h::cancel(&t), inp(json!({})));
            g.same(
                &tag("settle_public"),
                &eix::settle_public(&d, &a.state, &a.vault, &st.bob_claim_auth, &sp(&wallet), &sp(&fee_payer)).unwrap(),
                &h::settle_public(&t, &t.bob, &wallet, &fee_payer, h::dfr_meta(build)),
                inp(json!({"winner": "bob", "destination": sp(&wallet).to_base58(), "fee_payer": sp(&fee_payer).to_base58()})),
            );
            for cosigned in [true, false] {
                g.same(
                    &tag(if cosigned { "close_settled_state_cosigned" } else { "close_settled_state" }),
                    &eix::close_settled_state(&d, &a.state, &st.alice_refund_auth, &st.bob_claim_auth, cosigned),
                    &h::close_settled(&t, cosigned),
                    inp(json!({"cosigned": cosigned})),
                );
            }
            g.same(&tag("close_unfunded"), &eix::close_unfunded(&d, &st, &a), &h::close_unfunded(&t, &t.alice), inp(json!({})));
            let fp = &proofs[&format!("fund{i}")];
            let fa = sdk_args(fp, fp.flags);
            g.same(
                &tag("fund_swap_from_pool"),
                &eix::fund_swap_from_pool(&d, &pa, &sp(&payer), &a, &fa, &sp(&relayer)).unwrap(),
                &h::fund(&t, &payer, fp, &rh, &relayer),
                inp(json!({"proof": fp.name, "args_fields_hex": sdk::hex::encode(&fa.fields(fa.flags)), "adapter_data_hash": sdk::hex::encode(&fa.adapter_data_hash.unwrap()), "payer": sp(&payer).to_base58(), "pool_fee_recipient": sp(&relayer).to_base58(), "root_history": sp(&rh).to_base58()})),
            );
            let sproof = &proofs[&format!("settle{i}")];
            let sa = sdk_args(sproof, sproof.flags);
            g.same(
                &tag("settle_to_pool"),
                &eix::settle_to_pool(&d, &pa, &a.state, &a.vault, &st.bob_claim_auth, &sp(&fee_payer), &sa, &sp(&relayer)).unwrap(),
                &h::settle_to_pool(&t, &t.bob, &fee_payer, h::dfr_meta(build), sproof, &rh, &relayer),
                inp(json!({"proof": sproof.name, "args_fields_hex": sdk::hex::encode(&sa.fields(sa.flags)), "winner": "bob", "fee_payer": sp(&fee_payer).to_base58(), "pool_fee_recipient": sp(&relayer).to_base58(), "root_history": sp(&rh).to_base58()})),
            );
        }
        // Top-level transact: a deposit and a plain withdrawal.
        if build == FeeBuild::Bps0 {
            let depp = &proofs["dep_a"];
            let da = sdk_args(depp, depp.flags);
            let depositor = key(seed::DEPOSITOR);
            let k = hp::Keys { depositor, depositor_signs: true, ..hp::Keys::payer_only(payer) };
            let sk = TransactKeys { depositor: sp(&depositor), depositor_signs: true, ..TransactKeys::payer_only(sp(&payer)) };
            g.same("transact/deposit", &sdk::pool::transact_ix(&pa, &da, &sk).unwrap(), &hp::transact(depp, &rh, &k), json!({"proof": "dep_a", "args_data_hex": sdk::hex::encode(&da.encode().unwrap()), "payer": sp(&payer).to_base58(), "depositor": sp(&depositor).to_base58(), "root_history": sp(&rh).to_base58()}));
            let wp = &proofs["wd1"];
            let wa = sdk_args(wp, wp.flags);
            let recipient = key(seed::RECIPIENT);
            let k = hp::Keys { recipient, fee_recipient: relayer, ..hp::Keys::payer_only(payer) };
            let sk = TransactKeys { recipient: sp(&recipient), fee_recipient: sp(&relayer), ..TransactKeys::payer_only(sp(&payer)) };
            g.same("transact/withdraw", &sdk::pool::transact_ix(&pa, &wa, &sk).unwrap(), &hp::transact(wp, &rh, &k), json!({"proof": "wd1", "args_data_hex": sdk::hex::encode(&wa.encode().unwrap()), "payer": sp(&payer).to_base58(), "recipient": sp(&recipient).to_base58(), "fee_recipient": sp(&relayer).to_base58(), "root_history": sp(&rh).to_base58()}));
        }
    }
}

/// Signs `ixs` as a legacy transaction paid by `GAS`, with an SDK tight
/// compute limit derived from a simulation (SIMD-0553), and sends it.
struct Runner {
    txs: Vec<(Vec<u8>, Vec<Vec<(u8, Vec<u8>, Vec<u8>)>>, u64)>,
    cu_log: BTreeMap<String, (u64, u32)>,
}

impl Runner {
    fn send(&mut self, env: &mut Env, label: &str, sdk_ixs: &[sm::Instruction]) -> Result<parnote_litesvm_tests::svm::Sent, parnote_litesvm_tests::svm::Failed> {
        let base: Vec<Instruction> = sdk_ixs.iter().map(to_sol).collect();
        // Simulate with the 1.4M maximum to measure, then request only the
        // measured units plus 12 %.
        let mut sim_ixs = vec![to_sol(&sdk::solana::compute_budget::set_compute_unit_limit(1_400_000))];
        sim_ixs.extend(base.clone());
        let sim_tx = env.legacy_tx(&sim_ixs, seed::GAS);
        let units = match env.svm.simulate_transaction(sim_tx) {
            Ok(SimulatedTransactionInfo { meta, .. }) => meta.compute_units_consumed,
            Err(e) => e.meta.compute_units_consumed,
        };
        let limit = sdk::solana::compute_budget::default_limit(units).expect("tight limit");
        let mut ixs = vec![to_sol(&sdk::solana::compute_budget::set_compute_unit_limit(limit))];
        ixs.extend(base);
        let tx = env.legacy_tx(&ixs, seed::GAS);
        let vt = VersionedTransaction::from(tx.clone());
        let bytes = bincode::serialize(&vt).expect("serialize");
        let r = env.send_tx(tx);
        if let Ok(s) = &r {
            let inner: Vec<Vec<(u8, Vec<u8>, Vec<u8>)>> = s
                .inner
                .iter()
                .map(|v| v.iter().map(|ii| (ii.instruction.program_id_index, ii.instruction.accounts.clone(), ii.instruction.data.clone())).collect())
                .collect();
            self.txs.push((bytes, inner, env.slot()));
            assert!(s.cu <= limit as u64, "{label}: consumed {} > requested {limit}", s.cu);
            self.cu_log.insert(label.to_string(), (s.cu, limit));
        }
        r
    }
}

fn expect_code(r: Result<parnote_litesvm_tests::svm::Sent, parnote_litesvm_tests::svm::Failed>, code: u32, label: &str) {
    match r {
        Ok(_) => panic!("{label}: expected custom {code:#x}, got success"),
        Err(f) => assert_eq!(f.custom().map(|c| c.1), Some(code), "{label}: {:?}", f.err),
    }
}

fn full(env: &Env, a: &Address) -> est::EscrowFull {
    est::decode_full(&env.data(a)).expect("SDK decodes the ELF-written 400-byte layout")
}

fn settled(env: &Env, a: &Address) -> est::EscrowSettled {
    est::decode_settled(&env.data(a)).expect("SDK decodes the ELF-written 216-byte layout")
}

/// RPC-shaped `getTransaction` JSON for the SDK tail parser.
fn rpc_json(bytes: &[u8], inner: &[Vec<(u8, Vec<u8>, Vec<u8>)>], slot: u64) -> Value {
    let inner_json: Vec<Value> = inner
        .iter()
        .enumerate()
        .filter(|(_, v)| !v.is_empty())
        .map(|(i, v)| {
            json!({"index": i, "instructions": v.iter().map(|(p, a, d)| json!({"programIdIndex": p, "accounts": a, "data": bs58_encode(d)})).collect::<Vec<_>>()})
        })
        .collect();
    json!({
        "slot": slot,
        "transaction": [sdk::rpc::quorum::base64_encode(bytes), "base64"],
        "meta": {"err": null, "innerInstructions": inner_json, "loadedAddresses": {"writable": [], "readonly": []}}
    })
}

fn bs58_encode(d: &[u8]) -> String {
    // Minimal base58 (Bitcoin alphabet) for the RPC-shaped fixture.
    const A: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = vec![0];
    for &b in d {
        let mut carry = b as u32;
        for x in digits.iter_mut() {
            carry += (*x as u32) << 8;
            *x = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = d.iter().take_while(|b| **b == 0).count();
    let mut s: String = std::iter::repeat_n('1', zeros).collect();
    let body: String = digits.iter().rev().skip_while(|x| **x == 0).map(|x| A[*x as usize] as char).collect();
    s.push_str(&body);
    if d.is_empty() { String::new() } else { s }
}

fn lifecycles(report: &mut Vec<String>) {
    let proofs = hp::proofs();
    for build in FeeBuild::ALL {
        let d = dep(build);
        let mut env = Env::prefixed(build, Opts::default());
        env.cu_limit = None;
        let mut run = Runner { txs: Vec::new(), cu_log: BTreeMap::new() };
        let pa = pool_accts(&env);
        let (payer, fee_payer, relayer) = (sp(&key(seed::PAYER)), sp(&key(seed::FEE_PAYER)), sp(&key(seed::RELAYER)));
        let bps = build.bps();
        let suffix = match bps { 0 => "", 5 => "_f5", _ => "_f200" };

        // A: shielded opening, Claimed, settle_to_pool, co-signed early close.
        let t = fixture_swap(0);
        let st = sdk_terms(&t);
        let a = st.addresses(&d.program_id);
        run.send(&mut env, "create_swap", &[eix::create_swap(&d, &payer, &st, &a)]).expect("create_swap");
        assert_eq!(full(&env, &t.state()).status, sdk::escrow::Status::Unfunded);
        let fa = sdk_args(&proofs["fund0"], proofs["fund0"].flags);
        run.send(&mut env, "fund_swap_from_pool", &[eix::fund_swap_from_pool(&d, &pa, &payer, &a, &fa, &relayer).unwrap()]).expect("fund");
        let f = full(&env, &t.state());
        assert_eq!((f.status, f.terms_hash, f.deployer_fee), (sdk::escrow::Status::Open, a.terms_hash, sdk::escrow::deployer_fee(st.payout_amount, bps).unwrap()));
        env.warp(t.t0);
        run.send(&mut env, "set_ready", &[eix::set_ready(&d, &st, &a)]).expect("set_ready");
        assert_eq!(full(&env, &t.state()).status, sdk::escrow::Status::Ready);
        run.send(&mut env, "claim", &[eix::claim(&d, &st, &a, &hex32(S_B_SECRET))]).expect("claim");
        let f = full(&env, &t.state());
        assert_eq!((f.status, f.revealed_scalar), (sdk::escrow::Status::Claimed, hex32(S_B_SECRET)));
        // Claimed pays exactly payout_amount on every build.
        let sproof = &proofs["settle0"];
        let sa = sdk_args(sproof, sproof.flags);
        run.send(&mut env, "settle_to_pool", &[eix::settle_to_pool(&d, &pa, &a.state, &a.vault, &st.bob_claim_auth, &fee_payer, &sa, &relayer).unwrap()])
            .expect("settle_to_pool");
        let s = settled(&env, &t.state());
        assert_eq!(s.status, sdk::escrow::Status::Claimed);
        assert!(s.flags & est::FLAG_VAULT_SETTLED != 0, "vault_settled by bitmask");
        assert_eq!(s.counterparty_s, st.S_b);
        assert!(sdk::crypto::ed25519::scalar_matches(&s.revealed_scalar, &s.counterparty_s), "revealed * G == counterparty_S");
        assert_eq!(env.lamports(&t.vault()), 0, "zero-dust vault");
        run.send(&mut env, "close_settled_state (co-signed)", &[eix::close_settled_state(&d, &a.state, &st.alice_refund_auth, &st.bob_claim_auth, true)])
            .expect("close_settled_state co-signed");
        assert!(env.account(&t.state()).is_none_or(|acc| acc.lamports == 0), "state closed");

        // B: stipend swap, Refunded from Ready, settle_to_pool, retention close.
        let t = fixture_swap(1);
        let st = sdk_terms(&t);
        let a = st.addresses(&d.program_id);
        run.send(&mut env, "create_swap", &[eix::create_swap(&d, &payer, &st, &a)]).expect("create");
        let fa = sdk_args(&proofs["fund1"], proofs["fund1"].flags);
        run.send(&mut env, "fund_swap_from_pool", &[eix::fund_swap_from_pool(&d, &pa, &payer, &a, &fa, &relayer).unwrap()]).expect("fund");
        env.warp(t.t0);
        run.send(&mut env, "set_ready", &[eix::set_ready(&d, &st, &a)]).expect("set_ready");
        assert!(full(&env, &t.state()).stipend_disbursed(), "stipend flag after set_ready");
        env.warp(env.now() + t.claim_window as i64);
        run.send(&mut env, "refund", &[eix::refund(&d, &st, &a, &hex32(S_A_SECRET))]).expect("refund");
        let sproof = &proofs[&format!("settle1{suffix}")];
        let sa = sdk_args(sproof, sproof.flags);
        run.send(&mut env, "settle_to_pool", &[eix::settle_to_pool(&d, &pa, &a.state, &a.vault, &st.alice_refund_auth, &fee_payer, &sa, &relayer).unwrap()])
            .expect("settle_to_pool refunded");
        let s = settled(&env, &t.state());
        assert_eq!(s.flags, est::FLAG_VAULT_SETTLED | est::FLAG_STIPEND_DISBURSED, "bit 0 preserved next to bit 1");
        assert_eq!((s.recovery_salt, s.counterparty_u, s.counterparty_s), (st.bob_salt, st.U_a, st.S_a));
        expect_code(
            run.send(&mut env, "close_settled_state (early, unsigned)", &[eix::close_settled_state(&d, &a.state, &st.alice_refund_auth, &st.bob_claim_auth, false)]),
            parnote_litesvm_tests::codes::escrow::RETENTION_ACTIVE,
            "early close without co-signatures",
        );
        env.warp(s.settled_at + sdk::consts::RETENTION);
        run.send(&mut env, "close_settled_state (retention)", &[eix::close_settled_state(&d, &a.state, &st.alice_refund_auth, &st.bob_claim_auth, false)])
            .expect("close after retention");

        // C: public opening, cancel_mutual, settle_public.
        let mut tc = fixture_swap(0);
        tc.alice_salt = [0xc0 + bps as u8 % 7; 16];
        tc.payout = 1_000_000_000;
        tc.stipend = 1_000_000;
        tc.t0 = env.now() + 3_600;
        tc.t_ready_deadline = tc.t0 + 7_200;
        tc.t2 = tc.t_ready_deadline + 1_800 + 86_400 + 600;
        let st = sdk_terms(&tc);
        let a = st.addresses(&d.program_id);
        run.send(&mut env, "open_swap_public", &[eix::open_swap_public(&d, &payer, &st, &a)]).expect("open_swap_public");
        assert_eq!(env.lamports(&tc.vault()), st.vault_required(bps).unwrap());
        run.send(&mut env, "cancel_mutual", &[eix::cancel_mutual(&d, &st, &a)]).expect("cancel_mutual");
        let dest = sp(&key(seed::WALLET));
        let before = env.lamports(&key(seed::WALLET));
        run.send(&mut env, "settle_public (cancelled read-only dfr)", &[eix::settle_public_ex(&d, &a.state, &a.vault, &st.alice_refund_auth, &dest, &fee_payer, sdk::escrow::Status::Cancelled, st.payout_amount, false).unwrap()]).expect("settle_public");
        let w = sdk::escrow::winner_amount(&st, sdk::escrow::Status::Cancelled, false, bps).unwrap();
        assert_eq!(env.lamports(&key(seed::WALLET)) - before, w, "SDK winner_amount equals the ELF payout");

        // D: Track 1 front-run Unfunded recovery via open_swap_public, duplicate StateAlreadyExists, and close_unfunded.
        let mut td = tc.clone();
        td.alice_salt = [0xd0; 16];
        td.t0 = env.now() + 3_600;
        td.t_ready_deadline = td.t0 + 7_200;
        td.t2 = td.t_ready_deadline + 1_800 + 86_400 + 600;
        let st = sdk_terms(&td);
        let a = st.addresses(&d.program_id);
        let griefer = sp(&key(seed::GRIEFER));
        run.send(&mut env, "create_swap (front-run)", &[eix::create_swap(&d, &griefer, &st, &a)]).expect("griefer create");
        assert_eq!(full(&env, &td.state()).status, sdk::escrow::Status::Unfunded);
        run.send(&mut env, "open_swap_public (recover front-run)", &[eix::open_swap_public(&d, &payer, &st, &a)])
            .expect("Track 1: open_swap_public recovers front-run Unfunded state before t0");
        assert_eq!(full(&env, &td.state()).status, sdk::escrow::Status::Open);
        let r_dup = run.send(&mut env, "open_swap_public (duplicate on Open)", &[eix::open_swap_public(&d, &payer, &st, &a)]);
        expect_code(r_dup, parnote_litesvm_tests::codes::escrow::STATE_ALREADY_EXISTS, "duplicate open on Open");
        let mut td2 = td.clone();
        td2.alice_salt = [0xd1; 16];
        let st2 = sdk_terms(&td2);
        let a2 = st2.addresses(&d.program_id);
        run.send(&mut env, "create_swap (unfunded close)", &[eix::create_swap(&d, &griefer, &st2, &a2)]).expect("unfunded create");
        env.warp(td2.t0);
        run.send(&mut env, "close_unfunded", &[eix::close_unfunded(&d, &st2, &a2)]).expect("close_unfunded");
        assert_eq!(env.lamports(&td2.vault()), 0);

        // E: punish from Open and settle_to_pool (stipend undisbursed).
        let t = fixture_swap(2);
        let st = sdk_terms(&t);
        let a = st.addresses(&d.program_id);
        if env.now() < t.t0 {
            run.send(&mut env, "create_swap", &[eix::create_swap(&d, &payer, &st, &a)]).expect("create");
            let fa = sdk_args(&proofs["fund2"], proofs["fund2"].flags);
            run.send(&mut env, "fund_swap_from_pool", &[eix::fund_swap_from_pool(&d, &pa, &payer, &a, &fa, &relayer).unwrap()]).expect("fund2");
            env.warp(t.t2);
            run.send(&mut env, "punish", &[eix::punish(&d, &st, &a)]).expect("punish");
            let sproof = &proofs[&format!("settle2{suffix}_st")];
            let sa = sdk_args(sproof, sproof.flags);
            run.send(&mut env, "settle_to_pool", &[eix::settle_to_pool(&d, &pa, &a.state, &a.vault, &st.bob_claim_auth, &fee_payer, &sa, &relayer).unwrap()])
                .expect("settle punished");
            assert_eq!(settled(&env, &t.state()).status, sdk::escrow::Status::Punished);
        }

        // F: top-level deposit; return data and PoolState through the SDK.
        let depp = &proofs["dep_b"];
        let da = sdk_args(depp, depp.flags);
        let depositor = sp(&key(seed::DEPOSITOR));
        let k = TransactKeys { depositor, depositor_signs: true, ..TransactKeys::payer_only(payer) };
        let sent = run.send(&mut env, "transact (deposit)", &[sdk::pool::transact_ix(&pa, &da, &k).unwrap()]).expect("deposit");
        let (leaf, root) = sdk::pool::parse_return_data(&pa.program_id, &sp(&sent.return_program), &sent.return_data).expect("return data");
        let ps = PoolState::decode(&env.data(&hp::pool_state())).expect("SDK decodes PoolState");
        assert_eq!((ps.current_root, ps.next_leaf_index), (root, leaf + 2));

        // Sync accumulator parity: replay the six prefix deposits from their
        // fixture data, then every SDK-sent transaction through the SDK tail
        // parser (top-level and CPI inner instructions).
        let mut head = sdk::mirror::ReplayHead::genesis();
        for name in hp::PREFIX {
            let pa_ = TransactArgs::decode(&proofs[name].data()).unwrap();
            let r = sdk::mirror::SyncRecord {
                slot: 0,
                signature: [0; 64],
                inserted: true,
                leaf_idx: head.next_leaf_index,
                cm_0: pa_.cm_0,
                cm_1: pa_.cm_1,
                nf_0: pa_.nf_0,
                nf_1: pa_.nf_1,
                ct_0: pa_.ct_0,
                ct_1: pa_.ct_1,
                acc_after: sdk::pool::sync_step(&head.acc, true, &pa_),
            };
            head.apply(&r).unwrap();
        }
        let mut inner_found = 0;
        for (bytes, inner, slot) in &run.txs {
            let (sl, sig, found) = sdk::mirror::tail::parse_transacts(&rpc_json(bytes, inner, *slot), &pa.program_id).expect("tail parse");
            inner_found += found.iter().filter(|f| matches!(f.location, sdk::pool::TransactLocation::Inner { .. })).count();
            sdk::mirror::tail::records_from(&mut head, sl, sig, &found).unwrap();
        }
        let ps = PoolState::decode(&env.data(&hp::pool_state())).unwrap();
        assert_eq!(head.acc, ps.sync_accumulator, "SDK tail replay reproduces PoolState.sync_accumulator");
        assert_eq!(head.next_leaf_index, ps.next_leaf_index);
        assert!(inner_found >= 4, "CPI transacts parsed from innerInstructions");
        report.push(format!(
            "bps {bps}: {} SDK transactions landed, {inner_found} CPI transact(s) parsed, accumulator parity OK; CU (used / requested): {}",
            run.txs.len(),
            run.cu_log.iter().map(|(k, (u, l))| format!("{k} {u}/{l}")).collect::<Vec<_>>().join(", ")
        ));
    }
}

fn v0_identity(report: &mut Vec<String>) -> Vec<Value> {
    let build = FeeBuild::Bps5;
    let d = dep(build);
    let mut env = Env::prefixed(build, Opts::default());
    let pa = pool_accts(&env);
    let alt_key = key(0x77);
    let addrs = hw::frozen_alt_addresses(build, &env.root_history());
    let alt = hw::install_alt(&mut env.svm, alt_key, &addrs);
    let sdk_alt = sm::LookupTable { key: sp(&alt_key), addresses: addrs.iter().map(sp).collect() };
    let sdk_frozen = eix::frozen_alt_addresses(&pa, &d);
    assert_eq!(sdk_alt.addresses, sdk_frozen, "SDK frozen ALT contents");
    let payer_kp = kp(seed::PAYER);
    let payer = sp(&payer_kp.pubkey());
    let sdk_key = |s: u8| ed25519_dalek::SigningKey::from_bytes(&[s; 32]);
    let mut rows = Vec::new();
    let mut check = |env: &mut Env, label: &str, sdk_ixs: Vec<sm::Instruction>, fee_payer_seed: u8, signer_seeds: &[u8], want: usize, with_alt: bool| {
        let bh = env.svm.latest_blockhash();
        let (sdk_tables, h_tables) = if with_alt { (vec![sdk_alt.clone()], vec![alt.clone()]) } else { (vec![], vec![]) };
        let msg = sm::Message::compile_v0(&sp(&kp(fee_payer_seed).pubkey()), &sdk_ixs, &sdk_tables, bh.to_bytes()).unwrap();
        let mut tx = sm::Transaction::unsigned(msg);
        let keys: Vec<ed25519_dalek::SigningKey> = signer_seeds.iter().map(|s| sdk_key(*s)).collect();
        tx.sign(&keys.iter().collect::<Vec<_>>()).unwrap();
        assert!(tx.is_fully_signed());
        let bytes = tx.serialize();
        let harness = hw::v0_tx(fee_payer_seed, &sdk_ixs.iter().map(to_sol).collect::<Vec<_>>(), &h_tables, bh);
        assert_eq!(bytes, bincode::serialize(&harness).unwrap(), "{label}: SDK v0 transaction is byte-identical to the harness");
        assert_eq!(bytes.len(), want, "{label}: CPI_INTERFACE.md Section 7 size");
        let vt: VersionedTransaction = bincode::deserialize(&bytes).unwrap();
        env.send_tx(vt).unwrap_or_else(|e| panic!("{label}: {:?} {}", e.err, e.logs.join("\n")));
        rows.push(json!({"label": label, "bytes": bytes.len()}));
    };
    let t = fixture_swap(0);
    let st = sdk_terms(&t);
    let a = st.addresses(&d.program_id);
    check(&mut env, "create_swap", vec![eix::create_swap(&d, &payer, &st, &a)], seed::PAYER, &[seed::PAYER], 548, false);
    let fa = sdk_args(&hp::proofs()["fund0"], hp::proofs()["fund0"].flags);
    check(&mut env, "fund_swap_from_pool", vec![eix::fund_swap_from_pool(&d, &pa, &payer, &a, &fa, &sp(&key(seed::RELAYER))).unwrap()], seed::PAYER, &[seed::PAYER], 876, true);
    let mut tp = fixture_swap(1);
    tp.alice_salt = [0x5e; 16];
    let stp = sdk_terms(&tp);
    let ap = stp.addresses(&d.program_id);
    check(&mut env, "open_swap_public", vec![eix::open_swap_public(&d, &payer, &stp, &ap)], seed::PAYER, &[seed::PAYER], 581, false);
    // settle_to_pool row: fixture swap 1 (its stipend funds Bob, who is winner and fee payer).
    let t1 = fixture_swap(1);
    let st1 = sdk_terms(&t1);
    let a1 = st1.addresses(&d.program_id);
    env.send(&[to_sol(&eix::create_swap(&d, &payer, &st1, &a1))]).expect("create t1");
    let fa1 = sdk_args(&hp::proofs()["fund1"], hp::proofs()["fund1"].flags);
    env.send(&[to_sol(&eix::fund_swap_from_pool(&d, &pa, &payer, &a1, &fa1, &sp(&key(seed::RELAYER))).unwrap())]).expect("fund t1");
    env.warp(t1.t0);
    env.send(&[to_sol(&eix::set_ready(&d, &st1, &a1))]).expect("set_ready");
    env.send(&[to_sol(&eix::claim(&d, &st1, &a1, &hex32(S_B_SECRET)))]).expect("claim");
    let sproof = &hp::proofs()["settle1"];
    let sa = sdk_args(sproof, sproof.flags);
    let bob = st1.bob_claim_auth;
    check(
        &mut env,
        "settle_to_pool (winner is fee_payer)",
        vec![eix::settle_to_pool(&d, &pa, &a1.state, &a1.vault, &bob, &bob, &sa, &sp(&key(seed::RELAYER))).unwrap()],
        seed::BOB,
        &[seed::BOB],
        879,
        true,
    );
    report.push("Tx v0: create_swap 548 B and open_swap_public 581 B (no table), fund_swap_from_pool 876 B and settle_to_pool 879 B (frozen table); byte-identical to the harness, all landed".to_string());
    rows
}

/// `M1-P2-01`: Measures real `set_ready` and `claim` CU consumption on the
/// frozen `parnote-escrow-ed25519` ELF with and without a max-90-byte `PNQ1`
/// SPL Memo v2 instruction (including worst-case low PDA bump + non-zero
/// `claim_stipend` transfer CPI to a 0-lamport fresh `bob_claim_auth`), and
/// asserts that the SDK constants `SET_READY_CU_LIMIT`,
/// `SET_READY_WITH_MEMO_CU_LIMIT`, `DEADLINE_IX_CU_LIMIT`, and
/// `DEADLINE_IX_WITH_MEMO_CU_LIMIT` execute cleanly with safe headroom.
fn measure_memo_cu(report: &mut Vec<String>) {
    use sdk::solana::{
        build::{TxParams, unsigned, unsigned_memo_with_fallback},
        compute_budget::{
            DEADLINE_IX_CU_LIMIT, DEADLINE_IX_WITH_MEMO_CU_LIMIT, SET_READY_CU_LIMIT,
            SET_READY_WITH_MEMO_CU_LIMIT,
        },
        pubkey::well_known,
    };
    use sdk::swap::oracle_memo::{OracleMemo, build_tick_grid};

    let build = FeeBuild::Bps5;
    let d = dep(build);
    let mut env = Env::prefixed(build, Opts::default());
    env.cu_limit = None;
    let payer_kp = kp(seed::PAYER);
    let payer = sp(&payer_kp.pubkey());
    let sdk_key = |s: u8| ed25519_dalek::SigningKey::from_bytes(&[s; 32]);

    // Use fresh 0-lamport bob_claim_auth accounts so set_ready executes the
    // full worst-case SystemProgram transfer + account creation CPI.
    let bob_seed_0: u8 = 0x91;
    let bob_seed_1: u8 = 0x92;
    let bob_addr_0 = kp(bob_seed_0).pubkey();
    let bob_addr_1 = kp(bob_seed_1).pubkey();
    assert_eq!(env.lamports(&bob_addr_0), 0);
    assert_eq!(env.lamports(&bob_addr_1), 0);

    // Find two swaps with non-zero claim_stipend, 44-char base58 state PDA
    // (for max 90-byte PNQ1 payload), and low PDA bumps.
    let mut swaps = Vec::new();
    let bob_addrs = [bob_addr_0, bob_addr_1];
    for salt_idx in 0u32..5_000 {
        let mut t = fixture_swap(1);
        t.alice_salt[0..4].copy_from_slice(&salt_idx.to_le_bytes());
        t.alice_salt[4] = 0xEE;
        t.bob = bob_addrs[swaps.len()];
        t.payout = 1_000_000_000;
        t.stipend = 5_000_000;
        t.t0 = env.now() + 3_600;
        t.t_ready_deadline = t.t0 + 7_200;
        t.t2 = t.t_ready_deadline + 1_800 + 86_400 + 600;
        let st = sdk_terms(&t);
        let a = st.addresses(&d.program_id);
        if a.state.to_base58().len() == 44 && a.vault_bump <= 250 && a.state_bump <= 250 {
            swaps.push((t, st, a));
            if swaps.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(swaps.len(), 2, "must find 2 low-bump 44-char-PDA stipend swaps");

    let max_tick = *build_tick_grid().last().unwrap();

    let open_swap = |env: &mut Env, st: &SwapTerms, a: &sdk::escrow::SwapAddresses| {
        let bh = env.svm.latest_blockhash().to_bytes();
        let mut tx = unsigned(
            &[eix::open_swap_public(&d, &payer, st, a)],
            &TxParams { fee_payer: payer, recent_blockhash: bh, cu_limit: 50_000, unit_price: 0, tables: vec![] },
        )
        .unwrap();
        tx.sign(&[&sdk_key(seed::PAYER)]).unwrap();
        let vt: VersionedTransaction = bincode::deserialize(&tx.serialize()).unwrap();
        env.send_tx(vt).unwrap();
    };

    // Swap 0: set_ready WITHOUT memo, claim WITHOUT memo
    let (t0, st0, a0) = &swaps[0];
    open_swap(&mut env, st0, a0);
    // Swap 1: set_ready WITH max-90-byte PNQ1 memo, claim WITH max-90-byte PNQ1 memo
    let (t1, st1, a1) = &swaps[1];
    open_swap(&mut env, st1, a1);

    env.warp(t0.t0);

    // 1. set_ready WITHOUT memo using SET_READY_CU_LIMIT (stipend transfer CPI to 0-lamport Bob)
    let bh = env.svm.latest_blockhash().to_bytes();
    let mut sr_plain = unsigned(
        &[eix::set_ready(&d, st0, a0)],
        &TxParams {
            fee_payer: payer,
            recent_blockhash: bh,
            cu_limit: SET_READY_CU_LIMIT,
            unit_price: 1_000,
            tables: vec![],
        },
    )
    .unwrap();
    sr_plain.sign(&[&sdk_key(seed::PAYER), &sdk_key(seed::ALICE)]).unwrap();
    let vt: VersionedTransaction = bincode::deserialize(&sr_plain.serialize()).unwrap();
    let cu_sr_plain = env.send_tx(vt).expect("set_ready plain under SET_READY_CU_LIMIT").cu;
    assert!(full(&env, &t0.state()).stipend_disbursed(), "stipend disbursed on plain set_ready");
    assert_eq!(env.lamports(&bob_addr_0), 5_000_000);
    assert!(cu_sr_plain <= SET_READY_CU_LIMIT as u64);

    // 2. set_ready WITH max-90-byte PNQ1 memo using SET_READY_WITH_MEMO_CU_LIMIT
    let max_memo_1 = OracleMemo::new("ABCDEFGH", a1.state, max_tick, max_tick).unwrap();
    assert_eq!(max_memo_1.encode().len(), 90, "max 90-byte PNQ1 payload");
    let memo_ix_1 = max_memo_1.to_instruction();
    assert_eq!(memo_ix_1.program_id, well_known::spl_memo_v2());
    let bh = env.svm.latest_blockhash().to_bytes();
    let (mut sr_memo, attached) = unsigned_memo_with_fallback(
        &eix::set_ready(&d, st1, a1),
        Some(&memo_ix_1),
        &TxParams {
            fee_payer: payer,
            recent_blockhash: bh,
            cu_limit: SET_READY_WITH_MEMO_CU_LIMIT,
            unit_price: 1_000,
            tables: vec![],
        },
    )
    .unwrap();
    assert!(attached);
    sr_memo.sign(&[&sdk_key(seed::PAYER), &sdk_key(seed::ALICE)]).unwrap();
    let vt: VersionedTransaction = bincode::deserialize(&sr_memo.serialize()).unwrap();
    let cu_sr_memo = env.send_tx(vt).expect("set_ready with 90B PNQ1 memo under SET_READY_WITH_MEMO_CU_LIMIT").cu;
    assert!(full(&env, &t1.state()).stipend_disbursed(), "stipend disbursed on memo set_ready");
    assert_eq!(env.lamports(&bob_addr_1), 5_000_000);
    assert!(cu_sr_memo <= SET_READY_WITH_MEMO_CU_LIMIT as u64);

    // 3. claim WITHOUT memo using DEADLINE_IX_CU_LIMIT
    let bh = env.svm.latest_blockhash().to_bytes();
    let mut cl_plain = unsigned(
        &[eix::claim(&d, st0, a0, &hex32(S_B_SECRET))],
        &TxParams {
            fee_payer: payer,
            recent_blockhash: bh,
            cu_limit: DEADLINE_IX_CU_LIMIT,
            unit_price: 1_000,
            tables: vec![],
        },
    )
    .unwrap();
    cl_plain.sign(&[&sdk_key(seed::PAYER), &sdk_key(bob_seed_0)]).unwrap();
    let vt: VersionedTransaction = bincode::deserialize(&cl_plain.serialize()).unwrap();
    let cu_cl_plain = env.send_tx(vt).expect("claim plain under DEADLINE_IX_CU_LIMIT").cu;
    assert!(cu_cl_plain <= DEADLINE_IX_CU_LIMIT as u64);

    // 4. claim WITH max-90-byte PNQ1 memo using DEADLINE_IX_WITH_MEMO_CU_LIMIT
    let bh = env.svm.latest_blockhash().to_bytes();
    let (mut cl_memo, attached) = unsigned_memo_with_fallback(
        &eix::claim(&d, st1, a1, &hex32(S_B_SECRET)),
        Some(&memo_ix_1),
        &TxParams {
            fee_payer: payer,
            recent_blockhash: bh,
            cu_limit: DEADLINE_IX_WITH_MEMO_CU_LIMIT,
            unit_price: 1_000,
            tables: vec![],
        },
    )
    .unwrap();
    assert!(attached);
    cl_memo.sign(&[&sdk_key(seed::PAYER), &sdk_key(bob_seed_1)]).unwrap();
    let vt: VersionedTransaction = bincode::deserialize(&cl_memo.serialize()).unwrap();
    let cu_cl_memo = env.send_tx(vt).expect("claim with 90B PNQ1 memo under DEADLINE_IX_WITH_MEMO_CU_LIMIT").cu;
    assert!(cu_cl_memo <= DEADLINE_IX_WITH_MEMO_CU_LIMIT as u64);

    assert!(cu_sr_plain * 2 <= SET_READY_CU_LIMIT as u64, "SET_READY_CU_LIMIT headroom");
    assert!(cu_sr_memo * 2 <= SET_READY_WITH_MEMO_CU_LIMIT as u64, "SET_READY_WITH_MEMO_CU_LIMIT headroom");
    assert!(cu_cl_plain * 2 <= DEADLINE_IX_CU_LIMIT as u64, "DEADLINE_IX_CU_LIMIT headroom");
    assert!(cu_cl_memo * 2 <= DEADLINE_IX_WITH_MEMO_CU_LIMIT as u64, "DEADLINE_IX_WITH_MEMO_CU_LIMIT headroom");

    report.push(format!(
        "M1-P2-01 measured CU (bump={}/{}, 0-lamport bob stipend=5_000_000, 90B PNQ1): set_ready plain={}/{} memo={}/{}, claim plain={}/{} memo={}/{}",
        a1.state_bump,
        a1.vault_bump,
        cu_sr_plain,
        SET_READY_CU_LIMIT,
        cu_sr_memo,
        SET_READY_WITH_MEMO_CU_LIMIT,
        cu_cl_plain,
        DEADLINE_IX_CU_LIMIT,
        cu_cl_memo,
        DEADLINE_IX_WITH_MEMO_CU_LIMIT
    ));
}


/// SDK-proved deposit and withdrawal on the pool ELF (`--features prove`).
#[cfg(feature = "prove")]
fn proved_flow(report: &mut Vec<String>) {
    use parnote_sdk_core::{
        crypto::merkle::MerkleTree,
        keys::WalletRoot,
        mirror::roots::select_root,
        note::{self, encryption},
        pool::ExtInputs,
        prover::{Prover, ProverKey, WitnessGenerator, pins, witness::{InputSlot, OutputSlot, TransactWitness}, witnesscalc::CircomWitnessCalc},
    };
    let Some(dir) = std::env::var_os("PARNOTE_PROVER_ARTIFACTS") else {
        report.push("SDK-proved flow: SKIPPED (PARNOTE_PROVER_ARTIFACTS unset)".into());
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let prover = Prover::new(ProverKey::from_bytes_pinned(&std::fs::read(dir.join("transact_pk.ark")).unwrap(), &pins::DEVNET_PK_ARK_SHA256).unwrap()).unwrap();
    let wgen = CircomWitnessCalc::new_pinned(std::fs::read(dir.join("transact.wcd")).unwrap(), &pins::DEVNET_WCD_SHA256).unwrap();
    let mut env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    env.cu_limit = None;
    let mut run = Runner { txs: Vec::new(), cu_log: BTreeMap::new() };
    let pa = pool_accts(&env);
    let program = pa.program_id;
    // Rebuild the tree from the six prefix deposits.
    let mut tree = MerkleTree::new();
    for name in hp::PREFIX {
        let a = TransactArgs::decode(&hp::proofs()[name].data()).unwrap();
        tree.insert_pair(a.cm_0, a.cm_1).unwrap();
    }
    let ps = PoolState::decode(&env.data(&hp::pool_state())).unwrap();
    assert_eq!(tree.root(), ps.current_root, "SDK tree root equals PoolState.current_root");
    let wallet = WalletRoot::from_bytes([0x5a; 64]);
    let vs = wallet.note_view_secret();
    let vp = encryption::view_public(&vs);
    let keys: Vec<(u32, [u8; 32])> = (0..4).map(|j| (j, note::owner_pk(&wallet.pool_sk(j).unwrap()).unwrap())).collect();
    let mut rng = parnote_sdk_core::platform::native::OsRng;
    let sol = 1_000_000_000u64;
    let blind = |i: u8| { let mut b = [0u8; 32]; b[30] = 0x77; b[31] = i; b };

    // 1. Deposit 2.5 SOL into two notes (dummy inputs).
    let depositor = sp(&key(seed::DEPOSITOR));
    let outs = [OutputSlot { amount: 2 * sol, owner_pk: keys[0].1, blind: blind(1) }, OutputSlot { amount: sol / 2, owner_pk: keys[1].1, blind: blind(2) }];
    let ct0 = encryption::encrypt(&mut rng, &vp, outs[0].amount, &outs[0].blind).unwrap();
    let ct1 = encryption::encrypt(&mut rng, &vp, outs[1].amount, &outs[1].blind).unwrap();
    let ext = sdk::pool::ext_hash(&ExtInputs { program_id: &program, flags: 0, depositor: &depositor, recipient: &depositor, fee_recipient: &depositor, adapter_data_hash: None, public_in: 5 * sol / 2, public_out: 0, fee: 0, ct_0: &ct0, ct_1: &ct1 }).unwrap();
    let (root, root_index) = select_root(&tree.root(), &ps, None).unwrap();
    let w = TransactWitness::build(root, [InputSlot::Dummy { nonce: blind(0xd1) }, InputSlot::Dummy { nonce: blind(0xd2) }], outs, false, 5 * sol / 2, 0, 0, ext).unwrap();
    let proof = prover.prove(&wgen.generate(&w.to_circom_json()).unwrap(), &w.publics, &mut rng).unwrap();
    let args = TransactArgs { proof, root, nf_0: w.publics[1], nf_1: w.publics[2], cm_0: w.publics[3], cm_1: w.publics[4], public_in: 5 * sol / 2, public_out: 0, fee: 0, root_index, flags: 0, ct_0: ct0, ct_1: ct1, adapter_data_hash: None };
    let k = TransactKeys { depositor, depositor_signs: true, ..TransactKeys::payer_only(sp(&key(seed::PAYER))) };
    let sent = run.send(&mut env, "transact (SDK-proved deposit)", &[sdk::pool::transact_ix(&pa, &args, &k).unwrap()]).expect("SDK-proved deposit lands on the ELF");
    let (leaf, new_root) = sdk::pool::parse_return_data(&program, &sp(&sent.return_program), &sent.return_data).unwrap();
    let (l2, r2) = tree.insert_pair(args.cm_0, args.cm_1).unwrap();
    assert_eq!((leaf, new_root), (l2, r2), "SDK tree follows the ELF");
    // The wallet finds its notes by scanning the transaction's ciphertexts.
    let n0 = note::scan_output(&vs, &keys, &args.cm_0, &args.ct_0, leaf).expect("scan finds note 0");
    let n1 = note::scan_output(&vs, &keys, &args.cm_1, &args.ct_1, leaf + 1).expect("scan finds note 1");
    assert_eq!((n0.key_index, n0.opening.amount, n1.key_index), (0, 2 * sol, 1));

    // 2. A later slot: withdraw 1.5 SOL from note 0 (real Merkle path, real nullifier).
    env.warp(env.now() + 60);
    let ps = PoolState::decode(&env.data(&hp::pool_state())).unwrap();
    let (root, root_index) = select_root(&tree.root(), &ps, None).unwrap();
    let recipient = sp(&key(seed::RECIPIENT));
    let change = OutputSlot { amount: sol / 2, owner_pk: keys[2].1, blind: blind(3) };
    let zero = OutputSlot { amount: 0, owner_pk: keys[3].1, blind: blind(4) };
    let ct0 = encryption::encrypt(&mut rng, &vp, change.amount, &change.blind).unwrap();
    let ct1 = encryption::filler(&mut rng);
    let ext = sdk::pool::ext_hash(&ExtInputs { program_id: &program, flags: 0, depositor: &recipient, recipient: &recipient, fee_recipient: &recipient, adapter_data_hash: None, public_in: 0, public_out: 3 * sol / 2, fee: 0, ct_0: &ct0, ct_1: &ct1 }).unwrap();
    let sk0 = *wallet.pool_sk(0).unwrap();
    let w = TransactWitness::build(root, [InputSlot::Real { amount: 2 * sol, sk: sk0, blind: blind(1), leaf_index: n0.leaf_index, path: tree.path(n0.leaf_index).unwrap() }, InputSlot::Dummy { nonce: blind(0xd3) }], [change, zero], false, 0, 3 * sol / 2, 0, ext).unwrap();
    let proof = prover.prove(&wgen.generate(&w.to_circom_json()).unwrap(), &w.publics, &mut rng).unwrap();
    let args = TransactArgs { proof, root, nf_0: w.publics[1], nf_1: w.publics[2], cm_0: w.publics[3], cm_1: w.publics[4], public_in: 0, public_out: 3 * sol / 2, fee: 0, root_index, flags: 0, ct_0: ct0, ct_1: ct1, adapter_data_hash: None };
    let k = TransactKeys { recipient, ..TransactKeys::payer_only(sp(&key(seed::PAYER))) };
    let bal = env.lamports(&key(seed::RECIPIENT));
    run.send(&mut env, "transact (SDK-proved withdrawal)", &[sdk::pool::transact_ix(&pa, &args, &k).unwrap()]).expect("SDK-proved withdrawal lands on the ELF");
    assert_eq!(env.lamports(&key(seed::RECIPIENT)), bal + 3 * sol / 2);
    let nf_pda = sdk::pool::nullifier_pda(&program, &args.nf_0).0;
    assert_eq!(sp(&env.owner(&Address::new_from_array(nf_pda.0))), program, "nullifier PDA created at the SDK-derived address");
    // Replaying the same proof is a double spend.
    env.warp(env.now() + 60);
    let r = run.send(&mut env, "transact (replay)", &[sdk::pool::transact_ix(&pa, &args, &k).unwrap()]);
    assert!(r.is_err(), "replayed SDK proof rejected");
    report.push(format!("SDK-proved flow on the pool ELF: deposit {} CU, withdrawal {} CU (native prover, devnet key), notes found by scanning, replay rejected", run.cu_log["transact (SDK-proved deposit)"].0, run.cu_log["transact (SDK-proved withdrawal)"].0));
}

fn main() {
    let target = parnote_litesvm_tests::consts::solana_target();
    let mut elf_lens = Vec::new();
    for (rel, want) in ELF_PINS {
        let b = std::fs::read(target.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let got = sdk::hex::encode(&Sha256::digest(&b));
        assert_eq!(got, want, "{rel}: ELF is not the pinned v2.3 build");
        // C-P1-1: the SDK pin check over a ProgramData account holding this exact
        // .so (which ends in zero bytes) plus --max-len slack equals the file hash.
        let mut pd = 3u32.to_le_bytes().to_vec();
        pd.extend_from_slice(&1u64.to_le_bytes());
        pd.push(0);
        pd.extend_from_slice(&[0u8; 32]);
        pd.extend_from_slice(&b);
        pd.extend_from_slice(&vec![0u8; 8_192]);
        let p = sdk::pins::parse_program_data(&pd, b.len() as u32).expect("pin parse");
        assert_eq!(sdk::hex::encode(&p.elf_sha256), want, "{rel}: SDK ProgramData pin equals the file hash");
        assert_eq!(b.last(), Some(&0u8), "{rel}: the SBF ELF ends in zero bytes");
        elf_lens.push(b.len());
        println!("ELF {rel}: {got} ({} bytes, pinned; SDK ProgramData pin check passes)", b.len());
    }
    let mut g = Golden::default();
    static_identity(&mut g);
    println!("static wire identity: {} instructions, SDK == Gate 2 harness", g.checked);
    let mut report = Vec::new();
    lifecycles(&mut report);
    let v0 = v0_identity(&mut report);
    measure_memo_cu(&mut report);
    #[cfg(feature = "prove")]
    proved_flow(&mut report);
    for r in &report {
        println!("{r}");
    }
    let out = json!({
        "description": "parnote-sdk-core instruction encoders, verified equal to the LiteSVM harness and executed on the Track 1 RC ELFs by sdk/conformance/litesvm-elf",
        "elf_sha256": ELF_PINS.iter().zip(&elf_lens).map(|((p, h), l)| json!({"path": p, "sha256": h, "elf_len": l})).collect::<Vec<_>>(),
        "escrow_program_id": sp(&escrow_id()).to_base58(),
        "pool_program_id": sp(&pool_id()).to_base58(),
        "instructions": g.entries,
        "v0_sizes": v0,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../parnote-sdk-core/tests/fixtures/elf_conformance.json");
    std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    println!("wrote {path}");
    println!("PASS");
}
