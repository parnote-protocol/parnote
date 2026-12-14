// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seed-only recovery (`ESCROW_ED25519.md` Section 11) with zero local WAL:
//! gap-limit scan over `gpa` endpoints with `dataSize = 400 / 220` and the
//! `memcmp` offsets `40 / 72` and `24 / 56`, strict layout decoding (settled
//! `vault_settled` checked by bitmask with bit 0 preserved), `(role, status)`
//! dispatch and the full key checks of the sweep branch.

mod common;

use std::cell::RefCell;

use common::TestRng;
use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    crypto::ed25519::{SwapRole, SwapScalars, mul_base, split_sum, view_key},
    escrow::{AssetChainTag, Status, SwapTerms},
    escrow::{ix::EscrowDeployment, state::EscrowState},
    keys::{WalletRoot, address},
    platform::{HttpResponse, HttpTransport, ManualClock, MemWal, TransportError, block_on},
    rpc::{Caps, Endpoint, Router, RouterConfig, quorum::base64_encode},
    solana::Pubkey,
    swap::{
        Action, Observation, QuorumObs, Role, SessionParams, SwapSession,
        recovery::{self, Plan},
        rules::Clocks,
    },
    wallet::cryptonote::StdAddress,
};
use serde_json::{Value, json};

const PROGRAM: Pubkey = Pubkey([0x78; 32]);

fn root(label: &str) -> WalletRoot {
    use sha2::{Digest, Sha512};
    WalletRoot::from_bytes(Sha512::digest(label.as_bytes()).into())
}

fn scalars(r: &WalletRoot, role: SwapRole, salt: &[u8; 16]) -> SwapScalars {
    SwapScalars::derive(role, &r.swap_seed().0, &PROGRAM.0, salt).unwrap()
}

/// Independent encoders of the two layouts, written from Section 8.
fn full_layout(t: &SwapTerms, status: u8, flags: u8, tcd: i64, revealed: [u8; 32]) -> Vec<u8> {
    let a = t.addresses(&PROGRAM);
    let mut d = vec![0u8; 400];
    d[0] = 1;
    d[1] = 3;
    d[2] = status;
    d[3] = flags;
    d[4] = a.state_bump;
    d[5] = a.vault_bump;
    d[8..40].copy_from_slice(&a.terms_hash);
    d[40..72].copy_from_slice(&t.alice_refund_auth.0);
    d[72..104].copy_from_slice(&t.bob_claim_auth.0);
    d[104..136].copy_from_slice(&t.S_a);
    d[136..168].copy_from_slice(&t.S_b);
    d[168..200].copy_from_slice(&t.U_a);
    d[200..232].copy_from_slice(&t.U_b);
    d[232..248].copy_from_slice(&t.alice_salt);
    d[248..264].copy_from_slice(&t.bob_salt);
    d[264..272].copy_from_slice(&t.zeph_height_hint.to_le_bytes());
    d[272..280].copy_from_slice(&t.payout_amount.to_le_bytes());
    d[288..296].copy_from_slice(&t.claim_stipend.to_le_bytes());
    d[296..304].copy_from_slice(&(t.t0 - 4_000).to_le_bytes());
    d[304..312].copy_from_slice(&t.t0.to_le_bytes());
    d[312..320].copy_from_slice(&t.t_ready_deadline.to_le_bytes());
    d[320..328].copy_from_slice(&t.t2.to_le_bytes());
    d[328..332].copy_from_slice(&t.claim_window.to_le_bytes());
    d[332..336].copy_from_slice(&t.integrator_id.to_le_bytes());
    d[336..344].copy_from_slice(&tcd.to_le_bytes());
    d[344..376].copy_from_slice(&revealed);
    d[384..400].copy_from_slice(&t.asset_chain_tag.0);
    d
}

fn settled_layout(t: &SwapTerms, status: u8, flags: u8, revealed: [u8; 32]) -> Vec<u8> {
    let a = t.addresses(&PROGRAM);
    let mut d = vec![0u8; 220];
    d[0] = 2;
    d[1] = 3;
    d[2] = status;
    d[3] = flags;
    d[4] = a.state_bump;
    d[5] = a.vault_bump;
    d[8..16].copy_from_slice(&1_900_100_000i64.to_le_bytes());
    d[16..24].copy_from_slice(&t.zeph_height_hint.to_le_bytes());
    d[24..56].copy_from_slice(&t.alice_refund_auth.0);
    d[56..88].copy_from_slice(&t.bob_claim_auth.0);
    let (salt, cu, cs) = if status == 3 { (t.alice_salt, t.U_b, t.S_b) } else { (t.bob_salt, t.U_a, t.S_a) };
    d[88..104].copy_from_slice(&salt);
    d[104..136].copy_from_slice(&cu);
    d[136..168].copy_from_slice(&revealed);
    d[168..184].copy_from_slice(&t.asset_chain_tag.0);
    d[184..216].copy_from_slice(&cs);
    d[216..220].copy_from_slice(&t.integrator_id.to_le_bytes());
    d
}

fn terms(ra: &WalletRoot, rb: &WalletRoot, ai: u32, bi: u32, n: u8, tag: &str) -> SwapTerms {
    let (sa, sb) = ([0xa0 + n; 16], [0xb0 + n; 16]);
    let (a, b) = (scalars(ra, SwapRole::Alice, &sa), scalars(rb, SwapRole::Bob, &sb));
    SwapTerms {
        asset_chain_tag: AssetChainTag::new(tag).unwrap(),
        alice_refund_auth: address(&ra.alice_refund_auth(ai)),
        bob_claim_auth: address(&rb.bob_claim_auth(bi)),
        S_a: a.spend_pub(),
        S_b: b.spend_pub(),
        U_a: a.view_pub(),
        U_b: b.view_pub(),
        alice_salt: sa,
        bob_salt: sb,
        zeph_height_hint: 600_000 + n as u64,
        payout_amount: 2_000_000_000,
        claim_stipend: 3_000_000,
        target_amount: 9_000_000_000_000,
        t0: 1_900_000_000,
        t_ready_deadline: 1_900_007_200,
        t2: 1_900_020_000,
        claim_window: 1_800,
        target_min_conf: 30,
        // Odd swap numbers carry a non-zero opaque integrator id (high bit set),
        // even ones none: recovery must find and decode both.
        integrator_id: if n % 2 == 1 { 0x8000_0000 | u32::from(n) } else { 0 },
    }
}

const OP_A: &str = "https://rpc.op-a.example";
const OP_B: &str = "https://rpc.op-b.example2";

/// Two independent RPC operators over one chain: real `getProgramAccounts`
/// filter semantics, `getSignaturesForAddress` from a history set (history
/// survives account closure), and `getMultipleAccounts` for quorum re-reads.
/// Operator B can censor (omit every account) or fabricate one extra account.
struct Gpa {
    accounts: Vec<(Pubkey, Pubkey, Vec<u8>)>,
    /// Keys with finalized signature history (used indices, closed swaps included).
    history: std::collections::BTreeSet<Pubkey>,
    censor_b: bool,
    fabricate_b: Option<(Pubkey, Pubkey, Vec<u8>)>,
    /// R2-N-P2-06: operator A returns poisoned account data for real pubkeys.
    poison_a: bool,
    /// R2-N-P2-06: operator A returns malformed non-array JSON for `getProgramAccounts`.
    malformed_a: bool,
    /// R3-C-P2-1: operator B ignores `memcmp` filters and replays all size-matching accounts.
    ignore_memcmp_b: bool,
    /// R3-F-P2-01: operator B returns HTTP 503 on `getMultipleAccounts`.
    gma_503_b: bool,
    /// R3-F-P2-01: operator B returns `null` for all accounts on `getMultipleAccounts`.
    gma_null_b: bool,
    queries: RefCell<usize>,
    sig_queries: RefCell<usize>,
}

impl Gpa {
    fn new(accounts: Vec<(Pubkey, Pubkey, Vec<u8>)>, history: std::collections::BTreeSet<Pubkey>) -> Self {
        Gpa {
            accounts,
            history,
            censor_b: false,
            fabricate_b: None,
            poison_a: false,
            malformed_a: false,
            ignore_memcmp_b: false,
            gma_503_b: false,
            gma_null_b: false,
            queries: RefCell::new(0),
            sig_queries: RefCell::new(0),
        }
    }
}

fn reply(result: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status: 200,
        retry_after_s: None,
        body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
    })
}

fn acc_json(owner: &Pubkey, d: &[u8]) -> Value {
    json!({"data": [base64_encode(d), "base64"], "owner": owner.to_base58(), "lamports": 3_000_000})
}

impl HttpTransport for &Gpa {
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let v: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(v["params"][1]["commitment"], "finalized");
        match v["method"].as_str().unwrap() {
            "getProgramAccounts" => {
                *self.queries.borrow_mut() += 1;
                if url == OP_A && self.malformed_a {
                    return reply(json!({"not": "an array"}));
                }
                let program = Pubkey::from_base58(v["params"][0].as_str().unwrap()).unwrap();
                let filters = v["params"][1]["filters"].as_array().unwrap();
                let size = filters[0]["dataSize"].as_u64().unwrap() as usize;
                let off = filters[1]["memcmp"]["offset"].as_u64().unwrap() as usize;
                let bytes = bs58::decode(filters[1]["memcmp"]["bytes"].as_str().unwrap()).into_vec().unwrap();
                let mut set: Vec<&(Pubkey, Pubkey, Vec<u8>)> = self.accounts.iter().collect();
                if url == OP_B {
                    if self.censor_b {
                        set.clear();
                    }
                    if let Some(f) = &self.fabricate_b {
                        set.push(f);
                    }
                }
                let res: Vec<Value> = set
                    .into_iter()
                    .filter(|(_, owner, d)| {
                        let memcmp_ok =
                            (url == OP_B && self.ignore_memcmp_b) || d.get(off..off + bytes.len()) == Some(&bytes[..]);
                        *owner == program && d.len() == size && memcmp_ok
                    })
                    .map(|(k, owner, d)| {
                        if url == OP_A && self.poison_a {
                            // Hostile operator A returns the real pubkey `k` with poisoned owner & zero data.
                            json!({"pubkey": k.to_base58(), "account": acc_json(&Pubkey([0; 32]), &[0u8; 4])})
                        } else {
                            json!({"pubkey": k.to_base58(), "account": acc_json(owner, d)})
                        }
                    })
                    .collect();
                reply(json!(res))
            }
            "getSignaturesForAddress" => {
                *self.sig_queries.borrow_mut() += 1;
                let k = Pubkey::from_base58(v["params"][0].as_str().unwrap()).unwrap();
                let censored = url == OP_B && self.censor_b;
                reply(if self.history.contains(&k) && !censored {
                    json!([{"signature": "s", "slot": 1, "err": null}])
                } else {
                    json!([])
                })
            }
            "getMultipleAccounts" => {
                if url == OP_B && self.gma_503_b {
                    return Ok(HttpResponse { status: 503, retry_after_s: None, body: vec![] });
                }
                let keys = v["params"][0].as_array().unwrap();
                let vals: Vec<Value> = keys
                    .iter()
                    .map(|k| {
                        if url == OP_B && self.gma_null_b {
                            return Value::Null;
                        }
                        let k = Pubkey::from_base58(k.as_str().unwrap()).unwrap();
                        self.accounts.iter().find(|a| a.0 == k).map_or(Value::Null, |(_, o, d)| acc_json(o, d))
                    })
                    .collect();
                reply(json!({"context": {"slot": 1_000}, "value": vals}))
            }
            m => panic!("unexpected method {m}"),
        }
    }
}

/// Realistic Solana `getSignaturesForAddress` history: inserts an authority key
/// ONLY when an instruction actually included it in the Solana transaction
/// account list (never from `SwapTermsV3` instruction data / `Account.data`!).
/// - `open_swap_public`, `create_swap`, `fund_swap_from_pool`: neither key.
/// - `set_ready` (`flags & 0x01 != 0`): both `alice_refund_auth` and `bob_claim_auth`.
/// - `refund(s_a)` (from `Open`): `alice_refund_auth` only (NOT `bob_claim_auth`!).
/// - `claim`, `punish`, `cancel_mutual`: includes `bob_claim_auth` (and `alice_refund_auth` for `cancel_mutual`).
fn history_of(accounts: &[(Pubkey, Pubkey, Vec<u8>)]) -> std::collections::BTreeSet<Pubkey> {
    let mut h = std::collections::BTreeSet::new();
    for (_, owner, d) in accounts {
        if *owner != PROGRAM {
            continue;
        }
        let Ok(state) = EscrowState::decode(d) else { continue };
        let (status, flags, alice, bob) = match state {
            EscrowState::Full(f) => (f.status, f.flags, f.alice_refund_auth, f.bob_claim_auth),
            EscrowState::Settled(s) => (s.status, s.flags, s.alice_refund_auth, s.bob_claim_auth),
            _ => continue,
        };
        if (flags & 0x01) != 0 {
            // `set_ready` included both authority keys.
            h.insert(alice);
            h.insert(bob);
        }
        match status {
            Status::Unfunded | Status::Open => {
                // Neither authority key appeared in any Solana instruction account list.
            }
            Status::Ready => {
                h.insert(alice);
                h.insert(bob);
            }
            Status::Claimed | Status::Punished => {
                h.insert(bob);
            }
            Status::Refunded => {
                // `refund(s_a)` and Alice-won `settle_*` only include `alice_refund_auth`.
                h.insert(alice);
            }
            Status::Cancelled => {
                h.insert(alice);
                h.insert(bob);
            }
            _ => {}
        }
    }
    h
}

fn two_operator_router(gpa: &Gpa) -> Router<&Gpa, ManualClock> {
    let tags = &["gpa", "bulk", "quorum"];
    let eps = vec![
        Endpoint::new(OP_A, "op-a", Caps::parse(tags).unwrap(), 10_000),
        Endpoint::new(OP_B, "op-b", Caps::parse(tags).unwrap(), 10_000),
    ];
    Router::new(gpa, ManualClock::new(0), eps, RouterConfig::default()).unwrap()
}

#[test]
fn seed_only_recovery_restores_active_and_settled_swaps_without_a_wal() {
    let (ra, rb) = (root("recover-alice"), root("recover-bob"));
    let s1 = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH); // settled Claimed, flags 0x03
    let s2 = terms(&ra, &rb, 1, 3, 2, AssetChainTag::ZEPHYR_ZPH); // full Ready
    let s3 = terms(&ra, &rb, 2, 1, 3, AssetChainTag::ZEPHYR_ZPH); // settled Refunded, flags 0x02
    let s4 = terms(&ra, &rb, 5, 2, 4, AssetChainTag::ZEPHYR_ZPH); // full Claimed, not settled
    let s5 = terms(&ra, &rb, 6, 4, 5, AssetChainTag::MONERO_XMR); // unknown-to-this-SDK chain
    let s_b1 = scalars(&rb, SwapRole::Bob, &s1.bob_salt).s.to_bytes();
    let s_a3 = scalars(&ra, SwapRole::Alice, &s3.alice_salt).s.to_bytes();
    let s_b4 = scalars(&rb, SwapRole::Bob, &s4.bob_salt).s.to_bytes();
    let mut accounts = vec![
        (s1.addresses(&PROGRAM).state, PROGRAM, settled_layout(&s1, 3, 0x03, s_b1)),
        (s2.addresses(&PROGRAM).state, PROGRAM, full_layout(&s2, 2, 0x01, s2.t0 + 600 + 1_800, [0; 32])),
        (s3.addresses(&PROGRAM).state, PROGRAM, settled_layout(&s3, 4, 0x02, s_a3)),
        (s4.addresses(&PROGRAM).state, PROGRAM, full_layout(&s4, 3, 0x01, s4.t0 + 2_400, s_b4)),
        (s5.addresses(&PROGRAM).state, PROGRAM, full_layout(&s5, 1, 0x00, 0, [0; 32])),
    ];
    // Decoys: wrong owner, corrupt reserved bytes, settled flags without bit 1.
    let mut decoy = full_layout(&s2, 2, 0x01, 1, [0; 32]);
    accounts.push((Pubkey([0xde; 32]), Pubkey([0x99; 32]), decoy.clone()));
    decoy[6] = 1;
    accounts.push((Pubkey([0xdf; 32]), PROGRAM, decoy));
    accounts.push((Pubkey([0xe0; 32]), PROGRAM, settled_layout(&s1, 3, 0x01, s_b1)));
    let history = history_of(&accounts);
    let mut gpa = Gpa::new(accounts, history);
    // C-P1-8 / F-P1-06: operator B censors everything; the union with A still finds every swap.
    gpa.censor_b = true;
    let gpa = gpa;
    let router = two_operator_router(&gpa);

    // Alice, from her seed alone (indices 3 and 4 are unused: found across the gap).
    let found = block_on(recovery::scan(&router, &PROGRAM, &ra, Some(20))).unwrap();
    let idx: Vec<(u32, Status)> = found.iter().map(|f| (f.key_index, f.state.status())).collect();
    assert!(found.iter().all(|f| f.role == Role::Alice));
    assert_eq!(
        idx,
        vec![(0, Status::Claimed), (1, Status::Ready), (2, Status::Refunded), (5, Status::Claimed), (6, Status::Open)]
    );
    match &found[0].state {
        EscrowState::Settled(s) => assert_eq!(s.flags, 0x03, "bit 0 stipend_disbursed preserved next to vault_settled"),
        _ => panic!("220-byte layout"),
    }
    // The opaque integrator_id is decoded from both layouts (settled s1, full s2).
    assert_eq!(found[0].state.integrator_id(), s1.integrator_id);
    assert_eq!(found[1].state.integrator_id(), s2.integrator_id);
    assert!(s1.integrator_id != 0 && s2.integrator_id == 0);
    let mut sweeps = 0;
    for f in &found {
        let plan = recovery::plan(f, &ra, &PROGRAM, "alice-receive");
        match (f.key_index, plan) {
            (0, Ok(Plan::Sweep(req))) | (5, Ok(Plan::Sweep(req))) => {
                let t = if f.key_index == 0 { &s1 } else { &s4 };
                let s_sum = split_sum(&t.S_a, &t.S_b).unwrap();
                assert_eq!(mul_base(&req.spend_key), s_sum, "s * G == S");
                let a = scalars(&ra, SwapRole::Alice, &t.alice_salt);
                let b = scalars(&rb, SwapRole::Bob, &t.bob_salt);
                assert_eq!(req.spend_key, a.s + b.s, "sweep key = s_a + s_b mod l");
                let v_bob = view_key(&b.u, &t.U_a, &t.U_a, &t.U_b).unwrap();
                assert_eq!(req.view_key, v_bob, "both parties derive the same v");
                let d = StdAddress::decode(&req.split.address).unwrap();
                assert_eq!((d.spend, d.view), (s_sum, mul_base(&v_bob)));
                assert_eq!(req.restore_height, t.zeph_height_hint - 10);
                assert_eq!(req.asset_type, "ZPH");
                sweeps += 1;
            }
            (1, Ok(Plan::Live { role: Role::Alice, status: Status::Ready, own_spend_ok: true })) => {}
            (2, Ok(Plan::Nothing)) => {}
            (6, Err(e)) => assert!(e.to_string().contains("never guesses"), "unknown chain aborts: {e}"),
            (i, p) => panic!("unexpected plan for index {i}: {p:?}"),
        }
    }
    assert_eq!(sweeps, 2);

    // Bob, from his seed alone.
    let found = block_on(recovery::scan(&router, &PROGRAM, &rb, None)).unwrap();
    let idx: Vec<(u32, Status)> = found.iter().map(|f| (f.key_index, f.state.status())).collect();
    assert_eq!(
        idx,
        vec![(0, Status::Claimed), (1, Status::Refunded), (2, Status::Claimed), (3, Status::Ready), (4, Status::Open)]
    );
    for f in &found {
        match (f.key_index, recovery::plan(f, &rb, &PROGRAM, "bob-receive")) {
            (0, Ok(Plan::Nothing)) => {}
            (1, Ok(Plan::Sweep(req))) => {
                let s_sum = split_sum(&s3.S_a, &s3.S_b).unwrap();
                assert_eq!(mul_base(&req.spend_key), s_sum);
                assert_eq!(req.destination, "bob-receive");
            }
            (2, Ok(Plan::Settle)) => {}
            (3, Ok(Plan::Live { role: Role::Bob, status: Status::Ready, own_spend_ok: true })) => {}
            (4, Err(_)) => {}
            (i, p) => panic!("unexpected Bob plan for index {i}: {p:?}"),
        }
    }
    // A wrong seed finds nothing and stops cleanly at the gap limit (5 indices * 2 roles * 2 layouts * 2 ops = 40 gpa calls).
    let q0 = *gpa.queries.borrow();
    assert!(block_on(recovery::scan(&router, &PROGRAM, &root("stranger"), Some(5))).unwrap().is_empty());
    assert_eq!(*gpa.queries.borrow() - q0, 40, "stops after gap_limit unused indices per role");
}

/// R2-C-P0-1 / R2-F-P1-01: seed-only recovery MUST find `Unfunded`, `Open`,
/// and Bob's `Open -> Refunded -> Settled` (`flags = 0x02`) swaps with ZERO
/// Solana signature history on the authority keys, and still scan past `> gap_limit`
/// closed swaps to reach a subsequent `Open` swap.
#[test]
fn recovery_finds_unfunded_open_and_bob_open_refunded_without_signature_history() {
    let (ra, rb) = (root("r2-p0-alice"), root("r2-p0-bob"));
    let unfunded = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH); // status 7 = Unfunded
    let open = terms(&ra, &rb, 1, 1, 2, AssetChainTag::ZEPHYR_ZPH); // status 1 = Open
    let bob_refunded = terms(&ra, &rb, 2, 2, 3, AssetChainTag::ZEPHYR_ZPH); // Open -> Refunded -> Settled, flags 0x02
    let s_a = scalars(&ra, SwapRole::Alice, &bob_refunded.alice_salt).s.to_bytes();
    let accounts = vec![
        (unfunded.addresses(&PROGRAM).state, PROGRAM, full_layout(&unfunded, 7, 0x00, 0, [0; 32])),
        (open.addresses(&PROGRAM).state, PROGRAM, full_layout(&open, 1, 0x00, 0, [0; 32])),
        (bob_refunded.addresses(&PROGRAM).state, PROGRAM, settled_layout(&bob_refunded, 4, 0x02, s_a)),
    ];
    // Realistic Solana history: empty for Unfunded/Open (both roles) and empty for Bob on Open->Refunded->Settled!
    let history = history_of(&accounts);
    assert!(!history.contains(&unfunded.alice_refund_auth));
    assert!(!history.contains(&open.alice_refund_auth));
    assert!(!history.contains(&open.bob_claim_auth));
    assert!(!history.contains(&bob_refunded.bob_claim_auth));
    let gpa = Gpa::new(accounts, history);
    let router = two_operator_router(&gpa);

    let found_a = block_on(recovery::scan(&router, &PROGRAM, &ra, Some(5))).unwrap();
    let idx_a: Vec<(u32, Status)> = found_a.iter().map(|f| (f.key_index, f.state.status())).collect();
    assert_eq!(idx_a, vec![(0, Status::Unfunded), (1, Status::Open), (2, Status::Refunded)]);

    let found_b = block_on(recovery::scan(&router, &PROGRAM, &rb, Some(5))).unwrap();
    let idx_b: Vec<(u32, Status)> = found_b.iter().map(|f| (f.key_index, f.state.status())).collect();
    assert_eq!(idx_b, vec![(0, Status::Unfunded), (1, Status::Open), (2, Status::Refunded)]);
    // Bob can derive the sweep request from the Open -> Refunded -> Settled swap!
    let sweep = recovery::plan(&found_b[2], &rb, &PROGRAM, "bob-dest").unwrap();
    assert!(matches!(sweep, Plan::Sweep(_)), "Bob sweeps target funds after Open->Refunded->Settled");

    // Scanning past > gap_limit (25) closed swaps reaches a subsequent Open swap (with zero history!).
    let later_open = terms(&ra, &rb, 25, 0, 9, AssetChainTag::ZEPHYR_ZPH);
    let accounts2 =
        vec![(later_open.addresses(&PROGRAM).state, PROGRAM, full_layout(&later_open, 1, 0x00, 0, [0; 32]))];
    let mut history2 = history_of(&accounts2);
    assert!(!history2.contains(&later_open.alice_refund_auth));
    for i in 0..25 {
        history2.insert(address(&ra.alice_refund_auth(i)));
    }
    let gpa2 = Gpa::new(accounts2, history2);
    let router2 = two_operator_router(&gpa2);
    let found_past = block_on(recovery::scan(&router2, &PROGRAM, &ra, Some(20))).unwrap();
    assert_eq!(
        found_past.iter().map(|f| (f.role, f.key_index, f.state.status())).collect::<Vec<_>>(),
        vec![(Role::Alice, 25, Status::Open)]
    );
}

/// R2-N-P2-06: a hostile first `gpa` operator returning poisoned data for the
/// real pubkey OR malformed non-array JSON never hides or aborts recovery when
/// an honest second `gpa` operator exists; and `address_used` never falls back
/// to an untrusted community registry node.
#[test]
fn hostile_first_gpa_leg_cannot_censor_or_abort_recovery() {
    let (ra, rb) = (root("r2-gpa-alice"), root("r2-gpa-bob"));
    let open = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH);
    let accounts = vec![(open.addresses(&PROGRAM).state, PROGRAM, full_layout(&open, 1, 0x00, 0, [0; 32]))];
    // Case 1: operator A poisons account owner/data for the real pubkey; operator B is honest.
    let mut gpa_poison = Gpa::new(accounts.clone(), std::collections::BTreeSet::new());
    gpa_poison.poison_a = true;
    let r1 = two_operator_router(&gpa_poison);
    let f1 = block_on(recovery::scan(&r1, &PROGRAM, &ra, Some(2))).unwrap();
    assert_eq!(f1.len(), 1);
    assert_eq!(f1[0].state_address, open.addresses(&PROGRAM).state);

    // Case 2: operator A returns malformed non-array JSON; operator B is honest.
    let mut gpa_malformed = Gpa::new(accounts, std::collections::BTreeSet::new());
    gpa_malformed.malformed_a = true;
    let r2 = two_operator_router(&gpa_malformed);
    let f2 = block_on(recovery::scan(&r2, &PROGRAM, &ra, Some(2))).unwrap();
    assert_eq!(f2.len(), 1);
    assert_eq!(f2[0].state_address, open.addresses(&PROGRAM).state);

    // Case 3: `address_used` with only 1 user bulk node and 1 registry node NEVER calls the registry node.
    let mut reg_ep = Endpoint::new("https://reg.bulk.example3", "comm", Caps::parse(&["bulk"]).unwrap(), 100);
    reg_ep.registry = true;
    let user_ep = Endpoint::new(OP_A, "op-a", Caps::parse(&["quorum", "bulk", "gpa"]).unwrap(), 100);
    let gpa_reg = Gpa::new(vec![], std::collections::BTreeSet::new());
    let r3 = Router::new(&gpa_reg, ManualClock::new(0), vec![reg_ep, user_ep], RouterConfig::default()).unwrap();
    assert!(!block_on(r3.address_used(&open.alice_refund_auth)).unwrap());
    let calls = r3.calls_per_endpoint();
    assert_eq!(calls[0].1, 0, "registry bulk node must never be queried by address_used");
    assert_eq!(calls[1].1, 1, "user bulk node answered address_used");
}

/// F-P1-06: the gap limit counts unused indices by signature history, which
/// survives account closure: 25 closed swaps never hide the live one at 25.
#[test]
fn gap_limit_survives_closed_accounts() {
    let (ra, rb) = (root("recover-alice"), root("recover-bob"));
    let live = terms(&ra, &rb, 25, 0, 9, AssetChainTag::ZEPHYR_ZPH);
    let accounts =
        vec![(live.addresses(&PROGRAM).state, PROGRAM, full_layout(&live, 2, 0x01, live.t0 + 2_400, [0; 32]))];
    let mut history = history_of(&accounts);
    for i in 0..25 {
        history.insert(address(&ra.alice_refund_auth(i)));
    }
    let gpa = Gpa::new(accounts, history);
    let router = two_operator_router(&gpa);
    let found = block_on(recovery::scan(&router, &PROGRAM, &ra, Some(20))).unwrap();
    assert_eq!(found.iter().map(|f| (f.role, f.key_index)).collect::<Vec<_>>(), vec![(Role::Alice, 25)]);
}

/// C-P1-8: a fabricated gpa answer never reaches `plan`: every candidate is
/// re-read through the two-operator quorum, which finds no such account.
#[test]
fn fabricated_gpa_candidates_are_dropped_by_the_quorum() {
    let (ra, rb) = (root("recover-alice"), root("recover-bob"));
    let real = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH);
    let fake = terms(&ra, &rb, 0, 7, 8, AssetChainTag::ZEPHYR_ZPH);
    let accounts = vec![(real.addresses(&PROGRAM).state, PROGRAM, full_layout(&real, 1, 0x00, 0, [0; 32]))];
    let history = history_of(&accounts);
    let mut gpa = Gpa::new(accounts, history);
    gpa.fabricate_b = Some((Pubkey([0x66; 32]), PROGRAM, full_layout(&fake, 3, 0x01, 1, [0; 32])));
    let router = two_operator_router(&gpa);
    let found = block_on(recovery::scan(&router, &PROGRAM, &ra, Some(3))).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].state_address, real.addresses(&PROGRAM).state);
}

#[test]
fn sweep_branch_rejects_bad_revealed_scalars_and_torsion() {
    let (ra, rb) = (root("recover-alice"), root("recover-bob"));
    let s1 = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH);
    let good = scalars(&rb, SwapRole::Bob, &s1.bob_salt).s.to_bytes();
    let mk = |d: Vec<u8>| recovery::Found {
        role: Role::Alice,
        key_index: 0,
        auth: s1.alice_refund_auth,
        state_address: Pubkey([1; 32]),
        state: EscrowState::decode(&d).unwrap(),
    };
    assert!(matches!(recovery::plan(&mk(settled_layout(&s1, 3, 0x02, good)), &ra, &PROGRAM, "x"), Ok(Plan::Sweep(_))));
    // revealed * G != counterparty_S.
    let wrong = scalars(&rb, SwapRole::Bob, &[0x55; 16]).s.to_bytes();
    assert!(recovery::plan(&mk(settled_layout(&s1, 3, 0x02, wrong)), &ra, &PROGRAM, "x").is_err());
    // revealed >= l (s + l alias).
    let mut alias = good;
    let l = parnote_sdk_core::consts::ED25519_L_LE;
    let mut c = 0u16;
    for i in 0..32 {
        let s = alias[i] as u16 + l[i] as u16 + c;
        alias[i] = s as u8;
        c = s >> 8;
    }
    if c == 0 {
        assert!(recovery::plan(&mk(settled_layout(&s1, 3, 0x02, alias)), &ra, &PROGRAM, "x").is_err());
    }
    // A torsioned counterparty_U is rejected before the ECDH.
    let mut d = settled_layout(&s1, 3, 0x02, good);
    let t8 = curve25519_dalek::constants::EIGHT_TORSION[1];
    let u_bad =
        (curve25519_dalek::edwards::CompressedEdwardsY(s1.U_b).decompress().unwrap() + t8).compress().to_bytes();
    d[104..136].copy_from_slice(&u_bad);
    assert!(recovery::plan(&mk(d), &ra, &PROGRAM, "x").is_err());
    // The wrong party's seed fails the stored-key check (full layout).
    let full = full_layout(&s1, 3, 0x01, 1, good);
    let f = recovery::Found {
        role: Role::Alice,
        key_index: 0,
        auth: s1.alice_refund_auth,
        state_address: Pubkey([1; 32]),
        state: EscrowState::decode(&full).unwrap(),
    };
    assert!(recovery::plan(&f, &root("stranger"), &PROGRAM, "x").is_err());
    let _ = Scalar::ZERO;
}

#[test]
fn recovered_terms_and_recovered_session_rules() {
    let (ra, rb) = (root("recover-alice"), root("recover-bob"));
    let s2 = terms(&ra, &rb, 1, 3, 2, AssetChainTag::ZEPHYR_ZPH);
    let tcd = s2.t0 + 600 + 1_800;
    let EscrowState::Full(full) = EscrowState::decode(&full_layout(&s2, 2, 0x01, tcd, [0; 32])).unwrap() else {
        panic!()
    };
    // target_min_conf is searched; target_amount comes from Bob's own wallet history.
    assert_eq!(recovery::recover_terms(&full, s2.target_amount, &PROGRAM, 1_000).as_ref(), Some(&s2));
    assert!(recovery::recover_terms(&full, s2.target_amount + 1, &PROGRAM, 1_000).is_none());
    // A recovered Alice in Ready: fresh monotonic timer, never set_ready.
    let dep = EscrowDeployment::new(PROGRAM, 0, Pubkey([0; 32])).unwrap();
    let params = SessionParams {
        deployment: dep,
        destination: "a".into(),
        settle_destination: Pubkey([3; 32]),
        t0_profile: parnote_sdk_core::escrow::T0Profile::Standard,
    };
    let mut rng = TestRng::new("recovered-alice");
    let mut s = SwapSession::recovered(
        MemWal::default(),
        *ra.wal_key(),
        Role::Alice,
        s2.clone(),
        1,
        &ra.swap_seed(),
        &params,
        &mut rng,
    )
    .unwrap();
    let mk_obs = |now: i64, mono: u64| Observation {
        quorum: Some(QuorumObs {
            state: Some(EscrowState::Full(full.clone())),
            clocks: Clocks { now_lo: now - 3, now_hi: now },
            min_slot: 1,
        }),
        quorum_height: None,
        landed: vec![],
        device_utc: now,
        monotonic_ms: mono,
        target: None,
        last_restart_slot: Some(0),
        ..Default::default()
    };
    // First observation well after tcd: the timer starts now.
    assert!(matches!(s.decide(&mk_obs(tcd + 120, 0), &mut rng).unwrap(), Action::Wait(_)));
    assert!(
        matches!(s.decide(&mk_obs(tcd + 1_000, 880_000), &mut rng).unwrap(), Action::Wait(_)),
        "timer still running"
    );
    assert_eq!(
        s.decide(&mk_obs(tcd + 2_000, 1_860_000), &mut rng).unwrap(),
        Action::Escrow(parnote_sdk_core::escrow::ix::EscrowIxKind::Refund)
    );
    assert!(
        s.prepare(&Action::Escrow(parnote_sdk_core::escrow::ix::EscrowIxKind::SetReady), &Pubkey([5; 32]), &mut rng)
            .is_err()
    );
    // First observation too close to t2 - 900: interactive confirmation.
    let mut s = SwapSession::recovered(
        MemWal::default(),
        [9; 32],
        Role::Alice,
        s2.clone(),
        1,
        &ra.swap_seed(),
        &params,
        &mut rng,
    )
    .unwrap();
    assert!(matches!(s.decide(&mk_obs(s2.t2 - 1_500, 0), &mut rng).unwrap(), Action::NeedsUser(_)));
    assert!(
        matches!(s.decide(&mk_obs(s2.t2 - 1_490, 10_000), &mut rng).unwrap(), Action::NeedsUser(_)),
        "holds while the rule holds"
    );
    // An unknown `LastRestartSlot` waits for the observation instead of asking.
    let mut o = mk_obs(s2.t2 - 1_480, 20_000);
    o.last_restart_slot = None;
    assert_eq!(s.decide(&o, &mut rng).unwrap(), Action::Wait("waiting for LastRestartSlot observation"));
}

/// R3-C-P2-1: when one of two `gpa` endpoints ignores `memcmp` filters and
/// replays a previously discovered swap (`state_0` from `key_index = 0`) on
/// every subsequent unused index `i >= 1`, `recovery::scan` must not reset
/// `unused_run` and must still terminate cleanly at `gap_limit`.
#[test]
fn gpa_replaying_prior_index_still_terminates_at_gap_limit() {
    let (ra, rb) = (root("r3-replay-alice"), root("r3-replay-bob"));
    let s0 = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH);
    let state_0 = s0.addresses(&PROGRAM).state;
    let accounts = vec![(state_0, PROGRAM, full_layout(&s0, 1, 0x00, 0, [0; 32]))];
    let history = history_of(&accounts);
    let mut gpa = Gpa::new(accounts, history);
    gpa.ignore_memcmp_b = true;
    let router = two_operator_router(&gpa);

    let q0 = *gpa.queries.borrow();
    let found_a = block_on(recovery::scan(&router, &PROGRAM, &ra, Some(5))).unwrap();
    let q_alice_scan = *gpa.queries.borrow() - q0;
    assert_eq!(found_a.len(), 1);
    assert_eq!(found_a[0].role, Role::Alice);
    assert_eq!(found_a[0].key_index, 0);
    assert_eq!(found_a[0].state_address, state_0);
    // Alice scans indices 0..=5 (6 indices) and Bob scans 0..=4 (5 indices):
    // 11 indices * 2 layouts * 2 operators = 44 gpa queries.
    assert_eq!(q_alice_scan, 44, "must terminate at gap_limit despite replayed state_0");

    let q1 = *gpa.queries.borrow();
    let found_b = block_on(recovery::scan(&router, &PROGRAM, &rb, Some(5))).unwrap();
    let q_bob_scan = *gpa.queries.borrow() - q1;
    assert_eq!(found_b.len(), 1);
    assert_eq!(found_b[0].role, Role::Bob);
    assert_eq!(found_b[0].key_index, 0);
    assert_eq!(found_b[0].state_address, state_0);
    assert_eq!(q_bob_scan, 44, "Bob scan must also terminate cleanly at gap_limit");
}

/// R3-F-P2-01 (C1): `recovery::scan` propagates quorum errors on `gpa`
/// candidates (1-of-2 HTTP 503 or 1-of-2 `null`) instead of silently dropping
/// live swaps, while still safely skipping a fabricated `gpa` pubkey when the
/// quorum agrees `Ok(None)`.
#[test]
fn recovery_scan_propagates_quorum_errors_and_skips_agreed_absent() {
    let (ra, rb) = (root("r3-p2-01-alice"), root("r3-p2-01-bob"));
    let s0 = terms(&ra, &rb, 0, 0, 1, AssetChainTag::ZEPHYR_ZPH);
    let state_0 = s0.addresses(&PROGRAM).state;
    let accounts = vec![(state_0, PROGRAM, full_layout(&s0, 1, 0x00, 0, [0; 32]))];
    let history = history_of(&accounts);

    // Mode 0: both quorum operators agree -> Ok(1).
    let g_ok = Gpa::new(accounts.clone(), history.clone());
    let found = block_on(recovery::scan(&two_operator_router(&g_ok), &PROGRAM, &ra, Some(3))).unwrap();
    assert_eq!(found.len(), 1);

    // Mode 1: operator B returns HTTP 503 on quorum re-read -> Err (never Ok(0)!).
    let mut g_503 = Gpa::new(accounts.clone(), history.clone());
    g_503.gma_503_b = true;
    assert!(
        block_on(recovery::scan(&two_operator_router(&g_503), &PROGRAM, &ra, Some(3))).is_err(),
        "1-of-2 HTTP 503 on quorum re-read must fail closed"
    );

    // Mode 2: operator B answers `null` on quorum re-read (1 vs 1 split) -> Err.
    let mut g_null = Gpa::new(accounts.clone(), history.clone());
    g_null.gma_null_b = true;
    assert!(
        block_on(recovery::scan(&two_operator_router(&g_null), &PROGRAM, &ra, Some(3))).is_err(),
        "1-of-2 null disagreement on quorum re-read must fail closed"
    );

    // Mode 3: hostile gpa leg fabricates a non-existent pubkey -> both quorum
    // operators agree `Ok(None)` -> safely skipped and real swap still found.
    let mut g_fab = Gpa::new(accounts, history);
    g_fab.fabricate_b = Some((Pubkey([0xee; 32]), PROGRAM, full_layout(&s0, 1, 0x00, 0, [0; 32])));
    let found_fab = block_on(recovery::scan(&two_operator_router(&g_fab), &PROGRAM, &ra, Some(3))).unwrap();
    assert_eq!(found_fab.len(), 1);
    assert_eq!(found_fab[0].state_address, state_0);
}
