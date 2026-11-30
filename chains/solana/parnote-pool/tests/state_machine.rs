// SPDX-License-Identifier: MIT OR Apache-2.0
//! Targeted tests of `parnote_pool::state` for the rules the reference model
//! abstracts (`[ext]`: signer and writability checks) and for the mandated
//! check order (`PROTOCOL_POOL.md` Section 5.2.3), using the production
//! Poseidon and `ext_hash` and a stub Groth16 verifier.

use parnote_cpi::{TransactArgs, TransactView};
use parnote_pool::{
    constants::{ROOT_HISTORY_LEN, TREE_CAPACITY, TREE_DEPTH},
    crypto::{ChainCrypto, ZEROS},
    error::PoolError,
    layout::{PoolStateAccount, RootHistory},
    state::{
        InitParams, NfAccount, NullifierAccounts, PoolCrypto, Trace, TransactEnv, TransactKeys, TransactPlan,
        initialize_state, validate_transact,
    },
    vk::EMBEDDED_VK,
};

const PROGRAM_ID: [u8; 32] = [0x11; 32];
const RENT: u64 = 890_880;

/// Production crypto with a stub verifier (accepts iff `proof[0] == 1`).
struct Stub<'a>(ChainCrypto<'a>);

impl PoolCrypto for Stub<'_> {
    fn hash2(&self, l: &[u8; 32], r: &[u8; 32]) -> Result<[u8; 32], PoolError> {
        self.0.hash2(l, r)
    }
    fn zeros(&self) -> &[[u8; 32]; TREE_DEPTH + 1] {
        self.0.zeros()
    }
    fn ext_hash(&self, i: &TransactView<'_>, k: &TransactKeys<'_>) -> [u8; 32] {
        self.0.ext_hash(i, k)
    }
    fn verify_groth16(&self, proof: &[u8; 128], _publics: &[[u8; 32]; 7]) -> bool {
        proof[0] == 1
    }
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, i: &TransactView<'_>) -> [u8; 32] {
        self.0.sync_step(acc, inserted, i)
    }
}

struct Nfs([NfAccount; 2]);

impl NullifierAccounts for Nfs {
    fn load(&mut self, _: &[u8; 32], _: &[u8; 32]) -> Result<[NfAccount; 2], PoolError> {
        Ok(self.0)
    }
}

struct Fixture {
    state: PoolStateAccount,
    history: Box<RootHistory>,
    keys: [[u8; 32]; 9],
}

fn fixture() -> Fixture {
    let mut state = PoolStateAccount::zeroed();
    let mut history: Box<RootHistory> = vec![[0u8; 32]; ROOT_HISTORY_LEN].into_boxed_slice().try_into().unwrap();
    let crypto = ChainCrypto { program_id: &PROGRAM_ID, vk: &EMBEDDED_VK };
    let p = InitParams {
        state_bump: 255,
        vault_bump: 255,
        deploy_ts: 0,
        slot: 1,
        rent_min_0: RENT,
        root_history_key: &[0xB1; 32],
    };
    initialize_state(&mut state, &mut history, &crypto, &p);
    // #0..#4, payer, depositor, recipient, fee_recipient.
    let keys = core::array::from_fn(|i| [0xA0 + i as u8; 32]);
    Fixture { state, history, keys }
}

fn args(public_in: u64, public_out: u64, fee: u64, flags: u8) -> TransactArgs {
    let mut a = TransactArgs {
        proof: [1; 128],
        root: ZEROS[TREE_DEPTH],
        nf_0: [0x01; 32],
        nf_1: [0x02; 32],
        cm_0: [0x03; 32],
        cm_1: [0x04; 32],
        public_in,
        public_out,
        fee,
        root_index: 0,
        flags,
        ct_0: [5; 89],
        ct_1: [6; 89],
        adapter_data_hash: None,
    };
    if flags & 2 != 0 {
        a.adapter_data_hash = Some([7; 32]);
    }
    a
}

#[derive(Clone, Copy)]
struct Privs {
    payer_signer: bool,
    depositor_signer: bool,
    recipient_signer: bool,
    writable: [bool; 4],
}

const OK_PRIVS: Privs =
    Privs { payer_signer: true, depositor_signer: true, recipient_signer: false, writable: [true; 4] };

fn run(f: &Fixture, a: &TransactArgs, p: Privs, vault: u64, trace: &mut Trace) -> Result<TransactPlan, PoolError> {
    let data = a.encode().unwrap();
    let view = TransactView::parse(data.as_slice()).unwrap();
    let k = &f.keys;
    let keys = TransactKeys {
        program_id: &PROGRAM_ID,
        own: [&k[0], &k[1], &k[2], &k[3], &k[4]],
        payer: &k[5],
        depositor: &k[6],
        recipient: &k[7],
        fee_recipient: &k[8],
        payer_is_signer: p.payer_signer,
        depositor_is_signer: p.depositor_signer,
        recipient_is_signer: p.recipient_signer,
        payer_is_writable: p.writable[0],
        depositor_is_writable: p.writable[1],
        recipient_is_writable: p.writable[2],
        fee_recipient_is_writable: p.writable[3],
    };
    let crypto = Stub(ChainCrypto { program_id: &PROGRAM_ID, vk: &EMBEDDED_VK });
    let env = TransactEnv { now_ts: 0, vault_lamports: vault, rent_min_0: RENT };
    let mut nfs = Nfs([NfAccount::System { lamports: 1 }, NfAccount::System { lamports: RENT + 5 }]);
    validate_transact(&f.state, &f.history, &view, &keys, &env, &crypto, &mut nfs, trace)
}

#[test]
fn deposit_with_fee_plan() {
    let f = fixture();
    let plan = run(&f, &args(5_000, 0, 1_000, 0), OK_PRIVS, RENT, &mut Trace::default()).unwrap();
    assert_eq!(
        plan,
        TransactPlan { terminal: false, nf_topup: [RENT - 1, 0], new_tvl: 4_000, new_vault: RENT + 4_000 }
    );
}

#[test]
fn payer_and_depositor_must_sign() {
    let f = fixture();
    let p = Privs { payer_signer: false, ..OK_PRIVS };
    assert_eq!(run(&f, &args(0, 0, 0, 0), p, RENT, &mut Trace::default()), Err(PoolError::MissingSignature));
    let p = Privs { depositor_signer: false, ..OK_PRIVS };
    assert_eq!(run(&f, &args(5, 0, 0, 0), p, RENT, &mut Trace::default()), Err(PoolError::MissingSignature));
    // An unused depositor need not sign.
    assert!(run(&f, &args(0, 0, 0, 0), p, RENT, &mut Trace::default()).is_ok());
}

#[test]
fn used_accounts_must_be_writable() {
    let f = fixture();
    for (i, a) in [(0usize, args(0, 0, 0, 0)), (1, args(5, 0, 0, 0)), (2, args(0, 5, 0, 0)), (3, args(0, 0, 5, 0))] {
        let mut p = OK_PRIVS;
        p.writable[i] = false;
        assert_eq!(run(&f, &a, p, RENT + 5, &mut Trace::default()), Err(PoolError::AccountNotWritable), "slot {i}");
    }
    // Unused positions may be read-only.
    let p = Privs { writable: [true, false, false, false], ..OK_PRIVS };
    assert!(run(&f, &args(0, 0, 0, 0), p, RENT, &mut Trace::default()).is_ok());
}

#[test]
fn adapter_bound_withdrawal_needs_recipient_signature() {
    let f = fixture();
    let vault = RENT + 10;
    let mut st = f;
    st.state.set_tracked_tvl(10);
    assert_eq!(
        run(&st, &args(0, 10, 0, 2), OK_PRIVS, vault, &mut Trace::default()),
        Err(PoolError::RecipientNotSigner)
    );
    let p = Privs { recipient_signer: true, ..OK_PRIVS };
    assert!(run(&st, &args(0, 10, 0, 2), p, vault, &mut Trace::default()).is_ok());
    // Plain withdrawals and adapter-bound non-withdrawals are unaffected.
    assert!(run(&st, &args(0, 10, 0, 0), OK_PRIVS, vault, &mut Trace::default()).is_ok());
    assert!(run(&st, &args(5, 0, 0, 2), OK_PRIVS, vault, &mut Trace::default()).is_ok());
}

#[test]
fn canonical_check_precedes_root_proof_and_pda_work() {
    let f = fixture();
    let r = parnote_pool::constants::R_BN254_BE;
    for field in 0..5 {
        let mut a = args(0, 0, 0, 0);
        match field {
            0 => a.root = r,
            1 => a.nf_0 = r,
            2 => a.nf_1 = r,
            3 => a.cm_0 = r,
            _ => a.cm_1 = r,
        }
        a.proof[0] = 0; // would also fail Groth16
        a.root_index = 4095; // would also fail the root lookup
        let mut t = Trace::default();
        assert_eq!(run(&f, &a, OK_PRIVS, RENT, &mut t), Err(PoolError::NonCanonicalInput), "field {field}");
        assert_eq!(t, Trace::default(), "no root lookup, Groth16 or PDA derivation happened");
    }
    // Valid inputs reach every stage exactly once.
    let mut t = Trace::default();
    run(&f, &args(0, 0, 0, 0), OK_PRIVS, RENT, &mut t).unwrap();
    assert_eq!(t, Trace { root_lookups: 1, proof_verifications: 1, pda_derivations: 2 });
}

#[test]
fn root_lookup_rules() {
    let f = fixture();
    let mut a = args(0, 0, 0, 0);
    a.root_index = 1; // empty slot: history[1] == 0 != root
    assert_eq!(run(&f, &a, OK_PRIVS, RENT, &mut Trace::default()), Err(PoolError::UnknownRoot));
    let mut a = args(0, 0, 0, 0);
    a.root = [0u8; 32];
    a.root_index = 1; // a zero root never matches an empty slot
    assert_eq!(run(&f, &a, OK_PRIVS, RENT, &mut Trace::default()), Err(PoolError::UnknownRoot));
}

#[test]
fn terminal_exit_boundary() {
    let mut f = fixture();
    f.state.set_next_leaf_index(TREE_CAPACITY);
    let mut a = args(0, 0, 0, 0);
    assert_eq!(run(&f, &a, OK_PRIVS, RENT, &mut Trace::default()), Err(PoolError::BadCommitments));
    a.cm_0 = [0; 32];
    a.cm_1 = [0; 32];
    assert!(run(&f, &a, OK_PRIVS, RENT, &mut Trace::default()).unwrap().terminal);
    f.state.set_next_leaf_index(TREE_CAPACITY - 2);
    assert_eq!(run(&f, &a, OK_PRIVS, RENT, &mut Trace::default()), Err(PoolError::BadCommitments));
}

#[test]
fn donations_never_cover_a_tvl_shortfall() {
    let mut f = fixture();
    f.state.set_tracked_tvl(100);
    // The vault holds a large donation, but tracked_tvl cannot go negative.
    assert_eq!(
        run(&f, &args(0, 101, 0, 0), OK_PRIVS, RENT + 1_000_000, &mut Trace::default()),
        Err(PoolError::Insolvent)
    );
    // The full tracked_tvl can always be withdrawn, leaving exactly the floor.
    let plan = run(&f, &args(0, 60, 40, 0), OK_PRIVS, RENT + 100, &mut Trace::default()).unwrap();
    assert_eq!((plan.new_tvl, plan.new_vault), (0, RENT));
    // A live vault below tracked_tvl + floor is a rejection, never an underflow.
    assert_eq!(run(&f, &args(0, 60, 40, 0), OK_PRIVS, RENT + 99, &mut Trace::default()), Err(PoolError::Insolvent));
}

#[test]
fn spent_nullifier_rejected() {
    let f = fixture();
    let data = args(0, 0, 0, 0).encode().unwrap();
    let view = TransactView::parse(data.as_slice()).unwrap();
    let k = &f.keys;
    let keys = TransactKeys {
        program_id: &PROGRAM_ID,
        own: [&k[0], &k[1], &k[2], &k[3], &k[4]],
        payer: &k[5],
        depositor: &k[6],
        recipient: &k[7],
        fee_recipient: &k[8],
        payer_is_signer: true,
        depositor_is_signer: true,
        recipient_is_signer: false,
        payer_is_writable: true,
        depositor_is_writable: true,
        recipient_is_writable: true,
        fee_recipient_is_writable: true,
    };
    let crypto = Stub(ChainCrypto { program_id: &PROGRAM_ID, vk: &EMBEDDED_VK });
    let env = TransactEnv { now_ts: 0, vault_lamports: RENT, rent_min_0: RENT };
    for spent in
        [[NfAccount::Spent, NfAccount::System { lamports: 0 }], [NfAccount::System { lamports: 0 }, NfAccount::Spent]]
    {
        let r = validate_transact(
            &f.state,
            &f.history,
            &view,
            &keys,
            &env,
            &crypto,
            &mut Nfs(spent),
            &mut Trace::default(),
        );
        assert_eq!(r, Err(PoolError::NullifierSpent));
    }
}
