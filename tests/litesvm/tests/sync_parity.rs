// SPDX-License-Identifier: MIT OR Apache-2.0
//! CPI `innerInstructions` sync accumulator parity (`PROTOCOL_POOL.md`
//! Section 11, P-12; `CPI_INTERFACE.md` Section 6): an off-chain mirror that
//! sees only signed transactions and their metadata (top-level instructions and
//! `meta.innerInstructions`, legacy and Tx v0 with a lookup table) reconstructs
//! `PoolState.sync_accumulator` byte for byte across top-level `transact`, CPI
//! `fund_swap_from_pool` and CPI `settle_to_pool`, including a transaction with
//! two top-level `transact` instructions, and ignores failed transactions.

use parnote_litesvm_tests::{
    consts::{FeeBuild, S_B_SECRET, key, pool_id, seed},
    escrow::{self, fixture_swap},
    hex32,
    pool::{self, Keys, PREFIX},
    svm::{Env, Opts, Sent, cu_limit_ix},
    wire::{frozen_alt_addresses, install_alt, v0_tx},
};
use solana_address::Address;
use solana_message::{AddressLookupTableAccount, VersionedMessage};
use solana_transaction::versioned::VersionedTransaction;

/// The off-chain mirror (`MIRROR_AND_REGISTRY.md`).
struct Mirror {
    acc: [u8; 32],
    events: usize,
    tables: Vec<AddressLookupTableAccount>,
}

impl Mirror {
    /// Full account key list of a message: static keys, then the writable and
    /// the readonly addresses loaded from lookup tables.
    fn keys(&self, msg: &VersionedMessage) -> Vec<Address> {
        let mut keys = msg.static_account_keys().to_vec();
        if let Some(lookups) = msg.address_table_lookups() {
            let table = |k: &Address| self.tables.iter().find(|t| &t.key == k).expect("known lookup table");
            for l in lookups {
                keys.extend(l.writable_indexes.iter().map(|i| table(&l.account_key).addresses[*i as usize]));
            }
            for l in lookups {
                keys.extend(l.readonly_indexes.iter().map(|i| table(&l.account_key).addresses[*i as usize]));
            }
        }
        keys
    }

    fn apply(&mut self, data: &[u8]) {
        if data.first() != Some(&0x01) || !(data.len() == 494 || data.len() == 526) {
            return;
        }
        let f = |a: usize, b: usize| &data[a..b];
        // Never a terminal exit here (next_leaf_index < 2^32): inserted_flag = 1.
        self.acc = pool::sync_step(
            &self.acc,
            true,
            f(225, 257),
            f(257, 289),
            f(161, 193),
            f(193, 225),
            f(316, 405),
            f(405, 494),
        );
        self.events += 1;
    }

    /// Processes one successful transaction: each top-level instruction, then its
    /// inner instructions, in execution order.
    fn ingest(&mut self, tx: &VersionedTransaction, meta: &Sent) {
        let keys = self.keys(&tx.message);
        let pool = pool_id();
        for (i, ix) in tx.message.instructions().iter().enumerate() {
            if keys[ix.program_id_index as usize] == pool {
                self.apply(&ix.data);
            }
            if let Some(inner) = meta.inner.get(i) {
                for inn in inner {
                    if keys[inn.instruction.program_id_index as usize] == pool {
                        self.apply(&inn.instruction.data);
                    }
                }
            }
        }
    }
}

#[test]
fn mirror_reconstructs_the_sync_accumulator_from_transactions() {
    let build = FeeBuild::Bps5;
    let mut env = Env::initialized(build, Opts::default());
    let rh = env.root_history();
    let table = install_alt(&mut env.svm, Address::new_from_array([0xa2; 32]), &frozen_alt_addresses(build, &rh));
    let mut m = Mirror { acc: [0u8; 32], events: 0, tables: vec![table.clone()] };
    assert_eq!(env.pool_state().sync_accumulator, [0u8; 32], "acc_0 written by initialize");
    let (payer, bob, fee_payer, relayer) = (key(seed::PAYER), key(seed::BOB), key(seed::FEE_PAYER), key(seed::RELAYER));

    let step = |env: &mut Env, m: &mut Mirror, label: &str, tx: VersionedTransaction, ok: bool| {
        match env.send_tx(tx.clone()) {
            Ok(s) => {
                assert!(ok, "{label} should fail");
                m.ingest(&tx, &s);
            }
            Err(f) => assert!(!ok, "{label}: {:?}", f.err),
        }
        assert_eq!(env.pool_state().sync_accumulator, m.acc, "{label}: mirror == PoolState.sync_accumulator");
        println!("{label:<52} events {:>2}  acc {}", m.events, parnote_litesvm_tests::to_hex(&m.acc[..8]));
    };

    // Top-level transacts (legacy): the canonical prefix.
    let dk = Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(payer) };
    for name in PREFIX {
        env.warp(env.now() + 1);
        let tx =
            env.legacy_tx(&[cu_limit_ix(1_400_000), pool::transact(pool::proof(name), &rh, &dk)], seed::GAS).into();
        step(&mut env, &mut m, &format!("top-level transact {name}"), tx, true);
    }
    // A failed transact (replay) leaves no event.
    let tx = env.legacy_tx(&[cu_limit_ix(1_400_000), pool::transact(pool::proof("pre_1"), &rh, &dk)], seed::GAS).into();
    step(&mut env, &mut m, "failed replay (ignored)", tx, false);

    // CPI fund_swap_from_pool in a Tx v0 through the frozen table.
    let t = fixture_swap(0);
    env.send(&[escrow::create(&payer, &t)]).expect("create_swap");
    let ix = escrow::fund(&t, &payer, pool::proof("fund0"), &rh, &relayer);
    let tx = v0_tx(seed::PAYER, &[ix], std::slice::from_ref(&table), env.svm.latest_blockhash());
    step(&mut env, &mut m, "CPI fund_swap_from_pool (Tx v0, inner)", tx, true);

    // Two top-level transacts in one legacy transaction.
    let wd = Keys { recipient: key(seed::RECIPIENT), fee_recipient: relayer, ..Keys::payer_only(payer) };
    let tx = env
        .legacy_tx(
            &[
                cu_limit_ix(1_400_000),
                pool::transact(pool::proof("wd4"), &rh, &wd),
                pool::transact(pool::proof("dep_a"), &rh, &dk),
            ],
            seed::GAS,
        )
        .into();
    step(&mut env, &mut m, "two top-level transacts in one transaction", tx, true);

    // CPI settle_to_pool (legacy) after claim.
    env.warp(t.t0);
    env.send(&[escrow::set_ready(&t)]).expect("set_ready");
    env.send(&[escrow::claim(&t, &hex32(S_B_SECRET))]).expect("claim");
    let ix =
        escrow::settle_to_pool(&t, &bob, &fee_payer, escrow::dfr_meta(build), pool::proof("settle0"), &rh, &relayer);
    let tx = env.legacy_tx(&[cu_limit_ix(1_400_000), ix], seed::GAS).into();
    step(&mut env, &mut m, "CPI settle_to_pool (legacy, inner)", tx, true);

    // A failing CPI (second settlement) leaves no event.
    let ix =
        escrow::settle_to_pool(&t, &bob, &fee_payer, escrow::dfr_meta(build), pool::proof("settle0"), &rh, &relayer);
    let tx = env.legacy_tx(&[cu_limit_ix(1_400_000), ix], seed::GAS).into();
    step(&mut env, &mut m, "failed second settlement (ignored)", tx, false);

    // One more top-level transact after the CPIs.
    let tx = env
        .legacy_tx(
            &[
                cu_limit_ix(1_400_000),
                pool::transact(
                    pool::proof("wd5"),
                    &rh,
                    &Keys { recipient: key(seed::WALLET), fee_recipient: relayer, ..Keys::payer_only(payer) },
                ),
            ],
            seed::GAS,
        )
        .into();
    step(&mut env, &mut m, "top-level transact after the CPIs", tx, true);

    assert_eq!(m.events, 6 + 1 + 2 + 1 + 1, "every successful transact, top-level or inner, exactly once");
    assert_eq!(env.pool_state().next_leaf_index, 2 * m.events as u64);
}
