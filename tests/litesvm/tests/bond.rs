// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX: `parnote-bond` SBPFv3 ELFs (0, 5 and 200 bps) under the KS1
//! mainnet-parity runtime, funded and withdrawn through real `parnote-pool`
//! CPIs with `DEVNET_TEST_ONLY` Groth16 proofs (`fixtures/pex_proofs.json`).

use parnote_litesvm_tests::{
    consts::{FeeBuild, LAMPORTS_PER_SOL, SYSTEM, key, pool_id, seed, test_fee_recipient},
    pex::{self, BondSpec, BondView, MIN_BOND_LAMPORTS, berr, bond_a, bond_b, bond_c, pex_proof, pseed},
    pool::{self, Keys},
    svm::{Env, cu_limit_ix, cu_price_ix},
};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_system_interface::instruction::transfer;

const CU_CEILING: u64 = 280_000;

fn bond_view(env: &Env, b: &BondSpec) -> BondView {
    BondView::parse(&env.data(&b.pda()))
}

fn create(env: &mut Env, b: &BondSpec) {
    env.send(&[pex::create_bond(&key(seed::PAYER), b)]).expect("create_bond");
}

/// `create_bond` then `fund_bond_from_pool` with the named proof; returns the fund CU.
fn create_and_fund(env: &mut Env, b: &BondSpec, proof: &str) -> u64 {
    create(env, b);
    let p = pex_proof(proof);
    let s = env.send(&[pex::fund_bond(&key(seed::PAYER), b, p, p.flags, &key(seed::RELAYER))]).expect(proof);
    s.cu
}

fn dfr(b: FeeBuild) -> Address {
    b.deployer_fee_recipient()
}

fn rent168(env: &Env) -> u64 {
    env.svm.minimum_balance_for_rent_exemption(pex::BOND_LEN)
}

#[test]
fn lifecycle_withdraw_public_on_every_build() {
    for b in FeeBuild::ALL {
        let mut env = pex::env(b);
        let a = bond_a();
        // 1-lamport pre-funded bond_pda and vault dust (griefers).
        env.set_lamports(&a.pda(), 1);
        env.set_lamports(&a.vault(), 7);
        let payer0 = env.lamports(&key(seed::PAYER));
        create(&mut env, &a);
        assert_eq!(env.lamports(&a.pda()), rent168(&env), "{b:?}: exact rent top-up");
        assert_eq!(payer0 - env.lamports(&key(seed::PAYER)), rent168(&env) - 1);
        let v = bond_view(&env, &a);
        assert_eq!((v.version, v.state, v.bonded, v.descriptor_rev, v.funded_slot), (1, 0, a.bonded, 1, 0));
        let cu = {
            let p = pex_proof("bfund_a");
            env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("fund").cu
        };
        assert!(cu <= CU_CEILING, "{b:?}: fund_bond_from_pool {cu} CU");
        let v = bond_view(&env, &a);
        assert_eq!(v.state, 1, "Active");
        assert_eq!(v.funded_slot, env.slot());
        assert_eq!(v.descriptor_updated_slot, env.slot());
        assert_eq!(env.lamports(&a.vault()), a.bonded + 7);
        // Hot key updates the descriptor while Active.
        env.send(&[pex::update_descriptor(&a.hot, &a, &[0x0c; 32], 0b100_0000)]).expect("update by hot");
        assert_eq!(bond_view(&env, &a).descriptor_rev, 2);
        // Unlock, early withdrawal rejected, then withdraw.
        env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
        let exit = key(pseed::EXIT);
        let rent = key(pseed::RENT);
        let fee = b.fee(a.bonded);
        let fee_w = fee > 0;
        env.expect_custom(
            &[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee_w)],
            berr::UNBONDING_NOT_ELAPSED,
            "early",
        );
        advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS - 1);
        env.expect_custom(
            &[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee_w)],
            berr::UNBONDING_NOT_ELAPSED,
            "slot - 1",
        );
        advance_slots(&mut env, 1);
        let bond_rent = env.lamports(&a.pda());
        let dfr0 = env.lamports(&dfr(b));
        env.send(&[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee_w)])
            .unwrap_or_else(|f| panic!("{b:?}: withdraw_public {:?} {}", f.err, f.logs.join("\n")));
        // 5 bps on 1 SOL = 500,000 < rent_min(0): the unfunded 0-lamport recipient is skipped.
        let fee_paid = fee > 0 && dfr0 + fee >= env.rent0;
        let paid = if fee_paid { fee } else { 0 };
        assert_eq!(env.lamports(&dfr(b)) - dfr0, paid, "{b:?}: deployer fee");
        assert_eq!(env.lamports(&exit), a.bonded + 7 - paid, "{b:?}: exit gets bonded + dust - fee");
        assert_eq!(env.lamports(&rent), bond_rent, "{b:?}: rent recipient gets the bond rent");
        assert_eq!(env.lamports(&a.vault()), 0, "zero-dust vault");
        assert_eq!(env.lamports(&a.pda()), 0, "bond closed");
        assert!(env.data(&a.pda()).is_empty());
        if b == FeeBuild::Bps5 {
            assert!(!fee_paid, "the 5 bps fee on 1 SOL must be skipped for an unfunded recipient");
            assert_eq!(env.lamports(&dfr(b)), 0);
        }
        println!("{b:?}: lifecycle OK, fund {cu} CU, fee paid {paid}");
    }
}

#[test]
fn withdraw_to_pool_on_every_build() {
    for b in FeeBuild::ALL {
        let mut env = pex::env(b);
        let a = bond_a();
        create_and_fund(&mut env, &a, "bfund_a");
        env.donate(&a.vault(), 3); // dust after funding
        env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
        advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
        let p = pex_proof(&format!("bdep_a_{}", b.bps()));
        let fee = b.fee(a.bonded);
        let rent = key(pseed::RENT);
        let (pv0, rent0, dfr0) = (env.lamports(&pool::pool_vault()), env.lamports(&rent), env.lamports(&dfr(b)));
        let bond_rent = env.lamports(&a.pda());
        // flags & 0x02 is rejected before any CPI.
        env.expect_custom(
            &[pex::withdraw_to_pool(&key(seed::PAYER), &a, &rent, &dfr(b), fee > 0, p, 0x02, &key(seed::RELAYER))],
            berr::INVALID_TRANSACT_ARGS,
            "has_adapter_data_hash",
        );
        let s = env
            .send(&[pex::withdraw_to_pool(
                &key(seed::PAYER),
                &a,
                &rent,
                &dfr(b),
                fee > 0,
                p,
                p.flags,
                &key(seed::RELAYER),
            )])
            .unwrap_or_else(|f| panic!("{b:?}: withdraw_to_pool {:?}\n{}", f.err, f.logs.join("\n")));
        assert!(s.cu <= CU_CEILING, "{b:?}: withdraw_to_pool {} CU", s.cu);
        let fee_paid = fee > 0 && dfr0 + fee >= env.rent0;
        let unpaid = if fee_paid { 0 } else { fee };
        assert_eq!(env.lamports(&pool::pool_vault()) - pv0, a.bonded - fee, "{b:?}: public_in = bonded - fee");
        assert_eq!(env.lamports(&rent) - rent0, bond_rent + 3 + unpaid, "{b:?}: rent + dust + unpaid fee");
        assert_eq!(env.lamports(&dfr(b)) - dfr0, if fee_paid { fee } else { 0 });
        assert_eq!((env.lamports(&a.vault()), env.lamports(&a.pda())), (0, 0));
        println!("{b:?}: withdraw_to_pool OK ({} CU), unpaid fee swept {unpaid}", s.cu);
    }
}

fn advance_slots(env: &mut Env, n: u64) {
    let mut c = env.clock();
    c.slot += n;
    env.svm.set_sysvar(&c);
}

#[test]
fn instruction_ripping_is_rejected() {
    let mut env = pex::env(FeeBuild::Bps0);
    let a = bond_a();
    create(&mut env, &a);
    // A top-level transact of the bond-bound withdrawal: recipient = vault_pda must sign (flags & 0x02).
    let p = pex_proof("bfund_a");
    let k = Keys { recipient: a.vault(), ..Keys::payer_only(key(seed::PAYER)) };
    assert!(env.send(&[pool::transact(p, &env.root_history(), &k)]).is_err(), "ripped fund must fail");
    // A top-level deposit from the bond vault: depositor = vault_pda must sign.
    let d = pex_proof("bdep_a_0");
    env.set_lamports(&a.vault(), a.bonded);
    let k = Keys { depositor: a.vault(), depositor_signs: false, ..Keys::payer_only(key(seed::PAYER)) };
    assert!(env.send(&[pool::transact(d, &env.root_history(), &k)]).is_err(), "ripped deposit must fail");
    env.set_lamports(&a.vault(), 0);
    // The same funding proof still works through the bond.
    env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("CPI fund");
}

#[test]
fn adapter_data_hash_binds_every_field() {
    let mut env = pex::env(FeeBuild::Bps200);
    let a = bond_a();
    create(&mut env, &a);
    // Every field of the 220-byte preimage.
    let fields = [
        "tag",
        "program_id",
        "pool_program_id",
        "bond_pda",
        "vault_pda",
        "bonded_lamports",
        "cold_authority",
        "hot_pubkey",
    ];
    for f in fields {
        let p = pex_proof(&format!("bfund_a_t_{f}"));
        let before = env.data(&a.pda());
        let r = env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]);
        assert!(r.is_err(), "proof over a tampered {f} must be rejected by the pool");
        assert_eq!(env.data(&a.pda()), before, "{f}: no state change");
        assert_eq!(env.lamports(&a.vault()), 0);
    }
    // The untampered proof funds the bond.
    let p = pex_proof("bfund_a");
    env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("valid fund");
    assert_eq!(bond_view(&env, &a).state, 1);
}

#[test]
fn fee_recipient_binding_bit0_is_preserved_and_reserved_bits_rejected() {
    let mut env = pex::env(FeeBuild::Bps0);
    let a = bond_a();
    create(&mut env, &a);
    let p = pex_proof("bfund_a_bind");
    // Reserved bit -> InvalidTransactArgs before the CPI.
    env.expect_custom(
        &[pex::fund_bond(&key(seed::PAYER), &a, p, 0x05, &key(seed::RELAYER))],
        berr::INVALID_TRANSACT_ARGS,
        "reserved flag bit",
    );
    // Caller flags 0x01: the bond sends (0x01 & 1) | 0x02 = 0x03, which the proof binds.
    let r0 = env.lamports(&key(seed::RELAYER));
    env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, 0x01, &key(seed::RELAYER))]).expect("bit 0 preserved");
    assert_eq!(env.lamports(&key(seed::RELAYER)) - r0, 5_000);
    // Double funding is rejected.
    env.expect_custom(
        &[pex::fund_bond(&key(seed::PAYER), &a, pex_proof("bfund_a"), 2, &key(seed::RELAYER))],
        berr::INVALID_STATE,
        "fund twice",
    );
}

#[test]
fn account_and_authority_guards() {
    let mut env = pex::env(FeeBuild::Bps0);
    let a = bond_a();
    create(&mut env, &a);
    let p = pex_proof("bfund_a");
    // Wrong pool program ID.
    let mut ix = pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER));
    ix.accounts[4] = AccountMeta::new_readonly(pex::secp_id(), false);
    env.expect_custom(&[ix], berr::INVALID_POOL_PROGRAM, "wrong pool id");
    // Pool fee_recipient aliasing the vault or the bond.
    for alias in [a.vault(), a.pda()] {
        env.expect_custom(
            &[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &alias)],
            berr::ALIASED_RECIPIENT,
            "alias",
        );
    }
    // Hot key on cold-only instructions (Unfunded).
    let hot_as_cold = BondSpec { cold: a.hot, ..a };
    let mut ix = pex::bond_close_unfunded(&hot_as_cold, &key(pseed::RENT));
    ix.accounts[1] = AccountMeta::new(a.pda(), false);
    ix.accounts[2] = AccountMeta::new(a.vault(), false);
    env.expect_custom(&[ix], berr::INVALID_AUTHORITY, "hot closes");
    env.expect_custom(&[pex::rotate_hot_key(&a.hot, &key(pseed::NEWHOT), &a)], berr::INVALID_AUTHORITY, "hot rotates");
    // Unfunded is preserved by rotate_hot_key; cold == new hot and old hot are rejected.
    env.expect_custom(&[pex::rotate_hot_key(&a.cold, &a.cold, &a)], berr::INVALID_AUTHORITY, "new hot = cold");
    env.expect_custom(&[pex::rotate_hot_key(&a.cold, &a.hot, &a)], berr::INVALID_AUTHORITY, "new hot = old hot");
    env.send(&[pex::rotate_hot_key(&a.cold, &key(pseed::NEWHOT), &a)]).expect("rotate while Unfunded");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.descriptor_rev, v.hot), (0, 2, key(pseed::NEWHOT)));
    // A third party cannot update the descriptor; request_unlock needs Active.
    env.expect_custom(
        &[pex::update_descriptor(&key(seed::GRIEFER), &a, &[1; 32], 1)],
        berr::INVALID_AUTHORITY,
        "griefer",
    );
    env.expect_custom(&[pex::update_descriptor(&a.cold, &a, &[0; 32], 1)], berr::INVALID_ONION_PUBKEY, "zero onion");
    // `assets == 0` is the discovery soft-pause (BOND-D11): accepted, state unchanged.
    env.send(&[pex::update_descriptor(&a.cold, &a, &[1; 32], 0)]).expect("zero assets (soft-pause) accepted");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.assets, v.funded_slot), (0, 0, 0));
    // Forward-compatible high bits (7..=63) are accepted on chain.
    env.send(&[pex::update_descriptor(&a.cold, &a, &[1; 32], 1u64 << 7)]).expect("bit 7 accepted");
    assert_eq!(bond_view(&env, &a).assets, 1u64 << 7);
    env.send(&[pex::update_descriptor(&a.cold, &a, &[1; 32], 1u64 << 63)]).expect("bit 63 accepted");
    assert_eq!(bond_view(&env, &a).assets, 1u64 << 63);
    env.expect_custom(&[pex::unlock(&a.cold, &a, true)], berr::INVALID_STATE, "unlock Unfunded");
    // Unsigned cold key.
    let mut ix = pex::unlock(&a.cold, &a, true);
    ix.accounts[0].is_signer = false;
    env.expect_custom(&[ix], berr::MISSING_SIGNER, "unsigned cold");
    // Wrong account count and data length.
    let mut ix = pex::unlock(&a.cold, &a, true);
    ix.accounts.push(AccountMeta::new_readonly(SYSTEM, false));
    env.expect_custom(&[ix], berr::WRONG_ACCOUNT_COUNT, "trailing account");
    let mut ix = pex::unlock(&a.cold, &a, true);
    ix.data.push(0);
    env.expect_custom(&[ix], berr::INVALID_INSTRUCTION_DATA, "data length");
    env.expect_custom(
        &[Instruction { program_id: pex::bond_id(), accounts: vec![], data: vec![0x09] }],
        berr::INVALID_INSTRUCTION_DATA,
        "unknown discriminator",
    );
}

#[test]
fn create_guards_and_over_funded_pda() {
    let mut env = pex::env(FeeBuild::Bps0);
    let mut a = bond_a();
    // Over-funded PDA: no top-up from the fee payer.
    env.set_lamports(&a.pda(), 10 * LAMPORTS_PER_SOL);
    let payer0 = env.lamports(&key(seed::PAYER));
    // bonded_lamports below the 0.05 SOL floor or off its grid.
    for amount in [0, MIN_BOND_LAMPORTS - 1, MIN_BOND_LAMPORTS + 1, 75_000_000, 1_000_000_001] {
        a.bonded = amount;
        env.expect_custom(&[pex::create_bond(&key(seed::PAYER), &a)], berr::INVALID_BOND_AMOUNT, "off-grid amount");
    }
    a.bonded = 1_000_000_000;
    a.assets = (1u64 << 63) | (1u64 << 7) | 1;
    create(&mut env, &a);
    assert_eq!(bond_view(&env, &a).assets, (1u64 << 63) | (1u64 << 7) | 1);
    assert_eq!(env.lamports(&key(seed::PAYER)), payer0, "over-funded PDA: zero top-up");
    assert_eq!(env.lamports(&a.pda()), 10 * LAMPORTS_PER_SOL);
    env.expect_custom(&[pex::create_bond(&key(seed::PAYER), &a)], berr::ACCOUNT_ALREADY_INITIALIZED, "twice");
    // Bond B funds 5 SOL; bond C funds exactly the 0.05 SOL floor. A new slot
    // first: parnote-pool replaces the RootHistory head on same-slot root
    // updates, which would overwrite the prefix root (index 6) that bfund_c uses.
    advance_slots(&mut env, 1);
    let bb = bond_b();
    create_and_fund(&mut env, &bb, "bfund_b");
    assert_eq!(env.lamports(&bb.vault()), 5 * LAMPORTS_PER_SOL);
    let c = bond_c();
    create_and_fund(&mut env, &c, "bfund_c");
    assert_eq!(env.lamports(&c.vault()), MIN_BOND_LAMPORTS);
    assert_eq!(bond_view(&env, &c).bonded, MIN_BOND_LAMPORTS);
}

/// 5 bps with an unfunded 0-lamport deployer fee recipient: the fee on both
/// 0.05 SOL (25,000) and 1 SOL (500,000) is below `rent_min(0)`, so it is
/// skipped and swept to the exit recipient; the recipient stays at 0 lamports.
#[test]
fn five_bps_unfunded_fee_recipient_at_0_05_sol_and_1_sol() {
    let b = FeeBuild::Bps5;
    for (spec, proof) in [(bond_c(), "bfund_c"), (bond_a(), "bfund_a")] {
        let mut env = pex::env(b);
        let dfr = b.deployer_fee_recipient();
        assert_eq!(env.lamports(&dfr), 0, "the recipient has no account");
        create_and_fund(&mut env, &spec, proof);
        env.send(&[pex::unlock(&spec.cold, &spec, true)]).expect("request_unlock");
        advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
        let fee = b.fee(spec.bonded);
        assert!(fee > 0 && fee < env.rent0, "{fee} must be a positive sub-rent fee");
        let exit = key(pseed::EXIT);
        // Payable (System-owned, no account) with fee > 0: the recipient must be writable.
        env.expect_custom(
            &[pex::withdraw_public(&spec, &exit, &key(pseed::RENT), &dfr, false)],
            berr::ACCOUNT_NOT_WRITABLE,
            "read-only",
        );
        env.send(&[pex::withdraw_public(&spec, &exit, &key(pseed::RENT), &dfr, true)])
            .unwrap_or_else(|f| panic!("{:?}\n{}", f.err, f.logs.join("\n")));
        assert_eq!(env.lamports(&dfr), 0, "sub-rent fee skipped");
        assert_eq!(env.lamports(&exit), spec.bonded, "the unpaid fee is swept to the exit recipient");
        assert_eq!(env.lamports(&spec.vault()), 0);
        println!("5 bps at {} lamports: fee {fee} skipped, exit received {}", spec.bonded, spec.bonded);
    }
}

/// `supported_assets_bitmask == 0` is the discovery soft-pause (`BOND-D11`):
/// `create_bond(0) -> fund -> update_descriptor(non-zero) -> update_descriptor(0)
/// -> request_unlock -> withdraw_public`, with `state` and `funded_slot` kept
/// across every `0 <-> non-zero` update and the bond SOL locked throughout.
#[test]
fn assets_zero_soft_pause_lifecycle_keeps_funded_slot() {
    for b in FeeBuild::ALL {
        let mut env = pex::env(b);
        let a = BondSpec { assets: 0, ..bond_a() };
        create(&mut env, &a);
        let v = bond_view(&env, &a);
        assert_eq!((v.state, v.assets, v.descriptor_rev, v.funded_slot), (0, 0, 1, 0), "{b:?}: Unfunded, paused");
        // Unfunded soft-paused bonds accept descriptor updates (0 -> 0).
        env.send(&[pex::update_descriptor(&a.hot, &a, &a.onion, 0)]).expect("update Unfunded 0 -> 0");
        let p = pex_proof("bfund_a");
        env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("fund");
        let v = bond_view(&env, &a);
        let funded = v.funded_slot;
        assert_eq!((v.state, v.assets), (1, 0), "{b:?}: Active while soft-paused");
        assert_eq!(funded, env.slot());
        assert_eq!(env.lamports(&a.vault()), a.bonded);

        // 0 -> non-zero (hot key): resumes discovery, keeps state and funded_slot.
        advance_slots(&mut env, 3);
        env.send(&[pex::update_descriptor(&a.hot, &a, &[0x0d; 32], 0b110_0000)]).expect("resume");
        let v = bond_view(&env, &a);
        assert_eq!((v.state, v.assets, v.funded_slot, v.descriptor_rev), (1, 0b110_0000, funded, 3), "{b:?}");
        assert_eq!(v.descriptor_updated_slot, env.slot());

        // non-zero -> 0 (cold key): pauses again, keeps state and funded_slot.
        advance_slots(&mut env, 5);
        env.send(&[pex::update_descriptor(&a.cold, &a, &[0x0d; 32], 0)]).expect("pause");
        let v = bond_view(&env, &a);
        assert_eq!((v.state, v.assets, v.funded_slot, v.descriptor_rev), (1, 0, funded, 4), "{b:?}");
        assert_eq!(v.unlock_requested_slot, 0);

        // The paused bond stays locked: no withdrawal before request_unlock.
        let exit = key(pseed::EXIT);
        let rent = key(pseed::RENT);
        let fee = b.fee(a.bonded);
        env.expect_custom(
            &[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee > 0)],
            berr::INVALID_STATE,
            "withdraw while Active and soft-paused",
        );
        assert_eq!(env.lamports(&a.vault()), a.bonded);

        // request_unlock -> UNBONDING_DELAY_SLOTS -> withdraw_public.
        env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
        let v = bond_view(&env, &a);
        assert_eq!((v.state, v.assets, v.funded_slot, v.unlock_requested_slot), (2, 0, funded, env.slot()));
        advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS - 1);
        env.expect_custom(
            &[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee > 0)],
            berr::UNBONDING_NOT_ELAPSED,
            "slot - 1",
        );
        advance_slots(&mut env, 1);
        let dfr0 = env.lamports(&dfr(b));
        env.send(&[pex::withdraw_public(&a, &exit, &rent, &dfr(b), fee > 0)])
            .unwrap_or_else(|f| panic!("{b:?}: withdraw_public {:?} {}", f.err, f.logs.join("\n")));
        let paid = env.lamports(&dfr(b)) - dfr0;
        assert!(paid == 0 || paid == fee, "{b:?}: fee {paid}");
        assert_eq!(env.lamports(&exit), a.bonded - paid, "{b:?}: exit gets bonded - fee");
        assert_eq!(env.lamports(&a.vault()), 0, "zero-dust vault");
        assert_eq!(env.lamports(&a.pda()), 0, "bond closed");
        println!("{b:?}: assets == 0 soft-pause lifecycle OK (funded_slot {funded} kept)");
    }
}

#[test]
fn unlocking_rejects_update_and_rotate_and_cancel_restores_active() {
    let mut env = pex::env(FeeBuild::Bps5);
    let a = bond_a();
    create_and_fund(&mut env, &a, "bfund_a");
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
    env.expect_custom(&[pex::update_descriptor(&a.hot, &a, &[5; 32], 1)], berr::INVALID_STATE, "update Unlocking");
    env.expect_custom(
        &[pex::rotate_hot_key(&a.cold, &key(pseed::NEWHOT), &a)],
        berr::INVALID_STATE,
        "rotate Unlocking",
    );
    env.expect_custom(&[pex::unlock(&a.hot, &a, false)], berr::INVALID_AUTHORITY, "hot cancels");
    advance_slots(&mut env, 1);
    env.send(&[pex::unlock(&a.cold, &a, false)]).expect("cancel_unlock");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.unlock_requested_slot, v.funded_slot), (1, 0, env.slot()));
    // Hot key on withdraw: hot in the cold slot is rejected.
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request again");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let hot_as_cold = BondSpec { cold: a.hot, ..a };
    let mut ix = pex::withdraw_public(&hot_as_cold, &key(pseed::EXIT), &key(pseed::RENT), &test_fee_recipient(), true);
    ix.accounts[1] = AccountMeta::new(a.pda(), false);
    ix.accounts[2] = AccountMeta::new(a.vault(), false);
    env.expect_custom(&[ix], berr::INVALID_AUTHORITY, "hot withdraws");
}

#[test]
fn dust_sweep_aliasing_and_same_tx_revival() {
    let b = FeeBuild::Bps200;
    let mut env = pex::env(b);
    let a = bond_a();
    // close_unfunded sweeps vault dust.
    create(&mut env, &a);
    env.donate(&a.vault(), 1);
    let rent = key(pseed::RENT);
    let r0 = env.lamports(&rent);
    let bond_rent = env.lamports(&a.pda());
    env.expect_custom(&[pex::bond_close_unfunded(&a, &a.vault())], berr::ALIASED_RECIPIENT, "rent = vault");
    env.send(&[pex::bond_close_unfunded(&a, &rent)]).expect("close_unfunded");
    assert_eq!(env.lamports(&rent) - r0, bond_rent + 1);
    assert_eq!((env.lamports(&a.vault()), env.lamports(&a.pda())), (0, 0));
    // Re-create, fund, unlock; aliasing on withdraw.
    create_and_fund(&mut env, &a, "bfund_a");
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let exit = key(pseed::EXIT);
    env.expect_custom(
        &[pex::withdraw_public(&a, &a.vault(), &rent, &dfr(b), true)],
        berr::ALIASED_RECIPIENT,
        "exit = vault",
    );
    env.expect_custom(
        &[pex::withdraw_public(&a, &exit, &a.pda(), &dfr(b), true)],
        berr::ALIASED_RECIPIENT,
        "rent = bond",
    );
    env.expect_custom(
        &[pex::withdraw_public(&a, &exit, &rent, &key(seed::WALLET), true)],
        berr::INVALID_AUTHORITY,
        "wrong dfr",
    );
    env.expect_custom(
        &[pex::withdraw_public(&a, &exit, &rent, &dfr(b), false)],
        berr::ACCOUNT_NOT_WRITABLE,
        "dfr read-only",
    );
    // Same-transaction revival: [withdraw_public, Transfer -> bond_pda, update_descriptor] reverts as a whole.
    let revive = transfer(&key(seed::GAS), &a.pda(), rent168(&env));
    let r = env.send(&[
        pex::withdraw_public(&a, &exit, &rent, &dfr(b), true),
        revive.clone(),
        pex::update_descriptor(&a.cold, &a, &[9; 32], 1),
    ]);
    match r {
        Err(f) => assert_eq!(f.custom(), Some((3, berr::INVALID_OWNER)), "{:?}", f.err),
        Ok(_) => panic!("a revived bond_pda must not act as a bond"),
    }
    assert_eq!(bond_view(&env, &a).state, 2, "the whole transaction reverted");
    // The withdrawal alone succeeds; a revived (System-owned) address is not a bond.
    env.send(&[pex::withdraw_public(&a, &exit, &rent, &dfr(b), true)]).expect("withdraw");
    env.send(&[revive]).expect("revive with lamports");
    env.expect_custom(&[pex::unlock(&a.cold, &a, true)], berr::INVALID_OWNER, "revived address");
}

#[test]
fn worst_case_withdraw_to_pool_packet_and_cu() {
    let b = FeeBuild::Bps200;
    let mut env = pex::env(b);
    let a = bond_a();
    create_and_fund(&mut env, &a, "bfund_a");
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let p = pex_proof("bdep_a_200_fee");
    // 14 distinct instruction accounts: separate payer, cold, rent, deployer fee and pool relayer accounts.
    let ix = pex::withdraw_to_pool(
        &key(seed::FEE_PAYER),
        &a,
        &key(pseed::RENT),
        &dfr(b),
        true,
        p,
        p.flags,
        &key(seed::RELAYER),
    );
    let distinct: std::collections::BTreeSet<_> = ix.accounts.iter().map(|m| m.pubkey).collect();
    assert_eq!(distinct.len(), 14);
    // The spec's worst case: `payer` (#0) is also the transaction fee payer; `cold_authority` co-signs.
    let ixs = [cu_limit_ix(1_400_000), cu_price_ix(1), ix];
    let tx = env.legacy_tx(&ixs, seed::FEE_PAYER);
    let m = &tx.message;
    let size = bincode::serialize(&tx).unwrap().len();
    println!(
        "worst-case withdraw_to_pool legacy packet: {size} B (limit 1,232): {} signatures, {} keys, header {:?}, ix data {} B",
        tx.signatures.len(),
        m.account_keys.len(),
        (
            m.header.num_required_signatures,
            m.header.num_readonly_signed_accounts,
            m.header.num_readonly_unsigned_accounts
        ),
        m.instructions.iter().map(|i| i.data.len()).sum::<usize>()
    );
    let budget = 1_232usize;
    let s = env.send_tx(tx).unwrap_or_else(|f| panic!("{:?}\n{}", f.err, f.logs.join("\n")));
    assert!(s.cu <= CU_CEILING, "{} CU", s.cu);
    println!("worst-case withdraw_to_pool: {} CU", s.cu);
    assert!(size < budget, "worst-case legacy packet {size} B >= {budget} B");
    let _ = pool_id();
}
