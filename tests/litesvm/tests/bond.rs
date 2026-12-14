// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX: the single zero-fee `parnote-bond` SBPFv3 ELF (`BOND.md`
//! `BOND-D12`) under the KS1 mainnet-parity runtime, funded and withdrawn
//! through real `parnote-pool` CPIs with `DEVNET_TEST_ONLY` Groth16 proofs
//! (`fixtures/pex_proofs.json`). `withdraw_public` takes 6 accounts and
//! `withdraw_to_pool` 13; no fee is ever deducted.

use parnote_litesvm_tests::{
    consts::{FeeBuild, LAMPORTS_PER_SOL, SYSTEM, key, pool_id, seed},
    pex::{self, BondSpec, BondView, MIN_BOND_LAMPORTS, berr, bond_a, bond_b, bond_c, pex_proof, pseed},
    pool::{self, Keys},
    svm::{Env, cu_limit_ix, cu_price_ix},
};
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

/// The bond ELF is the same on every build; the pool and escrow ELFs of the 0-bps build.
fn env() -> Env {
    pex::env(FeeBuild::Bps0)
}

fn rent168(env: &Env) -> u64 {
    env.svm.minimum_balance_for_rent_exemption(pex::BOND_LEN)
}

#[test]
fn lifecycle_withdraw_public_zero_fee() {
    let mut env = env();
    let a = bond_a();
    // 1-lamport pre-funded bond_pda and vault dust (griefers).
    env.set_lamports(&a.pda(), 1);
    env.set_lamports(&a.vault(), 7);
    let payer0 = env.lamports(&key(seed::PAYER));
    create(&mut env, &a);
    assert_eq!(env.lamports(&a.pda()), rent168(&env), "exact rent top-up");
    assert_eq!(payer0 - env.lamports(&key(seed::PAYER)), rent168(&env) - 1);
    let v = bond_view(&env, &a);
    assert_eq!((v.version, v.state, v.bonded, v.descriptor_rev, v.funded_slot), (1, 0, a.bonded, 1, 0));
    let cu = {
        let p = pex_proof("bfund_a");
        env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("fund").cu
    };
    assert!(cu <= CU_CEILING, "fund_bond_from_pool {cu} CU");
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
    env.expect_custom(&[pex::withdraw_public(&a, &exit, &rent)], berr::UNBONDING_NOT_ELAPSED, "early");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS - 1);
    env.expect_custom(&[pex::withdraw_public(&a, &exit, &rent)], berr::UNBONDING_NOT_ELAPSED, "slot - 1");
    advance_slots(&mut env, 1);
    let bond_rent = env.lamports(&a.pda());
    let s = env
        .send(&[pex::withdraw_public(&a, &exit, &rent)])
        .unwrap_or_else(|f| panic!("withdraw_public {:?} {}", f.err, f.logs.join("\n")));
    // Zero fee: the exit recipient receives 100% of the vault (bond and dust).
    assert_eq!(env.lamports(&exit), a.bonded + 7, "exit gets bonded + dust");
    assert_eq!(env.lamports(&rent), bond_rent, "rent recipient gets the bond rent");
    assert_eq!(env.lamports(&a.vault()), 0, "zero-dust vault");
    assert_eq!(env.lamports(&a.pda()), 0, "bond closed");
    assert!(env.data(&a.pda()).is_empty());
    println!("zero-fee lifecycle OK, fund {cu} CU, withdraw_public {} CU", s.cu);
}

#[test]
fn withdraw_public_at_the_0_05_sol_floor_pays_the_exit_in_full() {
    let mut env = env();
    let c = bond_c();
    create_and_fund(&mut env, &c, "bfund_c");
    env.send(&[pex::unlock(&c.cold, &c, true)]).expect("request_unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let exit = key(pseed::EXIT);
    assert_eq!(env.lamports(&exit), 0);
    env.send(&[pex::withdraw_public(&c, &exit, &key(pseed::RENT))])
        .unwrap_or_else(|f| panic!("{:?}\n{}", f.err, f.logs.join("\n")));
    assert_eq!(env.lamports(&exit), MIN_BOND_LAMPORTS, "the 0.05 SOL floor bond is returned in full");
    assert_eq!((env.lamports(&c.vault()), env.lamports(&c.pda())), (0, 0));
}

#[test]
fn withdraw_to_pool_deposits_the_full_bond() {
    let mut env = env();
    let a = bond_a();
    create_and_fund(&mut env, &a, "bfund_a");
    env.donate(&a.vault(), 3); // dust after funding
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let p = pex_proof("bdep_a_0");
    assert_eq!(p.public_in, a.bonded, "the fixture deposit is the full bond");
    let rent = key(pseed::RENT);
    let (pv0, rent0) = (env.lamports(&pool::pool_vault()), env.lamports(&rent));
    let bond_rent = env.lamports(&a.pda());
    // flags & 0x02 is rejected before any CPI.
    env.expect_custom(
        &[pex::withdraw_to_pool(&key(seed::PAYER), &a, &rent, p, 0x02, &key(seed::RELAYER))],
        berr::INVALID_TRANSACT_ARGS,
        "has_adapter_data_hash",
    );
    // A v2.2-style fee-deducted deposit (5 or 200 bps of 1 SOL) is rejected before any CPI.
    for short in [a.bonded - 500_000, a.bonded - 20_000_000, a.bonded - 1, a.bonded + 1] {
        let q = pool::Proof { public_in: short, ..p.clone() };
        env.expect_custom(
            &[pex::withdraw_to_pool(&key(seed::PAYER), &a, &rent, &q, q.flags, &key(seed::RELAYER))],
            berr::INVALID_TRANSACT_ARGS,
            "public_in != bonded_lamports",
        );
    }
    let s = env
        .send(&[pex::withdraw_to_pool(&key(seed::PAYER), &a, &rent, p, p.flags, &key(seed::RELAYER))])
        .unwrap_or_else(|f| panic!("withdraw_to_pool {:?}\n{}", f.err, f.logs.join("\n")));
    assert!(s.cu <= CU_CEILING, "withdraw_to_pool {} CU", s.cu);
    assert_eq!(env.lamports(&pool::pool_vault()) - pv0, a.bonded, "public_in = bonded_lamports");
    assert_eq!(env.lamports(&rent) - rent0, bond_rent + 3, "rent recipient gets the bond rent and the dust");
    assert_eq!((env.lamports(&a.vault()), env.lamports(&a.pda())), (0, 0));
    println!("withdraw_to_pool OK ({} CU), full bond deposited", s.cu);
}

#[test]
fn old_fee_account_layouts_are_rejected() {
    let mut env = env();
    let a = bond_a();
    create_and_fund(&mut env, &a, "bfund_a");
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    let (exit, rent) = (key(pseed::EXIT), key(pseed::RENT));
    // The v2.2 7-account withdraw_public (deployer_fee_recipient at #5).
    let mut ix = pex::withdraw_public(&a, &exit, &rent);
    ix.accounts.insert(5, AccountMeta::new_readonly(SYSTEM, false));
    env.expect_custom(&[ix], berr::WRONG_ACCOUNT_COUNT, "7-account withdraw_public");
    // The v2.2 14-account withdraw_to_pool.
    let p = pex_proof("bdep_a_0");
    let mut ix = pex::withdraw_to_pool(&key(seed::PAYER), &a, &rent, p, p.flags, &key(seed::RELAYER));
    ix.accounts.insert(5, AccountMeta::new_readonly(SYSTEM, false));
    env.expect_custom(&[ix], berr::WRONG_ACCOUNT_COUNT, "14-account withdraw_to_pool");
    // One account short.
    let mut ix = pex::withdraw_public(&a, &exit, &rent);
    ix.accounts.pop();
    env.expect_custom(&[ix], berr::WRONG_ACCOUNT_COUNT, "5-account withdraw_public");
    assert_eq!(bond_view(&env, &a).state, 2, "still Unlocking");
    env.send(&[pex::withdraw_public(&a, &exit, &rent)]).expect("the 6-account layout withdraws");
}

fn advance_slots(env: &mut Env, n: u64) {
    let mut c = env.clock();
    c.slot += n;
    env.svm.set_sysvar(&c);
}

#[test]
fn instruction_ripping_is_rejected() {
    let mut env = env();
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
    let mut env = env();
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
    let mut env = env();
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
    let mut env = env();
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
    let mut env = env();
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

/// `supported_assets_bitmask == 0` is the discovery soft-pause (`BOND-D11`):
/// `create_bond(0) -> fund -> update_descriptor(non-zero) -> update_descriptor(0)
/// -> request_unlock -> withdraw_public`, with `state` and `funded_slot` kept
/// across every `0 <-> non-zero` update and the bond SOL locked throughout.
#[test]
fn assets_zero_soft_pause_lifecycle_keeps_funded_slot() {
    let mut env = env();
    let a = BondSpec { assets: 0, ..bond_a() };
    create(&mut env, &a);
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.assets, v.descriptor_rev, v.funded_slot), (0, 0, 1, 0), "Unfunded, paused");
    // Unfunded soft-paused bonds accept descriptor updates (0 -> 0).
    env.send(&[pex::update_descriptor(&a.hot, &a, &a.onion, 0)]).expect("update Unfunded 0 -> 0");
    let p = pex_proof("bfund_a");
    env.send(&[pex::fund_bond(&key(seed::PAYER), &a, p, p.flags, &key(seed::RELAYER))]).expect("fund");
    let v = bond_view(&env, &a);
    let funded = v.funded_slot;
    assert_eq!((v.state, v.assets), (1, 0), "Active while soft-paused");
    assert_eq!(funded, env.slot());
    assert_eq!(env.lamports(&a.vault()), a.bonded);

    // 0 -> non-zero (hot key): resumes discovery, keeps state and funded_slot.
    advance_slots(&mut env, 3);
    env.send(&[pex::update_descriptor(&a.hot, &a, &[0x0d; 32], 0b110_0000)]).expect("resume");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.assets, v.funded_slot, v.descriptor_rev), (1, 0b110_0000, funded, 3));
    assert_eq!(v.descriptor_updated_slot, env.slot());

    // non-zero -> 0 (cold key): pauses again, keeps state and funded_slot.
    advance_slots(&mut env, 5);
    env.send(&[pex::update_descriptor(&a.cold, &a, &[0x0d; 32], 0)]).expect("pause");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.assets, v.funded_slot, v.descriptor_rev), (1, 0, funded, 4));
    assert_eq!(v.unlock_requested_slot, 0);

    // The paused bond stays locked: no withdrawal before request_unlock.
    let exit = key(pseed::EXIT);
    let rent = key(pseed::RENT);
    env.expect_custom(
        &[pex::withdraw_public(&a, &exit, &rent)],
        berr::INVALID_STATE,
        "withdraw while Active and soft-paused",
    );
    assert_eq!(env.lamports(&a.vault()), a.bonded);

    // request_unlock -> UNBONDING_DELAY_SLOTS -> withdraw_public.
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("request_unlock");
    let v = bond_view(&env, &a);
    assert_eq!((v.state, v.assets, v.funded_slot, v.unlock_requested_slot), (2, 0, funded, env.slot()));
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS - 1);
    env.expect_custom(&[pex::withdraw_public(&a, &exit, &rent)], berr::UNBONDING_NOT_ELAPSED, "slot - 1");
    advance_slots(&mut env, 1);
    env.send(&[pex::withdraw_public(&a, &exit, &rent)])
        .unwrap_or_else(|f| panic!("withdraw_public {:?} {}", f.err, f.logs.join("\n")));
    assert_eq!(env.lamports(&exit), a.bonded, "zero fee: exit gets the whole bond");
    assert_eq!(env.lamports(&a.vault()), 0, "zero-dust vault");
    assert_eq!(env.lamports(&a.pda()), 0, "bond closed");
    println!("assets == 0 soft-pause lifecycle OK (funded_slot {funded} kept)");
}

#[test]
fn unlocking_rejects_update_and_rotate_and_cancel_restores_active() {
    let mut env = env();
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
    let mut ix = pex::withdraw_public(&hot_as_cold, &key(pseed::EXIT), &key(pseed::RENT));
    ix.accounts[1] = AccountMeta::new(a.pda(), false);
    ix.accounts[2] = AccountMeta::new(a.vault(), false);
    env.expect_custom(&[ix], berr::INVALID_AUTHORITY, "hot withdraws");
}

#[test]
fn dust_sweep_aliasing_and_same_tx_revival() {
    let mut env = env();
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
    env.expect_custom(&[pex::withdraw_public(&a, &a.vault(), &rent)], berr::ALIASED_RECIPIENT, "exit = vault");
    env.expect_custom(&[pex::withdraw_public(&a, &a.pda(), &rent)], berr::ALIASED_RECIPIENT, "exit = bond");
    env.expect_custom(&[pex::withdraw_public(&a, &exit, &a.pda())], berr::ALIASED_RECIPIENT, "rent = bond");
    env.expect_custom(&[pex::withdraw_public(&a, &exit, &a.vault())], berr::ALIASED_RECIPIENT, "rent = vault");
    let mut ix = pex::withdraw_public(&a, &exit, &rent);
    ix.accounts[3].is_writable = false;
    env.expect_custom(&[ix], berr::ACCOUNT_NOT_WRITABLE, "exit read-only");
    // Same-transaction revival: [withdraw_public, Transfer -> bond_pda, update_descriptor] reverts as a whole.
    let revive = transfer(&key(seed::GAS), &a.pda(), rent168(&env));
    let r = env.send(&[
        pex::withdraw_public(&a, &exit, &rent),
        revive.clone(),
        pex::update_descriptor(&a.cold, &a, &[9; 32], 1),
    ]);
    match r {
        Err(f) => assert_eq!(f.custom(), Some((3, berr::INVALID_OWNER)), "{:?}", f.err),
        Ok(_) => panic!("a revived bond_pda must not act as a bond"),
    }
    assert_eq!(bond_view(&env, &a).state, 2, "the whole transaction reverted");
    // The withdrawal alone succeeds; a revived (System-owned) address is not a bond.
    env.send(&[pex::withdraw_public(&a, &exit, &rent)]).expect("withdraw");
    env.send(&[revive]).expect("revive with lamports");
    env.expect_custom(&[pex::unlock(&a.cold, &a, true)], berr::INVALID_OWNER, "revived address");
}

#[test]
fn worst_case_withdraw_to_pool_packet_and_cu() {
    let mut env = env();
    let a = bond_a();
    create_and_fund(&mut env, &a, "bfund_a");
    env.send(&[pex::unlock(&a.cold, &a, true)]).expect("unlock");
    advance_slots(&mut env, pex::UNBONDING_DELAY_SLOTS);
    // The full bond plus an open 5,000-lamport pool relayer fee (writable fee_recipient).
    let p = pex_proof("bdep_a_0_fee");
    assert_eq!((p.public_in, p.fee), (a.bonded, 5_000));
    // 13 distinct instruction accounts: separate payer, cold, rent and pool relayer accounts.
    let ix = pex::withdraw_to_pool(&key(seed::FEE_PAYER), &a, &key(pseed::RENT), p, p.flags, &key(seed::RELAYER));
    let distinct: std::collections::BTreeSet<_> = ix.accounts.iter().map(|m| m.pubkey).collect();
    assert_eq!(distinct.len(), 13);
    let relayer0 = env.lamports(&key(seed::RELAYER));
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
    assert_eq!(env.lamports(&key(seed::RELAYER)) - relayer0, 5_000, "the pool relayer fee is paid by the pool");
    assert_eq!((env.lamports(&a.vault()), env.lamports(&a.pda())), (0, 0));
    let _ = pool_id();
}
