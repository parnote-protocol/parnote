// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seeded differential test: the pure functions of `parnote_bond::state`
//! against the reference model `spec/ref-state-machine-pex/src/bond.rs`,
//! driven with identical random inputs. Every step compares the result (and
//! the exact error), every stored field, and (for withdrawals) the full lamport
//! ledger after the flows.

use parnote_bond::{
    cluster::{MIN_BOND_LAMPORTS, UNBONDING_DELAY_SLOTS},
    error::BondError,
    state::{
        BondState, BondStatus, FundRequest, WithdrawChecks, WithdrawLedger, WithdrawRoute, create_top_up,
        validate_create,
    },
};
use parnote_spec_ref_state_machine_pex::bond as r;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const RENT0: u64 = 890_880;
const RENT_STATE: u64 = 2_060_160;
const KEYS: [[u8; 32]; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

fn code(e: BondError) -> u32 {
    e as u32
}
fn rcode(e: r::BondError) -> u32 {
    e as u32
}

fn same_fields(m: &r::Bond, s: &Option<BondState>) {
    match s {
        None => assert!(!m.exists),
        Some(s) => {
            assert!(m.exists);
            assert_eq!(m.state as u8, s.state as u8);
            assert_eq!(m.bonded_lamports, s.bonded_lamports);
            assert_eq!(m.cold_authority, s.cold_authority);
            assert_eq!(m.hot_pubkey, s.hot_pubkey);
            assert_eq!(m.onion_v3_pubkey, s.onion_v3_pubkey);
            assert_eq!(m.supported_assets_bitmask, s.supported_assets_bitmask);
            assert_eq!(m.descriptor_rev, s.descriptor_rev);
            assert_eq!(m.funded_slot, s.funded_slot);
            assert_eq!(m.unlock_requested_slot, s.unlock_requested_slot);
            assert_eq!(m.descriptor_updated_slot, s.descriptor_updated_slot);
        }
    }
}

/// The crate's withdrawal flows on a copy of the reference ledger.
struct ModelLedger<'a> {
    l: &'a mut r::Ledger,
    sweep_to: r::AccountId,
    pool_fee: u64,
    pool_fee_recipient: r::AccountId,
}

impl WithdrawLedger for ModelLedger<'_> {
    type Error = BondError;
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.l.get(r::AccountId::DeployerFeeRecipient)
    }
    fn pay_deployer_fee(&mut self, a: u64) -> Result<(), BondError> {
        assert!(self.l.transfer(r::AccountId::VaultPda, r::AccountId::DeployerFeeRecipient, a));
        Ok(())
    }
    fn deposit_to_pool(&mut self, a: u64) -> Result<(), BondError> {
        assert!(self.l.transfer(r::AccountId::VaultPda, r::AccountId::PoolVault, a));
        assert!(self.l.transfer(r::AccountId::PoolVault, self.pool_fee_recipient, self.pool_fee));
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.l.get(r::AccountId::VaultPda)
    }
    fn sweep(&mut self, a: u64) -> Result<(), BondError> {
        assert!(self.l.transfer(r::AccountId::VaultPda, self.sweep_to, a));
        Ok(())
    }
}

#[test]
fn state_functions_match_the_reference_model() {
    let ids = r::AccountId::ALL;
    let mut steps = 0u64;
    let mut ok_steps = 0u64;
    let mut per_op = [0u64; 9];
    for seed in 1..=3_000u64 {
        let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let bps = [0u16, 5, 200][g.below(3) as usize];
        let params = r::Params {
            cluster: r::Cluster { min_bond_lamports: MIN_BOND_LAMPORTS, unbonding_delay_slots: UNBONDING_DELAY_SLOTS },
            deployer_fee_bps: bps,
            rent_min_state: RENT_STATE,
        };
        let mut ml = r::Ledger::default()
            .with(r::AccountId::FeePayer, 1_000_000_000_000)
            .with(r::AccountId::PoolVault, 1_000_000_000_000)
            .with(r::AccountId::DeployerFeeRecipient, [0, 1, RENT0][g.below(3) as usize])
            .with(r::AccountId::BondPda, [0, 1, 3_000_000][g.below(3) as usize])
            .with(r::AccountId::VaultPda, [0, 0, 7][g.below(3) as usize]);
        let mut m = r::Bond::absent();
        let mut s: Option<BondState> = None;
        let mut slot = 1_000u64;
        for _ in 0..30 {
            slot += [0u64, 1, 100, 599, 600, 601, 700][g.below(7) as usize];
            steps += 1;
            // Mostly wallets, sometimes any account (including the two bond PDAs).
            let pick_wallet = |g: &mut Rng| {
                if g.below(6) == 0 {
                    ids[g.below(ids.len() as u64) as usize]
                } else {
                    [r::AccountId::WalletA, r::AccountId::WalletB, r::AccountId::Relayer, r::AccountId::ColdAuthority]
                        [g.below(4) as usize]
                }
            };
            // State-aware operation choice: every transition stays reachable.
            let op = match (m.exists, m.state) {
                (false, _) if g.below(2) == 0 => 0,
                (true, r::BondStatus::Unfunded) if g.below(3) == 0 => 1,
                (true, r::BondStatus::Active) if g.below(3) == 0 => 5,
                (true, r::BondStatus::Unlocking) if g.below(3) == 0 => 8,
                _ => g.below(9),
            };
            let mut kind = op as usize;
            let (got, want): (Result<(), u32>, Result<(), u32>) = match op {
                0 => {
                    let a = r::CreateArgs {
                        bonded_lamports: [
                            MIN_BOND_LAMPORTS,
                            1_000_000_000,
                            5_000_000_000,
                            20 * MIN_BOND_LAMPORTS,
                            0,
                            MIN_BOND_LAMPORTS - 1,
                            MIN_BOND_LAMPORTS + 1,
                            75_000_000,
                        ][g.below(8) as usize],
                        cold_authority: KEYS[[0usize, 0, 0, 1][g.below(4) as usize]],
                        hot_pubkey: KEYS[[1usize, 1, 2, 0][g.below(4) as usize]],
                        onion_v3_pubkey: [[9u8, 9, 9, 0][g.below(4) as usize]; 32],
                        supported_assets_bitmask: [1, 0x7f, 0x60, 1, 0x7f, 0, 0x80, 1 << 63][g.below(8) as usize],
                        fee_payer: if g.below(10) == 0 { r::AccountId::BondPda } else { r::AccountId::FeePayer },
                    };
                    let bond_before = ml.get(r::AccountId::BondPda);
                    let want = m.create(&params, a, &mut ml).map_err(rcode);
                    let got = (|| {
                        validate_create(
                            a.bonded_lamports,
                            &a.cold_authority,
                            &a.hot_pubkey,
                            &a.onion_v3_pubkey,
                            a.supported_assets_bitmask,
                        )?;
                        if a.fee_payer == r::AccountId::BondPda {
                            return Err(BondError::AliasedRecipient);
                        }
                        if s.is_some() {
                            return Err(BondError::AccountAlreadyInitialized);
                        }
                        Ok(())
                    })()
                    .map_err(code);
                    if got.is_ok() {
                        // The crate's rent top-up equals the lamports the model moved into bond_pda.
                        assert_eq!(ml.get(r::AccountId::BondPda), bond_before + create_top_up(RENT_STATE, bond_before));
                        s = Some(BondState::new_unfunded(
                            a.bonded_lamports,
                            255,
                            254,
                            &a.cold_authority,
                            &a.hot_pubkey,
                            &a.onion_v3_pubkey,
                            a.supported_assets_bitmask,
                            &[0; 16],
                        ));
                    }
                    (got, want)
                }
                1 => {
                    let w = r::PoolWithdrawal {
                        accepted: g.below(8) != 0,
                        public_in: if g.below(16) == 0 { 1 } else { 0 },
                        public_out: m.bonded_lamports + [0, 0, 0, 0, 0, 1][g.below(6) as usize],
                        pool_fee: g.below(3) * 5_000,
                        flags: [0, 1, 2, 3, 0, 1, 4, 0x80][g.below(8) as usize],
                        fee_recipient: pick_wallet(&mut g),
                    };
                    let want = m.fund(&params, slot, w, &mut ml).map_err(rcode);
                    let got = match s.as_mut() {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => {
                            let req = FundRequest {
                                fee_recipient_is_bond_pda: w.fee_recipient.is_bond_pda(),
                                flags: w.flags,
                                public_in: w.public_in,
                                public_out: w.public_out,
                            };
                            match st.fund_check(&req) {
                                Err(e) => Err(code(e)),
                                // A pool rejection reverts the whole instruction (a pool error, not a BondError).
                                Ok(()) if !w.accepted => Err(code(BondError::InvalidTransactArgs)),
                                Ok(()) => st.fund_finish(Some(w.public_out), slot).map_err(code),
                            }
                        }
                    };
                    (got, want)
                }
                2 => {
                    let cold_ok = g.below(5) != 0;
                    let rr = pick_wallet(&mut g);
                    let want = m.close_unfunded(cold_ok, rr, &mut ml).map_err(rcode);
                    let got = match &s {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => st.close_unfunded_check(cold_ok, rr.is_bond_pda()).map_err(code),
                    };
                    if got.is_ok() {
                        s = None;
                    }
                    (got, want)
                }
                3 => {
                    let auth = KEYS[[0usize, 1, 1, 2, 3][g.below(5) as usize]];
                    let onion = [[5u8, 5, 5, 0][g.below(4) as usize]; 32];
                    let assets = [3, 0x7f, 3, 0, 0x100][g.below(5) as usize];
                    let want = m.update_descriptor(slot, &auth, &onion, assets).map_err(rcode);
                    let got = match s.as_mut() {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => st.update_descriptor(slot, &auth, &onion, assets).map_err(code),
                    };
                    (got, want)
                }
                4 => {
                    let cold_ok = g.below(5) != 0;
                    let nh = KEYS[[2usize, 3, 2, 3, 0, 1][g.below(6) as usize]];
                    let want = m.rotate_hot_key(slot, cold_ok, &nh).map_err(rcode);
                    let got = match s.as_mut() {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => st.rotate_hot_key(slot, cold_ok, &nh).map_err(code),
                    };
                    (got, want)
                }
                5 | 6 => {
                    let req = if op == 5 { g.below(5) != 0 } else { g.below(2) == 0 };
                    kind = if req { 5 } else { 6 };
                    let cold_ok = g.below(6) != 0;
                    let want = if req { m.request_unlock(slot, cold_ok) } else { m.cancel_unlock(slot, cold_ok) }
                        .map_err(rcode);
                    let got = match s.as_mut() {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => {
                            if req { st.request_unlock(slot, cold_ok) } else { st.cancel_unlock(slot, cold_ok) }
                                .map_err(code)
                        }
                    };
                    (got, want)
                }
                _ => {
                    let bonded = m.bonded_lamports;
                    let fee = r::deployer_fee(bonded, bps);
                    let cold_ok = g.below(6) != 0;
                    let rent_rcpt = pick_wallet(&mut g);
                    let dfr = r::FeeRecipient {
                        matches: g.below(16) != 0,
                        writable: g.below(8) != 0,
                        unpayable: g.below(5) == 0,
                        rent_min: RENT0,
                    };
                    let public = g.below(2) == 0;
                    kind = if public { 7 } else { 8 };
                    let dep = r::PoolDeposit {
                        accepted: true,
                        public_in: bonded - fee + [0, 0, 0, 0, 0, 1][g.below(6) as usize],
                        public_out: [0, 0, 0, 0, 0, 5][g.below(6) as usize],
                        pool_fee: g.below(2) * 5_000,
                        flags: [0, 1, 0, 1, 2, 3, 8][g.below(7) as usize],
                        fee_recipient: pick_wallet(&mut g),
                    };
                    let exit = pick_wallet(&mut g);
                    let route = if public {
                        r::WithdrawRoute::Public { exit_recipient: exit }
                    } else {
                        r::WithdrawRoute::ToPool { deposit: dep }
                    };
                    let mut crate_ledger = ml;
                    let want =
                        m.withdraw(&params, slot, cold_ok, route, rent_rcpt, dfr, &mut ml).map(|_| ()).map_err(rcode);
                    let got = match &s {
                        None => Err(code(BondError::InvalidOwner)),
                        Some(st) => {
                            let checks = WithdrawChecks {
                                deployer_fee_recipient_matches: dfr.matches,
                                deployer_fee_recipient_is_bond_pda: false,
                                deployer_fee_recipient_writable: dfr.writable,
                                deployer_fee_recipient_unpayable: dfr.unpayable,
                                rent_recipient_is_bond_pda: rent_rcpt.is_bond_pda(),
                                route: if public {
                                    WithdrawRoute::Public { exit_recipient_is_bond_pda: exit.is_bond_pda() }
                                } else {
                                    WithdrawRoute::ToPool {
                                        fee_recipient_is_bond_pda: dep.fee_recipient.is_bond_pda(),
                                        flags: dep.flags,
                                        public_in: dep.public_in,
                                        public_out: dep.public_out,
                                    }
                                },
                            };
                            match st.withdraw_check(slot, cold_ok, bps, &checks) {
                                Err(e) => Err(code(e)),
                                Ok(f) => {
                                    assert_eq!(f, fee);
                                    let mut led = ModelLedger {
                                        l: &mut crate_ledger,
                                        sweep_to: if public { exit } else { rent_rcpt },
                                        pool_fee: dep.pool_fee,
                                        pool_fee_recipient: dep.fee_recipient,
                                    };
                                    let out = st
                                        .withdraw_flows(
                                            &mut led,
                                            f,
                                            dfr.unpayable,
                                            dfr.rent_min,
                                            if public { None } else { Some(dep.public_in) },
                                        )
                                        .unwrap();
                                    assert_eq!(crate_ledger.get(r::AccountId::VaultPda), 0);
                                    let rent = crate_ledger.get(r::AccountId::BondPda);
                                    assert!(crate_ledger.transfer(r::AccountId::BondPda, rent_rcpt, rent));
                                    let _ = out;
                                    Ok(())
                                }
                            }
                        }
                    };
                    if got.is_ok() {
                        assert_eq!(crate_ledger, ml, "ledgers after a withdrawal (seed {seed})");
                        s = None;
                    }
                    (got, want)
                }
            };
            assert_eq!(got, want, "seed {seed}");
            if got.is_ok() {
                ok_steps += 1;
                // 0 create, 1 fund, 2 close, 3 update, 4 rotate, 5 request, 6 cancel, 7 public, 8 to pool.
                per_op[kind.min(8)] += 1;
            }
            same_fields(&m, &s);
            if let Some(st) = &s
                && st.state != BondStatus::Unfunded
            {
                assert!(ml.get(r::AccountId::VaultPda) >= st.bonded_lamports);
            }
        }
    }
    println!("bond ref parity: {steps} steps, {ok_steps} successful transitions, per kind {per_op:?}");
    // Coverage: create, fund, close_unfunded, update, rotate, request_unlock, cancel_unlock and withdrawals.
    for (k, n) in per_op.iter().enumerate() {
        assert!(*n >= 100, "transition kind {k} succeeded only {n} times");
    }
}
