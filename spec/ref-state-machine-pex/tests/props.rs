// SPDX-License-Identifier: MIT OR Apache-2.0
//! Randomized property tests of both reference models (dependency-free
//! xorshift generator, fixed seeds, so every run is reproducible).

use parnote_spec_ref_state_machine_pex::{
    bond::{self, AccountId, Bond, BondStatus, CreateArgs, FeeRecipient, Params, PoolDeposit, WithdrawRoute},
    escrow_secp256k1::{self as esc, Acct, Escrow, SecpGroup, SettleAccounts, Settlement, Status},
};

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
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

const RENT0: u64 = 890_880;

#[test]
fn bond_random_sequences_conserve_lamports_and_keep_the_vault_floor() {
    let accounts = AccountId::ALL;
    for seed in 1..=400u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let bps = [0u16, 5, 200][r.below(3) as usize];
        let p = Params { cluster: bond::DEVNET, deployer_fee_bps: bps, rent_min_state: 2_060_160 };
        let mut l = bond::Ledger::default()
            .with(AccountId::FeePayer, 50_000_000_000)
            .with(AccountId::PoolVault, 1_000_000_000_000)
            .with(AccountId::DeployerFeeRecipient, [0, 1, RENT0][r.below(3) as usize])
            .with(AccountId::BondPda, [0, 1, 9_000_000][r.below(3) as usize]);
        let total = l.total();
        let cold = [1u8; 32];
        let mut b = Bond::absent();
        let mut slot = 100u64;
        for _ in 0..40 {
            slot += r.below(400);
            let pick = |r: &mut Rng| accounts[r.below(accounts.len() as u64) as usize];
            let before_vault = l.get(AccountId::VaultPda);
            let res: Result<(), bond::BondError> = match r.below(9) {
                0 => b.create(
                    &p,
                    CreateArgs {
                        bonded_lamports: [50_000_000u64, 1_000_000_000, 5_000_000_000, 49_999_999, 75_000_000, 0]
                            [r.below(6) as usize],
                        cold_authority: cold,
                        hot_pubkey: [2 + r.below(2) as u8; 32],
                        onion_v3_pubkey: [r.below(2) as u8; 32],
                        supported_assets_bitmask: [0, 1, 0x7f, 0x80][r.below(4) as usize],
                        fee_payer: if r.below(8) == 0 { AccountId::BondPda } else { AccountId::FeePayer },
                    },
                    &mut l,
                ),
                1 => {
                    let out = b.bonded_lamports + if r.below(6) == 0 { 1 } else { 0 };
                    b.fund(
                        &p,
                        slot,
                        bond::PoolWithdrawal {
                            accepted: r.below(8) != 0,
                            public_in: if r.below(10) == 0 { 1 } else { 0 },
                            public_out: out,
                            pool_fee: r.below(3) * 5_000,
                            flags: [0, 1, 4][r.below(3) as usize],
                            fee_recipient: pick(&mut r),
                        },
                        &mut l,
                    )
                }
                2 => b.close_unfunded(r.below(5) != 0, pick(&mut r), &mut l),
                3 => b.update_descriptor(slot, &[[1u8; 32], [2; 32], [3; 32]][r.below(3) as usize], &[7; 32], 1),
                4 => b.rotate_hot_key(
                    slot,
                    r.below(5) != 0,
                    &[[1u8; 32], [2; 32], [3; 32], [4; 32]][r.below(4) as usize],
                ),
                5 => b.request_unlock(slot, r.below(6) != 0),
                6 => b.cancel_unlock(slot, r.below(6) != 0),
                7 | 8 => {
                    let tier = b.bonded_lamports;
                    let fee = bond::deployer_fee(tier, bps);
                    let route = if r.coin() {
                        WithdrawRoute::Public { exit_recipient: pick(&mut r) }
                    } else {
                        WithdrawRoute::ToPool {
                            deposit: PoolDeposit {
                                accepted: r.below(8) != 0,
                                public_in: tier - fee + if r.below(8) == 0 { 1 } else { 0 },
                                public_out: 0,
                                pool_fee: r.below(2) * 5_000,
                                flags: [0, 1, 2][r.below(3) as usize],
                                fee_recipient: pick(&mut r),
                            },
                        }
                    };
                    let dfr = FeeRecipient {
                        matches: r.below(8) != 0,
                        writable: r.below(4) != 0,
                        unpayable: r.below(5) == 0,
                        rent_min: RENT0,
                    };
                    let fee_before = l.get(AccountId::DeployerFeeRecipient);
                    let res = b.withdraw(&p, slot, r.below(6) != 0, route, pick(&mut r), dfr, &mut l);
                    if let Ok(out) = res {
                        assert_eq!(l.get(AccountId::VaultPda), 0, "zero-dust sweep");
                        assert_eq!(l.get(AccountId::BondPda), 0, "bond_pda closed");
                        assert!(!b.exists);
                        let paid = l.get(AccountId::DeployerFeeRecipient) - fee_before;
                        if out.fee_paid {
                            assert!(paid >= fee);
                        }
                    }
                    res.map(|_| ())
                }
                _ => unreachable!(),
            };
            // A failed transition never moves lamports (whole-instruction revert).
            if res.is_err() {
                assert_eq!(l.get(AccountId::VaultPda), before_vault);
            }
            assert_eq!(l.total(), total, "lamport conservation");
            if b.exists && b.state != BondStatus::Unfunded {
                assert!(l.get(AccountId::VaultPda) >= b.bonded_lamports, "vault floor while Active or Unlocking");
            }
            if b.exists {
                assert!(b.descriptor_rev >= 1);
                assert_ne!(b.hot_pubkey, b.cold_authority);
                if b.state != BondStatus::Unlocking {
                    assert_eq!(b.unlock_requested_slot, 0);
                }
            }
        }
    }
}

/// Toy group: `U = [0x02, u]`.
struct Toy;
impl SecpGroup for Toy {
    fn mul_base_eq(&self, u: &[u8; 32], big: &[u8; 33]) -> bool {
        big[0] == 2 && &big[1..] == u
    }
}

fn pt(b: u8) -> [u8; 33] {
    let mut p = [0u8; 33];
    p[0] = 2;
    p[32] = b;
    p
}
fn sc(b: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = b;
    s
}

fn base_terms(t0: i64) -> esc::Terms {
    let mut tag = [0u8; 16];
    tag[..11].copy_from_slice(b"bitcoin:BTC");
    esc::Terms {
        asset_chain_tag: tag,
        alice_refund_auth: [0xa1; 32],
        bob_claim_auth: [0xb0; 32],
        u_a: pt(7),
        u_b: pt(9),
        bob_refund_xonly: sc(11),
        pad: [0; 6],
        alice_salt: [0xaa; 16],
        bob_salt: [0xbb; 16],
        target_height_hint: 900_000,
        payout_amount: 1_300_480,
        claim_stipend: 0,
        target_amount: 100_000,
        t0,
        t_ready_deadline: t0 + 3_600,
        t_target_refund: t0 + 3_600 + 3_600 + 86_400,
        claim_window: 3_600,
        target_min_conf: 2,
        target_network_id: [0x6f; 32],
    }
}

#[test]
fn escrow_random_sequences_conserve_lamports_and_terminal_states_are_final() {
    for seed in 1..=600u64 {
        let mut r = Rng(seed.wrapping_mul(0xd1b5_4a32_d192_ed03) | 1);
        let t0 = 1_800_000_000i64;
        let mut terms = base_terms(t0);
        terms.claim_stipend = [0, RENT0, 3_000_000][r.below(3) as usize];
        let bps = [0u16, 5, 200][r.below(3) as usize];
        let mut l = esc::Ledger::default()
            .with(Acct::Payer, 100_000_000_000)
            .with(Acct::PoolVault, 1_000_000_000_000)
            .with(Acct::DeployerFeeRecipient, [0, RENT0][r.below(2) as usize])
            .with(Acct::State, [0, 1][r.below(2) as usize])
            .with(Acct::Vault, [0, 1, 777][r.below(3) as usize]);
        let total = l.total();
        let mut e = Escrow::absent(terms);
        let mut now = t0 - 100;
        let mut slot = 10_000u64;
        let mut terminal: Option<Status> = None;
        for _ in 0..30 {
            now += [0i64, 1, 60, 1_800, 3_600, 90_000][r.below(6) as usize];
            slot += [0u64, 1, 10, 500][r.below(4) as usize];
            let pick = |r: &mut Rng| Acct::ALL[r.below(Acct::ALL.len() as u64) as usize];
            let vault_before = l.get(Acct::Vault);
            let res = match r.below(10) {
                0 => e.open(r.coin(), now, bps, RENT0, 3_000_000, &mut l),
                1 => e.fund_swap_from_pool(
                    now,
                    esc::PoolWithdrawal {
                        accepted: r.below(8) != 0,
                        public_in: 0,
                        public_out: e.vault_required() - r.below(2),
                        pool_fee: 0,
                        pool_fee_recipient: pick(&mut r),
                    },
                    &mut l,
                ),
                2 => e.close_unfunded(now, &mut l),
                3 => e.set_ready(now, slot, r.below(6) == 0, RENT0, &mut l).map(|_| ()),
                4 => {
                    let lrs = [0u64, 0, e.ready_slot, e.ready_slot.saturating_add(1)][r.below(4) as usize];
                    e.claim(&Toy, now, lrs, &sc([9, 8][r.below(2) as usize]))
                }
                5 => {
                    let ua = sc(7);
                    e.refund(&Toy, now, if r.coin() { Some(&ua) } else { None })
                }
                6 => e.cancel_mutual(),
                7 | 8 => {
                    let how = if r.coin() {
                        Settlement::Public { destination: pick(&mut r) }
                    } else {
                        let win = e.winner_amount();
                        Settlement::ToPool {
                            deposit_accepted: r.below(8) != 0,
                            public_in: win,
                            public_out: 0,
                            pool_fee: 0,
                            pool_fee_recipient: pick(&mut r),
                            has_adapter_data_hash: r.below(8) == 0,
                        }
                    };
                    let acc = SettleAccounts {
                        fee_payer: pick(&mut r),
                        deployer_fee_recipient_writable: r.below(4) != 0,
                        deployer_fee_recipient_unpayable: r.below(6) == 0,
                    };
                    let res = e.settle(now, how, acc, RENT0, &mut l);
                    if res.is_ok() {
                        assert_eq!(l.get(Acct::Vault), 0, "zero-dust settlement");
                        let rec = e.settled_record().unwrap();
                        let want = if rec.status == Status::Claimed { pt(9) } else { pt(7) };
                        assert_eq!(rec.counterparty_u, want);
                        assert_eq!(rec.t_target_refund, terms.t_target_refund);
                        assert_eq!(rec.bob_refund_xonly, terms.bob_refund_xonly);
                    }
                    res
                }
                _ => e.close_settled(now, r.below(4) == 0, &mut l),
            };
            if res.is_err() {
                assert_eq!(l.get(Acct::Vault), vault_before, "a failed transition moves nothing");
            }
            assert_eq!(l.total(), total, "lamport conservation");
            if e.exists && e.status.is_live() && !e.settled {
                assert!(l.get(Acct::Vault) >= e.vault_floor_owed(), "vault floor while live");
            }
            if let Some(s) = terminal {
                if e.exists {
                    assert_eq!(e.status, s, "terminal status is final");
                }
            } else if e.exists && e.status.is_terminal() {
                terminal = Some(e.status);
                // A Claimed swap always revealed a key share; a Refunded one revealed u_a or nothing.
                match e.status {
                    Status::Claimed => assert_eq!(e.revealed_secret, sc(9)),
                    Status::Refunded => assert!(e.revealed_secret == sc(7) || e.revealed_secret == [0; 32]),
                    _ => assert_eq!(e.revealed_secret, [0; 32]),
                }
            }
            if !e.exists {
                terminal = None;
            }
        }
    }
}
