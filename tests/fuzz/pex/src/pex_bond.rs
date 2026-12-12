// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 5 PEX stateful differential fuzzer for `parnote-bond`.
//!
//! Each input is a configuration byte (fee build) followed by actions. Every
//! action runs on the compiled SBPFv3 ELF in `LiteSVM` (mainnet-parity runtime,
//! real `parnote-pool` CPIs with the `fixtures/pex_proofs.json` proofs) and on
//! `spec/ref-state-machine-pex/src/bond.rs`. After every step the engine
//! asserts: the same success or the exact same `BondError` code (pool-level
//! rejections, which carry `parnote-pool` codes, must fail on both sides); the
//! decoded `BondState` equals the model; and every lamport balance the model
//! determines (bond PDA, vault, the recipients, the deployer fee recipient,
//! the pool vault, the relayer, the griefer) is identical.

use std::{cell::RefCell, collections::BTreeSet};

use parnote_litesvm_tests::{
    consts::{FeeBuild, key, seed},
    pex::{self, BondSpec, BondView, bond_a, pex_proof, pseed},
    pool,
    svm::{Env, Opts},
};
use parnote_spec_ref_state_machine_pex::bond as r;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// One decoded action.
#[derive(Clone, Debug)]
pub enum Act {
    Create { amount: u8, hot: u8, onion_zero: bool, assets: u8 },
    Fund { proof: u8, caller_flags: u8, fee_rcpt: u8 },
    CloseUnfunded { hot_signs: bool, rent: u8 },
    Update { auth: u8, onion_zero: bool, assets: u8 },
    Rotate { hot_signs: bool, new_hot: u8 },
    Unlock { request: bool, hot_signs: bool },
    WithdrawPublic { hot_signs: bool, exit: u8, rent: u8, dfr_ok: bool, dfr_w: bool },
    WithdrawToPool { hot_signs: bool, rent: u8, proof: u8, flags: u8, fee_rcpt: u8, dfr_ok: bool, dfr_w: bool },
    Slots(u16),
    Donate { target: u8, amount: u8 },
}

impl Act {
    /// 0 create, 1 fund, 2 close_unfunded, 3 update, 4 rotate, 5 request, 6 cancel, 7 public, 8 to pool, 9 other.
    pub fn kind(&self) -> usize {
        match self {
            Act::Create { .. } => 0,
            Act::Fund { .. } => 1,
            Act::CloseUnfunded { .. } => 2,
            Act::Update { .. } => 3,
            Act::Rotate { .. } => 4,
            Act::Unlock { request: true, .. } => 5,
            Act::Unlock { request: false, .. } => 6,
            Act::WithdrawPublic { .. } => 7,
            Act::WithdrawToPool { .. } => 8,
            _ => 9,
        }
    }
}

/// Total decoding: every byte string is a valid input.
pub fn decode(data: &[u8]) -> (FeeBuild, Vec<Act>) {
    let build = FeeBuild::ALL[data.first().copied().unwrap_or(0) as usize % 3];
    let mut acts = Vec::new();
    let mut i = 1;
    let b = |i: &mut usize| {
        let v = data.get(*i).copied().unwrap_or(0);
        *i += 1;
        v
    };
    while i < data.len() && acts.len() < 48 {
        let op = b(&mut i) % 10;
        acts.push(match op {
            0 => Act::Create { amount: b(&mut i), hot: b(&mut i), onion_zero: b(&mut i) % 8 == 0, assets: b(&mut i) },
            1 => Act::Fund { proof: b(&mut i), caller_flags: b(&mut i), fee_rcpt: b(&mut i) },
            2 => Act::CloseUnfunded { hot_signs: b(&mut i) % 6 == 0, rent: b(&mut i) },
            3 => Act::Update { auth: b(&mut i), onion_zero: b(&mut i) % 8 == 0, assets: b(&mut i) },
            4 => Act::Rotate { hot_signs: b(&mut i) % 6 == 0, new_hot: b(&mut i) },
            5 => Act::Unlock { request: b(&mut i) % 3 != 0, hot_signs: b(&mut i) % 6 == 0 },
            6 => Act::WithdrawPublic {
                hot_signs: b(&mut i) % 6 == 0,
                exit: b(&mut i),
                rent: b(&mut i),
                dfr_ok: b(&mut i) % 8 != 0,
                dfr_w: b(&mut i) % 6 != 0,
            },
            7 => Act::WithdrawToPool {
                hot_signs: b(&mut i) % 6 == 0,
                rent: b(&mut i),
                proof: b(&mut i),
                flags: b(&mut i),
                fee_rcpt: b(&mut i),
                dfr_ok: b(&mut i) % 8 != 0,
                dfr_w: b(&mut i) % 6 != 0,
            },
            8 => Act::Slots(u16::from_le_bytes([b(&mut i), b(&mut i)])),
            _ => Act::Donate { target: b(&mut i), amount: b(&mut i) },
        });
    }
    (build, acts)
}

const HOTS: [u8; 4] = [pseed::HOT, pseed::NEWHOT, pseed::HOT2, pseed::COLD];
const FUND_PROOFS: [&str; 5] =
    ["bfund_a", "bfund_a_bind", "bfund_a_t_hot_pubkey", "bfund_a_t_bonded_lamports", "bfund_b"];
/// `create_bond` amounts: bond A's 1 SOL (the funding proofs bind it), other on-grid amounts, and off-grid ones.
const AMOUNTS: [u64; 8] =
    [1_000_000_000, 1_000_000_000, 1_000_000_000, 50_000_000, 2_000_000_000, 0, 49_999_999, 75_000_000];
const DEP_PROOFS: [&str; 4] = ["bdep_a_0", "bdep_a_5", "bdep_a_200", "bdep_a_200_fee"];

/// The engine: the runtime, the model and the address map.
pub struct Engine {
    pub env: Env,
    pub build: FeeBuild,
    pub model: r::Bond,
    pub ledger: r::Ledger,
    pub params: r::Params,
    pub spent: BTreeSet<[u8; 32]>,
    pub steps: usize,
    pub kind: usize,
}

fn clone_env(e: &Env) -> Env {
    Env { svm: e.svm.clone(), build: e.build, rent0: e.rent0, cu_limit: e.cu_limit, verbose: false }
}

impl Engine {
    fn addr(&self, id: r::AccountId) -> Address {
        let a = bond_a();
        match id {
            r::AccountId::BondPda => a.pda(),
            r::AccountId::VaultPda => a.vault(),
            r::AccountId::ColdAuthority => a.cold,
            r::AccountId::HotKey => key(pseed::HOT),
            r::AccountId::FeePayer => key(seed::PAYER),
            r::AccountId::WalletA => key(pseed::EXIT),
            r::AccountId::WalletB => key(pseed::RENT),
            r::AccountId::DeployerFeeRecipient => self.build.deployer_fee_recipient(),
            r::AccountId::PoolVault => pool::pool_vault(),
            r::AccountId::Relayer => key(seed::RELAYER),
            r::AccountId::Griefer => key(seed::GRIEFER),
        }
    }

    /// Accounts whose balance the model fully determines.
    fn compared(&self) -> Vec<r::AccountId> {
        let mut v = vec![
            r::AccountId::BondPda,
            r::AccountId::VaultPda,
            r::AccountId::WalletA,
            r::AccountId::WalletB,
            r::AccountId::PoolVault,
            r::AccountId::Relayer,
            r::AccountId::Griefer,
        ];
        if self.build != FeeBuild::Bps0 {
            v.push(r::AccountId::DeployerFeeRecipient);
        }
        v
    }

    fn recipient(&self, sel: u8) -> r::AccountId {
        let mut c = vec![r::AccountId::WalletA, r::AccountId::WalletB, r::AccountId::Relayer, r::AccountId::Griefer];
        if sel.is_multiple_of(9) {
            c = vec![r::AccountId::BondPda, r::AccountId::VaultPda];
        }
        if self.build != FeeBuild::Bps0 && sel.is_multiple_of(7) {
            c.push(r::AccountId::DeployerFeeRecipient);
        }
        c[sel as usize % c.len()]
    }

    /// A pool `fee_recipient`: rent-exempt wallets or (rarely) a bond PDA.
    fn pool_fee_recipient(&self, sel: u8) -> r::AccountId {
        if sel.is_multiple_of(9) {
            return [r::AccountId::BondPda, r::AccountId::VaultPda][sel as usize / 9 % 2];
        }
        [r::AccountId::Relayer, r::AccountId::Griefer, r::AccountId::WalletA, r::AccountId::WalletB][sel as usize % 4]
    }

    pub fn new(build: FeeBuild) -> Engine {
        let env = pex::env_with(build, Opts::fuzz());
        let mut e = Engine {
            env,
            build,
            model: r::Bond::absent(),
            ledger: r::Ledger::default(),
            params: r::Params { cluster: r::DEVNET, deployer_fee_bps: build.bps(), rent_min_state: 0 },
            spent: BTreeSet::new(),
            steps: 0,
            kind: 0,
        };
        e.params.rent_min_state = e.env.svm.minimum_balance_for_rent_exemption(pex::BOND_LEN);
        // Rich enough that fees and rents never interfere; the exit and rent
        // wallets start rent-exempt, so every credit keeps them rent-exempt (the
        // runtime rent-state rule is not part of the reference model).
        e.env.set_lamports(&key(seed::GRIEFER), 1_000_000_000_000);
        let rent0 = e.env.rent0;
        e.env.set_lamports(&key(pseed::EXIT), rent0);
        e.env.set_lamports(&key(pseed::RENT), rent0);
        for id in r::AccountId::ALL {
            let a = e.addr(id);
            *e.ledger.at(id) = e.env.lamports(&a);
        }
        // The pool-CPI payer pays nullifier rent the model does not track.
        *e.ledger.at(r::AccountId::FeePayer) = u64::MAX / 4;
        e.check("snapshot");
        e
    }

    fn view(&self) -> Option<BondView> {
        let d = self.env.data(&bond_a().pda());
        if d.is_empty() { None } else { Some(BondView::parse(&d)) }
    }

    fn check(&self, label: &str) {
        match self.view() {
            None => assert!(!self.model.exists, "{label}: model bond exists, chain has none"),
            Some(v) => {
                let m = &self.model;
                assert!(m.exists, "{label}: chain bond exists, model has none");
                assert_eq!(v.state, m.state as u8, "{label}: state");
                assert_eq!(v.bonded, m.bonded_lamports, "{label}: bonded_lamports");
                assert_eq!(v.cold.to_bytes(), m.cold_authority, "{label}: cold");
                assert_eq!(v.hot.to_bytes(), m.hot_pubkey, "{label}: hot");
                assert_eq!(v.onion, m.onion_v3_pubkey, "{label}: onion");
                assert_eq!(v.assets, m.supported_assets_bitmask, "{label}: assets");
                assert_eq!(v.descriptor_rev, m.descriptor_rev, "{label}: rev");
                assert_eq!(v.funded_slot, m.funded_slot, "{label}: funded_slot");
                assert_eq!(v.unlock_requested_slot, m.unlock_requested_slot, "{label}: unlock slot");
                assert_eq!(v.descriptor_updated_slot, m.descriptor_updated_slot, "{label}: descriptor slot");
            }
        }
        for id in self.compared() {
            assert_eq!(self.env.lamports(&self.addr(id)), self.ledger.get(id), "{label}: lamports of {id:?}");
        }
    }

    /// Sends `ix` and compares with the model outcome: `Some(code)` is an exact
    /// `BondError`, `None` a pool-level rejection (any failure), `Ok` success.
    fn compare(&mut self, label: &str, ix: Instruction, want: Result<(), Option<u32>>) {
        let got = self.env.send(&[ix]);
        match (&got, want) {
            (Ok(_), Ok(())) => count_ok(self.kind),
            (Err(f), Err(Some(code))) => {
                assert_eq!(
                    f.custom().map(|c| c.1),
                    Some(code),
                    "{label}: DIVERGENCE expected {code:#x}, got {:?}",
                    f.err
                )
            }
            (Err(_), Err(None)) => {}
            (Ok(_), Err(w)) => panic!("{label}: DIVERGENCE the ELF succeeded, the model expected {w:?}"),
            (Err(f), Ok(())) => panic!(
                "{label}: DIVERGENCE the ELF failed with {:?}, the model succeeded\n{}",
                f.err,
                f.logs.join("\n")
            ),
        }
    }

    fn slot(&self) -> u64 {
        self.env.slot()
    }

    /// Replaces the cold-key account (position `i`) by the current hot key (also a signer).
    fn hot_as_cold(ix: &mut Instruction, i: usize) {
        ix.accounts[i] = AccountMeta::new_readonly(key(pseed::HOT), true);
    }

    pub fn step(&mut self, act: &Act) {
        self.steps += 1;
        self.kind = act.kind();
        let label = format!("step {} {act:?}", self.steps);
        let a = bond_a();
        let cold_b = a.cold.to_bytes();
        match *act {
            Act::Create { amount, hot, onion_zero, assets } => {
                let spec = BondSpec {
                    bonded: AMOUNTS[amount as usize % AMOUNTS.len()],
                    hot: key(HOTS[hot as usize % HOTS.len()]),
                    onion: if onion_zero { [0; 32] } else { a.onion },
                    assets: [a.assets, 1, 0x7f, 0, 0x80][assets as usize % 5],
                    ..a
                };
                let args = r::CreateArgs {
                    bonded_lamports: spec.bonded,
                    cold_authority: cold_b,
                    hot_pubkey: spec.hot.to_bytes(),
                    onion_v3_pubkey: spec.onion,
                    supported_assets_bitmask: spec.assets,
                    fee_payer: r::AccountId::FeePayer,
                };
                let mut model = self.model;
                let mut ledger = self.ledger;
                let want = model.create(&self.params, args, &mut ledger).map_err(|e| Some(e as u32));
                self.compare(&label, pex::create_bond(&key(seed::PAYER), &spec), want);
                if want.is_ok() {
                    self.model = model;
                    self.ledger = ledger;
                }
            }
            Act::Fund { proof, caller_flags, fee_rcpt } => {
                let name = FUND_PROOFS[proof as usize % FUND_PROOFS.len()];
                let p = pex_proof(name);
                let flags = [0u8, 1, 2, 3, 4][caller_flags as usize % 5];
                let rcpt = self.pool_fee_recipient(fee_rcpt);
                let cpi_flags = (flags & 1) | 2;
                let m = &self.model;
                // Groth16 oracle: the proof binds exactly bond A at 1 SOL with hot HOT, its flags and (bit 0) R.
                let binds = m.exists
                    && m.bonded_lamports == 1_000_000_000
                    && m.hot_pubkey == key(pseed::HOT).to_bytes()
                    && match name {
                        "bfund_a" => cpi_flags == 2,
                        "bfund_a_bind" => cpi_flags == 3 && rcpt == r::AccountId::Relayer,
                        _ => false,
                    };
                let fresh = !self.spent.contains(p.nf0()) && !self.spent.contains(p.nf1());
                let w = r::PoolWithdrawal {
                    accepted: binds && fresh,
                    public_in: p.public_in,
                    public_out: p.public_out,
                    pool_fee: p.fee,
                    flags,
                    fee_recipient: rcpt,
                };
                let mut model = self.model;
                let mut ledger = self.ledger;
                let res = model.fund(&self.params, self.slot(), w, &mut ledger);
                let want = match res {
                    Ok(()) => Ok(()),
                    Err(r::BondError::InvalidTransactArgs) if !w.accepted && self.pre_cpi_ok(&w) => Err(None),
                    Err(e) => Err(Some(e as u32)),
                };
                let ix = pex::fund_bond(&key(seed::PAYER), &a, p, flags, &self.addr(rcpt));
                self.compare(&label, ix, want);
                if want.is_ok() {
                    self.model = model;
                    self.ledger = ledger;
                    self.spent.insert(*p.nf0());
                    self.spent.insert(*p.nf1());
                }
            }
            Act::CloseUnfunded { hot_signs, rent } => {
                let rr = self.recipient(rent);
                let mut model = self.model;
                let mut ledger = self.ledger;
                let want = model.close_unfunded(!hot_signs, rr, &mut ledger).map_err(|e| Some(e as u32));
                let mut ix = pex::bond_close_unfunded(&a, &self.addr(rr));
                if hot_signs {
                    Self::hot_as_cold(&mut ix, 0);
                }
                self.compare(&label, ix, want);
                if want.is_ok() {
                    self.model = model;
                    self.ledger = ledger;
                }
            }
            Act::Update { auth, onion_zero, assets } => {
                let who = [key(pseed::HOT), a.cold, key(pseed::NEWHOT), key(seed::GRIEFER)][auth as usize % 4];
                let onion = if onion_zero { [0u8; 32] } else { [0x0c; 32] };
                let bits = [3u64, 0x7f, 0, 0x100][assets as usize % 4];
                let mut model = self.model;
                let want =
                    model.update_descriptor(self.slot(), &who.to_bytes(), &onion, bits).map_err(|e| Some(e as u32));
                self.compare(&label, pex::update_descriptor(&who, &a, &onion, bits), want);
                if want.is_ok() {
                    self.model = model;
                }
            }
            Act::Rotate { hot_signs, new_hot } => {
                let nh = key(HOTS[new_hot as usize % HOTS.len()]);
                let mut model = self.model;
                let want = model.rotate_hot_key(self.slot(), !hot_signs, &nh.to_bytes()).map_err(|e| Some(e as u32));
                let signer = if hot_signs { key(pseed::HOT) } else { a.cold };
                if signer == nh {
                    return; // one key in two signer positions: not a distinct case
                }
                self.compare(&label, pex::rotate_hot_key(&signer, &nh, &a), want);
                if want.is_ok() {
                    self.model = model;
                }
            }
            Act::Unlock { request, hot_signs } => {
                let mut model = self.model;
                let cold_ok = !hot_signs;
                let want = if request {
                    model.request_unlock(self.slot(), cold_ok)
                } else {
                    model.cancel_unlock(self.slot(), cold_ok)
                }
                .map_err(|e| Some(e as u32));
                let signer = if hot_signs { key(pseed::HOT) } else { a.cold };
                self.compare(&label, pex::unlock(&signer, &a, request), want);
                if want.is_ok() {
                    self.model = model;
                }
            }
            Act::WithdrawPublic { hot_signs, exit, rent, dfr_ok, dfr_w } => {
                let (ex, rr) = (self.recipient(exit), self.recipient(rent));
                let dfr = self.dfr(dfr_ok, dfr_w);
                let mut model = self.model;
                let mut ledger = self.ledger;
                let want = model
                    .withdraw(
                        &self.params,
                        self.slot(),
                        !hot_signs,
                        r::WithdrawRoute::Public { exit_recipient: ex },
                        rr,
                        dfr,
                        &mut ledger,
                    )
                    .map(|_| ())
                    .map_err(|e| Some(e as u32));
                let dfr_addr = if dfr_ok { self.build.deployer_fee_recipient() } else { key(seed::WALLET) };
                let mut ix = pex::withdraw_public(&a, &self.addr(ex), &self.addr(rr), &dfr_addr, dfr_w);
                if hot_signs {
                    Self::hot_as_cold(&mut ix, 0);
                }
                self.compare(&label, ix, want);
                if want.is_ok() {
                    self.model = model;
                    self.ledger = ledger;
                }
            }
            Act::WithdrawToPool { hot_signs, rent, proof, flags, fee_rcpt, dfr_ok, dfr_w } => {
                let rr = self.recipient(rent);
                let name = DEP_PROOFS[proof as usize % DEP_PROOFS.len()];
                let p = pex_proof(name);
                let fl = [0u8, 0, 1, 2, 4][flags as usize % 5];
                let fr = self.pool_fee_recipient(fee_rcpt);
                let dfr = self.dfr(dfr_ok, dfr_w);
                let fresh = !self.spent.contains(p.nf0()) && !self.spent.contains(p.nf1());
                let dep = r::PoolDeposit {
                    // The deposit proofs bind only depositor = vault_A (flags 0: no fee recipient binding).
                    accepted: fresh && fl == 0,
                    public_in: p.public_in,
                    public_out: p.public_out,
                    pool_fee: p.fee,
                    flags: fl,
                    fee_recipient: fr,
                };
                let mut model = self.model;
                let mut ledger = self.ledger;
                let res = model.withdraw(
                    &self.params,
                    self.slot(),
                    !hot_signs,
                    r::WithdrawRoute::ToPool { deposit: dep },
                    rr,
                    dfr,
                    &mut ledger,
                );
                let want = match res {
                    Ok(_) => Ok(()),
                    Err(r::BondError::InvalidTransactArgs) if self.deposit_args_ok(&dep) => Err(None),
                    Err(e) => Err(Some(e as u32)),
                };
                let dfr_addr = if dfr_ok { self.build.deployer_fee_recipient() } else { key(seed::WALLET) };
                let mut ix = pex::withdraw_to_pool(
                    &key(seed::PAYER),
                    &a,
                    &self.addr(rr),
                    &dfr_addr,
                    dfr_w,
                    p,
                    fl,
                    &self.addr(fr),
                );
                if hot_signs {
                    Self::hot_as_cold(&mut ix, 1);
                }
                self.compare(&label, ix, want);
                if want.is_ok() {
                    self.model = model;
                    self.ledger = ledger;
                    self.spent.insert(*p.nf0());
                    self.spent.insert(*p.nf1());
                }
            }
            Act::Slots(n) => {
                let mut c = self.env.clock();
                c.slot += n as u64 % 700;
                self.env.svm.set_sysvar(&c);
            }
            Act::Donate { target, amount } => {
                let id = [r::AccountId::BondPda, r::AccountId::VaultPda, r::AccountId::WalletA, r::AccountId::WalletB]
                    [target as usize % 4];
                // PDAs take any dust; wallets only rent-exempt amounts (the runtime rent rule is not modelled).
                let amt = if matches!(id, r::AccountId::BondPda | r::AccountId::VaultPda) {
                    1 + amount as u64
                } else {
                    self.env.rent0 + amount as u64
                };
                let addr = self.addr(id);
                // A donation to a program-owned bond PDA is a lamport credit, which the runtime allows.
                self.env.donate(&addr, amt);
                *self.ledger.at(id) += amt;
            }
        }
        self.check(&label);
    }

    /// The fund arguments pass every pre-CPI check (so a failure is the pool's).
    fn pre_cpi_ok(&self, w: &r::PoolWithdrawal) -> bool {
        let m = &self.model;
        m.exists
            && m.state == r::BondStatus::Unfunded
            && !w.fee_recipient.is_bond_pda()
            && w.flags & !r::FLAGS_DEFINED == 0
            && w.public_in == 0
            && w.public_out == m.bonded_lamports
    }

    /// The deposit arguments pass the bond's checks (so a failure is the pool's).
    fn deposit_args_ok(&self, d: &r::PoolDeposit) -> bool {
        let m = &self.model;
        if !m.exists {
            return false;
        }
        let tier = m.bonded_lamports;
        let fee = r::deployer_fee(tier, self.params.deployer_fee_bps);
        d.flags & r::FLAG_HAS_ADAPTER_DATA_HASH == 0
            && d.flags & !r::FLAGS_DEFINED == 0
            && d.public_in == tier - fee
            && d.public_out == 0
    }

    fn dfr(&self, ok: bool, writable: bool) -> r::FeeRecipient {
        let addr = if ok { self.build.deployer_fee_recipient() } else { key(seed::WALLET) };
        let acc = self.env.account(&addr);
        let unpayable = acc.as_ref().is_some_and(|x| x.executable || x.owner != parnote_litesvm_tests::consts::SYSTEM);
        let data_len = acc.as_ref().map_or(0, |x| x.data.len());
        r::FeeRecipient {
            matches: ok,
            writable,
            unpayable,
            rent_min: self.env.svm.minimum_balance_for_rent_exemption(data_len),
        }
    }
}

thread_local! {
    static OK_COUNTS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Successful transitions per action kind (the replay asserts every kind is reached).
pub fn ok_counts() -> Vec<u64> {
    OK_COUNTS.with(|c| c.borrow().clone())
}

fn count_ok(kind: usize) {
    OK_COUNTS.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() <= kind {
            c.resize(kind + 1, 0);
        }
        c[kind] += 1;
    });
}

thread_local! {
    static SNAPSHOTS: RefCell<Vec<Option<Engine>>> = const { RefCell::new(Vec::new()) };
}

/// The engine snapshot of a build (built once per thread, cloned per input).
pub fn snapshot(build: FeeBuild) -> Engine {
    SNAPSHOTS.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() {
            *s = vec![None, None, None];
        }
        let i = match build {
            FeeBuild::Bps0 => 0,
            FeeBuild::Bps5 => 1,
            FeeBuild::Bps200 => 2,
        };
        let slot = &mut s[i];
        if slot.is_none() {
            *slot = Some(Engine::new(build));
        }
        let e = slot.as_ref().expect("snapshot");
        Engine {
            env: clone_env(&e.env),
            build: e.build,
            model: e.model,
            ledger: e.ledger,
            params: e.params,
            spent: e.spent.clone(),
            steps: 0,
            kind: 0,
        }
    })
}

/// Runs one fuzz input; panics on any divergence. Returns the number of actions.
pub fn run(data: &[u8]) -> usize {
    let (build, acts) = decode(data);
    let mut e = snapshot(build);
    for a in &acts {
        e.step(a);
    }
    acts.len()
}
