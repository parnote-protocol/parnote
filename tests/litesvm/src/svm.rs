// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mainnet-parity `LiteSVM` runtime (Gate 0 `KS1-F10`), the test
//! environment, the canonical pool prefix and transaction helpers.
//!
//! **Feature set.** `LiteSVM::new()` (0.18.1) applies its built-in mainnet list,
//! sourced on 2026-10-15. The KS1 snapshot of `mainnet-beta`
//! (`fixtures/mainnet_beta_features.json`, captured on 2026-11-28) is newer: it
//! additionally activates `account_data_direct_mapping` (`CR3dVN2Y...`) and
//! SIMD-0460 virtual address space adjustments (`7VgiehxN...`), both of which
//! change the program input and memory model. This module therefore builds the
//! runtime from the KS1 snapshot itself (every active feature at its activation
//! slot, nothing else), so SIMD-0449 direct account pointers (`ptr9umik...`,
//! Devnet-only) stay inactive exactly as on `mainnet-beta`.

use std::{collections::BTreeMap, sync::OnceLock};

use agave_feature_set::FeatureSet;
use litesvm::LiteSVM;
use serde_json::Value;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{Message, inner_instruction::InnerInstructionsList};
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use crate::{
    consts::{
        FeeBuild, LAMPORTS_PER_SOL, NOW0, RENT_MIN_0, SYSTEM, compute_budget_id, escrow_id, key, keypair_of, kp,
        pool_elf_path, pool_id, read_elf, seed,
    },
    pool::{self, Keys, PREFIX, ROOT_HISTORY_BYTES},
};

pub const FEATURES_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/mainnet_beta_features.json");

/// One active feature of the KS1 `mainnet-beta` snapshot.
#[derive(Clone, Debug)]
pub struct ActiveFeature {
    pub id: Address,
    pub slot: u64,
    pub description: String,
}

/// The KS1 snapshot: active features (with slots) and inactive feature IDs.
pub struct FeatureSnapshot {
    pub source: String,
    pub active: Vec<ActiveFeature>,
    pub inactive: Vec<(Address, String)>,
}

pub fn mainnet_beta_snapshot() -> &'static FeatureSnapshot {
    static S: OnceLock<FeatureSnapshot> = OnceLock::new();
    S.get_or_init(|| {
        let text = std::fs::read_to_string(FEATURES_PATH).unwrap_or_else(|e| panic!("read {FEATURES_PATH}: {e}"));
        let v: Value = serde_json::from_str(&text).expect("features JSON");
        let id = |x: &Value| -> Address { x["id"].as_str().expect("id").parse().expect("base58 feature id") };
        FeatureSnapshot {
            source: v["source"].as_str().unwrap_or("").to_string(),
            active: v["active"]
                .as_array()
                .expect("active")
                .iter()
                .map(|f| ActiveFeature {
                    id: id(f),
                    slot: f["slot"].as_u64().expect("slot"),
                    description: f["description"].as_str().unwrap_or("").to_string(),
                })
                .collect(),
            inactive: v["inactive"]
                .as_array()
                .expect("inactive")
                .iter()
                .map(|f| (id(f), f["description"].as_str().unwrap_or("").to_string()))
                .collect(),
        }
    })
}

/// Exactly the features active on `mainnet-beta` in the KS1 snapshot.
pub fn mainnet_parity_feature_set() -> FeatureSet {
    let mut fs = FeatureSet::default();
    for f in &mainnet_beta_snapshot().active {
        fs.activate(&f.id, f.slot);
    }
    fs
}

/// Notable feature IDs (base58) used by the parity assertions.
pub mod feature {
    /// SIMD-0449: Direct Account Pointers in Program Input (Devnet-only).
    pub const SIMD_0449_DIRECT_ACCOUNT_POINTERS: &str = "ptr9umikaeAS7ZBBp2fsfRhie16F1V2jCKA2y6gXNAK";
    /// SIMD-0512: SHA512 syscall (Devnet-only).
    pub const SIMD_0512_SHA512: &str = "s512oDwgx8hjMnaQjXfqqrZroVj4HvC6TkN3iSSWXCh";
    /// `account_data_direct_mapping` (mainnet-active, missing from the LiteSVM 0.18.1 list).
    pub const ACCOUNT_DATA_DIRECT_MAPPING: &str = "CR3dVN2Yoo95Y96kLSTaziWDAQT2MNEpiWh5cqVq2pNE";
    /// SIMD-0460: Virtual Address Space Adjustments (mainnet-active, missing from the LiteSVM 0.18.1 list).
    pub const SIMD_0460_VIRTUAL_ADDRESS_SPACE: &str = "7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz";
    /// SIMD-0178/0189/0377: SBPFv3 deployment and execution.
    pub const SBPF_V3: &str = "5cC3foj77CWun58pC51ebHFUWavHWKarWyR5UUik7dnC";
    /// SIMD-0129: simplified alt_bn128 syscall error codes.
    pub const SIMD_0129_ALT_BN128_ERRORS: &str = "JDn5q3GBeqzvUa7z67BbmVHVdE3EbUAjvFep3weR3jxX";
    /// alt_bn128 compression syscalls.
    pub const ALT_BN128_COMPRESSION: &str = "EJJewYSddEEtSZHiqugnvhQHiWyZKjkFDQASd7oKSagn";
    /// SIMD-0334: alt_bn128 pairing length check.
    pub const SIMD_0334_PAIRING_LENGTH: &str = "bnYzodLwmybj7e1HAe98yZrdJTd7we69eMMLgCXqKZm";
    /// Poseidon syscall.
    pub const POSEIDON: &str = "FL9RsQA6TVUoh5xJQ9d936RHSebA1NLQqe3Zv9sXZRpr";
    /// SIMD-0359: enforce padding in Poseidon hash inputs.
    pub const SIMD_0359_POSEIDON_PADDING: &str = "poUdAqRXXsNmfqAZ6UqpjbeYgwBygbfQLEvWSqVhSnb";
    /// curve25519 syscalls.
    pub const CURVE25519: &str = "7rcw5UtqgDTBBv2EcynNfYckgdAaH1MAsCjKgXMkN7Ri";
}

/// Which feature set a runtime uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Features {
    /// The KS1 `mainnet-beta` snapshot (default everywhere).
    MainnetParity,
    /// LiteSVM 0.18.1's built-in mainnet list (for the parity comparison only).
    LiteSvmBuiltin,
}

/// Runtime options.
#[derive(Clone, Copy, Debug)]
pub struct Opts {
    pub features: Features,
    pub sigverify: bool,
    /// Keep a transaction history (needed to reject replays; off in the fuzzer).
    pub history: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { features: Features::MainnetParity, sigverify: true, history: true }
    }
}

impl Opts {
    /// Fuzzer settings: no signature verification (signer privileges are still
    /// enforced from the message header) and no replay history.
    pub fn fuzz() -> Self {
        Opts { features: Features::MainnetParity, sigverify: false, history: false }
    }
}

/// A `LiteSVM` with the requested feature set and the default sysvars and programs.
pub fn new_svm(opts: Opts) -> LiteSVM {
    let fs = match opts.features {
        Features::MainnetParity => mainnet_parity_feature_set(),
        Features::LiteSvmBuiltin => LiteSVM::mainnet_feature_set(),
    };
    let svm = LiteSVM::default()
        .with_feature_set(fs)
        .with_builtins()
        .with_lamports(1_000_000 * LAMPORTS_PER_SOL)
        .with_sysvars()
        .with_feature_accounts()
        .with_default_programs()
        .with_sigverify(opts.sigverify)
        .with_blockhash_check(opts.sigverify);
    if opts.history { svm } else { svm.with_transaction_history(0) }
}

/// A successful transaction.
#[derive(Clone, Debug)]
pub struct Sent {
    pub cu: u64,
    pub return_data: Vec<u8>,
    pub return_program: Address,
    pub inner: InnerInstructionsList,
    pub logs: Vec<String>,
}

/// A failed transaction.
#[derive(Clone, Debug)]
pub struct Failed {
    pub err: TransactionError,
    pub cu: u64,
    pub logs: Vec<String>,
}

impl Failed {
    /// `(instruction index, custom code)` of an `InstructionError::Custom`.
    pub fn custom(&self) -> Option<(u8, u32)> {
        match &self.err {
            TransactionError::InstructionError(i, solana_instruction_error::InstructionError::Custom(c)) => {
                Some((*i, *c))
            }
            _ => None,
        }
    }
}

pub type SendResult = Result<Sent, Failed>;

/// The test environment: one runtime with both programs loaded and the actors funded.
pub struct Env {
    pub svm: LiteSVM,
    pub build: FeeBuild,
    pub rent0: u64,
    /// Prepend `SetComputeUnitLimit(1,400,000)` to every transaction sent with [`Env::send`].
    pub cu_limit: Option<u32>,
    pub verbose: bool,
}

/// Initial balances of the actors.
pub const ACTOR_FUNDS: [(u8, u64); 10] = [
    (seed::GAS, 1_000_000 * LAMPORTS_PER_SOL),
    (seed::PAYER, 10_000 * LAMPORTS_PER_SOL),
    (seed::DEPOSITOR, 10_000 * LAMPORTS_PER_SOL),
    (seed::RECIPIENT, LAMPORTS_PER_SOL),
    (seed::RELAYER, LAMPORTS_PER_SOL),
    (seed::FEE_PAYER, 10 * LAMPORTS_PER_SOL),
    (seed::GRIEFER, 1_000 * LAMPORTS_PER_SOL),
    (seed::WALLET, LAMPORTS_PER_SOL),
    // Alice and Bob start at 0 lamports: a shielded party holds no SOL.
    (seed::ALICE, 0),
    (seed::BOB, 0),
];

impl Env {
    /// Both programs, the actors, the clock at [`NOW0`] and a rent-exempt,
    /// zero-filled `RootHistory` (not yet bound: the pool is not initialized).
    pub fn fresh(build: FeeBuild, opts: Opts) -> Env {
        let mut svm = new_svm(opts);
        svm.add_program(pool_id(), &read_elf(&pool_elf_path())).expect("load parnote-pool ELF");
        svm.add_program(escrow_id(), &read_elf(&build.escrow_elf_path())).expect("load parnote-escrow-ed25519 ELF");
        let rent0 = svm.minimum_balance_for_rent_exemption(0);
        if opts.features == Features::MainnetParity {
            assert_eq!(rent0, RENT_MIN_0, "mainnet-parity rent_min_0 (SIMD-0437-2)");
        }
        let mut env = Env { svm, build, rent0, cu_limit: Some(1_400_000), verbose: false };
        for (s, amount) in ACTOR_FUNDS {
            if amount > 0 {
                env.set_lamports(&key(s), amount);
            }
        }
        let mut c = env.svm.get_sysvar::<Clock>();
        c.unix_timestamp = NOW0;
        c.slot = 1_000;
        env.svm.set_sysvar(&c);
        // RootHistory: a top-level CreateAccount by the deployer (Section 4.3).
        let rh = key(seed::ROOT_HISTORY);
        let rent = env.svm.minimum_balance_for_rent_exemption(ROOT_HISTORY_BYTES);
        let create = solana_system_interface::instruction::create_account(
            &key(seed::PAYER),
            &rh,
            rent,
            ROOT_HISTORY_BYTES as u64,
            &pool_id(),
        );
        env.send(&[create]).expect("create RootHistory");
        env
    }

    /// [`Env::fresh`] plus `initialize` at [`NOW0`].
    pub fn initialized(build: FeeBuild, opts: Opts) -> Env {
        let mut env = Env::fresh(build, opts);
        env.initialize().expect("initialize");
        env
    }

    /// [`Env::initialized`] plus the six canonical prefix deposits, each in its own
    /// slot at `NOW0 + j`, so `RootHistory[j]` holds the root after `pre_j`.
    pub fn prefixed(build: FeeBuild, opts: Opts) -> Env {
        let mut env = Env::initialized(build, opts);
        env.run_prefix().expect("prefix");
        env
    }

    pub fn root_history(&self) -> Address {
        key(seed::ROOT_HISTORY)
    }

    pub fn initialize(&mut self) -> SendResult {
        self.send(&[pool::init_ix(&key(seed::PAYER), &self.root_history())])
    }

    /// The six prefix deposits (depositor `D`, payer `P`).
    pub fn run_prefix(&mut self) -> Result<(), Failed> {
        for (j, name) in PREFIX.iter().enumerate() {
            self.warp(NOW0 + 1 + j as i64);
            let p = pool::proof(name);
            let k =
                Keys { depositor: key(seed::DEPOSITOR), depositor_signs: true, ..Keys::payer_only(key(seed::PAYER)) };
            self.send(&[pool::transact(p, &self.root_history(), &k)])?;
        }
        Ok(())
    }

    pub fn clock(&self) -> Clock {
        self.svm.get_sysvar::<Clock>()
    }

    pub fn now(&self) -> i64 {
        self.clock().unix_timestamp
    }

    pub fn slot(&self) -> u64 {
        self.clock().slot
    }

    /// Sets `unix_timestamp = t` and advances to the next slot.
    pub fn warp(&mut self, t: i64) {
        let mut c = self.clock();
        c.unix_timestamp = t;
        c.slot += 1;
        self.svm.set_sysvar(&c);
    }

    /// Sets `unix_timestamp = t` within the current slot.
    pub fn set_time(&mut self, t: i64) {
        let mut c = self.clock();
        c.unix_timestamp = t;
        self.svm.set_sysvar(&c);
    }

    pub fn account(&self, a: &Address) -> Option<Account> {
        self.svm.get_account(a)
    }

    pub fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map(|x| x.lamports).unwrap_or(0)
    }

    pub fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|x| x.data).unwrap_or_default()
    }

    pub fn owner(&self, a: &Address) -> Address {
        self.svm.get_account(a).map(|x| x.owner).unwrap_or(SYSTEM)
    }

    /// Sets the balance of an account, keeping its owner and data (a system
    /// account is created if absent). Used for pre-funding and griefer dust
    /// without the runtime rent-state rule, as a 1-lamport griefer would after a
    /// rent change.
    pub fn set_lamports(&mut self, a: &Address, lamports: u64) {
        let acc = self.svm.get_account(a).unwrap_or(Account {
            lamports: 0,
            data: vec![],
            owner: SYSTEM,
            executable: false,
            rent_epoch: 0,
        });
        self.svm.set_account(*a, Account { lamports, ..acc }).expect("set account");
    }

    /// Adds `amount` lamports to `a` (griefer dust).
    pub fn donate(&mut self, a: &Address, amount: u64) {
        let l = self.lamports(a);
        self.set_lamports(a, l + amount);
    }

    pub fn pool_state(&self) -> pool::PoolStateView {
        pool::PoolStateView::parse(&self.data(&pool::pool_state()))
    }

    /// Finds `root` in `RootHistory`.
    pub fn root_index(&self, root: &[u8; 32]) -> Option<u16> {
        self.data(&self.root_history()).chunks(32).position(|c| c == root).map(|i| i as u16)
    }

    /// Sends `ixs` in a legacy transaction paid by `GAS`, signed by every test
    /// actor that an instruction marks as signer.
    pub fn send(&mut self, ixs: &[Instruction]) -> SendResult {
        let mut all = Vec::with_capacity(ixs.len() + 1);
        if let Some(cu) = self.cu_limit {
            all.push(cu_limit_ix(cu));
        }
        all.extend_from_slice(ixs);
        self.send_raw(&all, seed::GAS)
    }

    /// [`Env::send`] with additional signers that are not test actors (for example
    /// keys derived from a seed).
    pub fn send_with(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> SendResult {
        let mut all = vec![cu_limit_ix(1_400_000)];
        all.extend_from_slice(ixs);
        let payer = kp(seed::GAS);
        let mut signers: Vec<&Keypair> = vec![payer];
        signers.extend_from_slice(extra);
        for k in signers_for_except(&all, payer, extra) {
            signers.push(k);
        }
        let msg = Message::new(&all, Some(&payer.pubkey()));
        let tx = Transaction::new(&signers, msg, self.svm.latest_blockhash());
        self.send_tx(tx)
    }

    /// Sends exactly `ixs` (no compute budget instruction) with the given fee payer.
    pub fn send_raw(&mut self, ixs: &[Instruction], fee_payer: u8) -> SendResult {
        let tx = self.legacy_tx(ixs, fee_payer);
        self.send_tx(tx)
    }

    /// A signed legacy transaction of exactly `ixs`.
    pub fn legacy_tx(&self, ixs: &[Instruction], fee_payer: u8) -> Transaction {
        let payer = kp(fee_payer);
        let signers = signers_for(ixs, payer);
        let msg = Message::new(ixs, Some(&payer.pubkey()));
        Transaction::new(&signers, msg, self.svm.latest_blockhash())
    }

    /// Sends any (legacy or versioned) transaction.
    pub fn send_tx(&mut self, tx: impl Into<solana_transaction::versioned::VersionedTransaction>) -> SendResult {
        let r = self.svm.send_transaction(tx);
        if self.svm.get_sigverify() {
            self.svm.expire_blockhash();
        }
        match r {
            Ok(m) => {
                if self.verbose {
                    println!("  OK  {} CU", m.compute_units_consumed);
                }
                Ok(Sent {
                    cu: m.compute_units_consumed,
                    return_data: m.return_data.data.clone(),
                    return_program: m.return_data.program_id,
                    inner: m.inner_instructions,
                    logs: m.logs,
                })
            }
            Err(e) => {
                if self.verbose {
                    println!("  ERR {:?}", e.err);
                    for l in e.meta.logs.iter().rev().take(5).collect::<Vec<_>>().into_iter().rev() {
                        println!("      {l}");
                    }
                }
                Err(Failed { err: e.err, cu: e.meta.compute_units_consumed, logs: e.meta.logs })
            }
        }
    }

    /// Asserts that `ixs` fail with `Custom(code)` at the given instruction index
    /// (counting the prepended compute budget instruction).
    #[track_caller]
    pub fn expect_custom(&mut self, ixs: &[Instruction], code: u32, label: &str) {
        let idx = self.cu_limit.is_some() as u8 + ixs.len() as u8 - 1;
        match self.send(ixs) {
            Ok(s) => panic!("{label}: expected Custom({code:#x}), got success ({} CU)", s.cu),
            Err(f) => assert_eq!(f.custom(), Some((idx, code)), "{label}: {:?}\n{}", f.err, f.logs.join("\n")),
        }
    }
}

/// `SetComputeUnitLimit`.
pub fn cu_limit_ix(units: u32) -> Instruction {
    let mut d = vec![2u8];
    d.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: compute_budget_id(), accounts: vec![], data: d }
}

/// `SetComputeUnitPrice`.
pub fn cu_price_ix(micro_lamports: u64) -> Instruction {
    let mut d = vec![3u8];
    d.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: compute_budget_id(), accounts: vec![], data: d }
}

/// Test actors marked signer in `ixs` other than the fee payer and `extra`.
fn signers_for_except(ixs: &[Instruction], fee_payer: &Keypair, extra: &[&Keypair]) -> Vec<&'static Keypair> {
    let mut seen: Vec<Address> = vec![fee_payer.pubkey()];
    seen.extend(extra.iter().map(|k| k.pubkey()));
    let mut out = Vec::new();
    for m in ixs.iter().flat_map(|i| i.accounts.iter()).filter(|m| m.is_signer) {
        if !seen.contains(&m.pubkey) {
            seen.push(m.pubkey);
            out.push(
                keypair_of(&m.pubkey).unwrap_or_else(|| panic!("{} is marked signer but has no keypair", m.pubkey)),
            );
        }
    }
    out
}

/// The fee payer plus every distinct test actor marked signer in `ixs`.
pub fn signers_for<'a>(ixs: &[Instruction], fee_payer: &'a Keypair) -> Vec<&'a Keypair>
where
    'static: 'a,
{
    let mut out: Vec<&Keypair> = vec![fee_payer];
    let mut seen: BTreeMap<Address, ()> = BTreeMap::new();
    seen.insert(fee_payer.pubkey(), ());
    for m in ixs.iter().flat_map(|i| i.accounts.iter()).filter(|m: &&AccountMeta| m.is_signer) {
        if seen.insert(m.pubkey, ()).is_none() {
            out.push(
                keypair_of(&m.pubkey)
                    .unwrap_or_else(|| panic!("{} is marked signer but is not a test actor", m.pubkey)),
            );
        }
    }
    out
}
