// SPDX-License-Identifier: MIT OR Apache-2.0
//! `SwapTermsV3`, `parnote-escrow-ed25519` instruction builders and the
//! `EscrowState` layouts (`ESCROW_ED25519.md` Sections 3, 8 and 12).

use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::{
    consts::{FeeBuild, S_A, S_B, SWAPS, SYSTEM, U_A, U_B, escrow_id, key, pool_id, seed},
    hex32,
    pool::Proof,
};

pub const OPEN: u8 = 1;
pub const READY: u8 = 2;
pub const CLAIMED: u8 = 3;
pub const REFUNDED: u8 = 4;
pub const PUNISHED: u8 = 5;
pub const CANCELLED: u8 = 6;
pub const UNFUNDED: u8 = 7;

pub const FULL_LEN: usize = 400;
pub const SETTLED_LEN: usize = 220;
pub const RETENTION: i64 = 2_592_000;
pub const MIN_CLAIM_WINDOW: i64 = 1_200;
pub const MIN_REFUND_WINDOW: i64 = 86_400;

/// 16-byte NUL-padded `asset_chain_tag`.
pub fn tag(s: &str) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..s.len()].copy_from_slice(s.as_bytes());
    t
}

/// `SwapTermsV3` (308 bytes, little-endian).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub tag: [u8; 16],
    pub alice: Address,
    pub bob: Address,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
    pub u_a: [u8; 32],
    pub u_b: [u8; 32],
    pub alice_salt: [u8; 16],
    pub bob_salt: [u8; 16],
    pub hint: u64,
    pub payout: u64,
    pub stipend: u64,
    pub target: u64,
    pub t0: i64,
    pub t_ready_deadline: i64,
    pub t2: i64,
    pub claim_window: u32,
    pub conf: u32,
    /// Opaque `integrator_id` (offset 304; `0` = no integrator).
    pub integrator: u32,
}

impl Terms {
    pub fn bytes(&self) -> [u8; 308] {
        let mut t = Vec::with_capacity(308);
        t.extend_from_slice(&self.tag);
        t.extend_from_slice(self.alice.as_ref());
        t.extend_from_slice(self.bob.as_ref());
        for k in [&self.s_a, &self.s_b, &self.u_a, &self.u_b] {
            t.extend_from_slice(k);
        }
        t.extend_from_slice(&self.alice_salt);
        t.extend_from_slice(&self.bob_salt);
        t.extend_from_slice(&self.hint.to_le_bytes());
        t.extend_from_slice(&self.payout.to_le_bytes());
        t.extend_from_slice(&self.stipend.to_le_bytes());
        t.extend_from_slice(&self.target.to_le_bytes());
        t.extend_from_slice(&self.t0.to_le_bytes());
        t.extend_from_slice(&self.t_ready_deadline.to_le_bytes());
        t.extend_from_slice(&self.t2.to_le_bytes());
        t.extend_from_slice(&self.claim_window.to_le_bytes());
        t.extend_from_slice(&self.conf.to_le_bytes());
        t.extend_from_slice(&self.integrator.to_le_bytes());
        t.try_into().expect("308 bytes")
    }

    /// `SHA256("parnote-terms-v3" || escrow_program_id || SwapTermsV3)`.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"parnote-terms-v3")
            .chain_update(escrow_id().as_ref())
            .chain_update(self.bytes())
            .finalize()
            .into()
    }

    pub fn state_pda(&self) -> (Address, u8) {
        escrow_pda(b"escrow-state", &self.hash())
    }

    pub fn vault_pda(&self) -> (Address, u8) {
        escrow_pda(b"escrow-vault", &self.hash())
    }

    pub fn state(&self) -> Address {
        self.state_pda().0
    }

    pub fn vault(&self) -> Address {
        self.vault_pda().0
    }

    pub fn vault_required(&self, b: FeeBuild) -> u64 {
        self.payout + b.fee(self.payout) + self.stipend
    }

    /// `winner_amount` of Section 7.2.
    pub fn winner_amount(&self, status: u8, stipend_disbursed: bool, b: FeeBuild) -> u64 {
        match status {
            CLAIMED => self.payout,
            REFUNDED | PUNISHED | CANCELLED => {
                self.payout + b.fee(self.payout) + if stipend_disbursed { 0 } else { self.stipend }
            }
            _ => 0,
        }
    }
}

/// `[seed, terms_hash]` PDA of the escrow program (memoized by seed and terms hash).
fn escrow_pda(seed: &'static [u8], terms_hash: &[u8; 32]) -> (Address, u8) {
    type Cache = std::sync::Mutex<std::collections::BTreeMap<(&'static [u8], [u8; 32]), (Address, u8)>>;
    static M: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let m = M.get_or_init(Default::default);
    if let Some(r) = m.lock().expect("escrow PDA cache").get(&(seed, *terms_hash)) {
        return *r;
    }
    let r = Address::find_program_address(&[seed, terms_hash], &escrow_id());
    let mut g = m.lock().expect("escrow PDA cache");
    if g.len() >= crate::pool::PDA_CACHE_MAX {
        g.clear();
    }
    g.insert((seed, *terms_hash), r);
    r
}

/// Fixture swap `i` (`SW0`, `SW1`, `SW2`) between the test actors Alice and Bob.
pub fn fixture_swap(i: usize) -> Terms {
    let p = &SWAPS[i];
    Terms {
        tag: tag(p.tag),
        alice: key(seed::ALICE),
        bob: key(seed::BOB),
        s_a: hex32(S_A),
        s_b: hex32(S_B),
        u_a: hex32(U_A),
        u_b: hex32(U_B),
        alice_salt: [p.salt; 16],
        bob_salt: [p.salt ^ 0x11; 16],
        hint: 481_990 + i as u64,
        payout: p.payout,
        stipend: p.stipend,
        target: 5_000_000_000_000,
        t0: p.t0,
        t_ready_deadline: p.t_ready_deadline,
        t2: p.t2,
        claim_window: p.claim_window,
        conf: p.conf,
        // sw0 has no integrator; sw1 and sw2 carry non-zero opaque IDs (u32::MAX included).
        integrator: [0, 0x0001_e240, u32::MAX][i],
    }
}

// ---------------------------------------------------------------------------
// Instructions (Section 12).
// ---------------------------------------------------------------------------

fn ix(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: escrow_id(), accounts, data }
}

fn with(disc: u8, rest: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + rest.len());
    d.push(disc);
    d.extend_from_slice(rest);
    d
}

/// `open_swap_public` (`0x00`).
pub fn open_public(payer: &Address, t: &Terms) -> Instruction {
    ix(
        with(0x00, &t.bytes()),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `create_swap` (`0x09`).
pub fn create(payer: &Address, t: &Terms) -> Instruction {
    ix(
        with(0x09, &t.bytes()),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `set_ready` (`0x01`).
pub fn set_ready(t: &Terms) -> Instruction {
    ix(
        vec![0x01],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(t.alice, true),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new(t.bob, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `claim` (`0x02`, `auth = bob_claim_auth`) or `refund` (`0x03`, `auth = alice_refund_auth`).
pub fn reveal(disc: u8, t: &Terms, auth: &Address, scalar: &[u8]) -> Instruction {
    ix(with(disc, scalar), vec![AccountMeta::new(t.state(), false), AccountMeta::new_readonly(*auth, true)])
}

pub fn claim(t: &Terms, s: &[u8; 32]) -> Instruction {
    reveal(0x02, t, &t.bob, s)
}

pub fn refund(t: &Terms, s: &[u8; 32]) -> Instruction {
    reveal(0x03, t, &t.alice, s)
}

/// `punish` (`0x04`).
pub fn punish(t: &Terms) -> Instruction {
    ix(vec![0x04], vec![AccountMeta::new(t.state(), false), AccountMeta::new_readonly(t.bob, true)])
}

/// `cancel_mutual` (`0x05`).
pub fn cancel(t: &Terms) -> Instruction {
    ix(
        vec![0x05],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(t.alice, true),
            AccountMeta::new_readonly(t.bob, true),
        ],
    )
}

/// The `deployer_fee_recipient` meta: writable iff the build charges a fee.
pub fn dfr_meta(b: FeeBuild) -> AccountMeta {
    if b.bps() > 0 {
        AccountMeta::new(b.deployer_fee_recipient(), false)
    } else {
        AccountMeta::new_readonly(b.deployer_fee_recipient(), false)
    }
}

/// `settle_public` (`0x06`).
pub fn settle_public(
    t: &Terms,
    winner: &Address,
    dest: &Address,
    fee_payer: &Address,
    dfr: AccountMeta,
) -> Instruction {
    ix(
        vec![0x06],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new_readonly(*winner, true),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new(*dest, false),
            dfr,
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// The pool's six accounts that follow the `parnote-pool` program in
/// `fund_swap_from_pool` and `settle_to_pool`.
pub fn pool_tail(p: &Proof, root_history: &Address, pool_fee_recipient: &Address) -> Vec<AccountMeta> {
    let (nf0, nf1) = p.nf_pdas();
    vec![
        AccountMeta::new(crate::pool::pool_state(), false),
        AccountMeta::new(*root_history, false),
        AccountMeta::new(crate::pool::pool_vault(), false),
        AccountMeta::new(nf0, false),
        AccountMeta::new(nf1, false),
        AccountMeta::new(*pool_fee_recipient, false),
    ]
}

/// `fund_swap_from_pool` (`0x0a`) with explicit 493 field bytes.
pub fn fund_raw(t: &Terms, payer: &Address, fields: Vec<u8>, tail: Vec<AccountMeta>) -> Instruction {
    let mut acc = vec![
        AccountMeta::new(*payer, true),
        AccountMeta::new(t.state(), false),
        AccountMeta::new(t.vault(), false),
        AccountMeta::new_readonly(SYSTEM, false),
        AccountMeta::new_readonly(pool_id(), false),
    ];
    acc.extend(tail);
    ix(with(0x0a, &fields), acc)
}

/// `fund_swap_from_pool` with a fixture proof; the caller's flags omit bit 1 (the escrow sets it).
pub fn fund(
    t: &Terms,
    payer: &Address,
    p: &Proof,
    root_history: &Address,
    pool_fee_recipient: &Address,
) -> Instruction {
    fund_raw(t, payer, p.fields(p.flags & !0x02), pool_tail(p, root_history, pool_fee_recipient))
}

/// `settle_to_pool` (`0x07`) with explicit 493 field bytes.
pub fn settle_to_pool_raw(
    t: &Terms,
    winner: &Address,
    fee_payer: &Address,
    dfr: AccountMeta,
    fields: Vec<u8>,
    tail: Vec<AccountMeta>,
) -> Instruction {
    let mut acc = vec![
        AccountMeta::new(t.state(), false),
        AccountMeta::new_readonly(*winner, true),
        AccountMeta::new(t.vault(), false),
        dfr,
        AccountMeta::new(*fee_payer, true),
        AccountMeta::new_readonly(SYSTEM, false),
        AccountMeta::new_readonly(pool_id(), false),
    ];
    acc.extend(tail);
    ix(with(0x07, &fields), acc)
}

/// `settle_to_pool` with a fixture proof.
#[allow(clippy::too_many_arguments)]
pub fn settle_to_pool(
    t: &Terms,
    winner: &Address,
    fee_payer: &Address,
    dfr: AccountMeta,
    p: &Proof,
    root_history: &Address,
    pool_fee_recipient: &Address,
) -> Instruction {
    settle_to_pool_raw(t, winner, fee_payer, dfr, p.fields(p.flags), pool_tail(p, root_history, pool_fee_recipient))
}

/// `close_settled_state` (`0x08`): exactly 3 accounts and 1 byte of data (Gate 2.2 F-1 option (c)).
pub fn close_settled(t: &Terms, cosigned: bool) -> Instruction {
    close_settled_keys(&t.state(), &t.alice, &t.bob, cosigned)
}

pub fn close_settled_keys(state: &Address, alice: &Address, bob: &Address, cosigned: bool) -> Instruction {
    ix(
        vec![0x08],
        vec![
            AccountMeta::new(*state, false),
            AccountMeta::new(*alice, cosigned),
            AccountMeta::new_readonly(*bob, cosigned),
        ],
    )
}

/// `close_unfunded` (`0x0b`).
pub fn close_unfunded(t: &Terms, dest: &Address) -> Instruction {
    ix(
        vec![0x0b],
        vec![
            AccountMeta::new(t.state(), false),
            AccountMeta::new(t.vault(), false),
            AccountMeta::new(*dest, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

// ---------------------------------------------------------------------------
// Layouts (Section 8).
// ---------------------------------------------------------------------------

/// The mutable fields of the 400-byte full layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FullFields {
    pub status: u8,
    pub stipend_disbursed: bool,
    pub vault_settled: bool,
    pub deployer_fee: u64,
    pub open_ts: i64,
    pub t_claim_deadline: i64,
    pub revealed: [u8; 32],
    pub settled_at: i64,
}

fn flags_byte(stipend_disbursed: bool, vault_settled: bool) -> u8 {
    (stipend_disbursed as u8) | ((vault_settled as u8) << 1)
}

/// Section 8.1, written from the terms and the mutable fields.
pub fn encode_full(t: &Terms, f: &FullFields) -> [u8; FULL_LEN] {
    let mut d = [0u8; FULL_LEN];
    d[0] = 1;
    d[1] = 3;
    d[2] = f.status;
    d[3] = flags_byte(f.stipend_disbursed, f.vault_settled);
    d[4] = t.state_pda().1;
    d[5] = t.vault_pda().1;
    d[8..40].copy_from_slice(&t.hash());
    d[40..72].copy_from_slice(t.alice.as_ref());
    d[72..104].copy_from_slice(t.bob.as_ref());
    d[104..136].copy_from_slice(&t.s_a);
    d[136..168].copy_from_slice(&t.s_b);
    d[168..200].copy_from_slice(&t.u_a);
    d[200..232].copy_from_slice(&t.u_b);
    d[232..248].copy_from_slice(&t.alice_salt);
    d[248..264].copy_from_slice(&t.bob_salt);
    d[264..272].copy_from_slice(&t.hint.to_le_bytes());
    d[272..280].copy_from_slice(&t.payout.to_le_bytes());
    d[280..288].copy_from_slice(&f.deployer_fee.to_le_bytes());
    d[288..296].copy_from_slice(&t.stipend.to_le_bytes());
    d[296..304].copy_from_slice(&f.open_ts.to_le_bytes());
    d[304..312].copy_from_slice(&t.t0.to_le_bytes());
    d[312..320].copy_from_slice(&t.t_ready_deadline.to_le_bytes());
    d[320..328].copy_from_slice(&t.t2.to_le_bytes());
    d[328..332].copy_from_slice(&t.claim_window.to_le_bytes());
    d[332..336].copy_from_slice(&t.integrator.to_le_bytes());
    d[336..344].copy_from_slice(&f.t_claim_deadline.to_le_bytes());
    d[344..376].copy_from_slice(&f.revealed);
    d[376..384].copy_from_slice(&f.settled_at.to_le_bytes());
    d[384..400].copy_from_slice(&t.tag);
    d
}

/// Section 8.2: the settled layout written by the shrink at settlement.
pub fn encode_settled(
    t: &Terms,
    status: u8,
    stipend_disbursed: bool,
    settled_at: i64,
    revealed: &[u8; 32],
) -> [u8; SETTLED_LEN] {
    let mut d = [0u8; SETTLED_LEN];
    d[0] = 2;
    d[1] = 3;
    d[2] = status;
    d[3] = flags_byte(stipend_disbursed, true);
    d[4] = t.state_pda().1;
    d[5] = t.vault_pda().1;
    d[8..16].copy_from_slice(&settled_at.to_le_bytes());
    d[16..24].copy_from_slice(&t.hint.to_le_bytes());
    d[24..56].copy_from_slice(t.alice.as_ref());
    d[56..88].copy_from_slice(t.bob.as_ref());
    let (salt, cu, cs) = match status {
        CLAIMED => (t.alice_salt, t.u_b, t.s_b),
        REFUNDED => (t.bob_salt, t.u_a, t.s_a),
        _ => ([0u8; 16], [0u8; 32], [0u8; 32]),
    };
    d[88..104].copy_from_slice(&salt);
    d[104..136].copy_from_slice(&cu);
    d[136..168].copy_from_slice(revealed);
    d[168..184].copy_from_slice(&t.tag);
    d[184..216].copy_from_slice(&cs);
    d[216..220].copy_from_slice(&t.integrator.to_le_bytes());
    d
}

/// Little-endian `u64` at `at`.
pub fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

/// Little-endian `i64` at `at`.
pub fn i64_at(d: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}
