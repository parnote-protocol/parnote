// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fuzz input format: a configuration byte followed by a sequence of
//! actions, each an opcode byte and a fixed number of parameter bytes (missing
//! bytes read as zero). The format is total: every byte string decodes, and
//! [`Action::encode`] is its inverse, used to write the seed corpus.

/// At most this many actions run per input.
pub const MAX_ACTIONS: usize = 64;

/// Byte cursor that yields zero past the end.
pub struct Cursor<'a> {
    d: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Cursor { d, i: 0 }
    }
    pub fn done(&self) -> bool {
        self.i >= self.d.len()
    }
    pub fn u8(&mut self) -> u8 {
        let b = self.d.get(self.i).copied().unwrap_or(0);
        self.i += 1;
        b
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    pub fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        for x in a.iter_mut() {
            *x = self.u8();
        }
        a
    }
}

/// Run configuration (first byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// `0` = `DEPLOYER_FEE_BPS` 0, `1` = 5, `2` = 200.
    pub build: u8,
    /// Start before `initialize` (otherwise after the canonical prefix).
    pub fresh: bool,
}

impl Config {
    pub fn decode(b: u8) -> Self {
        Config { build: [0, 1, 2, 0][(b & 3) as usize], fresh: b & 4 != 0 }
    }
    pub fn encode(self) -> u8 {
        self.build | ((self.fresh as u8) << 2)
    }
}

/// One step of a fuzz sequence. Byte-valued fields are menu selectors resolved
/// by the engine (see `engine.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Advance `unix_timestamp` (menu or raw seconds) and the slot.
    Warp {
        sel: u8,
        raw: u32,
    },
    /// The next transaction runs in the current slot (same-slot root update).
    SameSlot,
    /// Griefer dust: `amount` (menu) to `target` (menu: pool vault, pool state,
    /// the nullifier PDAs of fixture proof `which`, the escrow PDAs of slot
    /// `which`, ...), outside any instruction.
    Donate {
        target: u8,
        amount: u8,
        which: u8,
    },
    Initialize {
        payer: u8,
    },
    /// Top-level `transact` of fixture proof `proof` with chosen accounts and a mutation.
    Transact {
        proof: u8,
        payer: u8,
        depositor: u8,
        recipient: u8,
        fee_recipient: u8,
        signers: u8,
        mutation: u8,
        p1: u8,
        p2: u16,
    },
    Open {
        slot: u8,
        payer: u8,
    },
    Create {
        slot: u8,
        payer: u8,
    },
    Fund {
        slot: u8,
        proof: u8,
        fee_recipient: u8,
        variant: u8,
    },
    SetReady {
        slot: u8,
    },
    Claim {
        slot: u8,
        scalar: u8,
        raw: [u8; 32],
    },
    Refund {
        slot: u8,
        scalar: u8,
        raw: [u8; 32],
    },
    Punish {
        slot: u8,
    },
    Cancel {
        slot: u8,
    },
    SettlePublic {
        slot: u8,
        dest: u8,
        fee_payer: u8,
        dfr_writable: u8,
    },
    SettleToPool {
        slot: u8,
        proof: u8,
        fee_payer: u8,
        fee_recipient: u8,
        dfr_writable: u8,
        variant: u8,
    },
    CloseSettled {
        slot: u8,
        signers: u8,
        malformed: u8,
    },
    CloseUnfunded {
        slot: u8,
        dest: u8,
    },
    /// (Re)define custom swap slot 3 or 4 from a template with menu-selected fields.
    Define {
        slot: u8,
        p: [u8; 10],
    },
}

pub const NUM_OPS: u8 = 18;

impl Action {
    pub fn decode(c: &mut Cursor<'_>) -> Action {
        match c.u8() % NUM_OPS {
            0 => Action::Warp { sel: c.u8(), raw: c.u32() },
            1 => Action::SameSlot,
            2 => Action::Donate { target: c.u8(), amount: c.u8(), which: c.u8() },
            3 => Action::Initialize { payer: c.u8() },
            4 => Action::Transact {
                proof: c.u8(),
                payer: c.u8(),
                depositor: c.u8(),
                recipient: c.u8(),
                fee_recipient: c.u8(),
                signers: c.u8(),
                mutation: c.u8(),
                p1: c.u8(),
                p2: c.u16(),
            },
            5 => Action::Open { slot: c.u8(), payer: c.u8() },
            6 => Action::Create { slot: c.u8(), payer: c.u8() },
            7 => Action::Fund { slot: c.u8(), proof: c.u8(), fee_recipient: c.u8(), variant: c.u8() },
            8 => Action::SetReady { slot: c.u8() },
            9 => Action::Claim { slot: c.u8(), scalar: c.u8(), raw: c.arr() },
            10 => Action::Refund { slot: c.u8(), scalar: c.u8(), raw: c.arr() },
            11 => Action::Punish { slot: c.u8() },
            12 => Action::Cancel { slot: c.u8() },
            13 => Action::SettlePublic { slot: c.u8(), dest: c.u8(), fee_payer: c.u8(), dfr_writable: c.u8() },
            14 => Action::SettleToPool {
                slot: c.u8(),
                proof: c.u8(),
                fee_payer: c.u8(),
                fee_recipient: c.u8(),
                dfr_writable: c.u8(),
                variant: c.u8(),
            },
            15 => Action::CloseSettled { slot: c.u8(), signers: c.u8(), malformed: c.u8() },
            16 => Action::CloseUnfunded { slot: c.u8(), dest: c.u8() },
            _ => Action::Define { slot: c.u8(), p: c.arr() },
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Action::Warp { sel, raw } => {
                v.extend([0, *sel]);
                v.extend(raw.to_le_bytes());
            }
            Action::SameSlot => v.push(1),
            Action::Donate { target, amount, which } => v.extend([2, *target, *amount, *which]),
            Action::Initialize { payer } => v.extend([3, *payer]),
            Action::Transact { proof, payer, depositor, recipient, fee_recipient, signers, mutation, p1, p2 } => {
                v.extend([4, *proof, *payer, *depositor, *recipient, *fee_recipient, *signers, *mutation, *p1]);
                v.extend(p2.to_le_bytes());
            }
            Action::Open { slot, payer } => v.extend([5, *slot, *payer]),
            Action::Create { slot, payer } => v.extend([6, *slot, *payer]),
            Action::Fund { slot, proof, fee_recipient, variant } => {
                v.extend([7, *slot, *proof, *fee_recipient, *variant])
            }
            Action::SetReady { slot } => v.extend([8, *slot]),
            Action::Claim { slot, scalar, raw } => {
                v.extend([9, *slot, *scalar]);
                v.extend(raw);
            }
            Action::Refund { slot, scalar, raw } => {
                v.extend([10, *slot, *scalar]);
                v.extend(raw);
            }
            Action::Punish { slot } => v.extend([11, *slot]),
            Action::Cancel { slot } => v.extend([12, *slot]),
            Action::SettlePublic { slot, dest, fee_payer, dfr_writable } => {
                v.extend([13, *slot, *dest, *fee_payer, *dfr_writable])
            }
            Action::SettleToPool { slot, proof, fee_payer, fee_recipient, dfr_writable, variant } => {
                v.extend([14, *slot, *proof, *fee_payer, *fee_recipient, *dfr_writable, *variant])
            }
            Action::CloseSettled { slot, signers, malformed } => v.extend([15, *slot, *signers, *malformed]),
            Action::CloseUnfunded { slot, dest } => v.extend([16, *slot, *dest]),
            Action::Define { slot, p } => {
                v.extend([17, *slot]);
                v.extend(p);
            }
        }
        v
    }
}

/// Decodes a whole input.
pub fn decode(data: &[u8]) -> (Config, Vec<Action>) {
    let mut c = Cursor::new(data);
    let cfg = Config::decode(c.u8());
    let mut acts = Vec::new();
    while !c.done() && acts.len() < MAX_ACTIONS {
        acts.push(Action::decode(&mut c));
    }
    (cfg, acts)
}

/// Encodes a configuration and actions (the inverse of [`decode`]).
pub fn encode(cfg: Config, acts: &[Action]) -> Vec<u8> {
    let mut v = vec![cfg.encode()];
    for a in acts {
        v.extend(a.encode());
    }
    v
}
