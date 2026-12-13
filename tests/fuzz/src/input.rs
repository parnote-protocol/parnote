// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fuzz input format: a configuration byte followed by a sequence of
//! actions, each an opcode byte and a fixed number of parameter bytes (missing
//! bytes read as zero). The format is total: every byte string decodes, and
//! [`Action::encode`] is its inverse, used to write the seed corpus. Opcode
//! `18` is [`Action::Batch2`], two inner actions (opcodes `0..=17`) sent as one
//! transaction.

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
    /// `LastRestartSlot` regime (bits 3 and 4, see `engine::restart_regime`):
    /// `0` no restart (`last_restart_slot == 0`), `1` grace active for the
    /// whole run, `2` grace elapses a few slots into the run, `3` grace
    /// long elapsed (non-zero, old restart).
    pub restart: u8,
}

impl Config {
    pub fn decode(b: u8) -> Self {
        Config { build: [0, 1, 2, 0][(b & 3) as usize], fresh: b & 4 != 0, restart: (b >> 3) & 3 }
    }
    pub fn encode(self) -> u8 {
        self.build | ((self.fresh as u8) << 2) | ((self.restart & 3) << 3)
    }
}

/// A processor-guard fault applied to the instruction of a transaction
/// action (see `engine.rs`): `kind = fault % 32` selects the class (`0` and
/// `14..=31` mean none, so most mutated inputs still make progress) and `arg`
/// selects the account, actor, vault or substitute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fault {
    pub fault: u8,
    pub arg: u8,
}

impl Fault {
    pub const NONE: Fault = Fault { fault: 0, arg: 0 };

    pub fn new(fault: u8, arg: u8) -> Fault {
        Fault { fault, arg }
    }
    fn decode(c: &mut Cursor<'_>) -> Fault {
        Fault { fault: c.u8(), arg: c.u8() }
    }
    fn encode(self, v: &mut Vec<u8>) {
        v.extend([self.fault, self.arg]);
    }
}

/// One step of a fuzz sequence. Byte-valued fields are menu selectors resolved
/// by the engine (see `engine.rs`). Every transaction action ends with a
/// [`Fault`].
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
        fault: Fault,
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
        fault: Fault,
    },
    Open {
        slot: u8,
        payer: u8,
        fault: Fault,
    },
    Create {
        slot: u8,
        payer: u8,
        fault: Fault,
    },
    Fund {
        slot: u8,
        proof: u8,
        fee_recipient: u8,
        variant: u8,
        payer: u8,
        fault: Fault,
    },
    SetReady {
        slot: u8,
        fault: Fault,
    },
    Claim {
        slot: u8,
        scalar: u8,
        raw: [u8; 32],
        fault: Fault,
    },
    Refund {
        slot: u8,
        scalar: u8,
        raw: [u8; 32],
        fault: Fault,
    },
    Punish {
        slot: u8,
        fault: Fault,
    },
    Cancel {
        slot: u8,
        fault: Fault,
    },
    SettlePublic {
        slot: u8,
        dest: u8,
        fee_payer: u8,
        dfr_writable: u8,
        fault: Fault,
    },
    SettleToPool {
        slot: u8,
        proof: u8,
        fee_payer: u8,
        fee_recipient: u8,
        dfr_writable: u8,
        variant: u8,
        fault: Fault,
    },
    CloseSettled {
        slot: u8,
        signers: u8,
        malformed: u8,
        fault: Fault,
    },
    CloseUnfunded {
        slot: u8,
        dest: u8,
        fault: Fault,
    },
    /// (Re)define custom swap slot 3 or 4 from a template with menu-selected fields.
    Define {
        slot: u8,
        p: [u8; 10],
    },
    /// Two actions in one transaction (both instructions, one slot, atomic). A
    /// model-only inner action makes the pair run as two separate steps.
    Batch2 {
        first: Box<Action>,
        second: Box<Action>,
    },
}

/// Opcodes of the actions that may appear inside [`Action::Batch2`].
pub const NUM_INNER_OPS: u8 = 18;
pub const NUM_OPS: u8 = 19;

impl Action {
    pub fn decode(c: &mut Cursor<'_>) -> Action {
        let op = c.u8() % NUM_OPS;
        if op == NUM_INNER_OPS {
            let first = Box::new(Action::decode_op(c.u8() % NUM_INNER_OPS, c));
            let second = Box::new(Action::decode_op(c.u8() % NUM_INNER_OPS, c));
            return Action::Batch2 { first, second };
        }
        Action::decode_op(op, c)
    }

    fn decode_op(op: u8, c: &mut Cursor<'_>) -> Action {
        match op {
            0 => Action::Warp { sel: c.u8(), raw: c.u32() },
            1 => Action::SameSlot,
            2 => Action::Donate { target: c.u8(), amount: c.u8(), which: c.u8() },
            3 => Action::Initialize { payer: c.u8(), fault: Fault::decode(c) },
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
                fault: Fault::decode(c),
            },
            5 => Action::Open { slot: c.u8(), payer: c.u8(), fault: Fault::decode(c) },
            6 => Action::Create { slot: c.u8(), payer: c.u8(), fault: Fault::decode(c) },
            7 => Action::Fund {
                slot: c.u8(),
                proof: c.u8(),
                fee_recipient: c.u8(),
                variant: c.u8(),
                payer: c.u8(),
                fault: Fault::decode(c),
            },
            8 => Action::SetReady { slot: c.u8(), fault: Fault::decode(c) },
            9 => Action::Claim { slot: c.u8(), scalar: c.u8(), raw: c.arr(), fault: Fault::decode(c) },
            10 => Action::Refund { slot: c.u8(), scalar: c.u8(), raw: c.arr(), fault: Fault::decode(c) },
            11 => Action::Punish { slot: c.u8(), fault: Fault::decode(c) },
            12 => Action::Cancel { slot: c.u8(), fault: Fault::decode(c) },
            13 => Action::SettlePublic {
                slot: c.u8(),
                dest: c.u8(),
                fee_payer: c.u8(),
                dfr_writable: c.u8(),
                fault: Fault::decode(c),
            },
            14 => Action::SettleToPool {
                slot: c.u8(),
                proof: c.u8(),
                fee_payer: c.u8(),
                fee_recipient: c.u8(),
                dfr_writable: c.u8(),
                variant: c.u8(),
                fault: Fault::decode(c),
            },
            15 => Action::CloseSettled { slot: c.u8(), signers: c.u8(), malformed: c.u8(), fault: Fault::decode(c) },
            16 => Action::CloseUnfunded { slot: c.u8(), dest: c.u8(), fault: Fault::decode(c) },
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
            Action::Initialize { payer, fault } => {
                v.extend([3, *payer]);
                fault.encode(&mut v);
            }
            Action::Transact {
                proof,
                payer,
                depositor,
                recipient,
                fee_recipient,
                signers,
                mutation,
                p1,
                p2,
                fault,
            } => {
                v.extend([4, *proof, *payer, *depositor, *recipient, *fee_recipient, *signers, *mutation, *p1]);
                v.extend(p2.to_le_bytes());
                fault.encode(&mut v);
            }
            Action::Open { slot, payer, fault } => {
                v.extend([5, *slot, *payer]);
                fault.encode(&mut v);
            }
            Action::Create { slot, payer, fault } => {
                v.extend([6, *slot, *payer]);
                fault.encode(&mut v);
            }
            Action::Fund { slot, proof, fee_recipient, variant, payer, fault } => {
                v.extend([7, *slot, *proof, *fee_recipient, *variant, *payer]);
                fault.encode(&mut v);
            }
            Action::SetReady { slot, fault } => {
                v.extend([8, *slot]);
                fault.encode(&mut v);
            }
            Action::Claim { slot, scalar, raw, fault } => {
                v.extend([9, *slot, *scalar]);
                v.extend(raw);
                fault.encode(&mut v);
            }
            Action::Refund { slot, scalar, raw, fault } => {
                v.extend([10, *slot, *scalar]);
                v.extend(raw);
                fault.encode(&mut v);
            }
            Action::Punish { slot, fault } => {
                v.extend([11, *slot]);
                fault.encode(&mut v);
            }
            Action::Cancel { slot, fault } => {
                v.extend([12, *slot]);
                fault.encode(&mut v);
            }
            Action::SettlePublic { slot, dest, fee_payer, dfr_writable, fault } => {
                v.extend([13, *slot, *dest, *fee_payer, *dfr_writable]);
                fault.encode(&mut v);
            }
            Action::SettleToPool { slot, proof, fee_payer, fee_recipient, dfr_writable, variant, fault } => {
                v.extend([14, *slot, *proof, *fee_payer, *fee_recipient, *dfr_writable, *variant]);
                fault.encode(&mut v);
            }
            Action::CloseSettled { slot, signers, malformed, fault } => {
                v.extend([15, *slot, *signers, *malformed]);
                fault.encode(&mut v);
            }
            Action::CloseUnfunded { slot, dest, fault } => {
                v.extend([16, *slot, *dest]);
                fault.encode(&mut v);
            }
            Action::Define { slot, p } => {
                v.extend([17, *slot]);
                v.extend(p);
            }
            Action::Batch2 { first, second } => {
                assert!(
                    !matches!(**first, Action::Batch2 { .. }) && !matches!(**second, Action::Batch2 { .. }),
                    "Batch2 does not nest"
                );
                v.push(NUM_INNER_OPS);
                v.extend(first.encode());
                v.extend(second.encode());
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
