// SPDX-License-Identifier: MIT OR Apache-2.0
//! Normative off-chain signing guards of the `escrow-secp256k1` adapter
//! (`ESCROW_SECP256K1.md` Sections 8.1, 8.3 and 8.4) and its WAL schema.
//!
//! Every guard is a fixed bound over explicit inputs (the quorum clock view,
//! the local wall clock, the decoded `EscrowStateFull` and the WAL replay);
//! none is a heuristic. The device clock only ever vetoes.

use alloc::string::String;

use serde::{Deserialize, Serialize};

use super::{
    ix::SecpIxKind,
    state::{EscrowStateFull, Status},
    terms::SECRETLESS_REFUND_MARGIN_S,
};
use crate::{
    error::{Result, err},
    swap::wal::ZeroizedString,
    wal::WalSchema,
};

/// Initial `claim(u_b)` cutoff before `t_claim_deadline` (Section 8.1 rule 4).
pub const SDK_CLAIM_CUTOFF_S: i64 = 600;
/// Re-sign cutoff before `t_claim_deadline` once `SECRET_BROADCAST(claim)` exists.
pub const SDK_CLAIM_RETRY_CUTOFF_S: i64 = 120;
/// Margin after `t_claim_deadline` before the initial `refund(u_a)` from `Ready` (Section 8.3).
pub const SDK_REFUND_START_DELAY_S: i64 = 60;
/// Alice's target-chain sweep must confirm before `t_target_refund - 7_200` wall clock (Section 8.4).
pub const SDK_MTP_FUTURE_MARGIN_S: i64 = 7_200;
/// Maximum spread of the quorum `Clock` legs (`ESCROW_ED25519.md` Section 6.4 item 2(b)).
pub const SDK_RPC_CLOCK_SPREAD_MAX: i64 = 30;
/// Maximum device skew for new risk entry (`ESCROW_ED25519.md` Section 6.4 item 2(c)).
pub const SDK_CLOCK_SKEW_MAX: i64 = 120;

/// The party this device plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Party {
    Alice,
    Bob,
}

/// A secret-carrying instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SecretKind {
    /// `claim(u_b)` (Bob).
    Claim,
    /// `refund(u_a)` (Alice, 33-byte form).
    Refund,
}

/// The `"finalized"` quorum view of `ESCROW_ED25519.md` Section 6.4 item 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockView {
    /// Number of independent RPC legs that returned byte-identical `EscrowState`.
    pub legs: usize,
    pub now_lo: i64,
    pub now_hi: i64,
    /// The local wall clock (UTC seconds).
    pub device_utc: i64,
}

impl ClockView {
    /// Item 2(b): `>= 2` legs within `30` s.
    pub fn quorum_ok(&self) -> bool {
        self.legs >= 2 && self.now_hi >= self.now_lo && self.now_hi - self.now_lo <= SDK_RPC_CLOCK_SPREAD_MAX
    }

    /// Item 2(c): device skew within `120` s of both bounds (new risk entry only).
    pub fn skew_ok(&self) -> bool {
        (self.now_lo - self.device_utc).abs() <= SDK_CLOCK_SKEW_MAX
            && (self.now_hi - self.device_utc).abs() <= SDK_CLOCK_SKEW_MAX
    }
}

/// Which `claim(u_b)` send is attempted (Section 8.1 rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClaimSend {
    /// The first broadcast (writes `SECRET_BROADCAST(claim)` first).
    Initial,
    /// A fresh `recent_blockhash` after `SECRET_BROADCAST(claim)`.
    Resign,
    /// The identical already-signed bytes.
    Rebroadcast,
}

/// Section 8.1 rules 3 to 5: the clock cutoffs of a `claim(u_b)` send on both
/// the quorum clock and the device clock. `view = None` means fewer than two
/// RPC legs are reachable (retries only, under the device-clock bound).
pub fn claim_send_allowed(
    send: ClaimSend,
    t_claim_deadline: i64,
    view: Option<&ClockView>,
    device_utc: i64,
    guard: &SecretGuard,
) -> Result<()> {
    guard.check(Party::Bob, SecpIxKind::Claim)?;
    match send {
        ClaimSend::Initial => {
            if guard.claim_broadcast {
                return Err(err!(Refused, "SECRET_BROADCAST(claim) exists: this is a retry, not an initial claim"));
            }
            let v = view
                .filter(|v| v.quorum_ok())
                .ok_or_else(|| err!(Quorum, "initial claim needs >= 2 RPC legs within 30 s"))?;
            let cut = t_claim_deadline - SDK_CLAIM_CUTOFF_S;
            if !(v.now_hi < cut && device_utc < cut) {
                return Err(err!(Refused, "initial claim is past t_claim_deadline - 600 on a clock"));
            }
        }
        ClaimSend::Resign => {
            if !guard.claim_broadcast {
                return Err(err!(Refused, "re-sign needs SECRET_BROADCAST(claim)"));
            }
            let cut = t_claim_deadline - SDK_CLAIM_RETRY_CUTOFF_S;
            let quorum_ok = match view.filter(|v| v.legs >= 2) {
                Some(v) => v.now_hi < cut,
                None => device_utc + SDK_CLOCK_SKEW_MAX < cut,
            };
            if !(quorum_ok && device_utc < cut) {
                return Err(err!(Refused, "claim re-sign is past t_claim_deadline - 120"));
            }
        }
        ClaimSend::Rebroadcast => {
            if !guard.claim_broadcast {
                return Err(err!(Refused, "rebroadcast needs SECRET_BROADCAST(claim)"));
            }
            let lo_ok = view.filter(|v| v.legs >= 2).is_none_or(|v| v.now_lo < t_claim_deadline);
            if !(lo_ok && device_utc < t_claim_deadline) {
                return Err(err!(Refused, "claim rebroadcast is at or past t_claim_deadline"));
            }
        }
    }
    Ok(())
}

/// Section 8.3: the initial `refund(u_a)` from `Open` or `Ready`.
///
/// - `ready_timer_s`: seconds on the local monotonic timer since this process
///   first observed `Ready` at `"finalized"` (its own `set_ready`, or a fresh
///   timer after a restart); `None` if it has not observed `Ready`.
/// - `matching_lock_visible`: a lock output to the swap's exact `scriptPubKey`
///   and `target_amount` is visible in the target-chain mempool or chain.
pub fn refund_initial_allowed(
    state: &EscrowStateFull,
    view: &ClockView,
    ready_timer_s: Option<u64>,
    matching_lock_visible: bool,
    guard: &SecretGuard,
) -> Result<()> {
    guard.check(Party::Alice, SecpIxKind::Refund)?;
    if guard.refund_broadcast {
        return Err(err!(Refused, "SECRET_BROADCAST(refund) exists: use the retry path"));
    }
    if !view.quorum_ok() {
        return Err(err!(Quorum, "initial refund needs >= 2 finalized RPC legs within 30 s"));
    }
    match state.status {
        Status::Open => {
            if view.now_lo < state.t0 {
                return Err(err!(NotYet, "refund from Open opens at t0"));
            }
            if matching_lock_visible && view.now_lo <= state.t_ready_deadline {
                return Err(err!(NotYet, "a matching lock is visible: wait for confirmations and set_ready"));
            }
        }
        Status::Ready => {
            if view.now_lo < state.t_claim_deadline.saturating_add(SDK_REFUND_START_DELAY_S) {
                return Err(err!(NotYet, "refund from Ready opens at t_claim_deadline + 60 on now_lo"));
            }
            let need = state.claim_window as u64 + SDK_REFUND_START_DELAY_S as u64;
            if ready_timer_s.is_none_or(|t| t < need) {
                return Err(err!(NotYet, "the monotonic Ready timer has not reached claim_window + 60 s"));
            }
        }
        _ => return Err(err!(Refused, "refund needs Open or Ready")),
    }
    Ok(())
}

/// Section 8.3: retries of `refund(u_a)` once `SECRET_BROADCAST(refund)` exists.
/// No deadline applies (no `t2`, no `punish`); never vetoed by the clocks.
pub fn refund_retry_allowed(status: Status, guard: &SecretGuard) -> Result<()> {
    if !guard.refund_broadcast {
        return Err(err!(Refused, "retry needs SECRET_BROADCAST(refund)"));
    }
    if !status.is_live() {
        return Err(err!(Refused, "the swap is terminal; stop retrying"));
    }
    Ok(())
}

/// Section 8.3: the secretless 1-byte `refund`.
pub fn refund_secretless_allowed(
    state: &EscrowStateFull,
    view: &ClockView,
    u_a_available: bool,
    decline_to_reveal: bool,
    guard: &SecretGuard,
) -> Result<()> {
    guard.check(Party::Alice, SecpIxKind::RefundSecretless)?;
    if !state.status.is_live() {
        return Err(err!(Refused, "secretless refund needs Open or Ready"));
    }
    if view.legs < 2 || view.now_lo < state.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S) {
        return Err(err!(NotYet, "secretless refund opens at t_target_refund + 3_600 on now_lo"));
    }
    if guard.refund_broadcast {
        return Err(err!(Refused, "u_a was broadcast: keep using the 33-byte refund(u_a)"));
    }
    if u_a_available && !decline_to_reveal {
        return Err(err!(Refused, "u_a is available: refund(u_a) gives Bob the key-path sweep"));
    }
    Ok(())
}

/// The latest wall-clock time by which Alice's key-path sweep on `Claimed`
/// must be confirmed (Section 8.4).
pub fn alice_sweep_deadline(t_target_refund: i64) -> i64 {
    t_target_refund - SDK_MTP_FUTURE_MARGIN_S
}

/// Bob broadcasts the CLTV sweep only once the target tip's `mediantime`
/// exceeds `t_target_refund` (Section 8.4 item 2).
pub fn cltv_broadcast_allowed(target_tip_mediantime: i64, t_target_refund: i64) -> Result<()> {
    if !super::btc::cltv_final_at(target_tip_mediantime, t_target_refund) {
        return Err(err!(NotYet, "target-chain MTP has not passed t_target_refund"));
    }
    Ok(())
}

/// The WAL records of this adapter (`crate::wal` framing; header `adapter_id = "escrow-secp256k1"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
#[non_exhaustive]
pub enum SecpWalRecord {
    /// The agreed terms (hex) and the authority index of this device.
    Negotiated { party: Party, terms_hex: String, auth_index: u32 },
    /// Bob: written before signing a `cancel_mutual`; he never locks afterwards.
    LocalAborted,
    /// Bob: his target-chain lock.
    LockBroadcast { txid_hex: String, vout: u32 },
    /// Written and `fsync`ed BEFORE the first network send of a secret.
    SecretBroadcast {
        kind: SecretKind,
        signed_tx_b64: ZeroizedString,
        recent_blockhash: String,
        last_valid_block_height: u64,
        t_claim_deadline: Option<i64>,
    },
    /// An escrow transaction was signed (in flight until finalized or expired).
    InFlight { kind: SecpIxKind, signature: String, last_valid_block_height: u64 },
    /// The signature was observed at `"finalized"`.
    Finalized { signature: String },
    /// The `"finalized"` tip passed the transaction's `lastValidBlockHeight`.
    Expired { signature: String },
    /// A target-chain sweep was broadcast.
    TargetSweepBroadcast { txid_hex: String },
    /// The sweep has `target_min_conf` confirmations.
    TargetSweepConfirmed { txid_hex: String },
    /// This WAL was started by seed-only recovery (no earlier history).
    Recovered,
}

impl WalSchema for SecpWalRecord {
    const SCHEMA_VERSION: u16 = 1;
}

/// The replayed WAL facts that the irrevocable-broadcast rules depend on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretGuard {
    pub claim_broadcast: bool,
    pub refund_broadcast: bool,
    pub local_aborted: bool,
    pub recovered: bool,
    pub lock_broadcast: bool,
    pub sweep_confirmed: bool,
    pub t_claim_deadline: Option<i64>,
    in_flight: alloc::vec::Vec<(String, SecpIxKind)>,
}

impl SecretGuard {
    pub fn replay<'a>(records: impl IntoIterator<Item = &'a SecpWalRecord>) -> Self {
        let mut g = SecretGuard::default();
        for r in records {
            g.apply(r);
        }
        g
    }

    pub fn apply(&mut self, r: &SecpWalRecord) {
        match r {
            SecpWalRecord::LocalAborted => self.local_aborted = true,
            SecpWalRecord::LockBroadcast { .. } => self.lock_broadcast = true,
            SecpWalRecord::SecretBroadcast { kind, t_claim_deadline, .. } => match kind {
                SecretKind::Claim => {
                    self.claim_broadcast = true;
                    if t_claim_deadline.is_some() {
                        self.t_claim_deadline = *t_claim_deadline;
                    }
                }
                SecretKind::Refund => self.refund_broadcast = true,
            },
            SecpWalRecord::InFlight { kind, signature, .. } => self.in_flight.push((signature.clone(), *kind)),
            SecpWalRecord::Finalized { signature } | SecpWalRecord::Expired { signature } => {
                self.in_flight.retain(|(s, _)| s != signature)
            }
            SecpWalRecord::TargetSweepConfirmed { .. } => self.sweep_confirmed = true,
            SecpWalRecord::Recovered => self.recovered = true,
            SecpWalRecord::Negotiated { .. } | SecpWalRecord::TargetSweepBroadcast { .. } => {}
        }
    }

    /// The kinds currently in flight.
    pub fn in_flight_kinds(&self) -> impl Iterator<Item = SecpIxKind> + '_ {
        self.in_flight.iter().map(|(_, k)| *k)
    }

    /// The irrevocable-broadcast and one-kind-in-flight rules (Section 8.3,
    /// `ESCROW_ED25519.md` Section 6.4 item 5) for signing `kind` as `party`.
    pub fn check(&self, party: Party, kind: SecpIxKind) -> Result<()> {
        if let Some(other) = self.in_flight_kinds().find(|k| *k != kind) {
            return Err(err!(NotYet, "{other:?} is in flight; one escrow instruction kind at a time"));
        }
        match (party, kind) {
            (Party::Alice, SecpIxKind::SetReady) if self.refund_broadcast || self.recovered => {
                Err(err!(Refused, "never set_ready after refund(u_a) was broadcast or after seed-only recovery"))
            }
            (Party::Bob, SecpIxKind::CancelMutual) if self.claim_broadcast || self.recovered => {
                Err(err!(Refused, "never co-sign cancel_mutual after claim(u_b) was broadcast or after recovery"))
            }
            (Party::Bob, SecpIxKind::CancelMutual) if !self.local_aborted => {
                Err(err!(Refused, "append LOCAL_ABORTED before co-signing cancel_mutual"))
            }
            _ => Ok(()),
        }
    }

    /// `true` iff a send of `kind` must first append and `fsync` `SECRET_BROADCAST`.
    pub fn must_persist_before_send(&self, kind: SecpIxKind) -> bool {
        match kind {
            SecpIxKind::Claim => !self.claim_broadcast,
            SecpIxKind::Refund => !self.refund_broadcast,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::escrow_secp256k1::{state::EscrowStateFull, terms::SecpAssetTag};
    use crate::solana::pubkey::Pubkey;

    fn state(status: Status) -> EscrowStateFull {
        EscrowStateFull {
            status,
            stipend_disbursed: false,
            state_bump: 255,
            vault_bump: 255,
            terms_hash: [0; 32],
            alice_refund_auth: Pubkey([1; 32]),
            bob_claim_auth: Pubkey([2; 32]),
            U_a: [2; 33],
            U_b: [3; 33],
            bob_refund_xonly: [4; 32],
            alice_salt: [5; 16],
            bob_salt: [6; 16],
            revealed_secret: [0; 32],
            payout_amount: 1,
            deployer_fee: 0,
            claim_stipend: 0,
            target_amount: 10_000,
            target_height_hint: 1,
            t0: 1_000,
            t_ready_deadline: 5_000,
            t_claim_deadline: 10_000,
            t_target_refund: 1_000_000,
            settled_at: 0,
            claim_window: 1_800,
            target_min_conf: 2,
            asset_chain_tag: SecpAssetTag::new("litecoin:tLTC").unwrap(),
            target_network_id: [9; 32],
            integrator_id: 0,
        }
    }

    fn view(now: i64) -> ClockView {
        ClockView { legs: 2, now_lo: now, now_hi: now + 5, device_utc: now }
    }

    #[test]
    fn claim_cutoffs_on_both_clocks() {
        let g = SecretGuard::default();
        let tcd = 100_000;
        assert!(claim_send_allowed(ClaimSend::Initial, tcd, Some(&view(tcd - 606)), tcd - 606, &g).is_ok());
        assert!(claim_send_allowed(ClaimSend::Initial, tcd, Some(&view(tcd - 605)), tcd - 605, &g).is_err());
        assert!(
            claim_send_allowed(ClaimSend::Initial, tcd, Some(&view(tcd - 700)), tcd - 600, &g).is_err(),
            "device veto"
        );
        assert!(claim_send_allowed(ClaimSend::Resign, tcd, Some(&view(tcd - 500)), tcd - 500, &g).is_err(), "no WAL");
        let mut g = g;
        g.apply(&SecpWalRecord::SecretBroadcast {
            kind: SecretKind::Claim,
            signed_tx_b64: "AA==".into(),
            recent_blockhash: "x".into(),
            last_valid_block_height: 1,
            t_claim_deadline: Some(tcd),
        });
        assert!(g.must_persist_before_send(SecpIxKind::Refund) && !g.must_persist_before_send(SecpIxKind::Claim));
        assert!(claim_send_allowed(ClaimSend::Initial, tcd, Some(&view(tcd - 900)), tcd - 900, &g).is_err());
        assert!(claim_send_allowed(ClaimSend::Resign, tcd, Some(&view(tcd - 126)), tcd - 126, &g).is_ok());
        assert!(claim_send_allowed(ClaimSend::Resign, tcd, Some(&view(tcd - 125)), tcd - 125, &g).is_err());
        assert!(claim_send_allowed(ClaimSend::Resign, tcd, None, tcd - 241, &g).is_ok(), "device-only bound");
        assert!(claim_send_allowed(ClaimSend::Resign, tcd, None, tcd - 240, &g).is_err());
        assert!(claim_send_allowed(ClaimSend::Rebroadcast, tcd, Some(&view(tcd - 1)), tcd - 1, &g).is_ok());
        assert!(claim_send_allowed(ClaimSend::Rebroadcast, tcd, Some(&view(tcd)), tcd - 1, &g).is_err());
        // Bob never co-signs cancel_mutual after the claim broadcast.
        g.apply(&SecpWalRecord::LocalAborted);
        assert!(g.check(Party::Bob, SecpIxKind::CancelMutual).is_err());
    }

    #[test]
    fn refund_windows_timer_lock_and_wal() {
        let g = SecretGuard::default();
        let o = state(Status::Open);
        assert!(refund_initial_allowed(&o, &view(999), None, false, &g).is_err());
        assert!(refund_initial_allowed(&o, &view(1_000), None, false, &g).is_ok());
        assert!(refund_initial_allowed(&o, &view(1_000), None, true, &g).is_err(), "lock visible");
        assert!(refund_initial_allowed(&o, &view(5_001), None, true, &g).is_ok(), "after t_ready_deadline");
        let r = state(Status::Ready);
        assert!(refund_initial_allowed(&r, &view(10_059), Some(10_000), false, &g).is_err());
        assert!(refund_initial_allowed(&r, &view(10_060), Some(1_859), false, &g).is_err(), "timer");
        assert!(refund_initial_allowed(&r, &view(10_060), Some(1_860), false, &g).is_ok());
        assert!(refund_initial_allowed(&r, &view(10_060), None, false, &g).is_err());
        let mut lone = view(20_000);
        lone.legs = 1;
        assert!(refund_initial_allowed(&r, &lone, Some(9_999), false, &g).is_err(), "quorum");
        // After SECRET_BROADCAST(refund): retries only, never set_ready, never secretless.
        let mut g2 = SecretGuard::default();
        g2.apply(&SecpWalRecord::SecretBroadcast {
            kind: SecretKind::Refund,
            signed_tx_b64: "AA==".into(),
            recent_blockhash: "x".into(),
            last_valid_block_height: 1,
            t_claim_deadline: None,
        });
        assert!(refund_retry_allowed(Status::Ready, &g2).is_ok());
        assert!(refund_retry_allowed(Status::Refunded, &g2).is_err());
        assert!(g2.check(Party::Alice, SecpIxKind::SetReady).is_err());
        let late = view(1_000_000 + 3_600);
        assert!(refund_secretless_allowed(&r, &late, false, false, &g2).is_err());
        assert!(refund_secretless_allowed(&r, &late, false, false, &g).is_ok());
        assert!(refund_secretless_allowed(&r, &late, true, false, &g).is_err(), "u_a available");
        assert!(refund_secretless_allowed(&r, &late, true, true, &g).is_ok(), "declines to reveal");
        assert!(refund_secretless_allowed(&r, &view(1_003_599 - 5), false, false, &g).is_err());
        // One kind in flight.
        let mut g3 = SecretGuard::default();
        g3.apply(&SecpWalRecord::InFlight {
            kind: SecpIxKind::SetReady,
            signature: "s".into(),
            last_valid_block_height: 9,
        });
        assert!(g3.check(Party::Alice, SecpIxKind::Refund).is_err());
        g3.apply(&SecpWalRecord::Expired { signature: "s".into() });
        assert!(g3.check(Party::Alice, SecpIxKind::Refund).is_ok());
        let rec = SecretGuard::replay(&[SecpWalRecord::Recovered]);
        assert!(rec.check(Party::Alice, SecpIxKind::SetReady).is_err());
        assert_eq!(alice_sweep_deadline(1_000_000), 992_800);
        assert!(
            cltv_broadcast_allowed(1_000_000, 1_000_000).is_err()
                && cltv_broadcast_allowed(1_000_001, 1_000_000).is_ok()
        );
    }
}
