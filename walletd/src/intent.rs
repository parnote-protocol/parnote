// SPDX-License-Identifier: AGPL-3.0-or-later
//! Spend intents: `swap.prepare` creates one, only the out-of-band confirmer
//! can confirm it (WP2).
//!
//! Lifecycle: `prepared -> confirmed | cancelled | expired`. All three
//! outcomes are final. An intent left `prepared` for more than
//! [`INTENT_TTL_MS`] (`120 s`) is `expired`; the rule is applied lazily on
//! every access and by the sweeper, so the result never depends on timing.
//!
//! [`IntentStore::confirm`] is the only transition to `confirmed`, and it
//! takes an [`OobGesture`], which only [`crate::confirmer`] can create. The
//! IPC dispatcher has no way to obtain one: the guarantee is checked by the
//! compiler, not by convention.
//!
//! Ownership: an intent remembers the client that prepared it ([`Owner`]:
//! its connection and, where the kernel reports it, its process id).
//! `swap.cancel` from any other client is refused with `E_STATE`
//! (`not_intent_owner`), so one same-user process cannot cancel the intents
//! another prepared. A client that reconnects keeps its process id and so
//! its intents.
//!
//! Idempotency: every state-changing request carries `idem`. The first
//! request with a given `idem` that changes state records it; any later
//! request with the same `idem` (on any method) gets `E_IDEMPOTENT_REPLAY`
//! with the original `intent_id`. A request that fails does not consume its
//! `idem`. Records are kept for [`IDEM_RETENTION_MS`].

use std::collections::{BTreeMap, HashMap};

use parnote_sdk_core::hex;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub use crate::config::INTENT_TTL_MS;
use crate::confirmer::OobGesture;
use crate::error::{ErrorCode, WireError};
use crate::jcs::to_jcs;
use crate::proto::Idem;

pub const SUMMARY_DOMAIN: &[u8] = b"parnote-walletd-summary-v1";
/// Idempotency records live this long.
pub const IDEM_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
/// Most idempotency records held at once.
pub const IDEM_CAPACITY: usize = 4096;
/// Final (`cancelled`, `expired`) intents stay queryable this long.
pub const FINAL_RETENTION_MS: u64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentState {
    Prepared,
    Confirmed,
    Cancelled,
    Expired,
}

impl IntentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            IntentState::Prepared => "prepared",
            IntentState::Confirmed => "confirmed",
            IntentState::Cancelled => "cancelled",
            IntentState::Expired => "expired",
        }
    }
}

/// The canonical spend summary. Its JCS form is what the digest covers and
/// what both the GUI and the confirmer show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary(Value);

impl Summary {
    pub fn new(fields: Value) -> Self {
        Summary(fields)
    }

    pub fn json(&self) -> &Value {
        &self.0
    }

    /// `SHA-256("parnote-walletd-summary-v1" || 0x00 || JCS(summary))`.
    pub fn digest(&self) -> Result<[u8; 32], WireError> {
        let c =
            to_jcs(&self.0).map_err(|_| WireError::new(ErrorCode::Internal).with("reason", "summary_not_canonical"))?;
        let mut h = Sha256::new();
        h.update(SUMMARY_DOMAIN);
        h.update([0u8]);
        h.update(c.as_bytes());
        Ok(h.finalize().into())
    }
}

/// The 6-digit code derived from the digest: the first 8 bytes as a
/// big-endian `u64`, modulo `10^6`, zero-padded.
pub fn confirm_code(digest: &[u8; 32]) -> String {
    let mut b = [0u8; 8];
    b.copy_from_slice(&digest[..8]);
    format!("{:06}", u64::from_be_bytes(b) % 1_000_000)
}

/// A fresh 128-bit intent id, as 32 lowercase hex characters.
pub fn new_intent_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(&b)
}

/// The client an intent belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Owner {
    /// The connection that prepared it.
    pub conn: u64,
    /// The peer's process id (`SO_PEERCRED`), when known.
    pub pid: Option<i64>,
}

impl Owner {
    /// Whether `who` may act on an intent owned by `self`: the same
    /// connection, or the same known process (a reconnect).
    pub fn admits(&self, who: &Owner) -> bool {
        self.conn == who.conn || matches!((self.pid, who.pid), (Some(a), Some(b)) if a == b)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Intent {
    pub id: String,
    pub summary: Summary,
    pub digest: [u8; 32],
    pub code: String,
    pub state: IntentState,
    /// Stable token for the last transition.
    pub reason: &'static str,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    /// When the firm quote expires (ms); checked again at confirmation.
    pub quote_expires_at_ms: u64,
    pub updated_at_ms: u64,
    pub owner: Owner,
}

impl Intent {
    pub fn to_json(&self) -> Value {
        json!({
            "intent_id": self.id,
            "state": self.state.as_str(),
            "reason": self.reason,
            "summary": self.summary.json(),
            "summary_digest": hex::encode(&self.digest),
            "confirm_code": self.code,
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "escrow": Value::Null,
        })
    }

    /// The `swap.state` push for this intent.
    pub fn event_json(&self) -> Value {
        json!({
            "intent_id": self.id,
            "state": self.state.as_str(),
            "reason": self.reason,
            "summary_digest": hex::encode(&self.digest),
            "at_ms": self.updated_at_ms,
        })
    }
}

#[derive(Debug, Clone)]
struct IdemRecord {
    method: &'static str,
    intent_id: String,
    at_ms: u64,
}

/// What the confirmer reported, as seen by the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmInput<'a> {
    pub intent_id: &'a str,
    pub typed_code: &'a str,
    pub tor_ready: bool,
    pub now_ms: u64,
}

/// A rejected confirmation: the error, plus the intent if the attempt
/// changed it (expired or cancelled), for the `swap.state` push.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmFailure {
    pub error: WireError,
    pub changed: Option<Box<Intent>>,
}

#[derive(Debug)]
pub struct IntentStore {
    intents: BTreeMap<String, Intent>,
    idem: HashMap<Idem, IdemRecord>,
    max_prepared: usize,
}

impl IntentStore {
    pub fn new(max_prepared: usize) -> Self {
        IntentStore { intents: BTreeMap::new(), idem: HashMap::new(), max_prepared }
    }

    /// `E_IDEMPOTENT_REPLAY` if `idem` was already recorded.
    pub fn check_idem(&self, idem: &Idem, now_ms: u64) -> Result<(), WireError> {
        match self.idem.get(idem) {
            Some(r) if now_ms.saturating_sub(r.at_ms) < IDEM_RETENTION_MS => {
                Err(WireError::new(ErrorCode::IdempotentReplay)
                    .with("idem", idem.as_str())
                    .with("method", r.method)
                    .with("intent_id", r.intent_id.clone()))
            }
            _ => Ok(()),
        }
    }

    fn record_idem(&mut self, idem: Idem, method: &'static str, intent_id: &str, now_ms: u64) -> Result<(), WireError> {
        self.idem.retain(|_, r| now_ms.saturating_sub(r.at_ms) < IDEM_RETENTION_MS);
        if self.idem.len() >= IDEM_CAPACITY {
            return Err(WireError::new(ErrorCode::Capacity).with("table", "idem").with("limit", IDEM_CAPACITY as u64));
        }
        self.idem.insert(idem, IdemRecord { method, intent_id: intent_id.to_owned(), at_ms: now_ms });
        Ok(())
    }

    /// Applies lazy expiry to one intent. Returns the intent if it changed.
    fn expire_one(it: &mut Intent, now_ms: u64) -> bool {
        if it.state == IntentState::Prepared && now_ms > it.expires_at_ms {
            it.state = IntentState::Expired;
            it.reason = "ttl_elapsed";
            it.updated_at_ms = now_ms;
            true
        } else {
            false
        }
    }

    /// Expires overdue intents and prunes old final ones. Returns the intents
    /// that just expired (for `swap.state` pushes).
    pub fn sweep(&mut self, now_ms: u64) -> Vec<Intent> {
        let mut changed = Vec::new();
        for it in self.intents.values_mut() {
            if Self::expire_one(it, now_ms) {
                changed.push(it.clone());
            }
        }
        self.intents.retain(|_, it| {
            !matches!(it.state, IntentState::Cancelled | IntentState::Expired)
                || now_ms.saturating_sub(it.updated_at_ms) < FINAL_RETENTION_MS
        });
        changed
    }

    /// The earliest pending expiry, for the sweeper's sleep.
    pub fn next_expiry(&self) -> Option<u64> {
        self.intents.values().filter(|i| i.state == IntentState::Prepared).map(|i| i.expires_at_ms).min()
    }

    pub fn prepared_count(&self) -> usize {
        self.intents.values().filter(|i| i.state == IntentState::Prepared).count()
    }

    /// Records a new `prepared` intent (re-checks `idem` under the lock).
    pub fn insert_prepared(
        &mut self,
        idem: Idem,
        id: String,
        summary: Summary,
        quote_expires_at_ms: u64,
        now_ms: u64,
        owner: Owner,
    ) -> Result<Intent, WireError> {
        self.check_idem(&idem, now_ms)?;
        self.sweep(now_ms);
        if self.prepared_count() >= self.max_prepared {
            return Err(WireError::new(ErrorCode::Capacity)
                .with("table", "prepared_intents")
                .with("limit", self.max_prepared as u64));
        }
        let digest = summary.digest()?;
        let it = Intent {
            id: id.clone(),
            code: confirm_code(&digest),
            digest,
            summary,
            state: IntentState::Prepared,
            reason: "prepared",
            created_at_ms: now_ms,
            expires_at_ms: now_ms + INTENT_TTL_MS,
            quote_expires_at_ms,
            updated_at_ms: now_ms,
            owner,
        };
        self.record_idem(idem, "swap.prepare", &id, now_ms)?;
        self.intents.insert(id, it.clone());
        Ok(it)
    }

    /// Looks an intent up, applying expiry first.
    pub fn get(&mut self, id: &str, now_ms: u64) -> Option<(Intent, bool)> {
        let it = self.intents.get_mut(id)?;
        let changed = Self::expire_one(it, now_ms);
        Some((it.clone(), changed))
    }

    /// Prepared and confirmed intents (the GUI's active swaps).
    pub fn active(&mut self, now_ms: u64) -> (Vec<Intent>, Vec<Intent>) {
        let expired = self.sweep(now_ms);
        let active = self
            .intents
            .values()
            .filter(|i| matches!(i.state, IntentState::Prepared | IntentState::Confirmed))
            .cloned()
            .collect();
        (active, expired)
    }

    /// `swap.cancel` from IPC, by `who` (see [`Owner`]).
    pub fn cancel(&mut self, idem: Idem, id: &str, now_ms: u64, who: &Owner) -> Result<Vec<Intent>, WireError> {
        self.check_idem(&idem, now_ms)?;
        let mut events = Vec::new();
        let it = self.intents.get_mut(id).ok_or_else(|| not_found(id))?;
        if !it.owner.admits(who) {
            return Err(WireError::new(ErrorCode::State).with("intent_id", id).with("reason", "not_intent_owner"));
        }
        if Self::expire_one(it, now_ms) {
            events.push(it.clone());
        }
        match it.state {
            IntentState::Prepared => {}
            IntentState::Expired => return Err(expired(it)),
            other => return Err(wrong_state(id, other)),
        }
        it.state = IntentState::Cancelled;
        it.reason = "cancelled_by_client";
        it.updated_at_ms = now_ms;
        events.push(it.clone());
        self.record_idem(idem, "swap.cancel", id, now_ms)?;
        Ok(events)
    }

    /// A final, internal cancellation (confirmer denied, unavailable, ...).
    pub fn cancel_internal(&mut self, id: &str, reason: &'static str, now_ms: u64) -> Option<Intent> {
        let it = self.intents.get_mut(id)?;
        if Self::expire_one(it, now_ms) {
            return Some(it.clone());
        }
        if it.state != IntentState::Prepared {
            return None;
        }
        it.state = IntentState::Cancelled;
        it.reason = reason;
        it.updated_at_ms = now_ms;
        Some(it.clone())
    }

    /// The only transition to `confirmed`. Checks, in order: exists
    /// (`E_NOT_FOUND`), expiry (`E_INTENT_EXPIRED`), state (`E_STATE`), code
    /// (`E_CONFIRM_MISMATCH`, constant-time, and the intent is cancelled),
    /// quote validity (`E_QUOTE_STALE`, cancelled), Tor (`E_TOR_DOWN`,
    /// cancelled). Every failure after the state check is final: an intent
    /// gets exactly one confirmation attempt.
    pub fn confirm(&mut self, _gesture: &OobGesture, input: ConfirmInput<'_>) -> Result<Intent, ConfirmFailure> {
        let now = input.now_ms;
        let it = self
            .intents
            .get_mut(input.intent_id)
            .ok_or_else(|| ConfirmFailure { error: not_found(input.intent_id), changed: None })?;
        if Self::expire_one(it, now) {
            let snap = it.clone();
            return Err(ConfirmFailure { error: expired(&snap), changed: Some(Box::new(snap)) });
        }
        match it.state {
            IntentState::Prepared => {}
            IntentState::Expired => return Err(ConfirmFailure { error: expired(it), changed: None }),
            other => return Err(ConfirmFailure { error: wrong_state(input.intent_id, other), changed: None }),
        }
        let finish = |it: &mut Intent, reason: &'static str, e: WireError| {
            it.state = IntentState::Cancelled;
            it.reason = reason;
            it.updated_at_ms = now;
            Err(ConfirmFailure { error: e, changed: Some(Box::new(it.clone())) })
        };
        let typed = input.typed_code.as_bytes();
        let want = it.code.as_bytes();
        if typed.len() != want.len() || !bool::from(typed.ct_eq(want)) {
            return finish(
                it,
                "confirm_mismatch",
                WireError::new(ErrorCode::ConfirmMismatch).with("intent_id", it.id.clone()),
            );
        }
        if now >= it.quote_expires_at_ms {
            return finish(
                it,
                "quote_stale",
                WireError::new(ErrorCode::QuoteStale).with("reason", "expired_before_confirmation"),
            );
        }
        if !input.tor_ready {
            return finish(
                it,
                "tor_down",
                WireError::new(ErrorCode::TorDown).with("reason", "not_ready_at_confirmation"),
            );
        }
        it.state = IntentState::Confirmed;
        it.reason = "confirmed_out_of_band";
        it.updated_at_ms = now;
        Ok(it.clone())
    }

    /// Test and audit view of every intent's state.
    pub fn states(&self) -> Vec<(String, IntentState)> {
        self.intents.values().map(|i| (i.id.clone(), i.state)).collect()
    }
}

fn not_found(id: &str) -> WireError {
    WireError::new(ErrorCode::NotFound).with("intent_id", id)
}

fn expired(it: &Intent) -> WireError {
    WireError::new(ErrorCode::IntentExpired).with("intent_id", it.id.clone()).with("expires_at_ms", it.expires_at_ms)
}

fn wrong_state(id: &str, s: IntentState) -> WireError {
    WireError::new(ErrorCode::State).with("intent_id", id).with("state", s.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_796_350_000_000;
    const OWNER: Owner = Owner { conn: 1, pid: Some(100) };

    fn idem(n: u8) -> Idem {
        Idem::parse(&format!("{n:02x}").repeat(16)).unwrap()
    }

    fn summary(n: u64) -> Summary {
        Summary::new(json!({"n": n, "amount_in": "1000000000"}))
    }

    #[test]
    fn digest_and_code_are_deterministic_and_key_order_independent() {
        let a = Summary::new(json!({"a": "1", "b": 2}));
        let mut m = serde_json::Map::new();
        m.insert("b".into(), 2.into());
        m.insert("a".into(), "1".into());
        let b = Summary::new(Value::Object(m));
        assert_eq!(a.digest().unwrap(), b.digest().unwrap());
        let d = a.digest().unwrap();
        let c = confirm_code(&d);
        assert_eq!(c.len(), 6);
        assert!(c.bytes().all(|x| x.is_ascii_digit()));
        assert_eq!(confirm_code(&[0u8; 32]), "000000");
        let mut d2 = [0u8; 32];
        d2[..8].copy_from_slice(&1_234_567u64.to_be_bytes());
        assert_eq!(confirm_code(&d2), "234567");
    }

    #[test]
    fn digest_vector() {
        // Pinned so the GUI and any re-implementation agree byte for byte.
        let s = Summary::new(json!({"amount_in": "1000000000", "pair": "zephyr:ZPH"}));
        let mut h = Sha256::new();
        h.update(b"parnote-walletd-summary-v1\0{\"amount_in\":\"1000000000\",\"pair\":\"zephyr:ZPH\"}");
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(s.digest().unwrap(), want);
    }

    #[test]
    fn idem_replay_is_rejected_on_any_method() {
        let mut st = IntentStore::new(8);
        let it = st.insert_prepared(idem(1), "aa".repeat(16), summary(1), T0 + 60_000, T0, OWNER).unwrap();
        let e = st.insert_prepared(idem(1), "bb".repeat(16), summary(2), T0 + 60_000, T0 + 1, OWNER).unwrap_err();
        assert_eq!(e.code, ErrorCode::IdempotentReplay);
        assert_eq!(e.detail["intent_id"], Value::String(it.id.clone()));
        assert_eq!(e.detail["method"], "swap.prepare");
        let e = st.cancel(idem(1), &it.id, T0 + 2, &OWNER).unwrap_err();
        assert_eq!(e.code, ErrorCode::IdempotentReplay);
        // Cancel with a fresh key works; replaying that key is rejected too.
        st.cancel(idem(2), &it.id, T0 + 3, &OWNER).unwrap();
        assert_eq!(st.cancel(idem(2), &it.id, T0 + 4, &OWNER).unwrap_err().code, ErrorCode::IdempotentReplay);
    }

    #[test]
    fn only_the_preparing_client_can_cancel() {
        let mut st = IntentStore::new(8);
        let it = st.insert_prepared(idem(1), "aa".repeat(16), summary(1), T0 + 60_000, T0, OWNER).unwrap();
        // Another connection of another process: refused, idem not consumed.
        let stranger = Owner { conn: 2, pid: Some(200) };
        let e = st.cancel(idem(2), &it.id, T0 + 1, &stranger).unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::State, Some("not_intent_owner")));
        assert!(st.check_idem(&idem(2), T0 + 1).is_ok());
        // A connection without a known pid is not admitted on pid alone.
        let unknown = Owner { conn: 3, pid: None };
        assert!(st.cancel(idem(2), &it.id, T0 + 1, &unknown).is_err());
        assert_eq!(st.get(&it.id, T0 + 1).unwrap().0.state, IntentState::Prepared);
        // The same process on a new connection (a reconnect) may cancel.
        let reconnect = Owner { conn: 9, pid: Some(100) };
        st.cancel(idem(2), &it.id, T0 + 2, &reconnect).unwrap();
        assert_eq!(st.get(&it.id, T0 + 2).unwrap().0.state, IntentState::Cancelled);
        // The same connection always may.
        let it2 = st.insert_prepared(idem(3), "bb".repeat(16), summary(2), T0 + 60_000, T0, OWNER).unwrap();
        st.cancel(idem(4), &it2.id, T0 + 3, &Owner { conn: 1, pid: None }).unwrap();
    }

    #[test]
    fn failed_requests_do_not_consume_idem() {
        let mut st = IntentStore::new(1);
        st.insert_prepared(idem(1), "aa".repeat(16), summary(1), T0 + 60_000, T0, OWNER).unwrap();
        let e = st.insert_prepared(idem(2), "bb".repeat(16), summary(2), T0 + 60_000, T0, OWNER).unwrap_err();
        assert_eq!(e.code, ErrorCode::Capacity);
        assert!(st.check_idem(&idem(2), T0).is_ok());
        let e = st.cancel(idem(3), "cc", T0, &OWNER).unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        assert!(st.check_idem(&idem(3), T0).is_ok());
    }

    #[test]
    fn idem_records_age_out_after_retention() {
        let mut st = IntentStore::new(8);
        st.insert_prepared(idem(1), "aa".repeat(16), summary(1), T0 + 60_000, T0, OWNER).unwrap();
        assert!(st.check_idem(&idem(1), T0 + IDEM_RETENTION_MS - 1).is_err());
        assert!(st.check_idem(&idem(1), T0 + IDEM_RETENTION_MS).is_ok());
    }

    #[test]
    fn expiry_boundary_is_exactly_120_s() {
        let mut st = IntentStore::new(8);
        let it = st.insert_prepared(idem(1), "aa".repeat(16), summary(1), u64::MAX, T0, OWNER).unwrap();
        assert_eq!(it.expires_at_ms, T0 + 120_000);
        assert_eq!(st.get(&it.id, T0 + 120_000).unwrap().0.state, IntentState::Prepared);
        let (got, changed) = st.get(&it.id, T0 + 120_001).unwrap();
        assert_eq!((got.state, got.reason, changed), (IntentState::Expired, "ttl_elapsed", true));
        let e = st.cancel(idem(2), &it.id, T0 + 120_002, &OWNER).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntentExpired);
    }

    #[test]
    fn sweep_reports_expiries_once_and_prunes_later() {
        let mut st = IntentStore::new(8);
        let it = st.insert_prepared(idem(1), "aa".repeat(16), summary(1), u64::MAX, T0, OWNER).unwrap();
        assert_eq!(st.next_expiry(), Some(T0 + 120_000));
        assert!(st.sweep(T0 + 120_000).is_empty());
        let ex = st.sweep(T0 + 120_001);
        assert_eq!(ex.len(), 1);
        assert!(st.sweep(T0 + 120_002).is_empty());
        assert_eq!(st.next_expiry(), None);
        assert!(st.get(&it.id, T0 + 120_001 + FINAL_RETENTION_MS - 1).is_some());
        st.sweep(T0 + 120_001 + FINAL_RETENTION_MS);
        assert!(st.get(&it.id, T0 + 120_001 + FINAL_RETENTION_MS).is_none());
    }
}
