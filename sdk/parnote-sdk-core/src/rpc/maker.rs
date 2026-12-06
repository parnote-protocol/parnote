// SPDX-License-Identifier: MIT OR Apache-2.0
//! Local maker circuit breaker: makers that repeatedly time out or abandon
//! swaps are deprioritized and flagged to the user. Purely local state; it
//! never affects protocol safety, only maker selection.

use alloc::collections::BTreeMap;

/// Outcome of one swap attempt with a maker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MakerOutcome {
    Completed,
    /// No answer within the negotiation or lock deadline.
    Timeout,
    /// The maker refused after terms were agreed, sent bad terms or bad PoKs.
    Failed,
    /// The swap opened but the maker never locked (Alice had to refund).
    Abandoned,
}

#[derive(Clone, Debug, Default)]
struct Stats {
    completed: u32,
    bad: u32,
    last_bad_utc: i64,
    penalty_until_utc: i64,
    trips: u32,
}

/// Per-maker reputation book.
#[derive(Clone, Debug)]
pub struct MakerBook {
    makers: BTreeMap<[u8; 32], Stats>,
    /// Bad outcomes within `window_s` that trip the breaker.
    pub threshold: u32,
    pub window_s: i64,
    pub base_penalty_s: i64,
}

impl Default for MakerBook {
    fn default() -> Self {
        MakerBook { makers: BTreeMap::new(), threshold: 3, window_s: 86_400, base_penalty_s: 3_600 }
    }
}

impl MakerBook {
    pub fn record(&mut self, maker: &[u8; 32], outcome: MakerOutcome, utc: i64) {
        let (threshold, window, base) = (self.threshold, self.window_s, self.base_penalty_s);
        let s = self.makers.entry(*maker).or_default();
        match outcome {
            MakerOutcome::Completed => {
                s.completed = s.completed.saturating_add(1);
                if s.bad > 0 {
                    s.bad -= 1;
                }
            }
            _ => {
                if utc.saturating_sub(s.last_bad_utc) > window {
                    s.bad = 0;
                }
                s.bad = s.bad.saturating_add(1);
                s.last_bad_utc = utc;
                if s.bad >= threshold {
                    s.trips = s.trips.saturating_add(1);
                    let mult = 1i64 << (s.trips - 1).min(10);
                    s.penalty_until_utc = utc.saturating_add(base.saturating_mul(mult));
                    s.bad = 0;
                }
            }
        }
    }

    /// `true` while the maker is in its penalty period.
    pub fn is_deprioritized(&self, maker: &[u8; 32], utc: i64) -> bool {
        self.makers.get(maker).is_some_and(|s| utc < s.penalty_until_utc)
    }

    /// `true` if the user should see a warning before trading with this maker.
    pub fn should_warn(&self, maker: &[u8; 32], utc: i64) -> bool {
        self.is_deprioritized(maker, utc) || self.makers.get(maker).is_some_and(|s| s.trips > 0)
    }

    /// Orders candidate makers: healthy ones first, penalized ones last.
    pub fn order(&self, makers: &mut [[u8; 32]], utc: i64) {
        makers.sort_by_key(|m| (self.is_deprioritized(m, utc), self.makers.get(m).map(|s| s.trips).unwrap_or(0)));
    }
}
