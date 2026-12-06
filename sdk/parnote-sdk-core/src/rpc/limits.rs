// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-endpoint token bucket, request budget and circuit breaker.

/// Token bucket refilled at `rate_milli_per_s / 1000` tokens per second,
/// holding at most `capacity_milli / 1000` tokens. Configured at 80 % of the
/// endpoint's advertised `rps_cap`, so the SDK stays below the provider limit.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    capacity_milli: u64,
    rate_milli_per_s: u64,
    tokens_milli: u64,
    last_ms: u64,
}

impl TokenBucket {
    pub fn for_rps_cap(rps_cap: u32, now_ms: u64) -> Self {
        // Clamp rps_cap to [1, 10_000] to prevent overflow in rate math (`Fable S2 L-5`).
        let clamped = rps_cap.clamp(1, 10_000) as u64;
        // 80 % of the cap, at least 0.2 rps.
        let rate = clamped.saturating_mul(800).max(200);
        let capacity = rate.max(1000);
        TokenBucket { capacity_milli: capacity, rate_milli_per_s: rate, tokens_milli: capacity, last_ms: now_ms }
    }

    fn refill(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms);
        let added = dt.saturating_mul(self.rate_milli_per_s) / 1000;
        self.tokens_milli = self.tokens_milli.saturating_add(added).min(self.capacity_milli);
        self.last_ms = now_ms.max(self.last_ms);
    }

    /// Takes one token if available.
    pub fn try_take(&mut self, now_ms: u64) -> bool {
        self.refill(now_ms);
        if self.tokens_milli >= 1000 {
            self.tokens_milli -= 1000;
            true
        } else {
            false
        }
    }

    pub fn available(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        self.tokens_milli / 1000
    }
}

/// Daily and monthly request budgets (unix-day and 30-day periods).
#[derive(Clone, Debug, Default)]
pub struct Budget {
    pub daily: Option<u64>,
    pub monthly: Option<u64>,
    day: i64,
    month: i64,
    used_day: u64,
    used_month: u64,
}

impl Budget {
    pub fn new(daily: Option<u64>, monthly: Option<u64>) -> Self {
        Budget { daily, monthly, ..Default::default() }
    }

    fn roll(&mut self, utc: i64) {
        let d = utc.div_euclid(86_400);
        if d != self.day {
            self.day = d;
            self.used_day = 0;
        }
        let m = utc.div_euclid(30 * 86_400);
        if m != self.month {
            self.month = m;
            self.used_month = 0;
        }
    }

    pub fn has_room(&mut self, utc: i64) -> bool {
        self.roll(utc);
        self.daily.is_none_or(|d| self.used_day < d) && self.monthly.is_none_or(|m| self.used_month < m)
    }

    pub fn consume(&mut self, utc: i64) {
        self.roll(utc);
        self.used_day = self.used_day.saturating_add(1);
        self.used_month = self.used_month.saturating_add(1);
    }

    /// Remaining fraction in percent (the tighter of the two budgets).
    pub fn remaining_pct(&mut self, utc: i64) -> u8 {
        self.roll(utc);
        let pct = |used: u64, cap: Option<u64>| cap.map(|c| (used.min(c) * 100).checked_div(c).map_or(0, |u| 100 - u));
        pct(self.used_day, self.daily).into_iter().chain(pct(self.used_month, self.monthly)).min().unwrap_or(100) as u8
    }
}

/// Circuit breaker states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BreakerState {
    Closed { failures: u32 },
    Open { until_ms: u64 },
    HalfOpen,
}

/// Opens immediately on HTTP `429` (honouring `Retry-After`) and after
/// `threshold` consecutive timeouts / 5xx / connect errors; the cool-down
/// doubles on every re-trip up to `max_cooldown_ms`. After the cool-down one
/// probe request is let through (half-open).
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    pub state: BreakerState,
    pub threshold: u32,
    pub base_cooldown_ms: u64,
    pub max_cooldown_ms: u64,
    trips: u32,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        CircuitBreaker {
            state: BreakerState::Closed { failures: 0 },
            threshold: 3,
            base_cooldown_ms: 15_000,
            max_cooldown_ms: 300_000,
            trips: 0,
        }
    }
}

impl CircuitBreaker {
    /// May a request go out now? Moves `Open` to `HalfOpen` after the cool-down.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        match self.state {
            BreakerState::Closed { .. } | BreakerState::HalfOpen => true,
            BreakerState::Open { until_ms } if now_ms >= until_ms => {
                self.state = BreakerState::HalfOpen;
                true
            }
            BreakerState::Open { .. } => false,
        }
    }

    pub fn is_open(&self, now_ms: u64) -> bool {
        matches!(self.state, BreakerState::Open { until_ms } if now_ms < until_ms)
    }

    fn trip(&mut self, now_ms: u64, min_ms: u64) {
        self.trips = self.trips.saturating_add(1);
        let backoff = self.base_cooldown_ms.saturating_mul(1u64 << (self.trips - 1).min(16));
        let wait = backoff.max(min_ms).min(self.max_cooldown_ms);
        self.state = BreakerState::Open { until_ms: now_ms.saturating_add(wait) };
    }

    pub fn on_success(&mut self) {
        self.state = BreakerState::Closed { failures: 0 };
        self.trips = 0;
    }

    /// Timeout, connect error, 5xx or "node is behind".
    pub fn on_failure(&mut self, now_ms: u64) {
        match self.state {
            BreakerState::HalfOpen => self.trip(now_ms, 0),
            BreakerState::Closed { failures } => {
                let next = failures.saturating_add(1);
                if next >= self.threshold {
                    self.trip(now_ms, 0);
                } else {
                    self.state = BreakerState::Closed { failures: next };
                }
            }
            BreakerState::Open { .. } => {}
        }
    }

    /// HTTP `429`: open at once for at least `Retry-After`.
    pub fn on_rate_limited(&mut self, now_ms: u64, retry_after_s: Option<u64>) {
        self.trip(now_ms, retry_after_s.unwrap_or(0).saturating_mul(1000));
    }

    /// Semantic dishonesty (invalid signature, tampered metadata, accumulator
    /// mismatch): open the circuit breaker immediately.
    pub fn on_dishonest(&mut self, now_ms: u64) {
        self.trip(now_ms, 0);
    }
}
