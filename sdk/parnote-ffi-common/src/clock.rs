// SPDX-License-Identifier: MIT OR Apache-2.0
//! Persistent, strictly monotonic shared clock (`P32-C-P0-1`).
//!
//! Constructed ONCE per `CommonClient` and shared across `RouterActor`,
//! `CommonClient`, and every `CommonSwapSession` so `monotonic_ms()` never
//! resets to `0` on Android/Linux (`clock = None`) and enforces monotonic
//! clamping (`fetch_max`) on both `System` and `Host` clocks.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use parnote_sdk_core::platform::Clock;

use crate::callbacks::HostClockCallback;

enum ClockKind {
    System { origin: Instant },
    Host(Arc<dyn HostClockCallback>),
}

/// Process-lifetime persistent monotonic clock shared by all components of a
/// client (`Send + Sync`).
pub struct SharedFfiClock {
    kind: ClockKind,
    last_ms: AtomicU64,
}

impl core::fmt::Debug for SharedFfiClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedFfiClock")
            .field("host_supplied", &matches!(self.kind, ClockKind::Host(_)))
            .field("last_ms", &self.last_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl SharedFfiClock {
    pub fn new(host: Option<Arc<dyn HostClockCallback>>) -> Arc<Self> {
        let kind = match host {
            Some(cb) => ClockKind::Host(cb),
            None => ClockKind::System { origin: Instant::now() },
        };
        Arc::new(SharedFfiClock { kind, last_ms: AtomicU64::new(0) })
    }
}

impl Clock for SharedFfiClock {
    fn device_utc(&self) -> i64 {
        match &self.kind {
            ClockKind::System { .. } => SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64),
            ClockKind::Host(h) => h.device_utc(),
        }
    }

    fn monotonic_ms(&self) -> u64 {
        let v = match &self.kind {
            ClockKind::System { origin } => origin.elapsed().as_millis().min(u64::MAX as u128) as u64,
            ClockKind::Host(h) => h.monotonic_ms(),
        };
        self.last_ms.fetch_max(v, Ordering::Relaxed).max(v)
    }
}

/// Thin `Arc` wrapper implementing `parnote_sdk_core::platform::Clock` so a
/// single `Arc<SharedFfiClock>` can be passed into `Router` without copying or
/// resetting its origin.
#[derive(Clone, Debug)]
pub struct SharedClockHandle(pub Arc<SharedFfiClock>);

impl Clock for SharedClockHandle {
    fn device_utc(&self) -> i64 {
        self.0.device_utc()
    }

    fn monotonic_ms(&self) -> u64 {
        self.0.monotonic_ms()
    }
}
