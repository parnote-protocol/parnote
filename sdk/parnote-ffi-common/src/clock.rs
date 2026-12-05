// SPDX-License-Identifier: MIT OR Apache-2.0
//! Persistent, sleep-inclusive, strictly monotonic shared clock
//! (`P32-C-P0-1`, `P32-F-P2-03`, `R2-P32-C-P2-1`, `P32-F-P2-04`).
//!
//! Constructed ONCE per `CommonClient` and shared across `RouterActor`,
//! `CommonClient`, and every `CommonSwapSession` so `monotonic_ms()` never
//! resets to `0` on Android/Linux (`clock = None`), keeps counting across OS
//! suspend/Doze on Linux/Android via `/proc/uptime` (`boottime_ms()`), and
//! enforces monotonic clamping (`fetch_max`) on both `System` and `Host` clocks.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
#[cfg(feature = "native")]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use parnote_sdk_core::platform::Clock;

#[cfg(not(feature = "native"))]
use crate::error::CommonError;
use crate::{callbacks::HostClockCallback, error::CommonResult};

#[cfg(feature = "native")]
fn boottime_ms() -> Option<u64> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return None;
    }
    let s = std::fs::read_to_string("/proc/uptime").ok()?;
    let first = s.split_whitespace().next()?;
    let (whole, frac) = first.split_once('.').unwrap_or((first, "0"));
    let ms = whole.parse::<u64>().ok()?.checked_mul(1000)?;
    let frac_ms = frac.chars().chain(core::iter::repeat('0')).take(3).collect::<String>().parse::<u64>().ok()?;
    ms.checked_add(frac_ms)
}

enum ClockKind {
    #[cfg(feature = "native")]
    System {
        origin: Instant,
        boot_origin_ms: Option<u64>,
    },
    Host(Arc<dyn HostClockCallback>),
    /// Builds without `native` have no system clock (`wasm32-unknown-unknown`
    /// panics on `std::time`): every read fails, so `device_utc` reads epoch
    /// `0` and trips the clock-skew veto (fail closed).
    #[cfg(not(feature = "native"))]
    Missing,
}

/// Process-lifetime persistent sleep-inclusive monotonic clock shared by all
/// components of a client (`Send + Sync`).
pub struct SharedFfiClock {
    kind: ClockKind,
    last_ms: AtomicU64,
}

impl core::fmt::Debug for SharedFfiClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedFfiClock")
            .field("host_supplied", &matches!(self.kind, ClockKind::Host(_)))
            .field("boottime_active", &self.has_boottime_source())
            .field("last_ms", &self.last_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl SharedFfiClock {
    pub fn new(host: Option<Arc<dyn HostClockCallback>>) -> Arc<Self> {
        let kind = match host {
            Some(cb) => ClockKind::Host(cb),
            #[cfg(feature = "native")]
            None => ClockKind::System { origin: Instant::now(), boot_origin_ms: boottime_ms() },
            #[cfg(not(feature = "native"))]
            None => ClockKind::Missing,
        };
        Arc::new(SharedFfiClock { kind, last_ms: AtomicU64::new(0) })
    }

    /// Returns `true` if `ClockKind::System` is actively tracking Linux/Android
    /// `/proc/uptime` suspend-inclusive boot time.
    pub fn has_boottime_source(&self) -> bool {
        #[cfg(feature = "native")]
        return matches!(self.kind, ClockKind::System { boot_origin_ms: Some(_), .. });
        #[cfg(not(feature = "native"))]
        return false;
    }

    /// `true` when the clock is backed by a host callback.
    pub fn is_host_supplied(&self) -> bool {
        matches!(self.kind, ClockKind::Host(_))
    }

    /// Fallible device UTC read propagating host callback errors cleanly
    /// without panicking (`P32-F-P2-04`).
    pub fn checked_device_utc(&self) -> CommonResult<i64> {
        match &self.kind {
            #[cfg(feature = "native")]
            ClockKind::System { .. } => {
                Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64))
            }
            ClockKind::Host(h) => h.device_utc(),
            #[cfg(not(feature = "native"))]
            ClockKind::Missing => Err(CommonError::Config { message: "no host clock configured".into() }),
        }
    }

    /// Fallible sleep-inclusive monotonic millisecond read, combining
    /// `Instant::elapsed()` with Linux/Android `/proc/uptime` boot-time delta
    /// and clamping backwards jumps via `AtomicU64::fetch_max`.
    pub fn checked_monotonic_ms(&self) -> CommonResult<u64> {
        let v = match &self.kind {
            #[cfg(feature = "native")]
            ClockKind::System { origin, boot_origin_ms } => {
                let inst = origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let boot = boot_origin_ms.and_then(|o| boottime_ms().map(|n| n.saturating_sub(o))).unwrap_or(0);
                inst.max(boot)
            }
            ClockKind::Host(h) => h.monotonic_ms()?,
            #[cfg(not(feature = "native"))]
            ClockKind::Missing => {
                return Err(CommonError::Config { message: "no host clock configured".into() });
            }
        };
        Ok(self.last_ms.fetch_max(v, Ordering::Relaxed).max(v))
    }
}

impl Clock for SharedFfiClock {
    fn device_utc(&self) -> i64 {
        // Fail closed (epoch 0 triggers clock skew veto) if a host callback
        // returns an error when queried through the infallible `Clock` trait.
        self.checked_device_utc().unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        // Never panic or move backwards on a transient host callback error.
        self.checked_monotonic_ms().unwrap_or_else(|_| self.last_ms.load(Ordering::Relaxed))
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
