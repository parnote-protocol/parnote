// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent background jobs for the maker daemon (`G3-F17`).
//!
//! The reference price feed and the cached target tip used to be refreshed
//! inside the serial tick loop that also steps every active swap. A swap step
//! can block for tens of seconds (a remote `check_lock_output`, a hung wallet
//! RPC worker), so a few pending swaps starved the feed past
//! `max_feed_age_s` and every quote failed closed with `503 PRICE_STALE`.
//! [`spawn_periodic`] runs such a job on its own named thread: the job does its
//! network I/O without holding any maker lock and only takes the global
//! `MakerState` mutex briefly to publish the result, so no swap step can ever
//! delay it.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Granularity at which a sleeping job notices `stop`.
const STOP_POLL: Duration = Duration::from_millis(50);

/// Runs `job` immediately and then every `interval` on a dedicated thread
/// named `name`, until `stop` is set. The interval is measured from the start
/// of one run to the start of the next, so a slow run is followed by an
/// immediate retry instead of a full extra interval.
pub fn spawn_periodic<F>(
    name: &str,
    interval: Duration,
    stop: Arc<AtomicBool>,
    mut job: F,
) -> std::io::Result<JoinHandle<()>>
where
    F: FnMut() + Send + 'static,
{
    let interval = interval.max(STOP_POLL);
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let started = Instant::now();
                job();
                while !stop.load(Ordering::SeqCst) {
                    let elapsed = started.elapsed();
                    if elapsed >= interval {
                        break;
                    }
                    thread::sleep((interval - elapsed).min(STOP_POLL));
                }
            }
        })
}

/// Reference-feed refresh interval: a third of `max_feed_age_s` (so two
/// consecutive failed fetches still leave the feed fresh), clamped to
/// `1..=10` s.
pub fn feed_refresh_interval(max_feed_age_s: i64) -> Duration {
    Duration::from_secs((max_feed_age_s / 3).clamp(1, 10) as u64)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn periodic_job_runs_repeatedly_and_stops() {
        let stop = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&runs);
        let h = spawn_periodic(
            "t-periodic",
            Duration::from_millis(50),
            Arc::clone(&stop),
            move || {
                r.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect("spawn");
        thread::sleep(Duration::from_millis(400));
        stop.store(true, Ordering::SeqCst);
        h.join().expect("join");
        let n = runs.load(Ordering::SeqCst);
        assert!(n >= 4, "expected repeated runs, got {n}");
        thread::sleep(Duration::from_millis(150));
        assert_eq!(runs.load(Ordering::SeqCst), n, "no run after stop");
    }

    #[test]
    fn feed_interval_is_a_third_of_max_age_clamped() {
        assert_eq!(feed_refresh_interval(30), Duration::from_secs(10));
        assert_eq!(feed_refresh_interval(60), Duration::from_secs(10));
        assert_eq!(feed_refresh_interval(12), Duration::from_secs(4));
        assert_eq!(feed_refresh_interval(1), Duration::from_secs(1));
        assert_eq!(feed_refresh_interval(-5), Duration::from_secs(1));
    }
}
