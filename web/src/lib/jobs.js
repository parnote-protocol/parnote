// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: the Worker's job scheduler and the inactivity
// auto-lock (wallet Worker only; pure, unit-tested with a fake clock).
//
// Jobs run one at a time in two priority lanes: user operations ("high")
// always before cooperative wallet-sync slices ("low"). A job may await
// (proving key download, endpoint checks); the next job starts only after it
// settles, so no two jobs ever interleave.
//
// The auto-lock never runs beside a job: its timer only enqueues a lock
// check through the same queue (as an internal job that does not count as
// activity), and only while no user job is running or queued and no swap
// secret is in flight. Background work (wallet-sync slices, faucet
// proof-of-work chunks: "low" jobs) never holds it off: the check is queued
// ahead of the next background slice. The check re-reads every condition when it finally runs, so a
// user job that started meanwhile, or a secret broadcast that began, keeps
// the wallet unlocked. A user job counts as activity when it starts and
// when it completes, so a long proof never locks the wallet the moment it
// returns.

export function createScheduler({
  onError,
  onActivity,
  onBeforeBackground,
  onAfterBackground,
  defer = (f) => setTimeout(f, 0),
} = {}) {
  const high = [];
  const low = [];
  let pumping = false;
  let running = null;

  async function pump() {
    const next = high[0] || low[0];
    if (next && !next.activity && onBeforeBackground) onBeforeBackground();
    const item = high.shift() || low.shift();
    if (item) {
      running = item;
      if (item.activity && onActivity) onActivity();
      try {
        await item.job();
      } catch (e) {
        if (onError) onError(e);
      } finally {
        if (item.activity && onActivity) onActivity();
        running = null;
        if (!item.activity && onAfterBackground) onAfterBackground();
      }
    }
    if (high.length || low.length) defer(pump);
    else pumping = false;
  }

  return {
    /** `activity` defaults to true for high-priority jobs (user operations). */
    schedule(job, priority = "high", { activity = priority === "high" } = {}) {
      (priority === "high" ? high : low).push({ job, activity, priority });
      if (!pumping) {
        pumping = true;
        defer(pump);
      }
    },
    get pumping() {
      return pumping;
    },
    /** A user ("high") job is running or queued. Background ("low") jobs
     *  alone never count. */
    get userBusy() {
      return high.length > 0 || (running !== null && running.priority === "high");
    },
    /** A user-activity job is running or queued (the internal lock check
     *  is a high-priority job that is not activity, so it never counts). */
    get userActivityPending() {
      return high.some((x) => x.activity) || Boolean(running && running.activity);
    },
    get queued() {
      return high.length + low.length;
    },
  };
}

/** The auto-lock policy. `tick()` is called by a timer (every second), while
 *  `isDue()` and `lockIfDue()` enforce the deadline synchronously at scheduler
 *  and sync-slice boundaries without waiting for `setInterval`. */
export function createAutoLock({ scheduler, isUnlocked, secretInFlight, idleMs, timeoutMs, lock }) {
  let checkQueued = false;
  // Never due while a user job is queued or running: a job the user started
  // before the deadline must not be locked out from under it at a slice
  // boundary (`lockIfDue`) or by the queued check.
  const due = () => isUnlocked() && !secretInFlight() && !scheduler.userActivityPending && idleMs() > timeoutMs();
  return {
    isDue() {
      return due();
    },
    lockIfDue() {
      if (!due()) return false;
      checkQueued = false;
      lock();
      return true;
    },
    tick() {
      if (checkQueued || scheduler.userBusy || !due()) return false;
      checkQueued = true;
      scheduler.schedule(
        () => {
          checkQueued = false;
          if (due()) lock();
        },
        "high",
        { activity: false },
      );
      return true;
    },
    get checkQueued() {
      return checkQueued;
    },
  };
}

/** Runs one cooperative sync slice while enforcing the inactivity auto-lock
 *  before the slice, immediately after `syncStep()` returns (or throws), and
 *  before scheduling any subsequent slice. */
export function executeSyncSlice({ isCurrent, autoLock, onStart, onEnd, syncStep, onDone, onContinue, onError }) {
  if (!isCurrent()) return { status: "stale" };
  if (autoLock.lockIfDue()) return { status: "locked" };
  if (onStart) onStart();
  try {
    const done = syncStep();
    if (autoLock.lockIfDue()) return { status: "locked" };
    if (done) {
      if (onDone) onDone(done);
      return { status: "done", result: done };
    }
    if (onContinue) onContinue();
    return { status: "continue" };
  } catch (e) {
    if (autoLock.lockIfDue()) return { status: "locked" };
    if (onError) onError(e);
    return { status: "error", error: e };
  } finally {
    if (onEnd) onEnd();
  }
}
