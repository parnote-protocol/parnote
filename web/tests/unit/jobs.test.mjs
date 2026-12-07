// SPDX-License-Identifier: AGPL-3.0-or-later
// The Worker's scheduler and auto-lock (src/lib/jobs.js) with a fake clock:
// the auto-lock never fires beside a suspended async job or while a swap
// secret is in flight, and a long job counts as activity when it completes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createAutoLock, createScheduler, executeSyncSlice } from "../../src/lib/jobs.js";

function harness({ timeoutMs = 5000 } = {}) {
  const clock = { t: 0 };
  const deferred = [];
  const st = { unlocked: true, secret: false, lastActivity: 0, locks: 0 };
  const scheduler = createScheduler({
    onActivity: () => {
      st.lastActivity = clock.t;
    },
    defer: (f) => deferred.push(f),
  });
  const auto = createAutoLock({
    scheduler,
    isUnlocked: () => st.unlocked,
    secretInFlight: () => st.secret,
    idleMs: () => clock.t - st.lastActivity,
    timeoutMs: () => timeoutMs,
    lock: () => {
      st.unlocked = false;
      st.locks++;
    },
  });
  /** Runs every deferred pump step (and the microtasks between them). */
  const drain = async () => {
    for (let i = 0; i < 100 && deferred.length; i++) {
      deferred.shift()();
      await new Promise((r) => setImmediate(r));
    }
  };
  return { clock, st, scheduler, auto, drain };
}

test("an idle unlocked wallet locks through a queued job", async () => {
  const { clock, st, auto, drain } = harness();
  clock.t = 6000;
  assert.equal(auto.tick(), true);
  assert.equal(st.locks, 0, "the timer never locks directly");
  await drain();
  assert.equal(st.locks, 1);
  assert.equal(auto.tick(), false, "nothing left to lock");
});

test("no auto-lock while an async job is suspended at an await", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  let release;
  const gate = new Promise((r) => {
    release = r;
  });
  let afterAwait = null;
  scheduler.schedule(async () => {
    await gate; // e.g. ensureProver() downloading the proving key
    afterAwait = st.unlocked;
  });
  await drain();
  assert.equal(scheduler.pumping, true);
  clock.t = 60_000;
  for (let i = 0; i < 5; i++) assert.equal(auto.tick(), false, "pumping: no lock check is even queued");
  release();
  await new Promise((r) => setImmediate(r));
  await drain();
  assert.equal(afterAwait, true, "the client was still there after the await");
  assert.equal(st.locks, 0);
  // The job's completion counted as activity: no lock right after it.
  assert.equal(st.lastActivity, 60_000);
  clock.t = 62_000;
  assert.equal(auto.tick(), false);
  clock.t = 65_001;
  assert.equal(auto.tick(), true);
  await drain();
  assert.equal(st.locks, 1);
});

test("no auto-lock while a swap secret is in flight, however long the wait", async () => {
  const { clock, st, auto, drain } = harness();
  st.secret = true;
  for (const t of [6000, 60_000, 3_600_000]) {
    clock.t = t;
    assert.equal(auto.tick(), false);
    await drain();
  }
  assert.equal(st.locks, 0);
  st.secret = false;
  assert.equal(auto.tick(), true);
  await drain();
  assert.equal(st.locks, 1);
});

test("the queued check re-reads every condition when it runs", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  clock.t = 6000;
  assert.equal(auto.tick(), true);
  // Before the check runs, a secret broadcast starts.
  st.secret = true;
  await drain();
  assert.equal(st.locks, 0);
  st.secret = false;
  // A user job queued ahead of the check refreshes activity first.
  clock.t = 20_000;
  scheduler.schedule(async () => {}, "high");
  assert.equal(auto.tick(), false, "pumping: no check while a user job is queued");
  await drain();
  assert.equal(st.lastActivity, 20_000);
  assert.equal(auto.tick(), false);
  assert.equal(st.locks, 0);
});

test("jobs never interleave and high priority runs before low", async () => {
  const { scheduler, drain } = harness();
  const order = [];
  scheduler.schedule(async () => {
    order.push("low-1 start");
    await new Promise((r) => setImmediate(r));
    order.push("low-1 end");
  }, "low");
  scheduler.schedule(async () => order.push("high-1"), "high");
  scheduler.schedule(async () => order.push("low-2"), "low");
  await drain();
  assert.deepEqual(order, ["high-1", "low-1 start", "low-1 end", "low-2"]);
});

test("the internal lock check does not count as activity, user jobs do", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  clock.t = 1000;
  scheduler.schedule(async () => {}, "high");
  await drain();
  assert.equal(st.lastActivity, 1000);
  clock.t = 2000;
  scheduler.schedule(async () => {}, "low");
  await drain();
  assert.equal(st.lastActivity, 1000, "a sync slice is not user activity");
  clock.t = 7000;
  auto.tick();
  await drain();
  assert.equal(st.locks, 1);
  assert.equal(st.lastActivity, 1000);
});

test("background work (sync slices, proof-of-work chunks) never starves the auto-lock", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  // An endless chain of low-priority slices, each scheduling the next.
  let slices = 0;
  const slice = async () => {
    slices++;
    if (st.unlocked) scheduler.schedule(slice, "low");
  };
  scheduler.schedule(slice, "low");
  await drain();
  assert.equal(scheduler.pumping, true, "the background chain keeps the queue pumping");
  assert.equal(scheduler.userBusy, false);
  clock.t = 6000;
  assert.equal(auto.tick(), true, "the lock check is queued beside background work");
  const before = slices;
  await drain();
  assert.equal(st.locks, 1);
  assert.ok(slices - before <= 2, "the check ran ahead of the next background slices");
  assert.equal(st.lastActivity, 0, "background slices are not user activity");
});

test("a running or queued user job still holds the lock check off", async () => {
  const { clock, scheduler, auto, drain } = harness();
  let release;
  scheduler.schedule(async () => {
    await new Promise((r) => {
      release = r;
    });
  }, "high");
  await drain();
  assert.equal(scheduler.userBusy, true);
  clock.t = 60_000;
  assert.equal(auto.tick(), false);
  release();
  await new Promise((r) => setImmediate(r));
  await drain();
  assert.equal(scheduler.userBusy, false);
});

test("SDH-01: a slow sync slice exceeding autoLockS locks immediately on return without setInterval", async () => {
  const clock = { t: 0 };
  const deferred = [];
  const st = { unlocked: true, secret: false, lastActivity: 0, locks: 0, slicesRun: 0, nextScheduled: 0, errors: 0 };
  let auto = null;
  const scheduler = createScheduler({
    onActivity: () => {
      st.lastActivity = clock.t;
    },
    onBeforeBackground: () => auto && auto.lockIfDue(),
    onAfterBackground: () => auto && auto.lockIfDue(),
    defer: (f) => deferred.push(f),
  });
  auto = createAutoLock({
    scheduler,
    isUnlocked: () => st.unlocked,
    secretInFlight: () => st.secret,
    idleMs: () => clock.t - st.lastActivity,
    timeoutMs: () => 5000,
    lock: () => {
      st.unlocked = false;
      st.locks++;
    },
  });
  const drain = async () => {
    for (let i = 0; i < 100 && deferred.length; i++) {
      deferred.shift()();
      await new Promise((r) => setImmediate(r));
    }
  };

  // Never call auto.tick() (simulating setInterval starvation during blocking XHR).
  const runSlice = () => {
    executeSyncSlice({
      isCurrent: () => st.unlocked,
      autoLock: auto,
      syncStep: () => {
        st.slicesRun++;
        // Simulate a blocking syncStep() whose XHR took 6500ms (> 5000ms autoLockS).
        clock.t += 6500;
        return null;
      },
      onContinue: () => {
        st.nextScheduled++;
        scheduler.schedule(runSlice, "low");
      },
      onError: () => {
        st.errors++;
      },
    });
  };
  scheduler.schedule(runSlice, "low");
  await drain();
  assert.equal(st.slicesRun, 1, "only the first slow slice ran");
  assert.equal(st.nextScheduled, 0, "no follow-up slice was scheduled after deadline");
  assert.equal(st.unlocked, false, "wallet locked immediately on syncStep return");
  assert.equal(st.locks, 1);
  assert.equal(st.errors, 0);
});

test("SDH-01: overdue deadline locks at pump() top before background job and on aborted sync XHR", async () => {
  const clock = { t: 0 };
  const deferred = [];
  const st = { unlocked: true, secret: false, lastActivity: 0, locks: 0, ran: 0, errors: 0 };
  let auto = null;
  const scheduler = createScheduler({
    onActivity: () => {
      st.lastActivity = clock.t;
    },
    onBeforeBackground: () => auto && auto.lockIfDue(),
    onAfterBackground: () => auto && auto.lockIfDue(),
    defer: (f) => deferred.push(f),
  });
  auto = createAutoLock({
    scheduler,
    isUnlocked: () => st.unlocked,
    secretInFlight: () => st.secret,
    idleMs: () => clock.t - st.lastActivity,
    timeoutMs: () => 5000,
    lock: () => {
      st.unlocked = false;
      st.locks++;
    },
  });
  const drain = async () => {
    for (let i = 0; i < 100 && deferred.length; i++) {
      deferred.shift()();
      await new Promise((r) => setImmediate(r));
    }
  };

  // Advance clock past autoLockS before the queued background job even starts.
  clock.t = 7000;
  scheduler.schedule(() => {
    if (st.unlocked) st.ran++;
  }, "low");
  await drain();
  assert.equal(st.unlocked, false, "pump() locked before running the low-priority job");
  assert.equal(st.ran, 0);
  assert.equal(st.locks, 1);

  // Re-unlock and verify a sync XHR aborting on isDue() locks cleanly without sync-error.
  st.unlocked = true;
  st.lastActivity = clock.t;
  const r = executeSyncSlice({
    isCurrent: () => st.unlocked,
    autoLock: auto,
    syncStep: () => {
      clock.t += 6000;
      if (auto.isDue()) throw new Error("LOCKED: inactivity auto-lock deadline reached during sync");
      return null;
    },
    onError: () => {
      st.errors++;
    },
  });
  assert.equal(r.status, "locked");
  assert.equal(st.unlocked, false);
  assert.equal(st.errors, 0, "auto-lock abort does not emit a spurious sync-error");
});

test("W-F6: a queued or running user job keeps isDue()/lockIfDue() false at slice boundaries", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  assert.equal(scheduler.userActivityPending, false);
  // A slow background slice runs past the deadline while the user queues a job.
  let userRan = null;
  scheduler.schedule(() => {
    clock.t = 9000;
    scheduler.schedule(() => {
      userRan = st.unlocked;
    });
    assert.equal(scheduler.userActivityPending, true, "a queued user job is pending activity");
    assert.equal(auto.isDue(), false, "never due while a user job is queued");
    assert.equal(auto.lockIfDue(), false, "the slice boundary does not lock");
  }, "low");
  await drain();
  assert.equal(userRan, true, "the user job ran on an unlocked wallet");
  assert.equal(st.locks, 0);
  assert.equal(scheduler.userActivityPending, false);
  // The internal lock check is a high job without activity: it never counts.
  clock.t = 20_000;
  assert.equal(auto.tick(), true);
  assert.equal(scheduler.userActivityPending, false, "the queued lock check is not user activity");
  assert.equal(auto.isDue(), true);
  await drain();
  assert.equal(st.locks, 1);
});

test("W-F6: a running user job is pending activity until it settles", async () => {
  const { clock, st, scheduler, auto, drain } = harness();
  let release;
  const gate = new Promise((r) => {
    release = r;
  });
  let seen = null;
  scheduler.schedule(async () => {
    await gate;
  });
  await drain();
  clock.t = 60_000;
  seen = [scheduler.userActivityPending, auto.isDue(), auto.lockIfDue()];
  assert.deepEqual(seen, [true, false, false]);
  release();
  await new Promise((r) => setImmediate(r));
  await drain();
  assert.equal(scheduler.userActivityPending, false);
  assert.equal(st.locks, 0);
});
