// SPDX-License-Identifier: AGPL-3.0-or-later
// The Worker's scheduler and auto-lock (src/lib/jobs.js) with a fake clock:
// the auto-lock never fires beside a suspended async job or while a swap
// secret is in flight, and a long job counts as activity when it completes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createAutoLock, createScheduler } from "../../src/lib/jobs.js";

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
