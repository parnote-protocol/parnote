// SPDX-License-Identifier: AGPL-3.0-or-later
// W-2 browser swap driver (src/lib/swap.js) and the swap legs of the Zephyr
// session (src/lib/zephyr.js):
// - phase transitions of the page stepper from engine steps (monotone,
//   terminal outcomes, wait reasons);
// - the engine's crash-safety inputs read back from the Zephyr leg log:
//   a completed lock is adopted, an in-doubt relay stays unknown (never
//   re-sent), a completed or in-doubt sweep is never swept twice;
// - the driver: observe -> step -> deferred lock / sweep, the joint keys
//   guarded while they exist in JavaScript (no message may carry a split
//   key, view key or scalar), a lock between any two awaits stops the tick;
// - the joint sweep restore aborts on a lock (LOCKED, no worker left), the
//   sweep refuses a foreign destination, and the relay fee ceiling;
// - W-2b blind audit fixes: the user-approved price bounds of swap-start
//   (W2-01), a Zephyr re-open never kills a running swap driver and only a
//   real lock stops it (W2-02), a resumed settled swap still confirms its
//   sweep (W2-03), and an error echoing a guarded key is redacted before
//   the page sees it (W2-04).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PHASES, REDACTED_ERROR, createSwapDriver, lastRelay, lockInDoubt, nextPhase, observeTarget, ownOutgoingFromWal, priceBoundsArg, redactError, sweepReceiptFromWal, swapView, tickDelay, walRecords } from "../../src/lib/swap.js";
import { MAX_RELAY_FEE_ATOMIC, checkRelayFees, createLazy, createSecretGuard, createZephyrSession, runRelayFlow, walRecord, zephyrIdle } from "../../src/lib/zephyr.js";

const H1 = "a1".repeat(32);
const H2 = "b2".repeat(32);
const ADDR = `ZEPHYR${"3".repeat(92)}`;
const JOINT = `ZEPHYR${"4".repeat(92)}`;
const SPEND = "5e".repeat(32);
const VIEW = "7a".repeat(32);

const st = (action, extra = {}) => ({ action, tx_signature: null, lock_tx_hash: null, sweep_tx_hashes: [], deferred: null, lock_sent: false, funded_on_chain: false, ...extra });
const text = (...recs) => recs.map((r) => new TextDecoder().decode(r)).join("");

// ------------------------------------------------------------- phases ----

test("phases: the stepper order is fixed", () => {
  assert.deepEqual([...PHASES], ["quote", "negotiate", "lock", "confirming", "ready", "claim", "complete"]);
});

test("phases: SOL -> Zephyr (taker Alice) runs Lock, Confirming, Ready, Claim, Complete", () => {
  let p = "negotiate";
  p = nextPhase(p, st({ type: "escrow", kind: "open_swap_public" }, { tx_signature: "sig1" }));
  assert.equal(p, "lock");
  p = nextPhase(p, st({ type: "wait", reason: "waiting for the lock or the refund window" }, { funded_on_chain: true }), { lock: { verdict: "pending", confirmations: 3 } });
  assert.equal(p, "confirming");
  p = nextPhase(p, st({ type: "escrow", kind: "set_ready" }, { funded_on_chain: true }), { lock: { verdict: "confirmed" } });
  assert.equal(p, "confirming");
  p = nextPhase(p, st({ type: "wait", reason: "waiting for claim or the refund window" }, { funded_on_chain: true }));
  assert.equal(p, "ready");
  p = nextPhase(p, st({ type: "wait", reason: "sweep jitter" }, { funded_on_chain: true }));
  assert.equal(p, "claim");
  p = nextPhase(p, st({ type: "deferred" }, { deferred: { type: "SweepJoint" } }));
  assert.equal(p, "claim");
  p = nextPhase(p, st({ type: "done", outcome: "alice_got_target" }));
  assert.equal(p, "complete");
  // Terminal: nothing moves it again.
  assert.equal(nextPhase(p, st({ type: "wait", reason: "waiting for the lock or the refund window" })), "complete");
});

test("phases: Zephyr -> SOL (taker Bob) and the refund outcomes", () => {
  let p = "negotiate";
  p = nextPhase(p, st({ type: "deferred" }, { deferred: { type: "BuildAndRelayLock" }, funded_on_chain: true }));
  assert.equal(p, "lock");
  p = nextPhase(p, st({ type: "reconcile_lock" }, { lock_sent: true }));
  assert.equal(p, "confirming");
  p = nextPhase(p, st({ type: "escrow", kind: "claim" }, { tx_signature: "s" }));
  assert.equal(p, "claim");
  assert.equal(nextPhase(p, st({ type: "done", outcome: "bob_got_sol" })), "complete");
  for (const o of ["alice_got_sol", "bob_swept_back", "bob_never_locked", "never_opened", "alice_punished", "renegotiate"]) {
    assert.equal(nextPhase("confirming", st({ type: "done", outcome: o })), "refunded", o);
  }
  // Never backwards.
  assert.equal(nextPhase("ready", st({ type: "escrow", kind: "open_swap_public" })), "ready");
});

// ------------------------------------------------------- WAL read-back ----

test("WAL read-back: a completed lock is found, a rejected one is not, an in-doubt one is unknown", () => {
  const intent = walRecord("lock-intent", { asset: "ZPH", address: ADDR, amount: "5", txs: [{ hash: H1 }] });
  assert.deepEqual(ownOutgoingFromWal(walRecords("")), { status: "not_found" });
  assert.deepEqual(ownOutgoingFromWal(walRecords(text(intent))), { status: "unknown" }, "intent without outcome (crash)");
  assert.ok(lockInDoubt(walRecords(text(intent))));
  const ok = walRecord("lock-relayed", { asset: "ZPH", status: "complete", outcomes: [{ hash: H1, outcome: "accepted" }] });
  assert.deepEqual(ownOutgoingFromWal(walRecords(text(intent, ok))), { status: "found", tx_hash: H1 });
  const doubt = walRecord("lock-relayed", { asset: "ZPH", status: "in-doubt", outcomes: [{ hash: H1, outcome: "unknown" }] });
  assert.deepEqual(ownOutgoingFromWal(walRecords(text(intent, doubt))), { status: "unknown" });
  assert.ok(lockInDoubt(walRecords(text(intent, doubt))));
  const rej = walRecord("lock-relayed", { asset: "ZPH", status: "rejected", outcomes: [{ hash: H1, outcome: "rejected" }] });
  assert.deepEqual(ownOutgoingFromWal(walRecords(text(intent, rej))), { status: "not_found" });
  // A torn final line is ignored.
  assert.deepEqual(ownOutgoingFromWal(walRecords(`${text(intent, ok)}{"v":1,"leg":"zeph`)), { status: "found", tx_hash: H1 });
});

test("WAL read-back: a completed or in-doubt sweep is sent (never swept twice); a rejected one may be retried", () => {
  const intent = walRecord("sweep-intent", { asset: "ZSD", address: ADDR, amount: null, txs: [{ hash: H2 }] });
  assert.equal(sweepReceiptFromWal(walRecords("")), null);
  assert.deepEqual(sweepReceiptFromWal(walRecords(text(intent))), { tx_hashes: [H2] });
  assert.deepEqual(sweepReceiptFromWal(walRecords(text(intent, walRecord("sweep-relayed", { status: "in-doubt" })))), { tx_hashes: [H2] });
  assert.deepEqual(sweepReceiptFromWal(walRecords(text(intent, walRecord("sweep-relayed", { status: "complete" })))), { tx_hashes: [H2] });
  assert.equal(sweepReceiptFromWal(walRecords(text(intent, walRecord("sweep-relayed", { status: "rejected" })))), null);
  assert.equal(lastRelay(walRecords(text(intent)), "lock"), null);
});

test("tick delays: deferred work runs at once, done stops", () => {
  assert.equal(tickDelay(st({ type: "done", outcome: "bob_got_sol" })), null);
  assert.equal(tickDelay(st({ type: "deferred" }, { deferred: { type: "SweepJoint" } })), 250);
  assert.ok(tickDelay(st({ type: "escrow", kind: "claim" })) < tickDelay(st({ type: "wait", reason: "x" })));
});

// -------------------------------------------------------------- driver ----

function fakeSession(script, { plan = { split_address: JOINT, asset: "ZSD", target_amount: "5", min_conf: 10, restore_height: 599990 } } = {}) {
  const calls = [];
  let i = 0;
  let keys = null;
  return {
    calls,
    observePlan: () => (plan ? JSON.stringify(plan) : undefined),
    lockViewKey: () => VIEW,
    step(obs) {
      calls.push(JSON.parse(obs));
      const r = script[Math.min(i++, script.length - 1)];
      if (r.deferred && r.deferred.type === "SweepJoint") keys = JSON.stringify({ spend_key_hex: SPEND, view_key_hex: VIEW, address: JOINT });
      return JSON.stringify(r);
    },
    takeSweepKeys() {
      const k = keys;
      keys = null;
      return k;
    },
  };
}

function driverFor(session, { wal = "", epoch = { v: 1 }, observe = async () => ({ tip: 600010, paused: false, lock: { verdict: "confirmed", tx_hash: H1 } }), relayLock = async () => ({ status: "complete", txs: [{ hash: H1 }] }), sweepJoint = async () => ({ status: "complete", txs: [{ hash: H2 }] }), zephyrReady = () => true, schedule = () => null, expectViewKey = true } = {}) {
  const guard = createSecretGuard();
  const posted = [];
  const swap = { id: "cd".repeat(32), role: "alice", asset: "zephyr:ZSD", phase: "negotiate", txs: [], zephyrTxs: [] };
  const seen = { observeGuardSize: null, sweepGuardSize: null };
  const d = createSwapDriver({
    session,
    swap,
    epoch: 1,
    isCurrent: (e) => e === epoch.v,
    observe: async (plan, vk) => {
      seen.observeGuardSize = guard.size;
      if (expectViewKey) {
        assert.equal(vk, VIEW);
        // The view key is guarded while the observation holds it.
        assert.throws(() => guard.check({ type: "swap", leak: vk }), /SECRET_LEAK/);
      } else assert.equal(vk, null, "a sweep-only plan has no view key");
      return observe(plan, vk);
    },
    readWal: async () => wal,
    runStep: async (fn) => fn(),
    relayLock,
    sweepJoint: async (req, keys) => {
      seen.sweepGuardSize = guard.size;
      // Every key the sweep holds is guarded: a message carrying any of them is refused.
      for (const k of [keys.spend_key_hex, keys.view_key_hex]) assert.throws(() => guard.check({ type: "swap", nested: { k: k.toUpperCase() } }), /SECRET_LEAK/);
      return sweepJoint(req, keys);
    },
    guard,
    zephyrReady,
    onUpdate: (s) => {
      const v = swapView(s);
      guard.check(v);
      posted.push(v);
    },
    schedule,
  });
  return { d, guard, posted, swap, seen };
}

test("driver: a deferred sweep runs with the keys guarded, then the receipt reaches the engine", async () => {
  const sess = fakeSession([st({ type: "deferred" }, { deferred: { type: "SweepJoint", asset: "ZSD", split_address: JOINT, restore_height: 599990, destination_address: ADDR } })]);
  let swept = null;
  const { d, guard, posted, seen } = driverFor(sess, { sweepJoint: async (req, keys) => ((swept = { req, keys: { ...keys } }), { status: "complete", txs: [{ hash: H2 }] }) });
  await d.tick();
  assert.equal(swept.req.address, JOINT);
  assert.equal(swept.req.destination, ADDR);
  assert.equal(swept.keys.spend_key_hex, SPEND);
  assert.ok(seen.sweepGuardSize >= 2);
  assert.equal(guard.size, 0, "nothing stays guarded (or held) after the sweep");
  assert.equal(sess.takeSweepKeys(), null, "the keys are released once");
  assert.ok(posted.length > 0 && posted.every((v) => !JSON.stringify(v).includes(SPEND) && !JSON.stringify(v).includes(VIEW)));
  assert.equal(posted.at(-1).zephyr_txs[0].hash, H2);
  // The engine received the target view and the WAL-derived inputs.
  assert.equal(sess.calls[0].tip, 600010);
  assert.deepEqual(sess.calls[0].own_outgoing, { status: "not_found" });
});

test("driver: a lock is relayed once; a logged lock (complete or in doubt) is never relayed again", async () => {
  const lockStep = st({ type: "deferred" }, { deferred: { type: "BuildAndRelayLock", asset: "ZPH", split_address: JOINT, amount_atomic: "5000000000000" } });
  let relays = 0;
  const { d } = driverFor(fakeSession([lockStep]), { relayLock: async (r) => (relays++, assert.equal(r.amount, 5000000000000n), { status: "complete", txs: [{ hash: H1 }] }) });
  await d.tick();
  assert.equal(relays, 1);
  const logged = text(walRecord("lock-intent", { asset: "ZPH", address: JOINT, amount: "5", txs: [{ hash: H1 }] }), walRecord("lock-relayed", { status: "in-doubt", outcomes: [] }));
  const sess = fakeSession([lockStep]);
  const { d: d2 } = driverFor(sess, { wal: logged, relayLock: async () => (relays++, { status: "complete", txs: [] }) });
  await d2.tick();
  assert.equal(relays, 1, "an in-doubt relay is reconciled, never re-sent");
  assert.deepEqual(sess.calls[0].own_outgoing, { status: "unknown" });
});

test("driver: a lock between the observation and the step stops the tick before the step", async () => {
  const epoch = { v: 1 };
  const sess = fakeSession([st({ type: "wait", reason: "x" })]);
  const { d } = driverFor(sess, { epoch, observe: async () => ((epoch.v = 2), { tip: 1, paused: false }) });
  await assert.rejects(d.tick(), /LOCKED/);
  assert.equal(sess.calls.length, 0, "the engine was never stepped after the lock");
});

test("driver: a lock during the sweep releases every guarded key and posts nothing more", async () => {
  const epoch = { v: 1 };
  const sess = fakeSession([st({ type: "deferred" }, { deferred: { type: "SweepJoint", asset: "ZSD", split_address: JOINT, restore_height: 1, destination_address: ADDR } })]);
  const { d, guard, posted } = driverFor(sess, { epoch, sweepJoint: async () => ((epoch.v = 2), { status: "complete", txs: [{ hash: H2 }] }) });
  const before = posted.length;
  await assert.rejects(d.tick(), /LOCKED/);
  assert.equal(guard.size, 0);
  assert.equal(posted.length, before + 1, "only the step update, nothing after the lock");
});

test("driver: with the Zephyr wallet closed the deferred leg waits (never runs without its wallet)", async () => {
  let relays = 0;
  const sess = fakeSession([st({ type: "deferred" }, { deferred: { type: "BuildAndRelayLock", asset: "ZPH", split_address: JOINT, amount_atomic: "5" } })]);
  const { d, swap } = driverFor(sess, { zephyrReady: () => false, relayLock: async () => (relays++, {}) });
  await d.tick();
  assert.equal(relays, 0);
  assert.match(swap.waitingFor, /open the browser Zephyr wallet/);
});

// ------------------------------------------- Zephyr session swap legs ----

function fakeLib() {
  const live = new Set();
  const gate = { restore: null };
  const lib = {
    live,
    gate,
    configs: [],
    async restoreWalletFromKeys(cfg, { signal } = {}) {
      lib.configs.push(cfg);
      const worker = Symbol("worker");
      live.add(worker);
      if (gate.restore) {
        await new Promise((resolve, reject) => {
          gate.restore.push(resolve);
          signal.addEventListener("abort", () => {
            live.delete(worker);
            reject(Object.assign(new Error("ZephyrWalletError"), { code: "NATIVE_ERROR", diagnostic: "CONSTRUCTION_ABORTED" }));
          });
        });
      }
      return {
        worker,
        async getPrimaryAddress() {
          return ADDR;
        },
        async sync() {},
        async setDaemonConnection() {},
        async prepareSweepUnlocked({ asset, address }) {
          return { token: "t", build: { multipleTxs: false, txs: [{ hash: H2, sourceAsset: asset, destinationAsset: asset, destinations: [{ address, amount: 5n }], amount: 5n, fee: 300000000n }] } };
        },
        async relayPrepared() {
          return { complete: true, txs: [{ hash: H2, outcome: "accepted" }] };
        },
        async discardPrepared() {},
        async terminate() {
          live.delete(worker);
        },
        async close() {
          live.delete(worker);
        },
      };
    },
    async terminateWorker() {
      live.clear();
    },
  };
  return lib;
}

function session(lib) {
  const state = { lockEpoch: 0, wallet: { unlocked: true }, zephyr: zephyrIdle() };
  const guard = createSecretGuard();
  const wal = { chunks: [], append(b) { this.chunks.push(b); }, sync() {} };
  const s = createZephyrSession({
    state,
    lib: createLazy(async () => lib),
    guard,
    restore: (l, key, height, signal, extra) => l.restoreWalletFromKeys({ networkType: "mainnet", ...(key ? { privateSpendKey: key } : {}), ...(extra || {}), restoreHeight: height, proxyToWorker: true }, { signal }),
    openWal: async () => wal,
  });
  const lock = () => {
    state.lockEpoch++;
    state.wallet = null;
    s.drop();
  };
  return { state, guard, s, lock, wal };
}

const flush = () => new Promise((r) => setImmediate(r));

test("sweepJoint: restores the joint wallet from the split address, view key and spend key, then sweeps to the own address", async () => {
  const lib = fakeLib();
  const { s, guard } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  const r = await s.sweepJoint({ swapId: "ab".repeat(16), asset: "ZSD", jointSpendKey: SPEND, jointViewKey: VIEW, jointAddress: JOINT, destination: ADDR, restoreHeight: 599990 });
  assert.equal(r.status, "complete");
  const cfg = lib.configs.at(-1);
  assert.equal(cfg.primaryAddress, JOINT);
  assert.equal(cfg.privateViewKey, VIEW);
  assert.equal(cfg.privateSpendKey, SPEND);
  assert.equal(guard.size, 1, "only the open wallet's own key stays guarded");
});

test("sweepJoint: a lock mid-restore aborts the construction at once (LOCKED) and leaves no worker", async () => {
  const lib = fakeLib();
  const { s, lock, guard } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  lib.gate.restore = [];
  const t0 = Date.now();
  const sweeping = s.sweepJoint({ swapId: "ab".repeat(16), asset: "ZSD", jointSpendKey: SPEND, jointViewKey: VIEW, jointAddress: JOINT, restoreHeight: 1 });
  for (let i = 0; i < 5; i++) await flush();
  assert.equal(lib.live.size, 2, "the open wallet and the joint construction");
  lock();
  await assert.rejects(sweeping, /LOCKED/);
  assert.ok(Date.now() - t0 < 50, "the abort is immediate");
  assert.equal(lib.live.size, 0, "no worker left with the joint key");
  assert.equal(guard.size, 0);
  assert.equal(s.joints, 0);
});

test("sweepJoint: a destination other than the open wallet's own address is refused before any restore", async () => {
  const lib = fakeLib();
  const { s } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  const n = lib.configs.length;
  await assert.rejects(s.sweepJoint({ swapId: "ab".repeat(16), asset: "ZSD", jointSpendKey: SPEND, jointViewKey: VIEW, jointAddress: JOINT, destination: JOINT, restoreHeight: 1 }), /destination/);
  assert.equal(lib.configs.length, n);
});

test("viewWallet: one view-only wallet per swap (address and view key only), guarded and ended by a lock", async () => {
  const lib = fakeLib();
  const { s, lock, guard } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  const w1 = await s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 });
  const w2 = await s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 });
  assert.equal(w1, w2, "kept across observations");
  const cfg = lib.configs.at(-1);
  assert.equal(cfg.privateSpendKey, undefined, "no spend key in a view-only wallet");
  assert.equal(cfg.privateViewKey, VIEW);
  assert.throws(() => guard.check({ v: VIEW }), /SECRET_LEAK/);
  assert.equal(lib.live.size, 2);
  lock();
  assert.equal(lib.live.size, 0);
  assert.equal(guard.size, 0);
});

test("secret guard: holds are counted (two holders of one key), and split keys or scalars never pass", () => {
  const g = createSecretGuard();
  g.add(VIEW);
  g.add(VIEW);
  g.delete(VIEW);
  assert.throws(() => g.check({ a: VIEW }), /SECRET_LEAK/, "still held by the second holder");
  g.delete(VIEW);
  g.check({ a: VIEW });
  g.add(SPEND);
  for (const payload of [{ s: SPEND }, { nested: [{ k: `0x${SPEND.toUpperCase()}` }] }, { msg: `joint key ${SPEND}` }]) assert.throws(() => g.check(payload), /SECRET_LEAK/);
  assert.throws(() => g.add("short"), /SECRET_GUARD/);
});

// ------------------------------------------------------ fee ceiling ----

test("fee ceiling: a build that pays more than the ceiling is discarded before any log or relay", async () => {
  assert.equal(checkRelayFees([{ fee: 300000000n }]), 300000000n);
  assert.throws(() => checkRelayFees([{ fee: MAX_RELAY_FEE_ATOMIC + 1n }]), /ZEPHYR_FEE/);
  assert.throws(() => checkRelayFees([{ fee: 9_000_000_000n }, { fee: 9_000_000_000n }, { fee: 9_000_000_000n }, { fee: 9_000_000_000n }, { fee: 9_000_000_000n }, { fee: 9_000_000_000n }]), /ZEPHYR_FEE/);
  assert.throws(() => checkRelayFees([{ fee: 1 }]), /ZEPHYR_FEE/, "a fee that is not a bigint is refused");
  const calls = [];
  const wal = { chunks: [], append(b) { this.chunks.push(b); }, sync() { calls.push("sync"); } };
  const wallet = {
    async prepareTransfer({ asset, destinations }) {
      calls.push("prepare");
      const a = destinations[0].amount;
      return { token: "t", build: { multipleTxs: false, txs: [{ hash: H1, sourceAsset: asset, destinationAsset: asset, destinations: [{ address: ADDR, amount: a }], amount: a, fee: 20_000_000_000n }] } };
    },
    async relayPrepared() {
      calls.push("relay");
      return { complete: true, txs: [] };
    },
    async discardPrepared() {
      calls.push("discard");
    },
  };
  await assert.rejects(runRelayFlow({ wallet, kind: "lock", asset: "ZPH", address: ADDR, amount: 5n, wal }), /ZEPHYR_FEE/);
  assert.deepEqual(calls, ["prepare", "discard"], "nothing logged, nothing relayed, the build discarded");
  assert.equal(wal.chunks.length, 0);
});

// ------------------------------------------ W-2b blind audit fixes ----

const SWEEP_STEP = st({ type: "deferred" }, { deferred: { type: "SweepJoint", asset: "ZSD", split_address: JOINT, restore_height: 599990, destination_address: ADDR } });

/** Runs a started driver until `done()` holds (the manual clock fires every
 *  scheduled tick at once). */
async function runUntil(done, timers, limit = 50) {
  for (let i = 0; i < limit && !done(); i++) {
    await flush();
    const t = timers.shift();
    if (t) t();
  }
}

test("W2-01: swap-start needs the user-approved bound of the taker's own side", () => {
  const ok = priceBoundsArg("sol_to_zph", { min_target_amount: "6363720000000", max_claim_stipend_lamports: "10000000" });
  assert.deepEqual(ok, { min_target_amount: "6363720000000", max_target_amount: null, max_claim_stipend_lamports: "10000000" });
  assert.deepEqual(priceBoundsArg("zph_to_sol", { max_target_amount: 78707081691n, max_claim_stipend_lamports: "10000000" }).max_target_amount, "78707081691");
  // The protective side is mandatory, a zero minimum bounds nothing.
  assert.throws(() => priceBoundsArg("sol_to_zph", { max_target_amount: "9", max_claim_stipend_lamports: "1" }), /SWAP_BOUNDS: approve a minimum/);
  assert.throws(() => priceBoundsArg("sol_to_zph", { min_target_amount: "0", max_claim_stipend_lamports: "1" }), /SWAP_BOUNDS/);
  assert.throws(() => priceBoundsArg("zph_to_sol", { min_target_amount: "9", max_claim_stipend_lamports: "1" }), /SWAP_BOUNDS: approve a maximum send/);
  assert.throws(() => priceBoundsArg("sol_to_zph", { min_target_amount: "9" }), /claim stipend/);
  // Only decimal strings (or bigints) below 2^64.
  for (const bad of [9, "9.5", "-1", "0x10", "18446744073709551616", " 9"]) {
    assert.throws(() => priceBoundsArg("sol_to_zph", { min_target_amount: bad, max_claim_stipend_lamports: "1" }), /SWAP_BOUNDS/, String(bad));
  }
  assert.throws(() => priceBoundsArg("sideways", { min_target_amount: "9", max_target_amount: "9", max_claim_stipend_lamports: "1" }), /direction/);
});

test("W2-01: worker.js checks the binding quote against the approved bounds before any key, WAL or escrow", async () => {
  const { readFile } = await import("node:fs/promises");
  const src = await readFile(new URL("../../src/worker.js", import.meta.url), "utf8");
  const body = src.slice(src.indexOf("async function swapStart("), src.indexOf("// ----------------------------------------------------------------- sync ----"));
  const at = (needle) => {
    const i = body.indexOf(needle);
    assert.ok(i > 0, `swapStart contains ${needle}`);
    return i;
  };
  const bounds = at("priceBoundsArg(direction, msg)");
  const check = at("sdk.checkMakerQuote(JSON.stringify(raw), direction, asset, payout, JSON.stringify(bounds),");
  assert.ok(bounds < at("makerFetch("), "the bounds are parsed before the maker is asked");
  for (const later of ["c.swapKeyIndex(role)", "sdk.checkMakerInit(", "await openWal(", "c.swapOpen("]) assert.ok(check < at(later), `the quote check precedes ${later}`);
  const app = await readFile(new URL("../../src/app.js", import.meta.url), "utf8");
  assert.match(app, /call\("swap-start", \{ asset: tag, direction, payout_lamports: lamports, \.\.\.bounds,/);
});

test("W2-02: a LOCKED error while the epoch is current (a Zephyr session reset) is retried, never stops the driver", async () => {
  const timers = [];
  const sess = fakeSession([st({ type: "wait", reason: "waiting for Ready" })]);
  let observations = 0;
  const { d, posted } = driverFor(sess, {
    schedule: (fn) => (timers.push(fn), timers.length),
    observe: async () => {
      // The first observation dies with the session's LOCKED text, as when a
      // re-open dropped the library wallets under it.
      if (++observations === 1) throw new Error("LOCKED: the wallet was locked");
      return { tip: 600010, paused: false };
    },
  });
  d.start();
  await runUntil(() => sess.calls.length > 0, timers);
  assert.equal(d.stopped, false, "the wallet is still unlocked: the driver keeps its deadlines");
  assert.equal(sess.calls.length, 1, "the next tick stepped the engine");
  assert.ok(posted.some((v) => /LOCKED/.test(v.error || "")), "the failure was shown, then retried");
});

test("W2-02: a real lock (epoch change) still stops the driver at once", async () => {
  const timers = [];
  const epoch = { v: 1 };
  const sess = fakeSession([st({ type: "wait", reason: "x" })]);
  const { d } = driverFor(sess, { epoch, schedule: (fn) => (timers.push(fn), timers.length), observe: async () => ((epoch.v = 2), { tip: 1, paused: false }) });
  d.start();
  await runUntil(() => d.stopped, timers);
  assert.equal(d.stopped, true);
  assert.equal(timers.length, 0, "nothing more is scheduled");
  assert.equal(sess.calls.length, 0);
});

test("W2-02: a Zephyr re-open during a sweepJoint restore is refused and the swap driver completes the sweep", async () => {
  const lib = fakeLib();
  const { s, state } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  lib.gate.restore = [];
  const timers = [];
  const sess = fakeSession([SWEEP_STEP, st({ type: "wait", reason: "sweep sent" })]);
  const { d, swap } = driverFor(sess, {
    schedule: (fn) => (timers.push(fn), timers.length),
    sweepJoint: (req, keys) => s.sweepJoint({ swapId: "ab".repeat(16), asset: "ZSD", jointSpendKey: keys.spend_key_hex, jointViewKey: keys.view_key_hex, jointAddress: req.address, destination: req.destination, restoreHeight: 1 }),
  });
  d.start();
  for (let i = 0; i < 10 && lib.gate.restore.length === 0; i++) await flush();
  assert.equal(lib.gate.restore.length, 1, "the joint restore is in flight (not yet registered)");
  assert.equal(s.joints, 0);
  assert.equal(s.inFlight, 1);
  // The page asks to re-open the Zephyr wallet meanwhile: refused, nothing dropped.
  await assert.rejects(s.open({ server: "x", exportKey: async () => "11".repeat(32) }), /BUSY/);
  assert.equal(state.zephyr.state, "ready", "the open wallet was not dropped");
  lib.gate.restore.shift()();
  await runUntil(() => sess.calls.length >= 2, timers);
  assert.equal(d.stopped, false);
  assert.equal(swap.error, null);
  assert.equal(swap.zephyrTxs.at(-1).kind, "sweep");
  assert.deepEqual(sess.calls[1].sweep_receipt, null, "the mock WAL is empty; the receipt comes from the next tick's log");
  assert.equal(s.inFlight, 0);
  // Once the swap leg is done, a re-open works again.
  lib.gate.restore = null;
  await s.open({ server: "x", exportKey: async () => "11".repeat(32) });
});

test("W2-02: a re-open is refused while a swap's view-only wallet lives or its restore runs", async () => {
  const lib = fakeLib();
  const { s } = session(lib);
  await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  lib.gate.restore = [];
  const viewing = s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 });
  for (let i = 0; i < 5; i++) await flush();
  await assert.rejects(s.open({ server: "x", exportKey: async () => "11".repeat(32) }), /BUSY/, "restore in flight");
  lib.gate.restore.shift()();
  await viewing;
  await assert.rejects(s.open({ server: "x", exportKey: async () => "11".repeat(32) }), /BUSY/, "the view-only wallet lives");
  // A tracked observation holds the session too.
  s.endView("cd".repeat(16));
  let release;
  const tracked = s.track(() => new Promise((r) => (release = r)));
  await assert.rejects(s.open({ server: "x", exportKey: async () => "11".repeat(32) }), /BUSY/, "observation in flight");
  release();
  await tracked;
  lib.gate.restore = null;
  await s.open({ server: "x", exportKey: async () => "11".repeat(32) });
});

test("W2-03: a sweep-only plan skips the lock observation and still confirms the sweep", async () => {
  const plan = { split_address: null, asset: null, target_amount: null, min_conf: null, restore_height: null, sweep_query: { tx_hashes: [H2], min_conf: 10 } };
  const seen = [];
  const out = await observeTarget(plan, null, {
    tip: async () => ({ tip: 600200, paused: false }),
    lockVerdict: async () => assert.fail("no lock check without a split address"),
    sweepConfirmed: async (q) => (seen.push(q), H2),
  });
  assert.deepEqual(seen, [{ tx_hashes: [H2], min_conf: 10 }]);
  assert.deepEqual(out, { tip: 600200, paused: false, sweep_confirmed: H2 });
  // A full plan observes both; no plan observes only the tip.
  const full = await observeTarget({ ...plan, split_address: JOINT }, VIEW, { tip: async () => ({ tip: 1, paused: false }), lockVerdict: async (_, vk) => ({ verdict: "confirmed", vk }), sweepConfirmed: async () => null });
  assert.equal(full.lock.vk, VIEW);
  assert.equal(full.sweep_confirmed, null);
  assert.deepEqual(await observeTarget(null, null, { tip: async () => ({ tip: 2, paused: false }) }), { tip: 2, paused: false });
});

test("W2-03: a swap resumed after Claimed or Refunded confirms its sweep and completes (auto-lock no longer held)", async () => {
  const plan = { split_address: null, sweep_query: { tx_hashes: [H2], min_conf: 10 } };
  const sess = fakeSession([st({ type: "wait", reason: "sweep sent" }), st({ type: "done", outcome: "alice_got_target" })], { plan });
  const wal = text(walRecord("sweep-intent", { asset: "ZSD", address: ADDR, amount: null, txs: [{ hash: H2 }] }), walRecord("sweep-relayed", { status: "complete" }));
  let confirmed = false;
  const { d, swap } = driverFor(sess, {
    wal,
    expectViewKey: false,
    observe: (p, vk) => observeTarget(p, vk, { tip: async () => ({ tip: 600300, paused: false }), lockVerdict: async () => assert.fail("no lock check"), sweepConfirmed: async () => (confirmed ? H2 : null) }),
  });
  swap.phase = "claim";
  await d.tick();
  assert.equal(sess.calls[0].sweep_confirmed, null);
  assert.deepEqual(sess.calls[0].sweep_receipt, { tx_hashes: [H2] });
  confirmed = true;
  const last = await d.tick();
  assert.equal(sess.calls[1].sweep_confirmed, H2, "the confirmation reached the engine");
  assert.equal(last.action.type, "done");
  assert.equal(swap.phase, "complete");
});

test("W2-04: an error echoing a joint key, thrown inside the sweep, is redacted before note({ error })", async () => {
  for (const leak of [SPEND, VIEW.toUpperCase()]) {
    const timers = [];
    const sess = fakeSession([SWEEP_STEP]);
    const { d, posted, guard } = driverFor(sess, {
      schedule: (fn) => (timers.push(fn), timers.length),
      sweepJoint: async () => {
        throw new Error(`NATIVE_ERROR: restore failed for key ${leak}`);
      },
    });
    d.start();
    await runUntil(() => posted.some((v) => v.error), timers);
    const err = posted.find((v) => v.error).error;
    assert.equal(err, REDACTED_ERROR);
    assert.ok(posted.every((v) => !JSON.stringify(v).toLowerCase().includes(leak.toLowerCase())));
    d.stop();
    for (let i = 0; i < 10; i++) await flush();
    assert.equal(guard.size, 0, "the holds are still released");
  }
});

test("W2-04: an error echoing the view key, thrown inside the observation, is redacted before note({ error })", async () => {
  const timers = [];
  const sess = fakeSession([st({ type: "wait", reason: "x" })]);
  const { d, posted, guard } = driverFor(sess, {
    schedule: (fn) => (timers.push(fn), timers.length),
    observe: async (_, vk) => {
      throw new Error(`ZEPHYR: view wallet ${vk} refused`);
    },
  });
  d.start();
  await runUntil(() => posted.some((v) => v.error), timers);
  assert.equal(posted.find((v) => v.error).error, REDACTED_ERROR);
  assert.ok(posted.every((v) => !JSON.stringify(v).includes(VIEW)));
  d.stop();
  for (let i = 0; i < 10; i++) await flush();
  assert.equal(guard.size, 0);
  // redactError passes a clean error through unchanged.
  const clean = new Error("ZEPHYR: daemon down");
  assert.equal(redactError(clean, guard), clean);
});


test("W2B-01: an initial open while a resumed swap's view-only wallet is active opens, and leaves the view alone", async () => {
  // After a reload the resumed zph_to_sol swap observes through its
  // view-only wallet before the browser Zephyr wallet is opened.
  const lib = fakeLib();
  const { s, state, guard } = session(lib);
  const vw = await s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 });
  assert.equal(s.joints, 1);
  assert.equal(state.zephyr.wallet, null);
  const z = await s.open({ server: "http://127.0.0.1:1", exportKey: async () => "11".repeat(32) });
  assert.equal(z.state, "ready", "never BUSY: an initial open drops nothing");
  assert.ok(lib.live.has(vw.worker), "the swap's view-only wallet survives");
  assert.equal(s.joints, 1);
  assert.throws(() => guard.check({ v: VIEW }), /SECRET_LEAK/, "its view key is still guarded");
  // The same view is reused by the next observation (not rebuilt).
  assert.equal(await s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 }), vw);
  // A re-open (a wallet is installed) is still refused while the view lives.
  await assert.rejects(s.open({ server: "x", exportKey: async () => "11".repeat(32) }), /BUSY/);
});

test("W2B-01: a failed initial open ends only its own wallet and key; the swap's view and its key stay", async () => {
  const lib = fakeLib();
  const { s, state, guard } = session(lib);
  const vw = await s.viewWallet({ swapId: "cd".repeat(16), address: JOINT, viewKey: VIEW, restoreHeight: 599990 });
  const orig = lib.restoreWalletFromKeys;
  let made = null;
  lib.restoreWalletFromKeys = async (...a) => {
    made = await orig.apply(lib, a);
    made.getPrimaryAddress = async () => {
      throw new Error("NATIVE_ERROR: the wallet module failed");
    };
    return made;
  };
  const OWN = "11".repeat(32);
  await assert.rejects(s.open({ server: "x", exportKey: async () => OWN }), /NATIVE_ERROR/);
  assert.equal(state.zephyr.state, "error");
  assert.ok(!lib.live.has(made.worker), "the newly created wallet was ended");
  assert.ok(lib.live.has(vw.worker), "the swap's view-only wallet was not dropped");
  assert.equal(s.joints, 1);
  assert.throws(() => guard.check({ v: VIEW }), /SECRET_LEAK/, "the view key is still guarded");
  assert.doesNotThrow(() => guard.check({ v: OWN }), "the failed open's own key is released");
  assert.equal(guard.size, 1);
  // The next open is again an initial open: it works with the view still active.
  lib.restoreWalletFromKeys = orig;
  assert.equal((await s.open({ server: "x", exportKey: async () => OWN })).state, "ready");
  assert.ok(lib.live.has(vw.worker));
});
