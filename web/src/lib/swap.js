// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser swap driver (W-2), wallet Worker only; pure and unit-tested.
//
// `parnote-sdk-wasm`'s `WasmSwapSession.step(observation)` runs one step of
// the shared mobile swap engine: it reads the Solana side itself, takes the
// target-chain view the Worker gathered before the step, and hands every
// Zephyr write back as a deferred request (`BuildAndRelayLock`,
// `SweepJoint`). This module sequences those steps for one swap:
//
//   observe (async, outside the job queue) -> step (one queued job) ->
//   execute the deferred Zephyr request (the Worker's Zephyr session, under
//   the lock epoch and the secret guard) -> schedule the next tick.
//
// The lock epoch is captured when a tick starts and re-checked after every
// await: a lock (or a wallet switch) ends the tick with LOCKED, and nothing
// the tick still holds reaches the session or the page. The joint keys of a
// sweep are taken from the session once, added to the secret guard before
// they exist as a JavaScript string anywhere else, and removed when the
// sweep ends.
//
// Crash safety: the engine writes its WAL before acting. The Zephyr leg logs
// to `zwal-<swap id>.log` (build, intent synced, relay, outcome synced). On
// every tick the driver reads that log back and gives the engine the logged
// outcome: a completed lock is adopted (`own_outgoing: found`), an in-doubt
// relay stays `unknown` (adopted only once the lock verdict shows it on
// chain, never re-sent), a completed or in-doubt sweep is reported as sent
// (never swept twice); only a relay that provably reached nothing is retried.

/** The stepper phases of the page, in order. `refunded` replaces `complete`
 *  when the swap ends without the exchange (refund, punish, never opened). */
export const PHASES = Object.freeze(["quote", "negotiate", "lock", "confirming", "ready", "claim", "complete"]);

const RANK = Object.fromEntries(PHASES.map((p, i) => [p, i]));

/** Outcomes that end a swap with the exchange done (`complete`); every other
 *  outcome is `refunded`. */
const EXCHANGED = new Set(["alice_got_target", "bob_got_sol"]);

/** Engine wait reasons that place the swap in a phase (the escrow status is
 *  not exposed by the step; the reasons and actions are). */
const REASON_PHASE = [
  [/waiting for the lock or the refund window|target chain view unavailable before|set_ready block jitter|target chain paused|clock veto on set_ready/, "confirming"],
  [/waiting for Ready|lock window closed|unconfirmed target-chain lock/, "confirming"],
  [/waiting for claim or the refund window|claim window closed|Bob claims only after|recovered Bob claims/, "ready"],
  [/settlement in flight|no finalized view of the settlement|revealed scalar not yet observed|sweep jitter|sweep sent|waiting for refund or t2|set_ready in flight/, "claim"],
];

/** The phase after one step: never moves backwards, except to the terminal
 *  `refunded`. `step` is a `WasmSwapSession.step` result; `ctx` carries the
 *  latest lock verdict and the session flags. */
export function nextPhase(prev, step, ctx = {}) {
  const at = (p) => (RANK[p] > (RANK[prev] ?? 0) ? p : prev);
  if (prev === "complete" || prev === "refunded") return prev;
  const a = (step && step.action) || {};
  if (a.type === "done") return EXCHANGED.has(a.outcome) ? "complete" : "refunded";
  let p = prev || "negotiate";
  if (step && step.funded_on_chain) p = at("lock");
  const v = ctx.lock && ctx.lock.verdict;
  if (v === "pending" || v === "confirmed" || (step && step.lock_sent)) p = at("confirming");
  if (a.type === "escrow") {
    if (a.kind === "open_swap_public") p = at("lock");
    else if (a.kind === "set_ready") p = at("confirming");
    else if (a.kind === "claim" || a.kind === "refund" || a.kind === "punish" || a.kind === "settle_public") p = at("claim");
  }
  if (a.type === "sweep" || (step && step.deferred && step.deferred.type === "SweepJoint")) p = at("claim");
  if (step && step.deferred && step.deferred.type === "BuildAndRelayLock") p = at("lock");
  if (a.type === "wait" && typeof a.reason === "string") {
    for (const [re, ph] of REASON_PHASE) if (re.test(a.reason)) p = at(ph);
  }
  return p;
}

/** The records of a Zephyr leg log (`zwal-<id>.log`, one JSON line each);
 *  a torn final line is ignored. */
export function walRecords(text) {
  const out = [];
  for (const line of String(text || "").split("\n")) {
    if (!line.trim()) continue;
    try {
      const r = JSON.parse(line);
      if (r && r.leg === "zephyr" && typeof r.event === "string") out.push(r);
    } catch (_) {
      /* torn tail */
    }
  }
  return out;
}

/** The last logged state of one kind of relay (`lock` or `sweep`):
 *  `null` (nothing logged), `{ stage: "intent", txs }` (logged, outcome not
 *  logged: a crash between intent and outcome), or `{ stage: "relayed",
 *  status, txs }`. */
export function lastRelay(records, kind) {
  let st = null;
  for (const r of records) {
    if (r.event === `${kind}-intent`) st = { stage: "intent", txs: (r.txs || []).map((t) => t.hash), amount: r.amount, address: r.address };
    else if (r.event === `${kind}-relayed` && st) {
      st = { ...st, stage: "relayed", status: r.status, outcomes: r.outcomes || [] };
    }
  }
  return st;
}

/** The engine's `own_outgoing` input from the lock log: a completed relay
 *  is `found`; a provably rejected one (or no intent at all) is `not_found`;
 *  an in-doubt relay or a missing outcome is `unknown`. */
export function ownOutgoingFromWal(records) {
  const st = lastRelay(records, "lock");
  if (!st) return { status: "not_found" };
  if (st.stage === "relayed" && st.status === "complete" && st.txs.length === 1) return { status: "found", tx_hash: st.txs[0] };
  if (st.stage === "relayed" && st.status === "rejected") return { status: "not_found" };
  return { status: "unknown" };
}

/** The engine's `sweep_receipt` input from the sweep log: a completed or
 *  in-doubt sweep counts as sent (its hashes are then awaited, never swept
 *  again); a rejected sweep or no sweep is `null` (the engine may sweep). */
export function sweepReceiptFromWal(records) {
  const st = lastRelay(records, "sweep");
  if (!st || st.txs.length === 0) return null;
  if (st.stage === "relayed" && st.status === "rejected") return null;
  return { tx_hashes: st.txs.slice(0, 16) };
}

/** `true` when a lock relay is logged as in doubt (or its outcome is
 *  missing): the driver must not run a new lock for this swap. */
export function lockInDoubt(records) {
  const st = lastRelay(records, "lock");
  return !!st && (st.stage === "intent" || st.status === "in-doubt");
}

/** Delay before the next tick (ms) after a step. */
export function tickDelay(step, { fast = 1500, slow = 5000 } = {}) {
  const a = (step && step.action) || {};
  if (a.type === "done") return null;
  if (step && step.deferred) return 250;
  if (a.type === "escrow" || a.type === "sweep" || a.type === "reconcile_lock") return fast;
  return slow;
}

/** The page's view of one swap (public data only). */
export function swapView(s) {
  return {
    swap_id: s.id,
    role: s.role,
    direction: s.direction,
    asset: s.asset,
    phase: s.phase,
    action: s.lastAction,
    outcome: s.outcome || null,
    error: s.error || null,
    txs: s.txs.slice(-12),
    zephyr_txs: s.zephyrTxs.slice(-8),
    lock: s.lockView || null,
    payout_lamports: s.payout,
    target_amount: s.targetAmount,
    state_address: s.stateAddress || null,
    needs_user: s.needsUser || null,
    waiting_for: s.waitingFor || null,
    resumed: !!s.resumed,
    updated_at: s.updatedAt,
  };
}

const LOCKED = "LOCKED: the wallet was locked during the swap step";

/** What the page sees instead of an error whose text carried guarded key
 *  material (`W2-04`). */
export const REDACTED_ERROR = "SWAP: a Zephyr step failed; its error carried key material and was withheld";

/** `e`, or a generic error when its text carries a secret `guard` holds.
 *  Called while the step that held the secret still holds it (before its
 *  `finally` releases the hold), so a library error echoing a key is caught
 *  even when the hold would drop to zero right after. */
export function redactError(e, guard) {
  const text = String((e && e.message) || e);
  try {
    guard.check(text);
    return e;
  } catch (_) {
    return new Error(REDACTED_ERROR);
  }
}

const DIGITS = /^(0|[1-9]\d{0,19})$/;

/** The user-approved price bounds of a `swap-start` request (`W2-01`), as
 *  decimal strings for `checkMakerQuote`. The page derives them from the
 *  indicative quote it displayed, with an explicit slippage tolerance. The
 *  taker's own side is mandatory: a positive `min_target_amount` when it
 *  sends SOL (`sol_to_zph`), a `max_target_amount` when it sends the Zephyr
 *  asset (`zph_to_sol`); `max_claim_stipend_lamports` always. */
export function priceBoundsArg(direction, msg) {
  const opt = (k) => {
    const v = msg ? msg[k] : undefined;
    if (v === undefined || v === null || v === "") return null;
    const t = typeof v === "bigint" ? v.toString() : typeof v === "string" ? v : null;
    if (t === null || !DIGITS.test(t) || BigInt(t) >= 2n ** 64n) throw new Error(`SWAP_BOUNDS: ${k} must be a decimal amount string`);
    return t;
  };
  const b = { min_target_amount: opt("min_target_amount"), max_target_amount: opt("max_target_amount"), max_claim_stipend_lamports: opt("max_claim_stipend_lamports") };
  if (b.max_claim_stipend_lamports === null) throw new Error("SWAP_BOUNDS: approve a maximum claim stipend before the swap");
  if (direction === "sol_to_zph" && (b.min_target_amount === null || b.min_target_amount === "0")) throw new Error("SWAP_BOUNDS: approve a minimum receive amount (refresh the quote)");
  if (direction === "zph_to_sol" && b.max_target_amount === null) throw new Error("SWAP_BOUNDS: approve a maximum send amount (refresh the quote)");
  if (direction !== "sol_to_zph" && direction !== "zph_to_sol") throw new Error("SWAP_BOUNDS: unknown direction");
  return b;
}

/** The target-chain view of one swap before a step, from an observation
 *  plan (`WasmSwapSession.observePlan`). Injected:
 *
 *    tip()                     { tip, paused } of the Zephyr chain;
 *    alive()                   throws once the swap's lock epoch ended;
 *    lockVerdict(plan, key)    the lock verdict of the split address (or
 *                              `undefined` when it cannot be observed);
 *    sweepConfirmed(query)     the first sweep hash at `query.min_conf`, or null.
 *
 *  A plan without a split address (a swap resumed after its escrow was
 *  already `Claimed` or `Refunded`: the engine only waits for its sweep)
 *  skips the lock observation and still confirms the sweep (`W2-03`). */
export async function observeTarget(plan, viewKey, { tip, alive = () => {}, lockVerdict, sweepConfirmed }) {
  const out = await tip();
  alive();
  if (!plan) return out;
  if (plan.split_address) {
    const lock = await lockVerdict(plan, viewKey);
    alive();
    if (lock !== undefined) out.lock = lock;
  }
  const q = plan.sweep_query;
  if (q && Array.isArray(q.tx_hashes) && q.tx_hashes.length > 0) {
    out.sweep_confirmed = (await sweepConfirmed(q)) || null;
    alive();
  }
  return out;
}

/** Drives one swap. Injected:
 *
 *    session   the `WasmSwapSession` (observePlan, lockViewKey, step, takeSweepKeys);
 *    swap      the driver's record (id, role, asset, phase, txs, ...), updated in place;
 *    epoch     the lock epoch at creation; `isCurrent(epoch)` re-checks it;
 *    observe(plan, viewKey)   the target-chain view: { tip, paused, lock, sweep_confirmed };
 *    readWal()                the swap's Zephyr leg log text;
 *    runStep(fn)              runs `fn` as one queued Worker job;
 *    relayLock(req)           the WAL-logged lock (`zephyrRelay` kind "lock");
 *    sweepJoint(req, keys)    the joint sweep (`zephyrSweepJoint`), keys guarded by the caller;
 *    guard                    the secret guard (add/delete);
 *    zephyrReady()            the browser Zephyr wallet is open (its address);
 *    onUpdate(swap)           the page view changed;
 *    schedule(fn, ms)         a timer (tests pass a manual clock).
 */
export function createSwapDriver({ session, swap, epoch, isCurrent, observe, readWal, runStep, relayLock, sweepJoint, guard, zephyrReady = () => true, onUpdate = () => {}, schedule = (fn, ms) => setTimeout(fn, ms), now = () => Date.now() }) {
  let running = false;
  let stopped = false;
  let timer = null;
  let failures = 0;

  const alive = () => {
    if (stopped || !isCurrent(epoch)) throw new Error(LOCKED);
  };

  function note(patch) {
    Object.assign(swap, patch, { updatedAt: Math.floor(now() / 1000) });
    onUpdate(swap);
  }

  async function executeDeferred(d) {
    if (d.type === "BuildAndRelayLock") {
      const records = walRecords(await readWal());
      alive();
      // Never a second lock: an intent already in the log (in doubt or
      // complete) is reconciled by the engine on the next step.
      if (lastRelay(records, "lock")) return { skipped: "lock already logged" };
      if (!zephyrReady()) {
        note({ waitingFor: "open the browser Zephyr wallet to send the lock" });
        return { skipped: "zephyr closed" };
      }
      const r = await relayLock({ swapId: swap.id, asset: d.asset, address: d.split_address, amount: BigInt(d.amount_atomic) });
      alive();
      note({ zephyrTxs: swap.zephyrTxs.concat((r.txs || []).map((t) => ({ kind: "lock", hash: t.hash, status: r.status }))) });
      return r;
    }
    if (d.type === "SweepJoint") {
      const records = walRecords(await readWal());
      alive();
      if (sweepReceiptFromWal(records)) return { skipped: "sweep already logged" };
      if (!zephyrReady()) {
        note({ waitingFor: "open the browser Zephyr wallet to receive the swept funds" });
        return { skipped: "zephyr closed" };
      }
      // Taken once from Rust; guarded before anything else can see it.
      const raw = session.takeSweepKeys();
      if (!raw) throw new Error("SWAP: the session released no sweep keys");
      const keys = JSON.parse(raw);
      guard.add(keys.spend_key_hex);
      guard.add(keys.view_key_hex);
      try {
        const r = await sweepJoint({ swapId: swap.id, asset: d.asset, restoreHeight: d.restore_height, address: keys.address, destination: d.destination_address }, keys);
        alive();
        note({ zephyrTxs: swap.zephyrTxs.concat((r.txs || []).map((t) => ({ kind: "sweep", hash: t.hash, status: r.status }))) });
        return r;
      } catch (e) {
        // Checked while both joint keys are still guarded (W2-04).
        throw redactError(e, guard);
      } finally {
        guard.delete(keys.spend_key_hex);
        guard.delete(keys.view_key_hex);
        keys.spend_key_hex = keys.view_key_hex = null;
      }
    }
    throw new Error(`SWAP: unknown deferred request ${JSON.stringify(d.type)}`);
  }

  /** One tick: observe, step, execute. Returns the step result. */
  async function tick() {
    alive();
    const plan = session.observePlan();
    const parsedPlan = plan ? JSON.parse(plan) : null;
    // A sweep-only plan (W2-03) has no split address and no view key.
    const viewKey = parsedPlan && parsedPlan.split_address ? session.lockViewKey() : null;
    if (viewKey) guard.add(viewKey);
    let target;
    try {
      target = await observe(parsedPlan, viewKey);
    } catch (e) {
      // Checked while the view key is still guarded (W2-04).
      throw redactError(e, guard);
    } finally {
      if (viewKey) guard.delete(viewKey);
    }
    alive();
    const records = walRecords(await readWal());
    alive();
    const obs = { ...target, own_outgoing: ownOutgoingFromWal(records), sweep_receipt: sweepReceiptFromWal(records) };
    const step = await runStep(() => {
      alive();
      return JSON.parse(session.step(JSON.stringify(obs)));
    });
    alive();
    const txs = step.tx_signature ? swap.txs.concat([{ kind: step.action.kind || step.action.type, signature: step.tx_signature }]) : swap.txs;
    const a = step.action || {};
    note({
      txs,
      lastAction: a,
      lockView: target && target.lock ? { verdict: target.lock.verdict, confirmations: target.lock.confirmations ?? null, tx_hash: target.lock.tx_hash || null } : swap.lockView,
      phase: nextPhase(swap.phase, step, { lock: target && target.lock }),
      outcome: a.type === "done" ? a.outcome : swap.outcome,
      needsUser: a.type === "needs_user" ? a.reason : null,
      waitingFor: a.type === "wait" ? a.reason : null,
      error: null,
    });
    if (step.deferred) {
      await executeDeferred(step.deferred);
      alive();
    }
    return step;
  }

  async function loop() {
    if (running || stopped) return;
    running = true;
    let delay = null;
    try {
      const step = await tick();
      failures = 0;
      delay = tickDelay(step);
    } catch (e) {
      // Only a real lock (or a wallet switch, or stop()) ends the driver. A
      // LOCKED error while the epoch is still current comes from a Zephyr
      // session reset (a re-open dropped the library wallets): the swap
      // keeps its deadlines, so the driver retries (W2-02).
      if (stopped || !isCurrent(epoch)) {
        stopped = true;
        return;
      }
      failures++;
      // Last line of defence: any secret still held is never posted.
      const text = String((redactError(e, guard) || {}).message || REDACTED_ERROR);
      note({ error: text.slice(0, 300) });
      delay = Math.min(60000, 2000 * 2 ** Math.min(failures, 5));
    } finally {
      running = false;
    }
    if (delay !== null && !stopped) timer = schedule(loop, delay);
  }

  return {
    start() {
      if (!stopped && !running) loop();
    },
    stop() {
      stopped = true;
      if (timer !== null && typeof clearTimeout === "function") clearTimeout(timer);
    },
    tick,
    get running() {
      return running;
    },
    get stopped() {
      return stopped;
    },
  };
}
