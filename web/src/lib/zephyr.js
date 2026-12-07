// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser Zephyr wallet layer (W-1), wallet Worker only; pure and
// unit-tested. The Worker lazily loads the pinned myzephyr-ts library
// (scripts/zephyr-ts.mjs) and drives it through these helpers:
//
// - `verifyDigest`: fail-closed SHA-256 check of downloaded bytes against
//   the build pin, before anything is imported or compiled;
// - `createLazy`: one shared in-flight load; a failed load is retried on the
//   next request, a successful one is kept;
// - `createSecretGuard`: every message the Worker posts is checked against
//   the secrets it currently holds (the Zephyr private spend key, a swap's
//   joint key); a hit refuses the message instead of posting it;
// - `runRelayFlow`: the lock transfer (`Zephyr -> SOL`) and the sweep
//   (`SOL -> Zephyr`) as one write-ahead-logged sequence: build, log the
//   intent durably, relay, log the outcome. Nothing is relayed unless its
//   intent record was synced first, and an `unknown` relay outcome is
//   reported as in doubt, never rebuilt (a second build could double-spend
//   the lock amount into two transactions).

/** The V2 Zephyr assets a swap may lock or sweep. */
export const ZEPHYR_ASSETS = Object.freeze(["ZPH", "ZSD", "ZRS", "ZYS"]);

/** Atomic units per whole coin (10^12 for every Zephyr asset). */
export const ATOMIC_DECIMALS = 12;

/** The deterministic browser wallet restores from this height: the Devnet
 *  chain continues the KS2 snapshot at 481,800, so a wallet derived from a
 *  Parnote root has no Devnet output below it. */
export const DEVNET_RESTORE_HEIGHT = 481800;

/** `zephyr:ZSD` -> `ZSD`; anything that is not one of the four assets throws. */
export function tickerOf(tag) {
  const m = /^zephyr:(ZPH|ZSD|ZRS|ZYS)$/.exec(String(tag));
  if (!m) throw new Error(`ASSET: ${JSON.stringify(String(tag)).slice(0, 40)} is not a Zephyr swap asset`);
  return m[1];
}

/** Atomic units (bigint or decimal string) -> "12.5" style text with up to
 *  12 decimals, no trailing zeros. */
export function formatAtomic(v) {
  const n = typeof v === "bigint" ? v : BigInt(String(v));
  const neg = n < 0n;
  const a = neg ? -n : n;
  const base = 10n ** BigInt(ATOMIC_DECIMALS);
  const whole = a / base;
  const frac = (a % base).toString().padStart(ATOMIC_DECIMALS, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole}${frac ? `.${frac}` : ""}`;
}

/** "1.25" -> 1250000000000n; at most 12 decimals, positive, below 2^64. */
export function parseAtomic(text) {
  const s = String(text).trim();
  const m = /^(\d{1,8})(?:\.(\d{1,12}))?$/.exec(s);
  if (!m) throw new Error("AMOUNT: enter a Zephyr amount with at most 12 decimals");
  const v = BigInt(m[1]) * 10n ** BigInt(ATOMIC_DECIMALS) + BigInt((m[2] || "").padEnd(ATOMIC_DECIMALS, "0") || "0");
  if (v <= 0n || v >= 2n ** 64n) throw new Error("AMOUNT: the amount must be positive");
  return v;
}

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 of `bytes` must equal the 64-hex pin `expected`; `digest` is a
 *  WebCrypto `subtle.digest`-compatible function. Throws (fail closed) on a
 *  missing or malformed pin, a missing digest function or a mismatch. */
export async function verifyDigest(bytes, expected, digest = globalThis.crypto && globalThis.crypto.subtle && globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle)) {
  if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) throw new Error("ZEPHYR_INTEGRITY: the build carries no valid SHA-256 pin");
  if (typeof digest !== "function") throw new Error("ZEPHYR_INTEGRITY: this browser offers no SHA-256 digest");
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) throw new Error("ZEPHYR_INTEGRITY: no bytes to verify");
  const got = hex(await digest("SHA-256", bytes));
  if (got !== expected) throw new Error(`ZEPHYR_INTEGRITY: SHA-256 ${got.slice(0, 16)}... does not match the pin ${expected.slice(0, 16)}...`);
  return bytes;
}

/** One shared in-flight load of `fn`. A rejection is not kept (the next
 *  call tries again); a result is kept until `reset()`. */
export function createLazy(fn) {
  let value;
  let has = false;
  let inflight = null;
  return {
    get loaded() {
      return has;
    },
    get value() {
      return value;
    },
    load(...args) {
      if (has) return Promise.resolve(value);
      if (!inflight) {
        inflight = Promise.resolve()
          .then(() => fn(...args))
          .then(
            (v) => {
              value = v;
              has = true;
              inflight = null;
              return v;
            },
            (e) => {
              inflight = null;
              throw e;
            },
          );
      }
      return inflight;
    },
    reset() {
      value = undefined;
      has = false;
      inflight = null;
    },
  };
}

/** JSON text of a message, with bigints as decimal strings. */
export function messageText(payload) {
  return JSON.stringify(payload, (_, v) => (typeof v === "bigint" ? v.toString() : v)) || "";
}

/** The secrets the Worker currently holds. `check(payload)` throws
 *  `SECRET_LEAK` if the message text contains any of them (in either hex
 *  case). Secrets shorter than 32 characters are refused: they are not keys
 *  and would match by accident. */
export function createSecretGuard() {
  const secrets = new Set();
  return {
    add(s) {
      const t = String(s || "");
      if (t.length < 32) throw new Error("SECRET_GUARD: a guarded secret has at least 32 characters");
      secrets.add(t.toLowerCase());
    },
    delete(s) {
      secrets.delete(String(s || "").toLowerCase());
    },
    clear() {
      secrets.clear();
    },
    get size() {
      return secrets.size;
    },
    check(payload) {
      if (!secrets.size) return;
      const text = messageText(payload).toLowerCase();
      for (const s of secrets) if (text.includes(s)) throw new Error("SECRET_LEAK: a message carrying secret key material was refused");
    },
  };
}

/** A write-ahead log record (one JSON line). Only public data: asset,
 *  amounts, addresses, transaction hashes and outcomes; never a key. */
export function walRecord(event, fields, now = () => Date.now()) {
  const rec = { v: 1, leg: "zephyr", event, ts: Math.floor(now() / 1000), ...fields };
  return new TextEncoder().encode(`${messageText(rec)}\n`);
}

const STAGES = Object.freeze(["build", "log", "relay", "logged", "done"]);
export { STAGES as RELAY_STAGES };

function describeTxs(build) {
  return build.txs.map((t) => ({ hash: t.hash, amount: t.amount.toString(), fee: t.fee.toString(), source_asset: t.sourceAsset }));
}

/** Runs one lock transfer or sweep on `wallet` (a myzephyr-ts full wallet,
 *  or a test double with the same four methods) and logs it to `wal`
 *  (`append(bytes)`, `sync()`):
 *
 *    kind "lock":  prepareTransfer(asset, [{ address, amount }]), exactly one
 *                  transaction paying exactly `amount` to `address`;
 *    kind "sweep": prepareSweepUnlocked(asset, address), every transaction
 *                  in `asset` and paying `address`.
 *
 *  `onStage(stage, info)` reports "build", "log", "relay", "logged", "done".
 *  Returns `{ status: "complete" | "in-doubt" | "rejected", txs }`; throws
 *  before any relay if the build does not match the request. */
export async function runRelayFlow({ wallet, kind, asset, address, amount = null, wal, onStage = () => {}, alive = () => {} }) {
  if (!ZEPHYR_ASSETS.includes(asset)) throw new Error(`ASSET: ${asset} is not a Zephyr swap asset`);
  if (typeof address !== "string" || address.length < 90) throw new Error("ADDRESS: a Zephyr destination address is required");
  if (kind !== "lock" && kind !== "sweep") throw new Error(`ZEPHYR: unknown relay kind ${kind}`);
  if (kind === "lock" && (typeof amount !== "bigint" || amount <= 0n)) throw new Error("AMOUNT: a lock needs a positive bigint amount");
  onStage("build", { kind, asset });
  const prepared =
    kind === "lock"
      ? await wallet.prepareTransfer({ asset, destinations: [{ address, amount }], accountIndex: 0 })
      : await wallet.prepareSweepUnlocked({ asset, address, accountIndex: 0 });
  let relayed = false;
  try {
    alive();
    const { build, token } = prepared;
    if (!build || !Array.isArray(build.txs) || build.txs.length === 0) throw new Error("ZEPHYR: the build produced no transaction");
    for (const t of build.txs) {
      if (t.sourceAsset !== asset || t.destinationAsset !== asset) throw new Error(`ZEPHYR: the build spends ${t.sourceAsset}, not ${asset}`);
      if (kind === "sweep" && (!t.destinations || t.destinations.some((d) => d.address !== address))) throw new Error("ZEPHYR: a sweep transaction pays another address");
    }
    if (kind === "lock") {
      const t = build.txs[0];
      if (build.multipleTxs || build.txs.length !== 1) throw new Error("ZEPHYR: the lock needs more than one transaction; consolidate the wallet's outputs first");
      if (t.amount !== amount || !t.destinations || t.destinations.length !== 1 || t.destinations[0].address !== address || t.destinations[0].amount !== amount) {
        throw new Error("ZEPHYR: the built lock does not pay exactly the requested amount to the swap address");
      }
    }
    const txs = describeTxs(build);
    onStage("log", { txs });
    wal.append(walRecord(`${kind}-intent`, { asset, address, amount: amount === null ? null : amount.toString(), txs }));
    wal.sync();
    alive();
    onStage("relay", { txs });
    relayed = true;
    const r = await wallet.relayPrepared(token);
    const outcomes = r.txs.map((t) => ({ hash: t.hash, outcome: t.outcome, not_relayed: !!t.notRelayed, ...(t.code ? { code: t.code } : {}), ...(t.diagnostic ? { diagnostic: t.diagnostic } : {}) }));
    const status = r.complete ? "complete" : outcomes.some((o) => o.outcome === "unknown") ? "in-doubt" : "rejected";
    wal.append(walRecord(`${kind}-relayed`, { asset, status, outcomes }));
    wal.sync();
    onStage("logged", { status, outcomes });
    onStage("done", { status });
    return { status, txs: txs.map((t) => ({ ...t, ...(outcomes.find((o) => o.hash === t.hash) || { outcome: "notSent" }) })) };
  } finally {
    if (!relayed && prepared && prepared.token) {
      try {
        await wallet.discardPrepared(prepared.token);
      } catch (_) {
        /* the kept build is void anyway after close or a newer prepare */
      }
    }
  }
}

/** The page's view of balances: the four assets only, decimal strings. */
export function balanceView(total, unlocked) {
  const out = {};
  for (const a of ZEPHYR_ASSETS) {
    const t = total && typeof total.get === "function" ? total.get(a) : undefined;
    const u = unlocked && typeof unlocked.get === "function" ? unlocked.get(a) : undefined;
    out[a] = { total: (t === undefined ? 0n : t).toString(), unlocked: (u === undefined ? 0n : u).toString() };
  }
  return out;
}
