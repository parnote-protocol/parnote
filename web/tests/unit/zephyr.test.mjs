// SPDX-License-Identifier: AGPL-3.0-or-later
// W-1 browser Zephyr wallet layer:
// - the pinned myzephyr-ts release: tarball and shipped files fail closed on
//   any byte, size or metadata change (scripts/zephyr-ts.mjs);
// - the Worker-side SHA-256 check before import or compile (fail closed);
// - lazy loading: one shared in-flight load, progress reporting, retry
//   after a failure, nothing loaded before the first request;
// - the secret guard: no Worker message may carry a held key;
// - the WAL-first lock and sweep flow (intent synced before relay, in-doubt
//   relays never rebuilt, mismatching builds discarded before relay).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { ZEPHYR_TS, ZEPHYR_TS_FILES, extractPinned, untar, verifyPinned, DEFAULT_TGZ } from "../../scripts/zephyr-ts.mjs";
import { readWithProgress } from "../../src/lib/progress.js";
import {
  DEVNET_RESTORE_HEIGHT,
  ZEPHYR_ASSETS,
  balanceView,
  createLazy,
  createSecretGuard,
  formatAtomic,
  messageText,
  parseAtomic,
  runRelayFlow,
  tickerOf,
  verifyDigest,
  walRecord,
} from "../../src/lib/zephyr.js";

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const digest = webcrypto.subtle.digest.bind(webcrypto.subtle);
const TGZ = process.env.PARNOTE_ZEPHYR_TS_TGZ || DEFAULT_TGZ;
const haveTgz = existsSync(TGZ);
const ADDR = `ZEPHYR${"2".repeat(92)}`;
const KEY = "a1".repeat(32);

// ------------------------------------------------------------ the pin ----

test("pin constants: release, tarball size and SHA-256", () => {
  assert.equal(ZEPHYR_TS.tag, "v2.3.0-sec.2-ts.2");
  assert.equal(ZEPHYR_TS.sha256, "7b4ca3d56e78dccb4af7368c7c7e3276395072dc6ec713e7d67a0a66b5e557b8");
  assert.equal(ZEPHYR_TS.bytes, 3155250);
  assert.equal(ZEPHYR_TS.url, `${ZEPHYR_TS.repository}/releases/download/${ZEPHYR_TS.tag}/${ZEPHYR_TS.file}`);
  for (const f of ZEPHYR_TS_FILES) assert.match(f.sha256, /^[0-9a-f]{64}$/);
});

test("verifyPinned refuses a wrong length and a wrong digest", () => {
  const b = new Uint8Array([1, 2, 3]);
  const pin = { bytes: 3, sha256: sha256(b) };
  assert.equal(verifyPinned(b, pin, "x"), b);
  assert.throws(() => verifyPinned(new Uint8Array([1, 2]), pin, "x"), /ZEPHYR_TS: x is 2 bytes/);
  assert.throws(() => verifyPinned(new Uint8Array([1, 2, 4]), pin, "x"), /does not match the pin/);
  assert.throws(() => verifyPinned("abc", pin, "x"), /not a byte array/);
});

test("extractPinned refuses a tarball that is not the pinned one, before parsing it", () => {
  // A well-formed tarball with other bytes: refused on the digest, not on its content.
  const tar = new Uint8Array(1024 * 3);
  assert.throws(() => extractPinned(gzipSync(tar)), /ZEPHYR_TS: .* is \d+ bytes, the pin is 3155250/);
  assert.throws(() => extractPinned(new Uint8Array(ZEPHYR_TS.bytes)), /does not match the pin/);
});

test("untar refuses links, traversal and truncation", () => {
  const header = (name, size, type = "0") => {
    const h = new Uint8Array(512);
    h.set(new TextEncoder().encode(name), 0);
    h.set(new TextEncoder().encode(size.toString(8).padStart(11, "0")), 124);
    h[156] = type.charCodeAt(0);
    return h;
  };
  const cat = (...parts) => {
    const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  };
  const ok = untar(cat(header("package/a.txt", 3), new Uint8Array(512).fill(65, 0, 3), new Uint8Array(1024)));
  assert.deepEqual([...ok.get("package/a.txt")], [65, 65, 65]);
  assert.throws(() => untar(cat(header("package/l", 0, "2"), new Uint8Array(1024))), /unexpected tar entry type/);
  assert.throws(() => untar(cat(header("package/../x", 0), new Uint8Array(1024))), /unsafe tar path/);
  assert.throws(() => untar(cat(header("package/big", 4096), new Uint8Array(512))), /truncated/);
});

test("the pinned tarball verifies and yields exactly the shipped files", { skip: !haveTgz && "no cached tarball (node scripts/zephyr-ts.mjs fetch)" }, () => {
  const tgz = readFileSync(TGZ);
  const files = extractPinned(tgz);
  assert.deepEqual([...files.keys()].sort(), ["zephyr/LICENSE-zephyr-core.txt", "zephyr/LICENSE.txt", "zephyr/THIRD-PARTY-NOTICES.txt", "zephyr/zephyr-ts.browser.mjs", "zephyr/zephyr.wasm", "zephyr/zephyr.worker.js"]);
  assert.match(Buffer.from(files.get("zephyr/LICENSE.txt")).toString(), /^MIT License/);
  assert.match(Buffer.from(files.get("zephyr/LICENSE-zephyr-core.txt")).toString(), /The Monero Project[\s\S]*Neither the name of the copyright holder/);
  // One flipped byte anywhere in the tarball: refused.
  const bad = Buffer.from(tgz);
  bad[bad.length >> 1] ^= 1;
  assert.throws(() => extractPinned(bad), /does not match the pin/);
});

// ------------------------------------------------- Worker-side checks ----

test("verifyDigest: fail closed on mismatch, malformed pin, no digest, no bytes", async () => {
  const b = new TextEncoder().encode("zephyr.wasm bytes");
  const pin = sha256(b);
  assert.equal(await verifyDigest(b, pin, digest), b);
  const flipped = b.slice();
  flipped[0] ^= 1;
  await assert.rejects(verifyDigest(flipped, pin, digest), /ZEPHYR_INTEGRITY: SHA-256 .* does not match the pin/);
  await assert.rejects(verifyDigest(b, "__PARNOTE_ZEPHYR_WASM_SHA256__", digest), /no valid SHA-256 pin/);
  await assert.rejects(verifyDigest(b, pin.toUpperCase(), digest), /no valid SHA-256 pin/);
  await assert.rejects(verifyDigest(b, pin, null), /no SHA-256 digest/);
  await assert.rejects(verifyDigest(new Uint8Array(0), pin, digest), /no bytes/);
});

test("createLazy: nothing runs before load, one in-flight load, failure retried, success kept", async () => {
  let runs = 0;
  let fail = true;
  const lazy = createLazy(async () => {
    runs++;
    await new Promise((r) => setTimeout(r, 5));
    if (fail) throw new Error("ZEPHYR_INTEGRITY: bad");
    return { lib: true };
  });
  assert.equal(runs, 0);
  assert.equal(lazy.loaded, false);
  const [a, b] = await Promise.allSettled([lazy.load(), lazy.load()]);
  assert.equal(runs, 1, "concurrent requests share one load");
  assert.equal(a.status, "rejected");
  assert.equal(b.status, "rejected");
  assert.equal(lazy.loaded, false);
  fail = false;
  const v = await lazy.load();
  assert.deepEqual(v, { lib: true });
  assert.equal(runs, 2, "a failed load is retried");
  assert.equal(await lazy.load(), v);
  assert.equal(runs, 2, "a successful load is kept");
});

test("lazy load progress: streamed bytes are reported up to the manifest total, then verified", async () => {
  const bytes = new Uint8Array(300000).map((_, i) => i & 0xff);
  const chunks = [bytes.subarray(0, 100000), bytes.subarray(100000, 200000), bytes.subarray(200000)];
  const body = new ReadableStream({
    pull(c) {
      const n = chunks.shift();
      if (n) c.enqueue(n);
      else c.close();
    },
  });
  const events = [];
  let t = 0;
  const got = await readWithProgress(new Response(body), { totalBytes: bytes.length, maxBytes: bytes.length, intervalMs: 0, now: () => (t += 10), onProgress: (l, total) => events.push([l, total]) });
  assert.deepEqual(events.map((e) => e[0]), [100000, 200000, 300000, 300000]);
  assert.ok(events.every((e) => e[1] === bytes.length));
  await verifyDigest(got, sha256(bytes), digest);
  // A body longer than the manifest says is cut off.
  const over = new Response(new Uint8Array(10));
  await assert.rejects(readWithProgress(over, { totalBytes: 5, maxBytes: 5 }), /larger than allowed/);
});

// --------------------------------------------------------- secret guard --

test("secret guard refuses any message carrying a held key, in any case or nesting", () => {
  const g = createSecretGuard();
  g.check({ type: "zephyr", address: ADDR }); // nothing held: no-op
  g.add(KEY);
  assert.throws(() => g.check({ type: "reply", data: { k: KEY } }), /SECRET_LEAK/);
  assert.throws(() => g.check({ type: "error", message: `oops ${KEY.toUpperCase()}` }), /SECRET_LEAK/);
  assert.throws(() => g.check({ type: "x", deep: [{ a: [`..${KEY}..`] }] }), /SECRET_LEAK/);
  g.check({ type: "zephyr", address: ADDR, balances: balanceView(new Map([["ZPH", 5n]]), new Map()) });
  assert.throws(() => g.add("short"), /at least 32/);
  g.delete(KEY);
  g.check({ k: KEY });
  g.add(KEY);
  g.clear();
  assert.equal(g.size, 0);
  g.check({ k: KEY });
});

test("messageText renders bigints (the library's amounts) as decimal strings", () => {
  assert.equal(messageText({ a: 12n }), '{"a":"12"}');
});

// ----------------------------------------------------- amounts, assets ---

test("assets, amounts and the restore height", () => {
  assert.deepEqual(ZEPHYR_ASSETS, ["ZPH", "ZSD", "ZRS", "ZYS"]);
  for (const a of ZEPHYR_ASSETS) assert.equal(tickerOf(`zephyr:${a}`), a);
  for (const bad of ["ZPH", "zephyr:ZEPH", "zephyr:zph", "monero:XMR", "zephyr:ZPH "]) assert.throws(() => tickerOf(bad), /ASSET/);
  assert.equal(formatAtomic(1250000000000n), "1.25");
  assert.equal(formatAtomic("1"), "0.000000000001");
  assert.equal(formatAtomic(0n), "0");
  assert.equal(parseAtomic("1.25"), 1250000000000n);
  assert.equal(parseAtomic("0.000000000001"), 1n);
  for (const bad of ["0", "-1", "1.0000000000001", "1e3", "", "abc"]) assert.throws(() => parseAtomic(bad), /AMOUNT/);
  assert.equal(DEVNET_RESTORE_HEIGHT, 481800);
  const v = balanceView(new Map([["ZPH", 7n], ["ZEPH", 9n]]), new Map([["ZPH", 3n]]));
  assert.deepEqual(Object.keys(v), ZEPHYR_ASSETS);
  assert.deepEqual(v.ZPH, { total: "7", unlocked: "3" });
  assert.deepEqual(v.ZYS, { total: "0", unlocked: "0" });
});

// ------------------------------------------------------ relay flow (WAL) --

function makeWal() {
  const log = [];
  const synced = [];
  return {
    log,
    synced,
    append: (b) => log.push(new TextDecoder().decode(b)),
    sync: () => synced.push(log.length),
    records: () => log.map((l) => JSON.parse(l)),
  };
}

function makeWallet({ asset = "ZPH", outcome = "accepted", amount = 2n * 10n ** 12n, split = false, wrongAmount = false, wrongAsset = false, otherAddress = false } = {}) {
  const calls = [];
  const tx = (a) => ({
    hash: "cd".repeat(32),
    sourceAsset: wrongAsset ? "ZSD" : asset,
    destinationAsset: wrongAsset ? "ZSD" : asset,
    destinations: [{ address: otherAddress ? `ZEPHYR${"3".repeat(92)}` : ADDR, amount: a }],
    amount: a,
    fee: 300000000n,
  });
  const w = {
    calls,
    async prepareTransfer(cfg) {
      calls.push(["prepareTransfer", cfg]);
      const a = wrongAmount ? amount - 1n : cfg.destinations[0].amount;
      return { token: "a".repeat(32), build: { multipleTxs: split, txs: split ? [tx(a), tx(a)] : [tx(a)] } };
    },
    async prepareSweepUnlocked(cfg) {
      calls.push(["prepareSweepUnlocked", cfg]);
      return { token: "b".repeat(32), build: { multipleTxs: false, txs: [tx(amount)], totalAmount: amount, totalFee: 300000000n } };
    },
    async relayPrepared(token) {
      calls.push(["relayPrepared", token]);
      return { complete: outcome === "accepted", txs: [{ hash: "cd".repeat(32), outcome, notRelayed: false, ...(outcome === "rejected" ? { code: "DAEMON_ERROR", diagnostic: "TX_REJECTED" } : {}) }] };
    },
    async discardPrepared(token) {
      calls.push(["discardPrepared", token]);
      return true;
    },
  };
  return w;
}

test("lock: the intent is logged and synced before the relay, the outcome after", async () => {
  for (const asset of ZEPHYR_ASSETS) {
    const wal = makeWal();
    const wallet = makeWallet({ asset });
    const stages = [];
    let syncedBeforeRelay = null;
    const origRelay = wallet.relayPrepared;
    wallet.relayPrepared = async (t) => {
      syncedBeforeRelay = wal.synced.slice();
      return origRelay(t);
    };
    const r = await runRelayFlow({ wallet, kind: "lock", asset, address: ADDR, amount: 2n * 10n ** 12n, wal, onStage: (s) => stages.push(s) });
    assert.equal(r.status, "complete");
    assert.deepEqual(stages, ["build", "log", "relay", "logged", "done"]);
    assert.deepEqual(syncedBeforeRelay, [1], "the intent record was synced before relayPrepared ran");
    const recs = wal.records();
    assert.deepEqual(recs.map((x) => x.event), ["lock-intent", "lock-relayed"]);
    assert.equal(recs[0].asset, asset);
    assert.equal(recs[0].amount, "2000000000000");
    assert.equal(recs[0].txs[0].hash, "cd".repeat(32));
    assert.equal(recs[1].status, "complete");
    assert.deepEqual(wallet.calls.map((c) => c[0]), ["prepareTransfer", "relayPrepared"]);
    assert.deepEqual(wallet.calls[0][1], { asset, destinations: [{ address: ADDR, amount: 2n * 10n ** 12n }], accountIndex: 0 });
  }
});

test("lock: an unknown relay outcome is in doubt (logged, never rebuilt)", async () => {
  const wal = makeWal();
  const wallet = makeWallet({ outcome: "unknown" });
  const r = await runRelayFlow({ wallet, kind: "lock", asset: "ZPH", address: ADDR, amount: 2n * 10n ** 12n, wal });
  assert.equal(r.status, "in-doubt");
  assert.equal(wallet.calls.filter((c) => c[0] === "prepareTransfer").length, 1);
  assert.equal(wal.records()[1].status, "in-doubt");
});

test("lock: a rejected relay is reported with the fixed library code", async () => {
  const wal = makeWal();
  const r = await runRelayFlow({ wallet: makeWallet({ asset: "ZSD", outcome: "rejected" }), kind: "lock", asset: "ZSD", address: ADDR, amount: 2n * 10n ** 12n, wal });
  assert.equal(r.status, "rejected");
  assert.equal(r.txs[0].code, "DAEMON_ERROR");
  assert.equal(wal.records()[1].outcomes[0].diagnostic, "TX_REJECTED");
});

test("lock: a build that does not match the request is discarded before any log or relay", async () => {
  for (const [opts, re] of [
    [{ split: true }, /more than one transaction/],
    [{ wrongAmount: true }, /does not pay exactly/],
    [{ wrongAsset: true }, /spends ZSD, not ZPH/],
    [{ otherAddress: true }, /does not pay exactly/],
  ]) {
    const wal = makeWal();
    const wallet = makeWallet(opts);
    await assert.rejects(runRelayFlow({ wallet, kind: "lock", asset: "ZPH", address: ADDR, amount: 2n * 10n ** 12n, wal }), re);
    assert.equal(wal.log.length, 0, "nothing logged");
    assert.deepEqual(wallet.calls.map((c) => c[0]), ["prepareTransfer", "discardPrepared"], "discarded, never relayed");
  }
});

test("lock: a lock (epoch change) between build and relay discards the build", async () => {
  const wal = makeWal();
  const wallet = makeWallet();
  let n = 0;
  await assert.rejects(
    runRelayFlow({
      wallet,
      kind: "lock",
      asset: "ZPH",
      address: ADDR,
      amount: 2n * 10n ** 12n,
      wal,
      alive: () => {
        if (++n === 2) throw new Error("LOCKED: the wallet was locked");
      },
    }),
    /LOCKED/,
  );
  assert.deepEqual(wallet.calls.map((c) => c[0]), ["prepareTransfer", "discardPrepared"]);
  assert.deepEqual(wal.records().map((r) => r.event), ["lock-intent"], "the intent stays logged: the relay never ran");
});

test("sweep: every transaction pays the own address in the asset; a WAL failure stops before relay", async () => {
  const wal = makeWal();
  const wallet = makeWallet({ asset: "ZYS" });
  const r = await runRelayFlow({ wallet, kind: "sweep", asset: "ZYS", address: ADDR, wal });
  assert.equal(r.status, "complete");
  assert.deepEqual(wallet.calls[0][1], { asset: "ZYS", address: ADDR, accountIndex: 0 });
  assert.deepEqual(wal.records().map((x) => x.event), ["sweep-intent", "sweep-relayed"]);
  await assert.rejects(runRelayFlow({ wallet: makeWallet({ asset: "ZYS", otherAddress: true }), kind: "sweep", asset: "ZYS", address: ADDR, wal: makeWal() }), /pays another address/);
  const failing = { append: () => {}, sync: () => { throw new Error("WAL_IO: flush failed"); } };
  const w2 = makeWallet({ asset: "ZRS" });
  await assert.rejects(runRelayFlow({ wallet: w2, kind: "sweep", asset: "ZRS", address: ADDR, wal: failing }), /WAL_IO/);
  assert.deepEqual(w2.calls.map((c) => c[0]), ["prepareSweepUnlocked", "discardPrepared"]);
});

test("relay flow input checks", async () => {
  const wal = makeWal();
  await assert.rejects(runRelayFlow({ wallet: makeWallet(), kind: "lock", asset: "XMR", address: ADDR, amount: 1n, wal }), /ASSET/);
  await assert.rejects(runRelayFlow({ wallet: makeWallet(), kind: "lock", asset: "ZPH", address: "short", amount: 1n, wal }), /ADDRESS/);
  await assert.rejects(runRelayFlow({ wallet: makeWallet(), kind: "lock", asset: "ZPH", address: ADDR, amount: 1, wal }), /AMOUNT/);
  await assert.rejects(runRelayFlow({ wallet: makeWallet(), kind: "burn", asset: "ZPH", address: ADDR, wal }), /unknown relay kind/);
});

test("WAL records carry no key material", () => {
  const rec = new TextDecoder().decode(walRecord("lock-intent", { asset: "ZPH", address: ADDR, amount: "1", txs: [] }, () => 1700000000000));
  assert.equal(rec, `{"v":1,"leg":"zephyr","event":"lock-intent","ts":1700000000,"asset":"ZPH","address":"${ADDR}","amount":"1","txs":[]}\n`);
  const g = createSecretGuard();
  g.add(KEY);
  g.check(JSON.parse(rec));
});

// ------------------------------------------------------ Worker source ----

test("worker.js: the library is never imported statically and every message passes the guard", () => {
  const src = readFileSync(new URL("../../src/worker.js", import.meta.url), "utf8");
  assert.ok(!/^import .*zephyr-ts/m.test(src), "no static import of the library");
  assert.equal((src.match(/await import\(/g) || []).length, 1, "one dynamic import");
  assert.match(src, /const lib = await import\(new URL\(`\$\{BUILD\.zephyrTsPath\}/);
  assert.equal((src.match(/self\.postMessage\(/g) || []).length, 2, "postMessage only inside post()");
  assert.match(src, /secretGuard\.check\(msg\)/);
  assert.match(src, /SECRET_EXPORT_OPS = new Set\(\["export-phrase", "export-zephyr"\]\)/);
  // Boot and unlock never touch the library.
  const boot = src.slice(src.indexOf("  async boot(msg) {"), src.indexOf("  async boot(msg) {") + 3000);
  assert.ok(!/zephyrLib|zephyr-prefetch|zephyrOpen/.test(boot));
  assert.match(src, /proxyToWorker: true/);
  assert.match(src, /createScriptURL: \(u\) => \(zephyrWorkerUrl !== null && u === zephyrWorkerUrl \? u : null\)/);
});
