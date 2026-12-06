// SPDX-License-Identifier: AGPL-3.0-or-later
// The multi-wallet vault index (src/lib/wallets.js): legacy single-vault
// adoption, reconciliation with the records that really exist, names,
// selection and duplicate detection. And the streaming artifact reader
// (src/lib/progress.js): progress events, totals and the size cap.
import { test } from "node:test";
import assert from "node:assert/strict";
import { LEGACY_ID, MAX_NAME_CHARS, cleanName, defaultName, findByAddress, isWalletKey, newWalletId, pickWallet, publicIndex, reconcileIndex } from "../../src/lib/wallets.js";
import { assetEvent, readWithProgress } from "../../src/lib/progress.js";

const A = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const B = "4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo";

test("wallet keys and ids", () => {
  assert.equal(isWalletKey(LEGACY_ID), true);
  assert.equal(isWalletKey("w-0123456789abcdef"), true);
  for (const k of ["index", "endpoints", "w-0123", "w-0123456789ABCDEF", "w-0123456789abcdef0", "", null, 7]) assert.equal(isWalletKey(k), false, String(k));
  const id = newWalletId();
  assert.match(id, /^w-[0-9a-f]{16}$/);
  assert.notEqual(newWalletId(), id);
  assert.equal(newWalletId(() => new Uint8Array([0, 1, 2, 3, 0xfc, 0xfd, 0xfe, 0xff])), "w-00010203fcfdfeff");
});

test("a legacy single-vault store is adopted as Wallet 1 without an index", () => {
  const ix = reconcileIndex(null, ["main", "endpoints"]);
  assert.deepEqual(ix, {
    version: 1,
    wallets: [{ id: "main", name: "Wallet 1", address: null, kind: null, created_at: null, backed_up: null }],
    last_used: "main",
  });
  assert.deepEqual(reconcileIndex(null, ["endpoints"]), { version: 1, wallets: [], last_used: null });
});

test("reconciliation drops entries without a record and adopts records without an entry", () => {
  const raw = {
    wallets: [
      { id: "w-00000000000000aa", name: "Daily", address: A, kind: "mnemonic", created_at: 1, backed_up: true },
      { id: "w-00000000000000bb", name: "Gone", address: B, kind: "mnemonic", created_at: 2, backed_up: false },
      { id: "w-00000000000000aa", name: "Duplicate", address: A, kind: "mnemonic", created_at: 3, backed_up: true },
      { id: "index", name: "Not a wallet" },
      null,
    ],
    last_used: "w-00000000000000bb",
  };
  const ix = reconcileIndex(raw, ["w-00000000000000aa", "w-00000000000000cc", "main", "index", "endpoints"]);
  assert.deepEqual(
    ix.wallets.map((w) => [w.id, w.name]),
    [
      ["w-00000000000000aa", "Daily"],
      ["main", "Wallet 2"],
      ["w-00000000000000cc", "Wallet 3"],
    ],
  );
  // `last_used` named a dropped wallet: fall back to the first.
  assert.equal(ix.last_used, "w-00000000000000aa");
  assert.equal(reconcileIndex({ ...raw, last_used: "main" }, ["w-00000000000000aa", "main"]).last_used, "main");
});

test("entries are sanitized: names, addresses, kinds and the backup flag", () => {
  const ix = reconcileIndex(
    { wallets: [{ id: "main", name: "  a\u202eb\u0000  c  ", address: "not an address", kind: "evil", created_at: 1.5, backed_up: "yes" }] },
    ["main"],
  );
  assert.deepEqual(ix.wallets[0], { id: "main", name: "ab c", address: null, kind: null, created_at: null, backed_up: null });
});

test("names: cleaned, capped, defaults skip taken names", () => {
  assert.equal(cleanName("   "), null);
  assert.equal(cleanName(undefined), null);
  assert.equal(cleanName("Savings\n2026"), "Savings 2026");
  assert.equal([...cleanName("x".repeat(100))].length, MAX_NAME_CHARS);
  assert.equal(defaultName([]), "Wallet 1");
  assert.equal(defaultName([{ name: "Wallet 2" }]), "Wallet 3");
  assert.equal(defaultName([{ name: "Wallet 1" }, { name: "Mine" }]), "Wallet 3");
});

test("selection, duplicates and the public view", () => {
  const ix = reconcileIndex(
    {
      wallets: [
        { id: "w-00000000000000aa", name: "One", address: A, kind: "mnemonic", backed_up: true },
        { id: "w-00000000000000bb", name: "Two", address: B, kind: "external", backed_up: true },
      ],
      last_used: "w-00000000000000bb",
    },
    ["w-00000000000000aa", "w-00000000000000bb"],
  );
  assert.equal(pickWallet(ix).id, "w-00000000000000bb");
  assert.equal(pickWallet(ix, "w-00000000000000aa").name, "One");
  assert.throws(() => pickWallet(ix, "w-00000000000000cc"), /^Error: NO_VAULT: /);
  assert.throws(() => pickWallet(reconcileIndex(null, [])), /^Error: NO_VAULT: /);
  assert.equal(findByAddress(ix, B).name, "Two");
  assert.equal(findByAddress(ix, "11111111111111111111111111111111"), null);
  const pub = publicIndex(ix);
  pub.wallets[0].name = "changed";
  assert.equal(ix.wallets[0].name, "One");
});

function streamResponse(chunks, headers = {}) {
  const body = new ReadableStream({
    start(c) {
      for (const x of chunks) c.enqueue(x);
      c.close();
    },
  });
  return new Response(body, { headers });
}

test("readWithProgress: streams, reports loaded and total bytes, ends at 100 %", async () => {
  const chunks = [new Uint8Array(400).fill(1), new Uint8Array(300).fill(2), new Uint8Array(300).fill(3)];
  const events = [];
  let t = 0;
  const bytes = await readWithProgress(streamResponse(chunks), { totalBytes: 1000, intervalMs: 0, now: () => (t += 10), onProgress: (l, tot) => events.push([l, tot]) });
  assert.equal(bytes.length, 1000);
  assert.deepEqual([bytes[0], bytes[400], bytes[999]], [1, 2, 3]);
  assert.deepEqual(events, [
    [400, 1000],
    [700, 1000],
    [1000, 1000],
    [1000, 1000],
  ]);
});

test("readWithProgress: throttles events, falls back to Content-Length, then to the size read", async () => {
  const chunks = Array.from({ length: 10 }, () => new Uint8Array(10));
  const events = [];
  await readWithProgress(streamResponse(chunks, { "content-length": "100" }), { intervalMs: 1000, now: () => 0, onProgress: (l, tot) => events.push([l, tot]) });
  assert.deepEqual(events, [
    [10, 100],
    [100, 100],
  ]);
  const ev2 = [];
  await readWithProgress(streamResponse([new Uint8Array(7)]), { onProgress: (l, tot) => ev2.push([l, tot]) });
  assert.deepEqual(ev2.at(-1), [7, 7]);
});

test("readWithProgress: a body above the cap is refused", async () => {
  await assert.rejects(
    readWithProgress(streamResponse([new Uint8Array(60), new Uint8Array(60)]), { totalBytes: 100, maxBytes: 100 }),
    /DOWNLOAD: the artifact is larger than allowed/,
  );
});

test("assetEvent: the record the page renders", () => {
  assert.deepEqual(assetEvent("downloading", { loadedBytes: 5, totalBytes: 10 }), { state: "downloading", loadedBytes: 5, totalBytes: 10, cached: false, message: "" });
  assert.deepEqual(assetEvent("idle"), { state: "idle", loadedBytes: 0, totalBytes: null, cached: false, message: "" });
});
