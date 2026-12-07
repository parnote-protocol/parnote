// SPDX-License-Identifier: AGPL-3.0-or-later
// The vault store (src/lib/vault.js `createVaultStore`) over in-memory
// IndexedDB and OPFS doubles with real AES-GCM:
// - W-F1: a legacy unversioned v1 vault unlocks, is re-wrapped as v2 on disk
//   together with its anchor pin, and unlocks again (no second-unlock lockout);
// - W-F4: records and the `meta` anchor commit in one transaction before the
//   OPFS anchor; a crash between the two is tolerated and repaired;
// - W-F5: a missing or tampered v2 wallet index fails closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { SlotFile } from "../../src/lib/storage.js";
import { createVaultStore, parseAnchorBytes, verifyVaultEnvelope } from "../../src/lib/vault.js";
import { isWalletKey, pickWallet, reconcileIndex } from "../../src/lib/wallets.js";

const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");
const sha256Bytes = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const enc = new TextEncoder();
const dec = new TextDecoder();
const ADDR_A = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const ADDR_B = "4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo";
const ROLLBACK = /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: /;

class MemHandle {
  constructor() {
    this.data = new Uint8Array(0);
  }
  getSize() {
    return this.data.byteLength;
  }
  read(buf, { at }) {
    const n = Math.max(0, Math.min(buf.byteLength, this.data.byteLength - at));
    buf.set(this.data.subarray(at, at + n));
    return n;
  }
  write(buf, { at }) {
    const end = at + buf.byteLength;
    if (end > this.data.byteLength) {
      const grown = new Uint8Array(end);
      grown.set(this.data);
      this.data = grown;
    }
    this.data.set(buf, at);
    return buf.byteLength;
  }
  truncate(n) {
    this.data = n <= this.data.byteLength ? this.data.slice(0, n) : new Uint8Array(n);
  }
  flush() {}
}

/** One browser profile: IndexedDB `vault` + `meta`, the OPFS anchor slot
 *  file and the device key. `store(opts)` is one tab's vault store. */
async function profile() {
  const key = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const p = {
    key,
    vault: new Map(),
    meta: new Map(),
    sf: new SlotFile("vault-anchor.bin", new MemHandle(), new MemHandle(), sha256Bytes),
    log: [],
    failCommit: false,
    failOpfsWrite: false,
  };
  p.wrap = async (bytes, aad = null) => {
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const alg = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
    return { iv, ct: new Uint8Array(await webcrypto.subtle.encrypt(alg, key, bytes)) };
  };
  p.unwrap = async (rec, aad = null) => {
    const alg = aad ? { name: "AES-GCM", iv: rec.iv, additionalData: aad } : { name: "AES-GCM", iv: rec.iv };
    return new Uint8Array(await webcrypto.subtle.decrypt(alg, key, rec.ct));
  };
  p.store = ({ writer = true } = {}) =>
    createVaultStore({
      writer: () => writer,
      readOpfsAnchor: async () => p.sf.load(),
      opfsSlot: async () =>
        writer
          ? {
              load: () => p.sf.load(),
              write: (bytes) => {
                if (p.failOpfsWrite) throw new Error("crash: the tab died before the OPFS anchor write");
                p.log.push("opfs");
                p.sf.write(bytes);
              },
            }
          : null,
      readMetaAnchor: async () => (p.meta.has("vault-anchor") ? structuredClone(p.meta.get("vault-anchor")) : null),
      vaultGet: async (k) => (p.vault.has(k) ? structuredClone(p.vault.get(k)) : undefined),
      vaultKeys: async () => [...p.vault.keys()],
      commit: async (entries, anchor) => {
        assert.ok(writer, "a read-only tab never commits");
        if (p.failCommit) throw new Error("STORAGE: IndexedDB transaction aborted");
        // One transaction over both stores: all or nothing.
        for (const [k, v] of entries) p.vault.set(k, structuredClone(v));
        p.meta.set("vault-anchor", structuredClone(anchor));
        p.log.push(`idb:${entries.map((e) => e[0]).join(",")}+meta`);
      },
      wrap: p.wrap,
      unwrap: p.unwrap,
      sha256Hex,
      reconcileIndex,
      isWalletKey,
      pickWallet,
    });
  return p;
}

// The sealed vault double: the password check and the address it opens to.
const seal = (address, password) => enc.encode(JSON.stringify({ address, password }));
const opener = (password) => (bytes) => {
  const v = JSON.parse(dec.decode(bytes));
  if (v.password !== password) throw new Error("WRONG_PASSWORD: the password does not open this vault");
  return { address: v.address, kind: "mnemonic" };
};

/** A store written by a build before the v2 envelope: one unversioned
 *  `{ iv, ct }` record under the legacy key `main`, no index, no anchor. */
async function legacyProfile() {
  const p = await profile();
  p.vault.set("main", await p.wrap(seal(ADDR_A, "pw")));
  return p;
}

// ------------------------------------------------------------------ W-F1 --

test("W-F1: a legacy v1 vault unlocks, is upgraded to v2 on disk, and unlocks again", async () => {
  const p = await legacyProfile();
  const store = p.store();
  const first = await store.unlock(undefined, opener("pw"));
  assert.equal(first.entry.id, "main");
  assert.equal(first.entry.address, ADDR_A);
  assert.equal(first.upgraded, true);
  // On disk: a v2 envelope with vault_seq 1 and the address commitment,
  // written in the same transaction as the anchor pin (and the index).
  const rec = p.vault.get("main");
  assert.equal(rec.v, 2);
  assert.equal(rec.vault_seq, 1);
  assert.match(rec.address_commitment, /^[0-9a-f]{64}$/);
  assert.deepEqual(p.log, ["idb:main,index+meta", "opfs"], "IndexedDB (record + meta anchor) first, OPFS second");
  const pin = { vault_seq: 1, address_commitment: rec.address_commitment };
  assert.deepEqual(p.meta.get("vault-anchor").wallets.main, pin);
  assert.deepEqual(parseAnchorBytes(p.sf.load()).wallets.main, pin);
  // The v2 record authenticates its header: it no longer opens without AAD.
  await assert.rejects(p.unwrap(rec, null));
  // Second unlock (fresh store, as after a reload): succeeds, nothing to upgrade.
  const second = await p.store().unlock(undefined, opener("pw"));
  assert.equal(second.entry.address, ADDR_A);
  assert.equal(second.upgraded, false);
  // A third one too, and the v1 record can no longer be replayed.
  await p.store().unlock("main", opener("pw"));
  const anchor = await p.store().loadAnchor();
  assert.throws(() => verifyVaultEnvelope({ iv: rec.iv, ct: rec.ct }, "main", anchor), ROLLBACK);
});

test("W-F1: the anchor never pins a wallet whose stored record is still v1", async () => {
  // A failed upgrade transaction leaves the record v1 AND unpinned.
  const p = await legacyProfile();
  p.failCommit = true;
  const r = await p.store().unlock(undefined, opener("pw"));
  assert.equal(r.entry.address, ADDR_A, "the unlock stands");
  assert.equal(r.upgraded, false);
  assert.equal(p.vault.get("main").v, undefined, "still v1");
  assert.equal(p.meta.has("vault-anchor"), false);
  assert.deepEqual(parseAnchorBytes(p.sf.load()).wallets, {});
  p.failCommit = false;
  // The next unlock is not locked out and performs the upgrade.
  const again = await p.store().unlock(undefined, opener("pw"));
  assert.equal(again.upgraded, true);
  assert.equal(p.vault.get("main").v, 2);
  await p.store().unlock(undefined, opener("pw"));

  // A read-only tab writes nothing: the v1 record stays unpinned and opens again.
  const q = await legacyProfile();
  for (let i = 0; i < 2; i++) await q.store({ writer: false }).unlock(undefined, opener("pw"));
  assert.equal(q.vault.get("main").v, undefined);
  assert.equal(q.meta.size, 0);

  // A wrong password changes nothing on disk.
  const w = await legacyProfile();
  await assert.rejects(w.store().unlock(undefined, opener("nope")), /WRONG_PASSWORD/);
  assert.equal(w.vault.get("main").v, undefined);
  assert.equal(w.meta.size, 0);
  assert.deepEqual(w.log, []);
});

// ------------------------------------------------------------------ W-F4 --

test("W-F4: records and meta anchor commit atomically first; a crash before the OPFS write is tolerated and repaired", async () => {
  const p = await profile();
  const store = p.store();
  let index = reconcileIndex(null, []);
  index.wallets.push({ id: "w-00000000000000aa", name: "A", address: ADDR_A, kind: "mnemonic", created_at: 1, backed_up: true });
  await store.saveNewWallet(index, "w-00000000000000aa", seal(ADDR_A, "pw"), ADDR_A);
  assert.deepEqual(p.log, ["idb:w-00000000000000aa,index+meta", "opfs"]);

  // Crash after the IndexedDB commit, before the OPFS anchor write.
  p.failOpfsWrite = true;
  index = await store.loadIndex();
  index.wallets.push({ id: "w-00000000000000bb", name: "B", address: ADDR_B, kind: "mnemonic", created_at: 2, backed_up: true });
  await assert.rejects(p.store().saveNewWallet(index, "w-00000000000000bb", seal(ADDR_B, "pw"), ADDR_B), /crash/);
  p.failOpfsWrite = false;
  const opfsStale = parseAnchorBytes(p.sf.load());
  assert.equal(opfsStale.index_seq, 1, "the OPFS anchor is stale by one");
  assert.equal(opfsStale.wallets["w-00000000000000bb"], undefined);
  assert.equal(p.meta.get("vault-anchor").index_seq, 2);

  // After a reload: both wallets unlock, the index reads, and the writer
  // tab repairs the OPFS copy from the merged high-water anchor.
  const reloaded = p.store();
  const listed = await reloaded.loadIndex();
  assert.deepEqual(listed.wallets.map((w) => w.id), ["w-00000000000000aa", "w-00000000000000bb"]);
  assert.equal((await reloaded.unlock("w-00000000000000bb", opener("pw"))).entry.address, ADDR_B);
  assert.equal((await reloaded.unlock("w-00000000000000aa", opener("pw"))).entry.address, ADDR_A);
  const repaired = parseAnchorBytes(p.sf.load());
  assert.equal(repaired.index_seq, p.meta.get("vault-anchor").index_seq);
  assert.ok(repaired.wallets["w-00000000000000bb"], "the OPFS anchor caught up");

  // A failed IndexedDB transaction writes neither the records nor any anchor copy.
  const before = { opfs: p.sf.load(), meta: structuredClone(p.meta.get("vault-anchor")), keys: [...p.vault.keys()] };
  p.failCommit = true;
  await assert.rejects(p.store().saveIndex(await p.store().loadIndex()), /aborted/);
  assert.deepEqual(p.sf.load(), before.opfs);
  assert.deepEqual(p.meta.get("vault-anchor"), before.meta);
  assert.deepEqual([...p.vault.keys()], before.keys);
});

test("W-F4: the OPFS anchor never moves backwards, even from a stale caller", async () => {
  const p = await profile();
  const store = p.store();
  const index = reconcileIndex(null, []);
  index.wallets.push({ id: "w-00000000000000aa", name: "A", address: ADDR_A, kind: "mnemonic", created_at: 1, backed_up: true });
  await store.saveNewWallet(index, "w-00000000000000aa", seal(ADDR_A, "pw"), ADDR_A);
  const stale = await store.loadAnchor();
  await store.saveIndex(await store.loadIndex());
  await store.saveIndex(await store.loadIndex());
  assert.equal(parseAnchorBytes(p.sf.load()).index_seq, 3);
  await store.commit([], stale);
  assert.equal(parseAnchorBytes(p.sf.load()).index_seq, 3, "merged by high-water mark");
});

// ------------------------------------------------------------------ W-F5 --

async function twoWalletProfile() {
  const p = await profile();
  const store = p.store();
  let index = reconcileIndex(null, []);
  index.wallets.push({ id: "w-00000000000000aa", name: "A", address: ADDR_A, kind: "mnemonic", created_at: 1, backed_up: true });
  await store.saveNewWallet(index, "w-00000000000000aa", seal(ADDR_A, "pw"), ADDR_A);
  index = await store.loadIndex();
  index.wallets.push({ id: "w-00000000000000bb", name: "B", address: ADDR_B, kind: "mnemonic", created_at: 2, backed_up: true });
  await store.saveNewWallet(index, "w-00000000000000bb", seal(ADDR_B, "pw"), ADDR_B);
  return p;
}

test("W-F5: a missing wallet index fails closed once the anchor records one", async () => {
  const p = await twoWalletProfile();
  assert.equal((await p.store().loadIndex()).wallets.length, 2);
  p.vault.delete("index");
  await assert.rejects(p.store().loadIndex(), /VAULT_ROLLBACK_OR_SWAP_DETECTED: the wallet index is missing/);
  await assert.rejects(p.store().unlock(undefined, opener("pw")), /VAULT_ROLLBACK_OR_SWAP_DETECTED/);
  // Deleting one record as well still fails closed.
  p.vault.delete("w-00000000000000bb");
  await assert.rejects(p.store().loadIndex(), /VAULT_ROLLBACK_OR_SWAP_DETECTED: the wallet index is missing/);
  // IndexedDB wiped from outside while the OPFS anchor survived: no record is
  // left to roll back to, so the store loads as empty (seed-only recovery).
  p.vault.clear();
  p.meta.clear();
  assert.equal(parseAnchorBytes(p.sf.load()).index_seq, 2);
  assert.deepEqual((await p.store().loadIndex()).wallets, []);
  // Before any anchor exists (a legacy store) a missing index is adopted.
  const legacy = await legacyProfile();
  assert.deepEqual((await legacy.store().loadIndex()).wallets.map((w) => w.id), ["main"]);
});

test("W-F5: a tampered v2 index fails AES-GCM authentication and fails closed", async () => {
  // A forged header (vault_seq raised past the anchor) no longer matches the AAD.
  const p = await twoWalletProfile();
  const rec = p.vault.get("index");
  p.vault.set("index", { ...rec, vault_seq: rec.vault_seq + 5 });
  await assert.rejects(p.store().loadIndex(), /VAULT_ROLLBACK_OR_SWAP_DETECTED: wallet index authentication failed/);
  // A flipped ciphertext byte too.
  const q = await twoWalletProfile();
  const r2 = q.vault.get("index");
  const ct = new Uint8Array(r2.ct);
  ct[0] ^= 1;
  q.vault.set("index", { ...r2, ct });
  await assert.rejects(q.store().loadIndex(), /VAULT_ROLLBACK_OR_SWAP_DETECTED: wallet index authentication failed/);
  // An index from another wallet profile (another device key) as well.
  const other = await twoWalletProfile();
  q.vault.set("index", other.vault.get("index"));
  await assert.rejects(q.store().loadIndex(), /VAULT_ROLLBACK_OR_SWAP_DETECTED/);
  // An unreadable unversioned legacy index (no anchor) is still rebuilt from the records.
  const legacy = await legacyProfile();
  legacy.vault.set("index", { iv: new Uint8Array(12), ct: new Uint8Array(32) });
  assert.deepEqual((await legacy.store().loadIndex()).wallets.map((w) => w.id), ["main"]);
});
