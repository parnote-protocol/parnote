// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: the dedicated wallet Worker.
//
// Every secret lives here and nowhere else: the recovery phrase, the 64-byte
// root and every derived key stay inside `parnote-sdk-wasm` (Rust memory);
// the vault's WebCrypto device key is non-extractable; RPC tokens are kept in
// the vault store, wrapped by the same device key. The page receives public
// data and signatures only, plus the recovery phrase on an explicit export
// after password re-authentication (never copied to the clipboard), and,
// for the encrypted wallet file export only, authenticated ciphertext bytes.
//
// The Worker is single-threaded. Jobs run one at a time in two priority
// lanes (lib/jobs.js): user operations (shield, transfer, unshield, swap
// steps) always run before cooperative wallet-sync slices and faucet
// proof-of-work chunks. The inactivity auto-lock is itself a queued job,
// never a timer callback beside a job, and background work never holds it
// off. A lock request aborts every in-flight asynchronous request at once.
//
// Swaps (W-2) run here too: `parnote-sdk-wasm`'s swap session steps the
// shared mobile engine (Solana side inside each step), and this Worker runs
// the Zephyr side (lock observation, lock transfer, joint sweep) in its own
// Worker tree. Every swap step is a queued job; the joint and view keys stay
// in this Worker under the secret guard.

import init, * as sdk from "./pkg/parnote_sdk_wasm.js";
import { TransactWitness } from "./lib/witness.js";
import { createAutoLock, createScheduler, executeSyncSlice } from "./lib/jobs.js";
import { SlotFile, pickSlots, readAll, walAppendVerified } from "./lib/storage.js";
import { MAX_WALLETS, cleanName, defaultName, findByAddress, isWalletKey, newWalletId, pickWallet, publicIndex, reconcileIndex } from "./lib/wallets.js";
import { assetEvent, readWithProgress } from "./lib/progress.js";
import { verifyBuildFeatures } from "./lib/build.js";
import { DEVNET_RESTORE_HEIGHT, balanceView, createLazy, createSecretGuard, createZephyrSession, tickerOf, verifyDigest, zephyrIdle } from "./lib/zephyr.js";
import { VAULT_ANCHOR_META_KEY, VAULT_ANCHOR_SLOT, createVaultStore } from "./lib/vault.js";
import { createSwapDriver, observeTarget, priceBoundsArg, swapView } from "./lib/swap.js";

// Replaced by the build (scripts/build.mjs); a missing value fails closed.
const BUILD = {
  wasmUrl: "__PARNOTE_WASM_URL__",
  wasmSri: "__PARNOTE_WASM_SRI__",
  features: "__PARNOTE_FEATURES__",
  // The pinned browser Zephyr wallet library (scripts/zephyr-ts.mjs), loaded
  // lazily: never at boot or unlock, only when the Swap flow asks for it.
  zephyrTsPath: "__PARNOTE_ZEPHYR_TS_PATH__",
  zephyrTsSri: "__PARNOTE_ZEPHYR_TS_SRI__",
  zephyrTsSha256: "__PARNOTE_ZEPHYR_TS_SHA256__",
  zephyrWorkerPath: "__PARNOTE_ZEPHYR_WORKER_PATH__",
  zephyrWorkerSri: "__PARNOTE_ZEPHYR_WORKER_SRI__",
  zephyrWorkerSha256: "__PARNOTE_ZEPHYR_WORKER_SHA256__",
  zephyrWasmPath: "__PARNOTE_ZEPHYR_WASM_PATH__",
  zephyrWasmSha256: "__PARNOTE_ZEPHYR_WASM_SHA256__",
  zephyrTsVersion: "__PARNOTE_ZEPHYR_TS_VERSION__",
};

const DB_NAME = "parnote-wallet";
const DB_VERSION = 1;
const WRITER_LOCK = "parnote-wallet-writer";
const MIN_AUTOLOCK_S = 5;
const MAX_AUTOLOCK_S = 3600;
const DEFAULT_AUTOLOCK_S = 300;
const HTTP_TIMEOUT_MS = 20000;
const SYNC_HTTP_TIMEOUT_MS = 8000;
const STATE_KEYS = ["burned-keys", "key-allocator", "swaps"];
const DEAD_STATUSES = new Set([401, 403, 410]);
// Transient: backed off and retried, never a permanent leg revocation.
const TRANSIENT_STATUSES = new Set([429, 500, 502, 503, 504]);
const MAX_WALLET_FILE_BYTES = 65536;
const LOOPBACK_SERVICE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//;
// `asset_status` values of a maker quote (`spec/MAKER_API.md`, Section 4.1).
const ASSET_STATUSES = new Set(["OK", "RESERVE_RATIO_WIDENED", "UNAVAILABLE"]);
// Large artifacts whose download the page shows with a progress indicator
// (`asset` messages). The key is the indicator name the page uses.
const TRACKED_ASSETS = { "prover/transact_pk.ark": "prover" };
const ARTIFACT_CACHE = "parnote-artifacts-v1";
// The library fetches its WebAssembly module from this URL; the Worker
// answers it from the bytes it verified itself (`zephyrFetch`), so the module
// is downloaded once, with progress, and checked before it is compiled. The
// `.invalid` host never resolves: without the staged bytes the fetch fails.
const ZEPHYR_WASM_SHIM_URL = "https://zephyr-wasm.parnote.invalid/zephyr.wasm";
// Operations whose reply carries a secret on the user's explicit request
// (after password re-authentication); every other message passes the guard.
const SECRET_EXPORT_OPS = new Set(["export-phrase", "export-zephyr"]);

const state = {
  ready: false,
  e2eBuild: false,
  manifestBytes: null,
  manifestSig: null,
  manifest: null,
  profile: null,
  writer: false,
  persisted: false,
  opfs: false,
  idbStrict: null,
  ephemeralReason: null,
  wallet: null,
  walletAddr: null,
  // The vault record id of the unlocked wallet (multi-wallet vault).
  walletId: null,
  client: null,
  witnessModule: null,
  witness: null,
  proverLoaded: false,
  endpoints: [],
  liveEndpoints: [],
  gate: null,
  gateDirty: false,
  oraclePrev: null,
  autoLockS: DEFAULT_AUTOLOCK_S,
  lastActivity: Date.now(),
  secretInFlight: false,
  // Wallet file export / import holds (auto-lock never fires mid-scrypt).
  secretHolds: 0,
  syncing: false,
  inSyncSlice: false,
  // Aborts every in-flight asynchronous request on lock.
  net: new AbortController(),
  lockEpoch: 0,
  opfsHandles: new Map(),
  slotFiles: new Map(),
  memState: new Map(),
  walBroken: new Set(),
  wtnsToWipe: [],
  // Download state of the tracked large artifacts (`TRACKED_ASSETS`).
  assets: { prover: assetEvent("idle") },
  // One in-flight download per artifact path (a prefetch and a spend share it).
  artifactInflight: new Map(),
  // Inline step of the running shielded spend: "download", "prove", "submit".
  spendStage: null,
  // The browser Zephyr wallet (W-1): public view only; the wallet object
  // and its keys never leave this Worker.
  zephyr: zephyrIdle(),
  // Verified bytes of the pinned zephyr.wasm, served to the library through
  // ZEPHYR_WASM_SHIM_URL (public code, not a secret).
  zephyrWasm: null,
  // e2e-local only: the loopback mock Zephyr chain of the swap suite, and a
  // device clock offset (the sweep jitter of the engine is minutes long).
  zmock: null,
  clockOffsetS: 0,
};
state.assets.zephyr = assetEvent("idle");

/** Secrets currently held in this Worker's JavaScript heap (the Zephyr
 *  private spend key while the browser Zephyr wallet is open). No message
 *  the Worker posts may contain one (`post`). */
const secretGuard = createSecretGuard();

// ------------------------------------------------------------- messaging --

function post(type, payload, { allowSecret = false } = {}) {
  const msg = { type, ...payload };
  if (!allowSecret) {
    try {
      secretGuard.check(msg);
    } catch (e) {
      // Fail closed: the message is replaced, never posted.
      const safe = { type: type === "reply" ? "reply" : "error", code: "SECRET_LEAK", message: errText(e) };
      if (type === "reply") Object.assign(safe, { id: payload.id, ok: false });
      self.postMessage(safe);
      return;
    }
  }
  self.postMessage(msg);
}

let autoLock = null;

const jobs = createScheduler({
  onError: (e) => post("error", { message: errText(e) }),
  onActivity: () => {
    state.lastActivity = Date.now();
  },
  onBeforeBackground: () => autoLock && autoLock.lockIfDue(),
  onAfterBackground: () => autoLock && autoLock.lockIfDue(),
});

function schedule(job, priority = "high") {
  jobs.schedule(job, priority);
}

function errText(e) {
  if (!e) return "unknown error";
  return String(e.message || e);
}

function errCode(e) {
  const m = /^([A-Z_]{3,}): /.exec(errText(e));
  return m ? m[1] : "ERROR";
}

self.onmessage = (ev) => {
  const msg = ev.data || {};
  const { id, op } = msg;
  if (op === "activity") {
    state.lastActivity = Date.now();
    return;
  }
  // A lock request cancels in-flight asynchronous requests (probes, balance
  // reads, oracle, maker, faucet) at once; the lock itself still runs as a
  // queued job, right after the job in progress.
  if (op === "lock") abortNetwork();
  const handler = Object.prototype.hasOwnProperty.call(HANDLERS, op) ? HANDLERS[op] : null;
  const reply = (ok, data) => post("reply", { id, ok, ...data }, { allowSecret: ok && SECRET_EXPORT_OPS.has(op) });
  if (!handler) {
    reply(false, { code: "UNKNOWN_OP", message: `UNKNOWN_OP: unknown operation ${op}` });
    return;
  }
  const run = async () => {
    try {
      applyGate();
      const data = await handler(msg);
      reply(true, { data: data === undefined ? null : data });
    } catch (e) {
      reply(false, { code: errCode(e), message: errText(e) });
    }
  };
  // A detached handler only orchestrates: every step it awaits is its own
  // queued job (`step()`), so it never holds the queue.
  if (handler.detached) run();
  else {
    const priority = handler.priority || "high";
    // User operations count as activity; background ("low") jobs and the
    // handlers marked `activity: false` (auto-connect) never do.
    jobs.schedule(run, priority, { activity: handler.activity === undefined ? priority === "high" : !!handler.activity });
  }
};

/** Runs `fn` as its own queued job and resolves with its result. */
function step(fn, priority = "low") {
  return new Promise((resolve, reject) => {
    jobs.schedule(
      async () => {
        try {
          resolve(await fn());
        } catch (e) {
          reject(e);
        }
      },
      priority,
      { activity: false },
    );
  });
}

function netSignal() {
  return state.net.signal;
}

function abortNetwork() {
  state.net.abort();
  state.net = new AbortController();
}

/** Holds the auto-lock off while a password-derived key is being computed. */
async function withSecretHold(fn) {
  state.secretHolds++;
  try {
    return await fn();
  } finally {
    state.secretHolds--;
  }
}

// -------------------------------------------------------------- integrity --

async function sriFetch(url, integrity) {
  if (!integrity || integrity.startsWith("__")) throw new Error("INTEGRITY: missing build integrity value");
  const r = await fetch(url, { integrity, cache: "no-cache", credentials: "omit" });
  if (!r.ok) throw new Error(`INTEGRITY: ${url} answered ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
}

/** Records and posts the state of a tracked artifact (the page's red /
 *  amber / green indicator). */
function setAsset(name, ev) {
  if (!name) return;
  state.assets[name] = ev;
  post("asset", { name, ...ev });
}

/** Loads a large artifact through the Cache API, verifying its SHA-256
 *  against the signed manifest on every load (cache hits included). A
 *  tracked artifact streams its download (`ReadableStream`) and reports its
 *  progress; concurrent loads of one path share a single download. */
function artifact(path) {
  const inflight = state.artifactInflight.get(path);
  if (inflight) return inflight;
  const p = loadArtifact(path).finally(() => state.artifactInflight.delete(path));
  state.artifactInflight.set(path, p);
  return p;
}

async function loadArtifact(path) {
  const entry = state.manifest.files[path];
  if (!entry) throw new Error(`MANIFEST: ${path} is not in the signed manifest`);
  const tracked = TRACKED_ASSETS[path] || null;
  const total = Number.isSafeInteger(entry.bytes) ? entry.bytes : null;
  const url = `${path}?v=${entry.sha256.slice(0, 16)}`;
  let bytes = null;
  let cache = null;
  try {
    cache = await caches.open(ARTIFACT_CACHE);
    const hit = await cache.match(url);
    if (hit) bytes = new Uint8Array(await hit.arrayBuffer());
  } catch (_) {
    cache = null;
  }
  if (bytes) {
    try {
      sdk.checkArtifact(state.manifestBytes, state.manifestSig, path, bytes);
      setAsset(tracked, assetEvent("ready", { loadedBytes: bytes.length, totalBytes: bytes.length, cached: true }));
      return { bytes, cached: true };
    } catch (e) {
      // A tampered or stale cache entry is discarded and fetched again.
      post("integrity", { path, message: errText(e) });
      if (cache) await cache.delete(url);
    }
  }
  try {
    setAsset(tracked, assetEvent("downloading", { loadedBytes: 0, totalBytes: total }));
    const r = await fetch(url, { cache: "no-cache", credentials: "omit" });
    if (!r.ok) throw new Error(`MANIFEST: ${path} answered ${r.status}`);
    bytes = await readWithProgress(r, {
      totalBytes: total,
      maxBytes: total ? total : undefined,
      onProgress: (loaded, t) => setAsset(tracked, assetEvent("downloading", { loadedBytes: loaded, totalBytes: t })),
    });
    sdk.checkArtifact(state.manifestBytes, state.manifestSig, path, bytes);
  } catch (e) {
    setAsset(tracked, assetEvent("error", { totalBytes: total, message: errText(e) }));
    throw e;
  }
  let cached = false;
  if (cache) {
    try {
      await cache.put(url, new Response(bytes, { headers: { "content-type": "application/octet-stream" } }));
      cached = true;
    } catch (_) {
      /* quota: keep going without caching */
    }
  }
  setAsset(tracked, assetEvent("ready", { loadedBytes: bytes.length, totalBytes: bytes.length, cached }));
  return { bytes, cached: false };
}

/** At boot: is the proving key already in the Cache API? Only presence is
 *  checked here; the bytes are verified against the manifest on use. */
async function probeCachedAssets() {
  for (const [path, name] of Object.entries(TRACKED_ASSETS)) {
    const entry = state.manifest.files[path];
    if (!entry) continue;
    try {
      const cache = await caches.open(ARTIFACT_CACHE);
      const hit = await cache.match(`${path}?v=${entry.sha256.slice(0, 16)}`);
      state.assets[name] = hit ? assetEvent("ready", { loadedBytes: entry.bytes, totalBytes: entry.bytes, cached: true }) : assetEvent("idle", { totalBytes: entry.bytes });
    } catch (_) {
      state.assets[name] = assetEvent("idle", { totalBytes: entry.bytes });
    }
  }
}

// --------------------------------------------------------------- storage --

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("vault")) db.createObjectStore("vault");
      if (!db.objectStoreNames.contains("meta")) db.createObjectStore("meta");
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(store, key) {
  const db = await idb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const rq = tx.objectStore(store).get(key);
      rq.onsuccess = () => resolve(rq.result);
      rq.onerror = () => reject(rq.error);
    });
  } finally {
    db.close();
  }
}

/** A read-write transaction that asks for `durability: "strict"` and
 *  records whether the browser actually granted it (`state.idbStrict`,
 *  reported by `status()` and listed as a swap blocker when false). */
function strictTx(db, store) {
  let tx;
  try {
    tx = db.transaction(store, "readwrite", { durability: "strict" });
  } catch (_) {
    tx = db.transaction(store, "readwrite");
  }
  if (tx.durability === "strict") {
    if (state.idbStrict === null) state.idbStrict = true;
  } else {
    state.idbStrict = false;
  }
  return tx;
}

/** Durable write: a strict-durability transaction, then an independent
 *  read-back. */
async function idbPut(store, key, value, compare) {
  const db = await idb();
  try {
    await new Promise((resolve, reject) => {
      const tx = strictTx(db, store);
      tx.objectStore(store).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error("STORAGE: IndexedDB write failed"));
      tx.onabort = () => reject(tx.error || new Error("STORAGE: IndexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
  const back = await idbGet(store, key);
  if (compare && !compare(back)) throw new Error("STORAGE: read-back after a strict write did not match");
}

async function idbDelete(store, key) {
  const db = await idb();
  try {
    await new Promise((resolve, reject) => {
      const tx = strictTx(db, store);
      tx.objectStore(store).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error("STORAGE: IndexedDB delete failed"));
      tx.onabort = () => reject(tx.error || new Error("STORAGE: IndexedDB delete aborted"));
    });
  } finally {
    db.close();
  }
}

/** Every key of a store (one read-only transaction). */
async function idbKeys(store) {
  const db = await idb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const rq = tx.objectStore(store).getAllKeys();
      rq.onsuccess = () => resolve(rq.result || []);
      rq.onerror = () => reject(rq.error);
    });
  } finally {
    db.close();
  }
}

function sameBytes(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
  return true;
}

/** The non-extractable AES-GCM device key (created once, kept in IndexedDB). */
async function deviceKey() {
  let key = await idbGet("meta", "device-key");
  if (!key) {
    key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await idbPut("meta", "device-key", key, (b) => !!b);
  }
  if (key.extractable) throw new Error("STORAGE: the device key must be non-extractable");
  return key;
}

async function wrap(bytes, aad = null) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const alg = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
  const ct = await crypto.subtle.encrypt(alg, await deviceKey(), bytes);
  return { iv, ct: new Uint8Array(ct) };
}

async function unwrap(rec, aad = null) {
  const alg = aad ? { name: "AES-GCM", iv: rec.iv, additionalData: aad } : { name: "AES-GCM", iv: rec.iv };
  const pt = await crypto.subtle.decrypt(alg, await deviceKey(), rec.ct);
  return new Uint8Array(pt);
}

const sameRecord = (b, rec) =>
  !!b &&
  sameBytes(b.ct, rec.ct) &&
  sameBytes(b.iv, rec.iv) &&
  b.v === rec.v &&
  b.vault_seq === rec.vault_seq &&
  b.address_commitment === rec.address_commitment;

/** The OPFS copy of the monotonic vault anchor (bytes, or null). The
 *  writer tab reads its `SlotFile`; a read-only tab reads both slots
 *  without taking the write lock. */
async function readOpfsAnchor() {
  if (!state.opfs) return null;
  if (state.writer) return (await openSlotFile(VAULT_ANCHOR_SLOT)).load();
  const dir = await navigator.storage.getDirectory();
  const bytesOf = async (name) => {
    try {
      return new Uint8Array(await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer());
    } catch (_) {
      return new Uint8Array(0);
    }
  };
  const picked = pickSlots(VAULT_ANCHOR_SLOT, await bytesOf(`${VAULT_ANCHOR_SLOT}.a`), await bytesOf(`${VAULT_ANCHOR_SLOT}.b`), sha256Bytes);
  return picked.exists ? picked.payload : null;
}

/** Vault records and the `meta` anchor in ONE strict-durability IndexedDB
 *  transaction over both stores (all or nothing), then an independent
 *  read-back of each. */
async function idbCommitVault(entries, anchor) {
  requireWriter();
  const db = await idb();
  try {
    await new Promise((resolve, reject) => {
      const tx = strictTx(db, ["vault", "meta"]);
      const vault = tx.objectStore("vault");
      for (const [key, value] of entries) vault.put(value, key);
      tx.objectStore("meta").put(anchor, VAULT_ANCHOR_META_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error("STORAGE: IndexedDB write failed"));
      tx.onabort = () => reject(tx.error || new Error("STORAGE: IndexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
  for (const [key, value] of entries) {
    if (!sameRecord(await idbGet("vault", key), value)) throw new Error("STORAGE: read-back after a strict write did not match");
  }
  const back = await idbGet("meta", VAULT_ANCHOR_META_KEY);
  if (!back || back.index_seq !== anchor.index_seq) throw new Error("STORAGE: read-back after a strict write did not match");
}

/** The vault store (lib/vault.js): IndexedDB records and `meta` anchor are
 *  committed first, the OPFS anchor second; the two anchor copies are merged
 *  by high-water mark on every load. */
const vaultStore = createVaultStore({
  writer: () => state.writer,
  readOpfsAnchor,
  opfsSlot: async () => (state.writer && state.opfs ? openSlotFile(VAULT_ANCHOR_SLOT) : null),
  readMetaAnchor: () => idbGet("meta", VAULT_ANCHOR_META_KEY).catch(() => null),
  vaultGet: (key) => idbGet("vault", key),
  vaultKeys: () => idbKeys("vault"),
  commit: idbCommitVault,
  wrap,
  unwrap,
  sha256Hex: (b) => sdk.sha256Hex(b),
  reconcileIndex,
  isWalletKey,
  pickWallet,
});

/** The wallet index, reconciled with the wallet records that really exist
 *  (lib/wallets.js). A legacy single-vault store (key `main`) is adopted as
 *  "Wallet 1"; nothing is written until the next wallet change. */
function loadIndex(anchor) {
  return vaultStore.loadIndex(anchor);
}

async function saveIndex(index, anchor) {
  requireWriter();
  await vaultStore.saveIndex(index, anchor);
}

/** Stores a new wallet record (v2 authenticated envelope), the index
 *  listing it and the anchor pinning both in one IndexedDB transaction,
 *  then the OPFS anchor. */
async function saveNewWallet(index, id, sealed, address) {
  requireWriter();
  await vaultStore.saveNewWallet(index, id, sealed, address);
}

async function saveEndpoints(list) {
  const bytes = new TextEncoder().encode(JSON.stringify(list));
  const rec = await wrap(bytes);
  await idbPut("vault", "endpoints", rec, (b) => b && sameBytes(b.ct, rec.ct));
}

async function loadEndpoints() {
  const rec = await idbGet("vault", "endpoints");
  if (!rec) return null;
  return JSON.parse(new TextDecoder().decode(await unwrap(rec)));
}

// OPFS synchronous access handles: the WAL logs, their head commitments and
// the wallet state files (burned keys, swap key allocator). Handles take an
// exclusive per-file lock, so a second tab can never open them for writing.
// Heads and state files are two-slot atomic files (lib/storage.js).

function sha256Bytes(bytes) {
  const hex = sdk.sha256Hex(bytes);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

async function opfsOpen(name) {
  if (state.opfsHandles.has(name)) return state.opfsHandles.get(name);
  const dir = await navigator.storage.getDirectory();
  const fh = await dir.getFileHandle(name, { create: true });
  const h = await fh.createSyncAccessHandle();
  state.opfsHandles.set(name, h);
  return h;
}

function opfsHandle(name) {
  const h = state.opfsHandles.get(name);
  if (!h) throw new Error(`STORAGE: ${name} is not open (read-only tab or ephemeral storage)`);
  return h;
}

function opfsClose(name) {
  const h = state.opfsHandles.get(name);
  if (h) {
    try {
      h.close();
    } catch (_) {
      /* closed */
    }
  }
  state.opfsHandles.delete(name);
}

async function openSlotFile(name) {
  if (state.slotFiles.has(name)) return state.slotFiles.get(name);
  const a = await opfsOpen(`${name}.a`);
  const b = await opfsOpen(`${name}.b`);
  const sf = new SlotFile(name, a, b, sha256Bytes);
  sf.current(); // fail closed at open time on a corrupt pair
  state.slotFiles.set(name, sf);
  return sf;
}

function slotFile(name) {
  const sf = state.slotFiles.get(name);
  if (!sf) throw new Error(`STORAGE: ${name} is not open (read-only tab or ephemeral storage)`);
  return sf;
}

function closeSlotFile(name) {
  state.slotFiles.delete(name);
  opfsClose(`${name}.a`);
  opfsClose(`${name}.b`);
}

/** Wallet state files are namespaced by the wallet's Solana address, so a
 *  replaced or second wallet never inherits another wallet's burned keys or
 *  swap key allocator. */
function stateName(key) {
  if (!state.walletAddr) throw new Error("LOCKED: unlock the wallet first");
  return `state-${key}-${state.walletAddr}.bin`;
}

const pendingWal = new Map();

const walName = (id) => `wal-${id}.log`;
const probeName = (id) => `probe-${id}.log`;

async function openWal(swapId) {
  await opfsOpen(walName(swapId));
  await openSlotFile(`head-${swapId}.bin`);
}

async function probeStorage() {
  try {
    state.persisted = !!(navigator.storage && (await navigator.storage.persisted()));
  } catch (_) {
    state.persisted = false;
  }
  try {
    const dir = await navigator.storage.getDirectory();
    const fh = await dir.getFileHandle("probe.bin", { create: true });
    if (typeof fh.createSyncAccessHandle !== "function") throw new Error("no sync access handles");
    const h = await fh.createSyncAccessHandle();
    h.close();
    state.opfs = true;
    state.ephemeralReason = null;
  } catch (e) {
    state.opfs = false;
    state.ephemeralReason = `private or ephemeral storage: ${errText(e)}`;
  }
  try {
    await idbPut("meta", "durability-probe", 1, (b) => b === 1);
  } catch (_) {
    state.idbStrict = false;
  }
}

// ------------------------------------------------------------ host object --

/** A leg answered 401 / 403 / 410 (revoked or invalid token): it is dead
 *  now, not at the next manual re-check. The quorum gate is recomputed at
 *  once and the page is told, so spend and swap controls disable
 *  immediately. Called from inside Rust calls (synchronous XHR), so the
 *  client's own gate is refreshed only after the current call returns
 *  (`applyGate`). */
function legDied(url, status) {
  const leg = state.liveEndpoints.find((l) => url === l.url || url.startsWith(`${l.url.replace(/\/+$/, "")}/`));
  if (!leg) return false;
  state.liveEndpoints = state.liveEndpoints.filter((l) => l !== leg);
  const e = state.endpoints.find((x) => x.url === leg.url);
  if (e) e.status = deadText(status);
  state.gate = JSON.parse(sdk.quorumGate(JSON.stringify(state.liveEndpoints)));
  state.gateDirty = true;
  post("quorum", { endpoints: publicEndpoints(), gate: state.gate, dead: leg.url, status });
  return true;
}

function deadText(status) {
  return status === 410 ? "gone (410): token revoked or expired" : `refused (${status}): token missing or invalid`;
}

/** Pushes the Worker's live-leg view into the client (outside any Rust
 *  call, so the client is not borrowed). */
function applyGate() {
  if (state.gateDirty && state.client) {
    state.client.setLiveEndpoints(JSON.stringify(state.liveEndpoints));
  }
  state.gateDirty = false;
}

// The SDK's router keeps a token bucket per leg (80 % of `rps_cap`) and, in
// the browser, cannot wait for it (its futures complete on first poll): an
// empty bucket skips the leg, and a quorum read then fails. Fast legs drain
// it within one sync slice. The host therefore mirrors each leg's bucket a
// little more conservatively (slower refill, one token less) and, after
// every request, waits until the router's next attempt on that leg is
// guaranteed a token. The mirror is never ahead of the router's bucket, so
// "mirror >= 1 token" implies "router >= 1 token".
const legBuckets = new Map();

function legFor(url) {
  return state.endpoints.find((e) => url === e.url || url.startsWith(`${e.url.replace(/\/+$/, "")}/`)) || null;
}

function paceLeg(url) {
  const e = legFor(url);
  if (!e) return;
  const cap = e.rps_cap || 25;
  let b = legBuckets.get(e.url);
  const now = performance.now();
  if (!b) {
    const capacity = Math.max(1, Math.floor(Math.max(0.8 * cap, 1)) - 1);
    b = { capacity, perMs: (0.75 * cap) / 1000, tokens: capacity, last: now };
    legBuckets.set(e.url, b);
  }
  const refill = (t) => {
    b.tokens = Math.min(b.capacity, b.tokens + (t - b.last) * b.perMs);
    b.last = t;
  };
  refill(now);
  b.tokens -= 1;
  // A dedicated Worker may block (synchronous XHR already does); without
  // cross-origin isolation there is no Atomics.wait, so this spins briefly
  // (at most one refill interval, about 53 ms at the default rps_cap).
  for (let t = performance.now(); (refill(t), b.tokens < 1); t = performance.now()) {
    /* wait for the next token */
  }
}

/** Inline step of the running spend, posted to the page while the Worker is
 *  inside the synchronous Rust call (postMessage needs no yield). */
function spendStep(stage) {
  if (state.spendStage === null || state.spendStage === stage) return;
  state.spendStage = stage;
  post("progress", { what: "step", step: stage });
}

const SEND_TX = new TextEncoder().encode('"sendTransaction"');

function bodyHas(body, needle) {
  if (!body || body.length < needle.length || body.length > 262144) return false;
  outer: for (let i = 0; i + needle.length <= body.length; i++) {
    for (let j = 0; j < needle.length; j++) if (body[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

function xhr(method, url, headers, body) {
  // Never issue a blocking sync XHR once the inactivity auto-lock is due.
  if (state.inSyncSlice && autoLock && autoLock.isDue()) {
    throw new Error("LOCKED: inactivity auto-lock deadline reached during sync");
  }
  const isSendTx = method === "POST" && bodyHas(body, SEND_TX);
  // The first `sendTransaction` after the proof marks the submission step.
  if (state.spendStage === "prove" && isSendTx) spendStep("submit");
  const x = new XMLHttpRequest();
  x.open(method, url, false);
  x.responseType = "arraybuffer";
  x.timeout = state.inSyncSlice && !isSendTx ? SYNC_HTTP_TIMEOUT_MS : HTTP_TIMEOUT_MS;
  for (const [k, v] of headers) x.setRequestHeader(k, v);
  try {
    x.send(body || null);
  } finally {
    paceLeg(url);
  }
  if (DEAD_STATUSES.has(x.status)) legDied(url, x.status);
  const ra = x.getResponseHeader("Retry-After");
  return {
    status: x.status,
    retryAfterS: ra && /^\d+$/.test(ra.trim()) ? Number(ra.trim()) : null,
    body: new Uint8Array(x.response || new ArrayBuffer(0)),
  };
}

function walSyncNamed(name) {
  if (state.walBroken.has(name)) throw new Error(`WAL_IO: ${name} failed earlier; this swap log is closed`);
  const h = opfsHandle(name);
  try {
    walAppendVerified(h, pendingWal.get(name) || [], name);
  } catch (e) {
    state.walBroken.add(name);
    throw e;
  }
  // Cleared only after a verified sync.
  pendingWal.set(name, []);
}

function makeHost(logName = walName) {
  const t0 = performance.now();
  return {
    httpPost: (url, headers, body) => xhr("POST", url, headers, body),
    httpGet: (url, headers) => xhr("GET", url, headers, null),
    nowUtc: () => Math.floor(Date.now() / 1000) + state.clockOffsetS,
    monoMs: () => Math.floor(performance.now() - t0),
    walAppend: (id, bytes) => {
      const name = logName(id);
      if (state.walBroken.has(name)) throw new Error(`WAL_IO: ${name} failed earlier; this swap log is closed`);
      const p = pendingWal.get(name) || [];
      p.push(bytes.slice());
      pendingWal.set(name, p);
    },
    walSync: (id) => walSyncNamed(logName(id)),
    walReadAll: (id) => readAll(opfsHandle(logName(id))),
    walTruncate: (id, len) => {
      const name = logName(id);
      const h = opfsHandle(name);
      h.truncate(len);
      h.flush();
      pendingWal.set(name, []);
    },
    headRead: (id) => slotFile(`head-${id}.bin`).load(),
    headWrite: (id, bytes) => slotFile(`head-${id}.bin`).write(bytes),
    headDelete: (id) => slotFile(`head-${id}.bin`).tombstone(),
    stateLoad: (key) => {
      const name = stateName(key);
      if (state.slotFiles.has(name)) return state.slotFiles.get(name).load();
      return state.memState.get(name) || null;
    },
    stateSave: (key, bytes) => {
      if (!state.writer) throw new Error("STORAGE: this tab is read-only");
      const name = stateName(key);
      if (state.slotFiles.has(name)) state.slotFiles.get(name).write(bytes);
      else state.memState.set(name, bytes.slice());
    },
    witness: (inputJson) => {
      if (!state.witness) throw new Error("PROVER: witness generator not loaded");
      spendStep("prove");
      const wtns = state.witness.wtns(JSON.parse(inputJson));
      // Rust copies the bytes at once; this copy is wiped when the job ends.
      state.wtnsToWipe.push(wtns);
      return wtns;
    },
  };
}

function wipeWitnessBuffers() {
  for (const b of state.wtnsToWipe) b.fill(0);
  state.wtnsToWipe = [];
}

// ------------------------------------------------------------- endpoints --

/** `true` for a leg on this wallet's own origin (the `/rpc/a` proxy, whose
 *  server adds its own token): it never carries a user token. */
function isSameOrigin(url) {
  try {
    return new URL(url).origin === self.location.origin;
  } catch (_) {
    return false;
  }
}

/** The bearer token sent to a leg: never one for the same-origin proxy. */
function legToken(e) {
  return e.bearer_token && !isSameOrigin(e.url) ? e.bearer_token : null;
}

function endpointConfig() {
  return state.endpoints.map((e) => ({
    url: e.url,
    operator_id: e.operator_id,
    caps: ["quorum", "bulk"],
    rps_cap: e.rps_cap || 25,
    bearer_token: legToken(e) || undefined,
  }));
}

function publicEndpoints() {
  return state.endpoints.map((e) => ({
    url: e.url,
    operator_id: e.operator_id,
    has_token: !!legToken(e),
    same_origin: isSameOrigin(e.url),
    live: state.liveEndpoints.some((l) => l.url === e.url),
    status: e.status || "unprobed",
  }));
}

function waitAbortable(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error("ABORTED: the wallet was locked"));
      return;
    }
    const t = setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(t);
        reject(new Error("ABORTED: the wallet was locked"));
      },
      { once: true },
    );
  });
}

/** One leg check. `401` / `403` / `410` are final (dead leg); `429` and
 *  `5xx` are transient: up to two retries with backoff (honouring a short
 *  `Retry-After`), and a leg still failing is only "not live" until the
 *  next check, never revoked. */
async function probeEndpoint(e, signal = netSignal()) {
  const headers = { "content-type": "application/json" };
  const tok = legToken(e);
  if (tok) headers.authorization = `Bearer ${tok}`;
  for (let attempt = 0; ; attempt++) {
    // Each attempt is bounded (HTTP_TIMEOUT_MS) and also aborted by a lock.
    const ctl = new AbortController();
    const onAbort = () => ctl.abort();
    signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => ctl.abort(), HTTP_TIMEOUT_MS);
    try {
      const r = await fetch(e.url, {
        method: "POST",
        headers,
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getEpochInfo", params: [{ commitment: "finalized" }] }),
        credentials: "omit",
        cache: "no-store",
        signal: ctl.signal,
      });
      if (DEAD_STATUSES.has(r.status)) return { status: deadText(r.status), code: r.status };
      if (TRANSIENT_STATUSES.has(r.status) && attempt < 2) {
        const ra = Number((r.headers.get("retry-after") || "").trim());
        await waitAbortable(Number.isInteger(ra) && ra > 0 ? Math.min(ra, 3) * 1000 : 500 * 3 ** attempt, signal);
        continue;
      }
      if (!r.ok) return { status: `HTTP ${r.status}${TRANSIENT_STATUSES.has(r.status) ? " (transient, re-check later)" : ""}`, code: r.status };
      const j = await r.json();
      if (!j || !j.result || typeof j.result.blockHeight !== "number") return { status: "not a Solana RPC answer", code: r.status };
      return { status: "live", code: r.status };
    } catch (err) {
      if (signal.aborted) throw new Error("ABORTED: the wallet was locked");
      return { status: ctl.signal.aborted ? `unreachable: no answer within ${HTTP_TIMEOUT_MS / 1000} s` : `unreachable: ${errText(err)}`, code: 0 };
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
    }
  }
}

/** The URL policy of the compiled profile for one leg (`https:` to a public
 *  host in published builds): `null` when allowed, else the reason. */
function legPolicyError(e) {
  try {
    sdk.quorumGate(JSON.stringify([{ operator_id: e.operator_id, url: e.url }]));
    return null;
  } catch (err) {
    return errText(err);
  }
}

async function probeAll() {
  const live = [];
  const signal = netSignal();
  for (const e of state.endpoints) {
    const policy = legPolicyError(e);
    e.status = policy ? `refused by the URL policy: ${policy}` : (await probeEndpoint(e, signal)).status;
    if (e.status === "live") live.push({ operator_id: e.operator_id, url: e.url });
  }
  state.liveEndpoints = live;
  state.gate = JSON.parse(sdk.quorumGate(JSON.stringify(live)));
  state.gateDirty = true;
  applyGate();
  return { endpoints: publicEndpoints(), gate: state.gate };
}

/** Before a spend: re-check every live leg once, and drop any that now
 *  answers 401 / 403 / 410, so a token revoked since the last check fails
 *  the spend closed (`QUORUM_BLOCKED`) before any proof is built. Transient
 *  failures are left to the SDK router's own quorum handling. */
async function recheckLiveLegs() {
  for (const l of state.liveEndpoints.slice()) {
    const e = state.endpoints.find((x) => x.url === l.url);
    if (!e) continue;
    const r = await probeEndpoint(e);
    if (DEAD_STATUSES.has(r.code)) legDied(e.url, r.code);
  }
  applyGate();
}

// --------------------------------------------------------------- wallet ---

function requireWallet() {
  if (!state.wallet) throw new Error("LOCKED: unlock the wallet first");
  return state.wallet;
}

function requireWriter() {
  if (!state.writer) throw new Error("READ_ONLY: another tab holds this wallet; this tab is read-only");
}

function requireClient() {
  if (!state.client) throw new Error("NOT_CONNECTED: connect to at least 2 diverse RPC legs first");
  return state.client;
}

/** The unlocked wallet as the page sees it: kind, address and its index
 *  entry (id, name, whether the Step 2 backup was confirmed). */
async function walletInfo() {
  const w = state.wallet;
  if (!w) return null;
  const info = { kind: w.kind(), solana_address: w.solanaAddress(), id: state.walletId, name: null, backed_up: null };
  try {
    const e = (await loadIndex()).wallets.find((x) => x.id === state.walletId);
    if (e) Object.assign(info, { name: e.name, backed_up: e.backed_up });
  } catch (_) {
    /* index unreadable: the page shows the address only */
  }
  return info;
}

/** "5 minutes", "1 minute", "45 seconds" (lock messages and settings). */
function durationText(seconds) {
  const s = Math.floor(Number(seconds) || 0);
  if (s >= 60 && s % 60 === 0) return `${s / 60} ${s === 60 ? "minute" : "minutes"}`;
  return `${s} ${s === 1 ? "second" : "seconds"}`;
}

function dropClient() {
  stopSwaps();
  if (state.client) {
    try {
      state.client.free();
    } catch (_) {
      /* already freed */
    }
  }
  state.client = null;
  state.proverLoaded = false;
  state.syncing = false;
  for (const name of [...state.slotFiles.keys()]) if (name.startsWith("state-")) closeSlotFile(name);
  for (const k of [...state.memState.keys()]) state.memState.delete(k);
}

function lockWallet(reason) {
  state.lockEpoch++;
  abortNetwork();
  dropClient();
  if (state.wallet) {
    try {
      state.wallet.lock();
      state.wallet.free();
    } catch (_) {
      /* already freed */
    }
  }
  state.wallet = null;
  state.walletAddr = null;
  state.walletId = null;
  // The witness instance's linear memory held the last witness (spending
  // secrets): drop it; the next spend instantiates a fresh one.
  state.witness = null;
  wipeWitnessBuffers();
  zephyrDrop();
  post("locked", { reason });
}

autoLock = createAutoLock({
  scheduler: jobs,
  isUnlocked: () => !!state.wallet,
  secretInFlight: () => state.secretInFlight || state.secretHolds > 0 || swapsActive(),
  idleMs: () => Date.now() - state.lastActivity,
  timeoutMs: () => state.autoLockS * 1000,
  lock: () => lockWallet(`${durationText(state.autoLockS)} of inactivity`),
});
setInterval(() => autoLock.tick(), 1000);

/** Every new wallet is added to the vault: a saved wallet is never replaced.
 *  A wallet that is already saved (same Solana address) is refused, so it
 *  is unlocked instead of stored twice under two passwords. */
async function addWallet(w, msg, backedUp) {
  requireWriter();
  let keep = false;
  try {
    const index = await loadIndex();
    const address = w.solanaAddress();
    const dup = findByAddress(index, address);
    if (dup) throw new Error(`WALLET_EXISTS: this wallet is already saved in this browser as "${dup.name}"; unlock it instead`);
    if (index.wallets.length >= MAX_WALLETS) throw new Error(`WALLET_LIMIT: at most ${MAX_WALLETS} wallets can be saved in one browser`);
    const id = newWalletId();
    index.wallets.push({
      id,
      name: cleanName(msg.name) || defaultName(index.wallets),
      address,
      kind: w.kind(),
      created_at: Math.floor(Date.now() / 1000),
      backed_up: backedUp,
    });
    index.last_used = id;
    await saveNewWallet(index, id, w.sealed(), address);
    keep = true;
    return installWallet(w, id);
  } finally {
    if (!keep) freeWallet(w);
  }
}

function freeWallet(w) {
  try {
    w.lock();
    w.free();
  } catch (_) {
    /* already freed */
  }
}

async function installWallet(w, id) {
  if (state.wallet) lockWallet("switched wallets");
  state.wallet = w;
  state.walletId = id;
  state.lastActivity = Date.now();
  return walletInfo();
}

/** Throws once the wallet was locked (or replaced) since `epoch`. */
function sameEpoch(epoch) {
  if (state.lockEpoch !== epoch || !state.wallet) {
    dropClient();
    throw new Error("LOCKED: the wallet was locked during the operation");
  }
}

async function connect() {
  requireWallet();
  const epoch = state.lockEpoch;
  if (!state.gate || !state.gate.shielded_spends_allowed) await probeAll();
  sameEpoch(epoch);
  const w = requireWallet();
  dropClient();
  state.walletAddr = w.solanaAddress();
  if (state.writer && state.opfs) {
    for (const key of STATE_KEYS) await openSlotFile(stateName(key));
  } else if (state.opfs) {
    // Read-only tab: read the persisted state without taking the file locks.
    const dir = await navigator.storage.getDirectory();
    const bytesOf = async (name) => {
      try {
        return new Uint8Array(await (await (await dir.getFileHandle(name)).getFile()).arrayBuffer());
      } catch (_) {
        return new Uint8Array(0);
      }
    };
    for (const key of STATE_KEYS) {
      const name = stateName(key);
      const picked = pickSlots(name, await bytesOf(`${name}.a`), await bytesOf(`${name}.b`), sha256Bytes);
      if (picked.exists) state.memState.set(name, picked.payload);
    }
  }
  sameEpoch(epoch);
  // A new client starts with full router buckets: so does the mirror.
  legBuckets.clear();
  state.client = new sdk.WasmClient(requireWallet(), makeHost(), JSON.stringify(endpointConfig()));
  state.client.setLiveEndpoints(JSON.stringify(state.liveEndpoints));
  // In-flight swaps resume from their WAL as soon as the client is back
  // (unlock, reload, endpoint change); each resume is its own queued job.
  const c = state.client;
  Promise.resolve()
    .then(() => (state.client === c ? resumeSwaps() : []))
    .catch((e) => post("swap-error", { message: errText(e) }));
  return { main_address: state.client.mainAddress(), gate: JSON.parse(state.client.quorumGate()) };
}

async function ensureProver() {
  if (!state.witness) {
    if (!state.witnessModule) throw new Error("PROVER: the circuit is not loaded");
    state.witness = await TransactWitness.create(state.witnessModule);
  }
  if (state.proverLoaded) return;
  requireClient();
  spendStep("download");
  const { bytes } = await artifact("prover/transact_pk.ark");
  // Re-read the client after the await: it may have been replaced.
  requireClient().loadProver(bytes, state.manifestBytes, state.manifestSig);
  state.proverLoaded = true;
}

/** Synchronous gate on the current client (no await between this check and
 *  the Rust call that follows it). */
function spendGateNow() {
  requireWriter();
  applyGate();
  const c = requireClient();
  const g = JSON.parse(c.quorumGate());
  if (!g.shielded_spends_allowed) throw new Error(`QUORUM_BLOCKED: ${g.reason}`);
  return c;
}

/** A shielded spend: gate, re-check the live legs, load the prover, then
 *  re-read the client and the gate after every await before calling Rust.
 *  A leg revoked during the call turns its failure into `QUORUM_BLOCKED`. */
async function spend(run) {
  spendGateNow();
  state.spendStage = "check";
  try {
    await recheckLiveLegs();
    spendGateNow();
    await ensureProver();
    const c = spendGateNow();
    spendStep("prove");
    return JSON.parse(run(c));
  } catch (e) {
    if (state.gate && !state.gate.shielded_spends_allowed && errCode(e) !== "QUORUM_BLOCKED") {
      throw new Error(`QUORUM_BLOCKED: ${state.gate.reason} (an RPC leg was revoked during the operation: ${errText(e)})`);
    }
    throw e;
  } finally {
    state.spendStage = null;
    wipeWitnessBuffers();
    applyGate();
  }
}

function swapBlockers() {
  const b = [];
  if (!state.writer) b.push("another tab holds this wallet (this tab is read-only)");
  if (!state.gate || !state.gate.swaps_allowed) b.push("fewer than 2 diverse RPC legs are live");
  if (!state.opfs) b.push(`storage is ephemeral (${state.ephemeralReason}); a swap needs a durable write-ahead log`);
  if (!state.persisted) {
    b.push("the browser has not granted persistent storage; it may evict the swap log (WebKit evicts script-written storage after 7 days without interaction)");
  }
  if (state.idbStrict !== true) {
    b.push("this browser's IndexedDB does not grant strict durability (durability: \"strict\"); the vault and device key could be lost on a crash");
  }
  if (state.zephyr.state !== "ready") b.push("the browser Zephyr wallet is not open: open it below to lock or sweep ZPH, ZSD, ZRS or ZYS");
  if (!state.client) b.push("not connected: connect and verify the program pins first (Settings)");
  return b;
}

/** The swap assets of this build: the SDK profile's enabled Zephyr rows. */
function swapAssets() {
  const t = state.profile && state.profile.asset_tags;
  return t && Array.isArray(t.swap_enabled) ? t.swap_enabled.slice() : [];
}

/** A swap asset tag from the page, accepted only if it is exactly one of the
 *  SDK profile's swap assets (`zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS`, `zephyr:ZYS`). */
function swapAsset(v) {
  const a = String(v === undefined ? "zephyr:ZPH" : v);
  if (!swapAssets().includes(a)) throw new Error(`ASSET: ${JSON.stringify(a).slice(0, 40)} is not a swap asset of this build`);
  return a;
}

/** Amounts cross into Rust as decimal `u64` strings: a JavaScript number is
 *  exact only up to 2^53. */
function amountArg(v) {
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return String(v);
  if (typeof v === "string" && /^(0|[1-9]\d{0,19})$/.test(v)) return v;
  throw new Error("AMOUNT: an amount is a non-negative integer (a decimal string above 2^53)");
}

// ----------------------------------------------------------- zephyr (W-1) --
//
// The pinned myzephyr-ts library is imported into this Worker, which
// verifies and compiles its WebAssembly module; each Zephyr wallet then runs
// in the library's own worker (`zephyr/zephyr.worker.js`), a dedicated child
// of this Worker that receives the compiled module and the wallet's key by
// `postMessage` inside the Worker tree, never through the page. (The
// library's direct mode, `proxyToWorker: false`, cannot attach a daemon in
// any browser context in this release: NATIVE_ERROR/UNCLASSIFIED_ERROR
// before any request.) A lock terminates the child at once. The library is
// loaded lazily (`zephyr-prefetch` when the Swap tab first opens,
// `zephyr-open` when the user opens the wallet), never at boot or unlock.

/** True while the session that started a Zephyr operation is still
 *  unlocked (a non-throwing check: `sameEpoch` drops the Solana client). */
function zephyrEpoch(epoch) {
  return state.lockEpoch === epoch && !!state.wallet;
}

/** The page's view of the browser Zephyr wallet (public data only). */
function zephyrView() {
  const z = state.zephyr;
  return {
    state: z.state,
    address: z.address,
    balances: z.balances,
    height: z.height,
    daemon_height: z.daemonHeight,
    restore_height: DEVNET_RESTORE_HEIGHT,
    syncing: z.syncing,
    sync_error: z.syncError,
    synced_at: z.syncedAt,
    progress: z.progress,
    error: z.error,
    library: `myzephyr-ts ${BUILD.zephyrTsVersion}`,
    loaded: zephyrLib.loaded,
  };
}

function postZephyr() {
  post("zephyr", zephyrView());
}

/** A library error as a coded Worker error: `ZEPHYR: <code>/<diagnostic>`
 *  (fixed library codes; the library never puts daemon text or secrets
 *  into an error). */
function zephyrErr(e) {
  if (e && typeof e.code === "string" && /^[A-Z_]+$/.test(e.code) && !/^[A-Z_]{3,}: /.test(errText(e))) {
    return new Error(`ZEPHYR: ${e.code}${typeof e.diagnostic === "string" ? `/${e.diagnostic}` : ""}`);
  }
  return e instanceof Error ? e : new Error(errText(e));
}

let nativeFetch = null;
let zephyrWorkerUrl = null;

/** Trusted Types: the library starts its worker with a string URL, a
 *  TrustedScriptURL sink under this Worker's `require-trusted-types-for`.
 *  The default policy admits exactly the verified, versioned worker URL and
 *  refuses every other string (null is a violation, never a pass). */
function installZephyrWorkerPolicy(url) {
  zephyrWorkerUrl = url;
  if (!self.trustedTypes || typeof self.trustedTypes.createPolicy !== "function" || self.trustedTypes.defaultPolicy) return;
  self.trustedTypes.createPolicy("default", {
    createScriptURL: (u) => (zephyrWorkerUrl !== null && u === zephyrWorkerUrl ? u : null),
  });
}

/** Serves the verified zephyr.wasm bytes at ZEPHYR_WASM_SHIM_URL (exact
 *  match only); every other request goes to the real `fetch`. */
function installWasmShim() {
  if (nativeFetch) return;
  nativeFetch = self.fetch.bind(self);
  self.fetch = (input, init) => {
    if (input === ZEPHYR_WASM_SHIM_URL) {
      if (!state.zephyrWasm) return Promise.reject(new TypeError("the Zephyr WebAssembly module is not staged"));
      return Promise.resolve(new Response(state.zephyrWasm.slice(), { status: 200, headers: { "content-type": "application/wasm" } }));
    }
    return nativeFetch(input, init);
  };
}

/** Downloads one pinned library file with progress and verifies it twice:
 *  against the build pin (SHA-256) and against the signed manifest. */
async function zephyrFetch(path, sha256, integrity, offset, total, cacheIt) {
  const entry = state.manifest.files[path];
  if (!entry || entry.sha256 !== sha256) throw new Error(`MANIFEST: ${path} is not pinned by the signed manifest`);
  const url = `${path}?v=${sha256.slice(0, 16)}`;
  let cache = null;
  if (cacheIt) {
    try {
      cache = await caches.open(ARTIFACT_CACHE);
      const hit = await cache.match(url);
      if (hit) {
        const bytes = new Uint8Array(await hit.arrayBuffer());
        try {
          await verifyDigest(bytes, sha256);
          sdk.checkArtifact(state.manifestBytes, state.manifestSig, path, bytes);
          return { bytes, cached: true };
        } catch (e) {
          post("integrity", { path, message: errText(e) });
          await cache.delete(url);
        }
      }
    } catch (_) {
      cache = null;
    }
  }
  // Revalidated, never taken blindly from the HTTP cache: a damaged or
  // poisoned cached copy would otherwise fail every retry. The import and the
  // child worker then start from this freshly stored response.
  const r = await fetch(url, { credentials: "omit", cache: "no-cache", ...(integrity ? { integrity } : {}), signal: netSignal() });
  if (!r.ok) throw new Error(`MANIFEST: ${path} answered ${r.status}`);
  const bytes = await readWithProgress(r, {
    totalBytes: entry.bytes,
    maxBytes: entry.bytes,
    onProgress: (loaded) => setAsset("zephyr", assetEvent("downloading", { loadedBytes: offset + loaded, totalBytes: total })),
  });
  await verifyDigest(bytes, sha256);
  sdk.checkArtifact(state.manifestBytes, state.manifestSig, path, bytes);
  if (cache) {
    try {
      await cache.put(url, new Response(bytes, { headers: { "content-type": "application/octet-stream" } }));
    } catch (_) {
      /* quota: keep going without caching */
    }
  }
  return { bytes, cached: false };
}

/** Loads the library once: the browser module (1.8 MB) and zephyr.wasm
 *  (5.7 MB), both verified before the module is imported or the WebAssembly
 *  compiled. A failure is reported and retried on the next request. */
const zephyrLib = createLazy(async () => {
  if (!state.ready) throw new Error("NOT_READY: the wallet is still starting");
  for (const v of [BUILD.zephyrTsPath, BUILD.zephyrTsSri, BUILD.zephyrTsSha256, BUILD.zephyrWorkerPath, BUILD.zephyrWorkerSri, BUILD.zephyrWorkerSha256, BUILD.zephyrWasmPath, BUILD.zephyrWasmSha256]) {
    if (!v || v.startsWith("__")) throw new Error("ZEPHYR_INTEGRITY: the build carries no Zephyr library pin");
  }
  const jsEntry = state.manifest.files[BUILD.zephyrTsPath];
  const workerEntry = state.manifest.files[BUILD.zephyrWorkerPath];
  const wasmEntry = state.manifest.files[BUILD.zephyrWasmPath];
  if (!jsEntry || !workerEntry || !wasmEntry) throw new Error("MANIFEST: the Zephyr library is not in the signed manifest");
  const total = jsEntry.bytes + workerEntry.bytes + wasmEntry.bytes;
  try {
    setAsset("zephyr", assetEvent("downloading", { loadedBytes: 0, totalBytes: total }));
    const js = await zephyrFetch(BUILD.zephyrTsPath, BUILD.zephyrTsSha256, BUILD.zephyrTsSri, 0, total, false);
    // Pre-verified like the wallet Worker itself (SRI and signed manifest);
    // the child starts from the same immutable URL.
    const wk = await zephyrFetch(BUILD.zephyrWorkerPath, BUILD.zephyrWorkerSha256, BUILD.zephyrWorkerSri, js.bytes.length, total, false);
    const wasm = await zephyrFetch(BUILD.zephyrWasmPath, BUILD.zephyrWasmSha256, null, js.bytes.length + wk.bytes.length, total, true);
    state.zephyrWasm = wasm.bytes;
    installWasmShim();
    // The bytes just verified are served immutable under this exact URL; the
    // import reads the same response (SRI-checked fetch above, signed manifest).
    const lib = await import(new URL(`${BUILD.zephyrTsPath}?v=${BUILD.zephyrTsSha256.slice(0, 16)}`, self.location.href).href);
    for (const f of ["restoreWalletFromKeys", "setWasmModuleUrl", "setWorkerDistPath", "ZephyrWalletError"]) {
      if (typeof lib[f] !== "function") throw new Error(`ZEPHYR_INTEGRITY: the library has no ${f}`);
    }
    lib.setWasmModuleUrl(ZEPHYR_WASM_SHIM_URL);
    const workerUrl = new URL(`${BUILD.zephyrWorkerPath}?v=${BUILD.zephyrWorkerSha256.slice(0, 16)}`, self.location.href).href;
    installZephyrWorkerPolicy(workerUrl);
    lib.setWorkerDistPath(workerUrl);
    setAsset("zephyr", assetEvent("ready", { loadedBytes: total, totalBytes: total, cached: wasm.cached }));
    return lib;
  } catch (e) {
    setAsset("zephyr", assetEvent("error", { totalBytes: total, message: errText(e) }));
    throw e;
  }
});

/** A full wallet from a private spend key (the view key follows from it)
 *  in its own library worker, derived offline. The daemon is attached by
 *  `zephyrAttach` before each scan, so an unreachable daemon is a failed
 *  scan, never a wallet that cannot open. `signal` (the session's lock
 *  abort) terminates a construction that is still running. */
async function zephyrRestore(lib, privateSpendKey, restoreHeight, signal, extra = undefined) {
  const keys = { ...(privateSpendKey ? { privateSpendKey } : {}), ...(extra && extra.primaryAddress ? { primaryAddress: extra.primaryAddress, privateViewKey: extra.privateViewKey } : {}) };
  return lib.restoreWalletFromKeys({ networkType: "mainnet", ...keys, restoreHeight, proxyToWorker: true }, { signal });
}

/** Attaches the daemon once per wallet (retried on the next scan after a
 *  failure). */
async function zephyrAttach(w, server, attached) {
  if (attached.has(w)) return;
  await w.setDaemonConnection(server);
  attached.add(w);
}
const zephyrAttached = new WeakSet();

/** The open / lock / sweep lifecycle under the lock epoch (lib/zephyr.js):
 *  a lock aborts a running restore, ends every wallet the session started
 *  and terminates every library worker. */
const zephyrSession = createZephyrSession({
  state,
  lib: zephyrLib,
  guard: secretGuard,
  restore: zephyrRestore,
  attach: (w) => zephyrAttach(w, state.zephyr.server, zephyrAttached),
  openWal: async (id) => {
    const name = `zwal-${id}.log`;
    await opfsOpen(name);
    const host = makeHost(() => name);
    return { append: (b) => host.walAppend(id, b), sync: () => host.walSync(id) };
  },
  mapError: zephyrErr,
  errorText: errText,
  onChange: postZephyr,
  onReady: (epoch) => zephyrSync(epoch).catch(() => {}),
  onStep: ({ swapId, kind, stage, info }) =>
    post("zephyr-step", { swap_id: swapId, kind, stage, ...(info && info.status ? { status: info.status } : {}), ...(info && info.txs ? { txs: info.txs.map((t) => t.hash) } : {}) }),
});

/** Ends the browser Zephyr wallet (lock, or a re-open): every running
 *  restore is aborted and every library worker, and with it the wallet's
 *  key and memory, is terminated at once, even in the middle of a scan. The
 *  page view is reset at once. */
function zephyrDrop() {
  zephyrSession.drop();
}

/** Opens the deterministic browser Zephyr wallet of the unlocked wallet:
 *  the ADR-004 Zephyr spend key of the root (password re-authentication),
 *  restored in the library from the Devnet restore height. */
async function zephyrOpen(msg) {
  requireWallet();
  const server = serviceBase("zephyr_rpc", msg.api);
  await zephyrSession.open({
    server,
    exportKey: () => step(() => withSecretHold(async () => requireWallet().exportZephyrSpendKey(String(msg.password || ""))), "high"),
  });
  // The swap destination is the SDK's own derivation of this address; the
  // library must agree with it, or the wallet is not used for swaps.
  if (state.client && state.zephyr.address && state.client.zephyrAddress() !== state.zephyr.address) {
    zephyrDrop();
    throw new Error("ZEPHYR_INTEGRITY: the library derived another Zephyr address than the SDK");
  }
  return zephyrView();
}

/** One sync of the open wallet, outside the job queue (a sync is long and
 *  the library cannot cancel it; the auto-lock must never wait for it), then
 *  the balances of the four assets. A lock meanwhile discards the result. */
async function zephyrSync(epoch = state.lockEpoch) {
  const z = state.zephyr;
  if (z.state !== "ready" || !z.wallet) throw new Error("ZEPHYR_CLOSED: open the browser Zephyr wallet first");
  if (z.syncing) return zephyrView();
  const w = z.wallet;
  const current = () => zephyrEpoch(epoch) && state.zephyr.wallet === w;
  z.syncing = true;
  z.syncError = null;
  postZephyr();
  let last = 0;
  const listener = {
    onSyncProgress: (height, startHeight, endHeight, percentDone) => {
      if (!current() || Date.now() - last < 250) return;
      last = Date.now();
      state.zephyr.progress = { height, start_height: startHeight, end_height: endHeight, percent: Math.floor(Number(percentDone) * 100) };
      postZephyr();
    },
  };
  try {
    try {
      await zephyrAttach(w, z.server, zephyrAttached);
    } catch (e) {
      const c = zephyrErr(e);
      throw /^ZEPHYR: DAEMON_ERROR/.test(errText(c)) ? c : new Error(`ZEPHYR: DAEMON_ERROR/DAEMON_ATTACH (${errText(c).replace(/^ZEPHYR: /, "")})`);
    }
    await w.sync(listener);
    const [total, unlocked, height] = [await w.getBalance(), await w.getUnlockedBalance(), await w.getHeight()];
    let daemonHeight = null;
    try {
      daemonHeight = await w.getDaemonHeight();
    } catch (_) {
      daemonHeight = null;
    }
    if (!current()) return zephyrView();
    Object.assign(state.zephyr, { balances: balanceView(total, unlocked), height, daemonHeight, syncedAt: Math.floor(Date.now() / 1000), progress: null });
  } catch (e) {
    if (current()) state.zephyr.syncError = errText(zephyrErr(e));
  } finally {
    if (current()) {
      state.zephyr.syncing = false;
      postZephyr();
    }
  }
  return zephyrView();
}

function zephyrSwapId(swapId) {
  const id = String(swapId || "").toLowerCase();
  if (!/^[0-9a-f]{16,64}$/.test(id)) throw new Error("SWAP: a swap id is 16 to 64 hexadecimal characters");
  return id;
}

function requireZephyrWal() {
  requireWriter();
  if (!state.opfs) throw new Error(`STORAGE: ${state.ephemeralReason}; a Zephyr lock or sweep needs a durable write-ahead log`);
}

/** The Zephyr leg of a swap (internal: the swap session calls it; the page
 *  never names a destination or a key). Logs to `zwal-<swapId>.log`, synced
 *  before and after the relay, and posts `zephyr-step` progress. */
async function zephyrRelay({ kind, swapId, asset, address, amount = null, wallet = null }) {
  requireZephyrWal();
  const id = zephyrSwapId(swapId);
  return zephyrSession.relay({ kind, swapId: id, asset: tickerOf(asset), address, amount, wallet });
}

/** The `SOL -> Zephyr` sweep after a claim: restores the swap's joint
 *  wallet from its spend key (inside this Worker, guarded), syncs it from
 *  the swap's height hint and sweeps the asset to the browser wallet's own
 *  address. `open` replaces the library constructor in the test harness. */
async function zephyrSweepJoint({ swapId, asset, jointSpendKey, jointViewKey = null, jointAddress = null, destination = null, restoreHeight, open = null }) {
  requireZephyrWal();
  const id = zephyrSwapId(swapId);
  return zephyrSession.sweepJoint({ swapId: id, asset: tickerOf(asset), jointSpendKey, jointViewKey, jointAddress, destination, restoreHeight, openJoint: open });
}

// ------------------------------------------------------------ swaps (W-2) --
//
// The browser swap session: `parnote-sdk-wasm`'s `WasmSwapSession` (the
// shared mobile engine) driven by lib/swap.js. The Solana side runs inside
// each step (one queued job, synchronous RPC legs); the Zephyr side runs
// here, in the Worker tree only: the lock observation (a view-only wallet of
// the split address plus the daemon's transaction, judged by the SDK's
// Section 10.2 predicate), the lock transfer and the joint sweep (the
// write-ahead-logged Zephyr session). The joint keys and the view key never
// leave this Worker (secret guard); the page receives `swap` views only.
//
// A swap is listed in a public sidecar (`state-swaps-<address>.bin`, a
// SlotFile): swap id, role, key index, direction, asset, phase. The WAL is
// the authority: a resume re-reads the WAL-authenticated terms and checks
// that they carry this wallet's own authority for the listed role and key
// index; the destinations are re-derived (the wallet's own Zephyr address and
// derived main account), never read from the sidecar.

/** Active swap drivers: swap id -> { session, driver, record }. */
const swaps = new Map();

function swapRecordView(rec) {
  return swapView(rec);
}

function postSwap(rec) {
  post("swap", { swap: swapRecordView(rec) });
}

function loadSwapIndex() {
  const name = stateName("swaps");
  const bytes = state.slotFiles.has(name) ? state.slotFiles.get(name).load() : state.memState.get(name) || null;
  if (!bytes || !bytes.length) return [];
  const v = JSON.parse(new TextDecoder().decode(bytes));
  if (!v || v.v !== 1 || !Array.isArray(v.swaps)) throw new Error("SWAP_INDEX: the swap list is unreadable");
  return v.swaps;
}

function saveSwapIndex(list) {
  if (!state.writer) throw new Error("READ_ONLY: another tab holds this wallet; this tab is read-only");
  const name = stateName("swaps");
  const bytes = new TextEncoder().encode(JSON.stringify({ v: 1, swaps: list }));
  if (state.slotFiles.has(name)) state.slotFiles.get(name).write(bytes);
  else state.memState.set(name, bytes);
}

/** Updates (or adds) one sidecar entry: public fields only. */
function indexPut(rec) {
  const list = loadSwapIndex().filter((e) => e.swap_id !== rec.id);
  list.push({
    swap_id: rec.id,
    role: rec.role,
    key_index: rec.keyIndex,
    t0_profile: rec.t0Profile,
    direction: rec.direction,
    asset: rec.asset,
    payout: rec.payout,
    target_amount: rec.targetAmount,
    created_at: rec.createdAt,
    phase: rec.phase,
    outcome: rec.outcome || null,
    status: rec.status || "active",
  });
  saveSwapIndex(list.slice(-64));
}

function zephyrBase() {
  return String(state.zephyr.server || serviceBase("zephyr_rpc")).replace(/\/+$/, "");
}

/** One daemon request (JSON over a simple POST: no preflight). */
async function daemonCall(path, body) {
  const r = await fetch(`${zephyrBase()}${path}`, { method: "POST", body: JSON.stringify(body), credentials: "omit", cache: "no-store", signal: netSignal() });
  if (!r.ok) throw new Error(`ZEPHYR: the daemon answered ${r.status} to ${path}`);
  return r.json();
}

/** The target tip and pause flag (the SDK's `wallet2` rule: synchronized,
 *  not busy, online, trusted, status OK). */
async function zephyrTip() {
  if (state.zmock) {
    const t = await mockGet("/zmock/tip");
    return { tip: Number.isSafeInteger(t.height) ? t.height : null, paused: !!t.paused };
  }
  const i = await daemonCall("/get_info", {});
  const ok = i && i.status === "OK" && i.untrusted !== true;
  return {
    tip: ok && Number.isSafeInteger(i.height) ? i.height : null,
    paused: !ok || i.synchronized !== true || i.busy_syncing !== false || i.offline !== false,
  };
}

async function mockGet(path) {
  const r = await fetch(`${state.zmock}${path}`, { credentials: "omit", cache: "no-store", signal: netSignal() });
  if (!r.ok) throw new Error(`ZEPHYR: the mock chain answered ${r.status}`);
  return r.json();
}

async function mockPost(path, body) {
  const r = await fetch(`${state.zmock}${path}`, { method: "POST", body: JSON.stringify(body), credentials: "omit", cache: "no-store", signal: netSignal() });
  if (!r.ok) throw new Error(`ZEPHYR: the mock chain answered ${r.status}`);
  return r.json();
}

/** The e2e mock chain's wallet double (same four methods as the library's
 *  wallet, so the real write-ahead-logged relay flow runs unchanged). */
function mockWallet(from) {
  const txOf = (r, asset) => ({ hash: r.hash, sourceAsset: asset, destinationAsset: asset, destinations: [{ address: r.address, amount: BigInt(r.amount) }], amount: BigInt(r.amount), fee: BigInt(r.fee) });
  return {
    async prepareTransfer({ asset, destinations }) {
      const r = await mockPost("/zmock/prepare", { kind: "transfer", from, asset, address: destinations[0].address, amount: destinations[0].amount.toString() });
      return { token: r.token, build: { multipleTxs: false, txs: [txOf(r, asset)] } };
    },
    async prepareSweepUnlocked({ asset, address }) {
      const r = await mockPost("/zmock/prepare", { kind: "sweep", from, asset, address });
      return { token: r.token, build: { multipleTxs: false, txs: [txOf(r, asset)] } };
    },
    async relayPrepared(token) {
      const r = await mockPost("/zmock/relay", { token });
      if (!r.accepted) throw Object.assign(new Error("ZephyrWalletError"), { name: "ZephyrWalletError", code: "TX_REJECTED", diagnostic: "MOCK_REJECTED" });
      return { complete: true, txs: [{ hash: r.hash, outcome: "accepted", notRelayed: false }] };
    },
    async discardPrepared() {
      return true;
    },
    async sync() {
      return { numBlocksFetched: 0, receivedMoney: false };
    },
    async close() {},
  };
}

/** The target-chain view of one swap before a step. A sweep-only plan (a
 *  swap resumed after its escrow was already Claimed or Refunded) has no
 *  split address: only the sweep is confirmed (W2-03). The whole
 *  observation is a tracked swap-leg operation, so a Zephyr re-open waits
 *  for it (W2-02). */
async function observeSwap(rec, plan, viewKey) {
  const epoch = rec.epoch;
  const alive = () => {
    if (!zephyrEpoch(epoch)) throw new Error("LOCKED: the wallet was locked during the observation");
  };
  const deps = state.zmock
    ? {
        tip: zephyrTip,
        alive,
        lockVerdict: (p) => mockGet(`/zmock/verdict?${new URLSearchParams({ address: p.split_address, asset: p.asset, amount: p.target_amount, min_conf: String(p.min_conf) })}`),
        sweepConfirmed: async (q) => (await mockGet(`/zmock/confirmed?${new URLSearchParams({ hashes: q.tx_hashes.join(","), min_conf: String(q.min_conf) })}`)).tx_hash || null,
      }
    : {
        tip: zephyrTip,
        alive,
        lockVerdict: async (p, vk) => {
          if (!vk) return undefined;
          const vw = await zephyrSession.viewWallet({ swapId: rec.id, address: p.split_address, viewKey: vk, restoreHeight: p.restore_height });
          await zephyrSession.stepOf(epoch, () => vw.sync());
          const txs = await zephyrSession.stepOf(epoch, () => vw.getTxs({ direction: "incoming", accountIndex: 0 }));
          const history = txs.map((t) => ({
            hash: t.hash,
            is_locked: !!t.isLocked,
            incoming: (t.incoming || []).map((i) => ({ amount: String(i.amount), asset: i.asset, account_index: i.accountIndex, subaddress_index: i.subaddressIndex })),
          }));
          const hashes = history.map((h) => h.hash);
          const daemon = hashes.length ? await daemonCall("/get_transactions", { txs_hashes: hashes, decode_as_json: true }) : { status: "OK", untrusted: false, txs: [] };
          alive();
          // Devnet: one Zephyr daemon (the recorded single-zephyrd waiver).
          return JSON.parse(sdk.zephyrLockVerdict(JSON.stringify(p), vk, JSON.stringify(history), JSON.stringify(daemon), undefined, "", ""));
        },
        sweepConfirmed: async (q) => {
          const d = await daemonCall("/get_transactions", { txs_hashes: q.tx_hashes });
          const hit = (d.txs || []).find((t) => d.status === "OK" && t.in_pool === false && Number(t.confirmations) >= q.min_conf && q.tx_hashes.includes(t.tx_hash));
          return hit ? hit.tx_hash : null;
        },
      };
  return zephyrSession.track(() => observeTarget(plan, viewKey, deps));
}

function swapWalText(id) {
  const name = `zwal-${id}.log`;
  if (!state.opfsHandles.has(name)) return "";
  return new TextDecoder().decode(readAll(opfsHandle(name)));
}

/** Starts the driver of an open or resumed session. */
function startSwap(session, rec) {
  const old = swaps.get(rec.id);
  if (old) {
    old.driver.stop();
    try {
      old.session.free();
    } catch (_) {
      /* freed */
    }
  }
  const driver = createSwapDriver({
    session,
    swap: rec,
    epoch: rec.epoch,
    isCurrent: (epoch) => zephyrEpoch(epoch) && !!state.client && swaps.get(rec.id) === entry,
    observe: (plan, viewKey) => observeSwap(rec, plan, viewKey),
    readWal: async () => {
      await opfsOpen(`zwal-${rec.id}.log`);
      return swapWalText(rec.id);
    },
    runStep: (fn) =>
      step(() => {
        applyGate();
        try {
          return fn();
        } finally {
          applyGate();
        }
      }, "high"),
    relayLock: ({ swapId, asset, address, amount }) => zephyrRelay({ kind: "lock", swapId, asset: `zephyr:${asset}`, address, amount, wallet: state.zmock ? mockWallet(state.zephyr.address) : null }),
    sweepJoint: ({ swapId, asset, restoreHeight, address, destination }, keys) =>
      zephyrSweepJoint({
        swapId,
        asset: `zephyr:${asset}`,
        jointSpendKey: keys.spend_key_hex,
        jointViewKey: keys.view_key_hex,
        jointAddress: address,
        destination,
        restoreHeight,
        open: state.zmock ? async () => mockWallet(address) : null,
      }),
    guard: secretGuard,
    zephyrReady: () => state.zephyr.state === "ready" && !!state.zephyr.address,
    onUpdate: (r) => {
      if (r.phase === "complete" || r.phase === "refunded") {
        r.status = "done";
        // A finished swap observes nothing more: its view-only wallet ends,
        // so it no longer holds the Zephyr session (re-open, W2-02).
        zephyrSession.endView(r.id);
      }
      try {
        indexPut(r);
      } catch (_) {
        /* read-only or locked: the view still updates */
      }
      postSwap(r);
    },
  });
  const entry = { session, driver, record: rec };
  swaps.set(rec.id, entry);
  postSwap(rec);
  driver.start();
  return entry;
}

function newRecord(fields) {
  return {
    phase: "negotiate",
    txs: [],
    zephyrTxs: [],
    lastAction: null,
    outcome: null,
    error: null,
    status: "active",
    createdAt: Math.floor(Date.now() / 1000),
    updatedAt: Math.floor(Date.now() / 1000),
    epoch: state.lockEpoch,
    ...fields,
  };
}

/** Stops every driver and frees every session (lock, wallet switch, client
 *  rebuild). A resumed session starts from its WAL. */
function stopSwaps() {
  for (const { driver, session } of swaps.values()) {
    driver.stop();
    try {
      session.free();
    } catch (_) {
      /* freed */
    }
  }
  swaps.clear();
}

/** `true` while a swap still needs this tab (an engine step may have to sign
 *  a claim, a refund or a settlement): the inactivity auto-lock waits, as a
 *  closed tab cannot claim or refund. */
function swapsActive() {
  for (const { record } of swaps.values()) if (record.status !== "done" && record.status !== "failed") return true;
  return false;
}

/** Resumes every listed, unfinished swap from its WAL (after connect). */
async function resumeSwaps() {
  const c = state.client;
  if (!c || !state.writer || !state.opfs) return [];
  let list;
  try {
    list = loadSwapIndex();
  } catch (e) {
    post("swap-error", { message: errText(e) });
    return [];
  }
  const out = [];
  for (const e of list) {
    if (e.status === "done" || e.status === "failed" || swaps.has(e.swap_id)) continue;
    const rec = newRecord({
      id: e.swap_id,
      role: e.role,
      keyIndex: e.key_index,
      t0Profile: e.t0_profile,
      direction: e.direction,
      asset: e.asset,
      payout: e.payout,
      targetAmount: e.target_amount,
      createdAt: e.created_at,
      phase: e.phase || "lock",
      resumed: true,
    });
    try {
      await openWal(e.swap_id);
      const session = await step(() => {
        if (state.client !== c) throw new Error("LOCKED: the client changed");
        return c.swapResume(JSON.stringify({ swap_id_hex: e.swap_id, role: e.role, key_index: e.key_index, t0_profile: e.t0_profile, settle_destination: c.mainAddress() }));
      }, "high");
      if (session.asset() !== e.asset || session.role() !== e.role) {
        session.free();
        throw new Error("SWAP_RESUME: the swap log does not match the listed swap");
      }
      rec.stateAddress = session.stateAddress();
      startSwap(session, rec);
      out.push(rec.id);
    } catch (err) {
      rec.error = errText(err);
      postSwap(rec);
    }
  }
  return out;
}

/** The maker request of a negotiation (abortable; a non-2xx answer carries
 *  the maker's error envelope code). */
async function makerFetch(url, body = null) {
  const r = await fetch(url, {
    method: body ? "POST" : "GET",
    body: body ? JSON.stringify(body) : undefined,
    headers: body ? { "content-type": "application/json" } : undefined,
    credentials: "omit",
    cache: "no-store",
    signal: netSignal(),
  });
  let doc = null;
  try {
    doc = await r.json();
  } catch (_) {
    doc = null;
  }
  if (!r.ok) {
    const e = doc && typeof doc.error === "object" && doc.error ? doc.error : {};
    const code = typeof e.code === "string" && /^[A-Z_]{2,40}$/.test(e.code) ? e.code : `HTTP_${r.status}`;
    throw new Error(`MAKER: ${code}${typeof e.message === "string" ? ` (${e.message.slice(0, 160)})` : ""}`);
  }
  if (!doc || typeof doc !== "object") throw new Error("MAKER: the answer is not a JSON object");
  return doc;
}

/** The maker proof of work in chunks, each its own low-priority job. */
async function makerPow(quote, requestHash, alive) {
  const chunk = 20000;
  const budget = 2 ** (Number(quote.pow_bits) + 6);
  for (let start = 0; start < budget; start += chunk) {
    const s = await step(() => {
      alive();
      return sdk.solveMakerPow(quote.maker_key, quote.pow_nonce_hex, requestHash, Number(quote.pow_bits), start, chunk);
    }, "low");
    if (s !== undefined && s !== null) return s;
  }
  throw new Error("MAKER: the proof of work exceeded its budget");
}

function negotiationProgress(stage, extra = {}) {
  post("swap-progress", { stage, ...extra });
}

/** Start swap: quote, negotiate (PoW, init, terms check, proofs), open the
 *  durable session (WAL first), confirm with the maker, then drive it. */
async function swapStart(msg) {
  requireWriter();
  const c = requireClient();
  const blockers = swapBlockers();
  if (blockers.length) throw new Error(`SWAP_BLOCKED: ${blockers[0]}`);
  const epoch = state.lockEpoch;
  const alive = () => {
    if (!zephyrEpoch(epoch) || state.client !== c) throw new Error("LOCKED: the wallet was locked during the negotiation");
  };
  const asset = swapAsset(msg.asset);
  const direction = msg.direction === "zph_to_sol" ? "zph_to_sol" : msg.direction === "sol_to_zph" ? "sol_to_zph" : null;
  if (!direction) throw new Error("SWAP: direction must be sol_to_zph or zph_to_sol");
  const payout = amountArg(msg.payout_lamports);
  if (!sdk.devnetSwapCapOk(payout)) throw new Error("SWAP: the amount exceeds the Devnet per-swap cap");
  // The user-approved price bounds (W2-01): checked again in Rust against
  // the binding quote and the signed terms, before any key, WAL or escrow.
  const bounds = priceBoundsArg(direction, msg);
  const base = String(serviceBase("maker_api", msg.api)).replace(/\/+$/, "");
  negotiationProgress("quote");
  const raw = await makerFetch(`${base}/quote?${new URLSearchParams({ direction, asset, payout_amount: payout })}`);
  alive();
  const quote = JSON.parse(sdk.checkMakerQuote(JSON.stringify(raw), direction, asset, payout, JSON.stringify(bounds), Math.floor(Date.now() / 1000)));
  const { tip } = await zephyrTip();
  alive();
  if (tip === null) throw new Error("ZEPHYR: the Zephyr daemon reports no tip; try again");
  const role = quote.role;
  const keyIndex = await step(() => {
    alive();
    return c.swapKeyIndex(role);
  }, "high");
  let opened = false;
  try {
    const offer = JSON.parse(c.swapOffer(role));
    const takerOffer = { auth: c.swapAuthAddress(role, keyIndex), ...offer, zeph_height_hint: tip, include_oracle_memo: msg.memo !== false };
    const { body, request_hash_hex: requestHash } = JSON.parse(sdk.makerInitBody(JSON.stringify(quote), JSON.stringify(takerOffer)));
    negotiationProgress("negotiate", { pow_bits: quote.pow_bits });
    body.pow.solution_hex = await makerPow(quote, requestHash, alive);
    const init = await makerFetch(`${base}/swap/init`, body);
    alive();
    const agreed = JSON.parse(sdk.checkMakerInit(JSON.stringify(init), JSON.stringify(quote), JSON.stringify(takerOffer)));
    const rec = newRecord({
      id: agreed.swap_id_hex,
      role,
      keyIndex,
      t0Profile: quote.t0_profile,
      direction,
      asset,
      payout: quote.payout_amount,
      targetAmount: quote.target_amount,
      stateAddress: agreed.state_pda,
      epoch,
    });
    const [token, poks] = await step(() => {
      alive();
      const t = c.swapCheckTerms(role, JSON.stringify(agreed.terms), JSON.stringify(agreed.maker_poks), quote.t0_profile, tip);
      return [t, c.swapProveKeys(role, JSON.stringify(agreed.terms))];
    }, "high");
    await openWal(rec.id);
    alive();
    // Listed before the WAL exists, so a crash right after the open still resumes it.
    indexPut(rec);
    const session = await step(() => {
      alive();
      return c.swapOpen(
        JSON.stringify({
          role,
          terms: agreed.terms,
          key_index: keyIndex,
          opening: role === "alice" ? "open_swap_public" : null,
          t0_profile: quote.t0_profile,
          settle_destination: c.mainAddress(),
          checked_terms_token: JSON.parse(token),
          include_oracle_memo: agreed.include_oracle_memo,
          oracle_memo: agreed.oracle_memo,
        }),
      );
    }, "high");
    opened = true;
    try {
      await makerFetch(`${base}/swap/confirm`, JSON.parse(sdk.makerConfirmBody(agreed.swap_id_hex, agreed.session_token, poks)));
      alive();
    } catch (e) {
      // The maker never confirmed: the swap never starts (the escrow is not
      // opened by this wallet and the maker does not lock).
      try {
        session.free();
      } catch (_) {
        /* freed */
      }
      rec.status = "failed";
      rec.error = errText(e);
      try {
        indexPut(rec);
      } catch (_) {
        /* locked */
      }
      throw e;
    }
    negotiationProgress("started", { swap_id: rec.id });
    startSwap(session, rec);
    return swapRecordView(rec);
  } catch (e) {
    if (!opened) {
      try {
        if (state.client === c) c.swapAbandonKey(role, keyIndex);
      } catch (_) {
        /* the allocator recycles it on expiry */
      }
    }
    throw e;
  }
}

// ----------------------------------------------------------------- sync ----

/** Starts a cooperative sliced sync on client `c` (one slice per low-priority
 *  job). A new client starts with no notes (`W-12`), so it must sync. */
function startSync(c, slice) {
  if (state.syncing) return false;
  state.syncing = true;
  c.syncBegin(Math.max(1, Math.min(100, Number(slice) || 25)));
  schedule(() => runSyncSlice(c), "low");
  return true;
}

function runSyncSlice(c) {
  // The slice belongs to the client that started the sync; a replaced or
  // dropped client ends it.
  const r = executeSyncSlice({
    isCurrent: () => !!c && state.client === c,
    autoLock,
    onStart: () => {
      state.inSyncSlice = true;
    },
    onEnd: () => {
      state.inSyncSlice = false;
    },
    syncStep: () => c.syncStep(),
    onDone: (done) => {
      state.syncing = false;
      post("synced", { summary: JSON.parse(done), balance: JSON.parse(c.shieldedBalance()) });
    },
    onContinue: () => {
      post("progress", { what: "sync", message: "syncing (cooperative slice)" });
      schedule(() => runSyncSlice(c), "low");
    },
    onError: (e) => {
      state.syncing = false;
      post("sync-error", { code: errCode(e), message: errText(e) });
    },
  });
  if (r.status === "locked" || (r.status === "stale" && !state.client)) {
    state.syncing = false;
  }
}

// -------------------------------------------------------------- handlers ---

/** After an endpoint change the client's router still holds the old
 *  endpoint vector: drop it, and reconnect at once when the wallet is
 *  unlocked and the new set still meets the quorum. */
async function endpointsChanged() {
  const wasConnected = !!state.client;
  dropClient();
  const r = await probeAll();
  let reconnectError = null;
  if (wasConnected && state.wallet && state.gate && state.gate.shielded_spends_allowed) {
    try {
      await connect();
      // The rebuilt client holds no notes yet: resync in the background.
      startSync(state.client, 25);
    } catch (e) {
      reconnectError = errText(e);
    }
  }
  if (wasConnected && !state.client) post("disconnected", { reason: reconnectError || "the RPC endpoint set changed" });
  return { ...r, connected: !!state.client, reconnected: wasConnected && !!state.client, reconnect_error: reconnectError };
}

const HANDLERS = {
  async boot(msg) {
    if (state.ready) return status();
    const wasm = await sriFetch(BUILD.wasmUrl, BUILD.wasmSri);
    await init({ module_or_path: wasm });
    const [mRes, sRes] = await Promise.all([
      fetch(`manifest.json?t=${Date.now()}`, { cache: "no-store", credentials: "omit" }),
      fetch(`manifest.sig?t=${Date.now()}`, { cache: "no-store", credentials: "omit" }),
    ]);
    if (!mRes.ok || !sRes.ok) throw new Error("MANIFEST: the signed build manifest is missing");
    state.manifestBytes = new Uint8Array(await mRes.arrayBuffer());
    state.manifestSig = (await sRes.text()).trim();
    state.manifest = JSON.parse(sdk.verifyBuildManifest(state.manifestBytes, state.manifestSig));
    const info = JSON.parse(sdk.buildInfo());
    state.profile = info.profile;
    // Fail closed if the JS bundle's build features disagree with the
    // SRI-pinned WASM profile; E2E hooks attach only after this succeeds.
    state.e2eBuild = verifyBuildFeatures(BUILD.features, state.profile && state.profile.build_features);
    const circ = await artifact("circuit/transact.wasm");
    state.witnessModule = await WebAssembly.compile(circ.bytes);
    state.witness = await TransactWitness.create(state.witnessModule);
    // Published builds ignore a boot-time auto-lock value (a link must not
    // stretch the unlock window); they change it only through
    // `set-autolock` after unlock.
    // The user's own choice (set after unlock) is kept in IndexedDB `meta`.
    try {
      const saved = await idbGet("meta", "auto-lock-s");
      if (Number.isSafeInteger(saved)) state.autoLockS = clampAutoLock(saved);
    } catch (_) {
      /* keep the default */
    }
    if (state.e2eBuild && msg.autoLockS) state.autoLockS = clampAutoLock(msg.autoLockS);
    await probeStorage();
    await probeCachedAssets();
    if (navigator.locks) {
      await new Promise((resolve) => {
        navigator.locks.request(WRITER_LOCK, { ifAvailable: true }, (lock) => {
          state.writer = !!lock;
          resolve();
          // Hold the writer lock for the Worker's lifetime.
          return lock ? new Promise(() => {}) : undefined;
        });
      });
    } else {
      state.writer = false;
    }
    const saved = await loadEndpoints().catch(() => null);
    state.endpoints = saved || defaultEndpoints();
    if (state.e2eBuild) Object.assign(HANDLERS, E2E_HANDLERS);
    state.ready = true;
    return status();
  },

  status: () => status(),

  async "vault-status"() {
    const index = await loadIndex();
    return { exists: index.wallets.length > 0, ...publicIndex(index) };
  },

  // Renames a saved wallet (the index only; no secret is touched).
  async "rename-wallet"(msg) {
    requireWriter();
    const name = cleanName(msg.name);
    if (!name) throw new Error("NAME: enter a wallet name");
    const index = await loadIndex();
    const e = index.wallets.find((w) => w.id === String(msg.walletId || state.walletId || ""));
    if (!e) throw new Error("NO_VAULT: that wallet is not saved in this browser");
    e.name = name;
    await saveIndex(index);
    return { ...publicIndex(index), wallet: state.wallet ? await walletInfo() : null };
  },

  // Step 2 of Create wallet: the user confirmed a saved backup (wallet file
  // or written-down phrase) of the unlocked wallet.
  async "mark-backed-up"() {
    requireWallet();
    requireWriter();
    const index = await loadIndex();
    const e = index.wallets.find((w) => w.id === state.walletId);
    if (!e) throw new Error("NO_VAULT: the unlocked wallet is not in the index");
    e.backed_up = true;
    await saveIndex(index);
    return walletInfo();
  },

  async "request-persist"() {
    try {
      state.persisted = !!(await navigator.storage.persist());
    } catch (_) {
      state.persisted = false;
    }
    return { persisted: state.persisted };
  },

  // A new wallet is always added (never replaces a saved one); its Step 2
  // backup is still to be confirmed.
  async create(msg) {
    requireWriter();
    return addWallet(sdk.WasmWallet.create(String(msg.password || "")), msg, false);
  },

  // A restored wallet comes from its own backup (the phrase).
  async restore(msg) {
    requireWriter();
    return addWallet(sdk.WasmWallet.restore(String(msg.phrase || ""), String(msg.password || "")), msg, true);
  },

  // Unlocks one saved wallet (`walletId`; default: the last used one).
  async unlock(msg) {
    let w = null;
    let keep = false;
    try {
      const { entry } = await vaultStore.unlock(msg.walletId, (bytes) => {
        w = sdk.WasmWallet.unlock(bytes, String(msg.password || ""));
        return { address: w.solanaAddress(), kind: w.kind() };
      });
      keep = true;
      return installWallet(w, entry.id);
    } finally {
      if (!keep && w) freeWallet(w);
    }
  },

  lock() {
    lockWallet("manual lock");
    return null;
  },

  "external-message"(msg) {
    return { message: Array.from(sdk.derivationMessage(msg.wallet)) };
  },

  async "external-finish"(msg) {
    requireWriter();
    const sig1 = new Uint8Array(msg.sig1 || []);
    const sig2 = new Uint8Array(msg.sig2 || []);
    try {
      const w = sdk.WasmWallet.fromExternal(
        String(msg.wallet),
        sig1,
        sig2,
        msg.passphrase ? String(msg.passphrase) : undefined,
        !!msg.allowSignatureOnly,
        String(msg.password || ""),
      );
      // Recovered with the same Solana wallet and passphrase: no Step 2.
      return await addWallet(w, msg, true);
    } finally {
      sig1.fill(0);
      sig2.fill(0);
    }
  },

  "export-phrase"(msg) {
    return { phrase: requireWallet().exportPhrase(String(msg.password || "")) };
  },

  "export-zephyr"(msg) {
    return { spend_key_hex: requireWallet().exportZephyrSpendKey(String(msg.password || "")) };
  },

  async "set-autolock"(msg) {
    requireWallet();
    state.autoLockS = clampAutoLock(msg.seconds);
    // Kept for the next visit (a read-only tab changes only its own Worker).
    if (state.writer) await idbPut("meta", "auto-lock-s", state.autoLockS, (b) => b === state.autoLockS);
    return { seconds: state.autoLockS, text: durationText(state.autoLockS) };
  },

  // Network settings: back to the pinned default legs.
  async "reset-endpoints"() {
    requireWriter();
    state.endpoints = defaultEndpoints();
    await saveEndpoints(state.endpoints);
    return endpointsChanged();
  },

  // Settings, Security: download and verify the proving key ahead of the
  // first spend. Detached (it only orchestrates; the download shares one
  // in-flight promise with a spend); it touches no secret.
  "prefetch-prover": Object.assign(
    async () => {
      if (!state.ready) throw new Error("NOT_READY: the wallet is still starting");
      const r = await artifact("prover/transact_pk.ark");
      return { bytes: r.bytes.length, asset: state.assets.prover };
    },
    { detached: true },
  ),

  async "add-endpoint"(msg) {
    requireWriter();
    const parsed = JSON.parse(sdk.splitBearerUrl(String(msg.url || "").trim()));
    if (parsed.bearer_token && isSameOrigin(parsed.url)) {
      throw new Error("CONFIG: the same-origin RPC proxy takes no token (its server adds its own); remove the #bearer= part");
    }
    const op = String(msg.operator_id || "").trim();
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/i.test(op)) throw new Error("CONFIG: operator label: 2 to 63 letters, digits, dot, dash");
    state.endpoints = state.endpoints.filter((e) => e.url !== parsed.url);
    state.endpoints.push({ url: parsed.url, operator_id: op, bearer_token: parsed.bearer_token || null });
    await saveEndpoints(state.endpoints);
    return endpointsChanged();
  },

  async "remove-endpoint"(msg) {
    requireWriter();
    state.endpoints = state.endpoints.filter((e) => e.url !== msg.url);
    await saveEndpoints(state.endpoints);
    return endpointsChanged();
  },

  async probe() {
    return probeAll();
  },

  async connect() {
    return connect();
  },

  async balances() {
    const out = { public_lamports: null, shielded: null, view_only: false };
    const w = requireWallet();
    if (state.client) {
      out.public_lamports = state.client.publicBalance(undefined);
      out.shielded = JSON.parse(state.client.shieldedBalance());
    } else if (state.liveEndpoints.length) {
      // Viewing stays usable with one leg: an unverified single-RPC read.
      const leg = state.endpoints.find((e) => e.url === state.liveEndpoints[0].url);
      const headers = { "content-type": "application/json" };
      const tok = leg ? legToken(leg) : null;
      if (tok) headers.authorization = `Bearer ${tok}`;
      const r = await fetch(state.liveEndpoints[0].url, {
        method: "POST",
        headers,
        credentials: "omit",
        signal: netSignal(),
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [w.solanaAddress(), { commitment: "finalized" }] }),
      });
      if (DEAD_STATUSES.has(r.status)) legDied(state.liveEndpoints[0].url, r.status);
      const j = await r.json().catch(() => null);
      out.public_lamports = j && j.result && Number.isSafeInteger(j.result.value) ? String(j.result.value) : null;
      out.view_only = true;
    }
    return out;
  },

  sync: Object.assign(
    async (msg) => ({ started: startSync(requireClient(), msg.slice) }),
    { priority: "low" },
  ),

  "shielded-address"(msg) {
    return { address: requireClient().shieldedAddress(Number(msg.index) || 0) };
  },

  async shield(msg) {
    const lamports = amountArg(msg.lamports);
    return spend((c) => c.deposit(lamports, Number(msg.keyIndex) || 0));
  },

  async transfer(msg) {
    const lamports = amountArg(msg.lamports);
    return spend((c) => c.transfer(String(msg.to), lamports, Number(msg.changeIndex) || 1));
  },

  async unshield(msg) {
    const lamports = amountArg(msg.lamports);
    return spend((c) => c.withdraw(String(msg.to), lamports, Number(msg.changeIndex) || 2));
  },

  "signature-status"(msg) {
    return { status: requireClient().signatureStatus(String(msg.signature)) };
  },

  // External-wallet funding: the destination is always this wallet's own
  // derived main account (enforced in Rust); a `to` from the page is ignored.
  "funding-message"(msg) {
    requireWriter();
    const c = requireClient();
    const lamports = amountArg(msg.lamports);
    const blockhash = c.finalizedBlockhash();
    const m = c.fundingMessage(String(msg.from), lamports, blockhash);
    return { message: Array.from(m), blockhash, to: c.mainAddress(), lamports };
  },

  "funding-submit"(msg) {
    requireWriter();
    const c = requireClient();
    return JSON.parse(c.submitFunding(String(msg.from), amountArg(msg.lamports), String(msg.blockhash), new Uint8Array(msg.signature || [])));
  },

  async oracle(msg) {
    const url = `${serviceBase("oracle_api", msg.api)}/latest`;
    const r = await fetch(url, { credentials: "omit", cache: "no-store", signal: netSignal() });
    if (!r.ok) throw new Error(`ORACLE: ${r.status}`);
    const raw = await r.text();
    const prev = state.oraclePrev;
    const now = Date.now() / 1000;
    // Signature chain, env, genesis, TTL and expiry first (no anchor).
    let v = JSON.parse(sdk.verifyOracleSnapshot(raw, undefined, undefined, now));
    if (v.verified && prev) {
      if (v.sequence < prev.sequence) {
        v = { verified: false, error: `rollback: sequence ${v.sequence} is below the ${prev.sequence} already seen` };
      } else if (v.sequence === prev.sequence && v.payload_sha256 !== prev.sha) {
        v = { verified: false, error: `equivocation: two different snapshots claim sequence ${v.sequence}` };
      } else if (v.sequence === prev.sequence + 1) {
        // Contiguous: the prev_snapshot_sha256 hash chain must link.
        v = JSON.parse(sdk.verifyOracleSnapshot(raw, prev.sequence, prev.sha, now));
      } else if (v.sequence > prev.sequence + 1) {
        v.chain_note = `sequences ${prev.sequence + 1} to ${v.sequence - 1} were not observed; hash-chain linkage not checked across the gap`;
      }
    }
    if (v.verified && (!prev || v.sequence > prev.sequence)) state.oraclePrev = { sequence: v.sequence, sha: v.payload_sha256 };
    return v;
  },

  async registry() {
    return JSON.parse(requireClient().fetchRegistry("0"));
  },

  "memo-negotiate"(msg) {
    return JSON.parse(sdk.negotiateOracleMemo(!!msg.local, !!msg.peer, msg.memo || undefined, JSON.stringify(msg.terms)));
  },

  "memo-default"() {
    return { include_oracle_memo: sdk.defaultIncludeOracleMemo() };
  },

  "claim-memo-allowed"(msg) {
    return { allowed: sdk.claimMemoAllowed(Number(msg.now), Number(msg.tcd), !!msg.resign) };
  },

  "swap-plan"(msg) {
    const now = Math.floor(Date.now() / 1000);
    const p = msg.profile;
    const t0 = now + p.t0_offset;
    const tReady = t0 + 3600;
    const t2 = now + p.t2_offset;
    const role = p.direction === 1 ? "alice" : "bob";
    const lsr = JSON.parse(sdk.latestSafeReturn(role, tReady, p.claim_window, t2, undefined, 1800));
    return {
      role,
      t0,
      t_ready_deadline: tReady,
      t2,
      latest_safe_return: lsr.latest_safe_return,
      deadline: lsr.deadline,
      why: lsr.why,
      cap_ok: sdk.devnetSwapCapOk(amountArg(msg.payout_lamports)),
      cap_lamports: state.profile.devnet_swap_cap_lamports,
      blockers: swapBlockers(),
    };
  },

  "swap-blockers"() {
    return { blockers: swapBlockers() };
  },

  // Live browser swaps (W-2). Start is detached: it orchestrates queued
  // jobs (maker requests, proof of work, terms checks, the session open)
  // and never holds the queue itself.
  "swap-start": Object.assign((msg) => swapStart(msg), { detached: true }),

  "swap-list"() {
    const live = [...swaps.values()].map((e) => swapRecordView(e.record));
    let listed = [];
    try {
      if (state.walletAddr) listed = loadSwapIndex();
    } catch (_) {
      listed = [];
    }
    return { swaps: live, listed: listed.filter((e) => !swaps.has(e.swap_id)) };
  },

  "swap-refund-confirm"(msg) {
    const e = swaps.get(String(msg.swapId || "").toLowerCase());
    if (!e) throw new Error("SWAP: no active swap with this id");
    e.session.confirmRefundWithoutTimer();
    e.driver.start();
    return swapRecordView(e.record);
  },

  // Indicative maker quote for one swap asset (Phase 3.5b). The asset must be
  // a swap asset of the SDK profile (never a free page string), and the
  // maker's answer must echo exactly that asset (`Neg-2` in the UI: a quote
  // for another Zephyr asset is never shown as this asset's price). A non-OK
  // answer comes back as a notice, not an exception, so the page can show it.
  async quotes(msg) {
    const asset = swapAsset(msg.asset);
    const base = serviceBase("maker_api", msg.api);
    const r = await fetch(`${base}/quote/indicative?asset=${encodeURIComponent(asset)}`, {
      credentials: "omit",
      cache: "no-store",
      signal: netSignal(),
    });
    let doc = null;
    try {
      doc = await r.json();
    } catch (_) {
      doc = null;
    }
    if (!r.ok) {
      const e = doc && typeof doc.error === "object" && doc.error ? doc.error : {};
      return {
        asset,
        ok: false,
        status: r.status,
        code: typeof e.code === "string" ? e.code.slice(0, 40) : `HTTP_${r.status}`,
        notice: typeof e.message === "string" ? e.message.slice(0, 200) : `maker answered ${r.status}`,
      };
    }
    if (!doc || typeof doc !== "object") throw new Error("MAKER: the quote is not a JSON object");
    // The live maker signs `{payload, signature}`; the local harness serves the flat payload.
    const q = doc.payload && typeof doc.payload === "object" ? { ...doc.payload, signature: doc.signature } : { ...doc };
    if (q.asset !== asset) throw new Error(`MAKER: quote is for ${JSON.stringify(q.asset)}, not ${asset}`);
    for (const k of ["bid_e8", "ask_e8"]) {
      if (!/^[1-9]\d{0,18}$/.test(String(q[k]))) throw new Error(`MAKER: malformed ${k}`);
      q[k] = String(q[k]);
    }
    q.ok = true;
    // Only the spec values reach the page. A pre-3.5b maker omits the field
    // (implicitly "OK", as in the SDK client); any other value, of any type,
    // is treated as "UNAVAILABLE" and never passed through raw.
    if (q.asset_status === undefined) q.asset_status = "OK";
    else if (!ASSET_STATUSES.has(q.asset_status)) q.asset_status = "UNAVAILABLE";
    if (q.reserve_ratio_bps !== undefined && !/^\d{1,12}$/.test(String(q.reserve_ratio_bps))) {
      throw new Error("MAKER: malformed reserve_ratio_bps");
    }
    return q;
  },

  "swap-assets"() {
    return { assets: swapAssets() };
  },

  // Browser Zephyr wallet (W-1). Prefetch downloads and verifies the pinned
  // library when the Swap tab first opens (no key involved); open derives
  // the wallet after password re-authentication; sync refreshes balances.
  // All three are detached: downloads and syncs never hold the job queue.
  "zephyr-prefetch": Object.assign(
    async () => {
      requireWallet();
      await zephyrLib.load();
      return { asset: state.assets.zephyr, loaded: true };
    },
    { detached: true },
  ),

  "zephyr-open": Object.assign((msg) => zephyrOpen(msg), { detached: true }),

  "zephyr-sync": Object.assign(
    () => {
      requireWallet();
      return zephyrSync();
    },
    { detached: true },
  ),

  "zephyr-status"() {
    return zephyrView();
  },

  async "faucet-info"(msg) {
    const base = serviceBase("faucet", msg.api);
    const r = await fetch(`${base}/api/info`, { credentials: "omit", cache: "no-store", signal: netSignal() });
    if (!r.ok) throw new Error(`FAUCET: ${r.status}`);
    return r.json();
  },

  // Detached: the challenge, every proof-of-work chunk and the final request
  // are separate queued jobs (the chunks low priority, not user activity),
  // so a queued auto-lock and user operations run between them. Keyless: no
  // secret is touched. A lock aborts the flow. The redeem code is sent only
  // in the request body and never posted back or logged.
  "faucet-drip": Object.assign(
    async (msg) => {
      requireWriter();
      const epoch = state.lockEpoch;
      const signal = netSignal();
      const alive = () => {
        if (state.lockEpoch !== epoch || signal.aborted) throw new Error("ABORTED: the wallet was locked; the faucet request was cancelled");
      };
      const base = serviceBase("faucet", msg.api);
      const kind = msg.kind === "redeem" || msg.kind === "zph" ? msg.kind : "sol";
      const target = await step(() => {
        if (kind !== "sol") return null;
        const a = String(msg.address || "").trim() || (state.wallet ? state.wallet.solanaAddress() : "");
        if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) throw new Error("FAUCET: enter a Solana address (or press Use my address)");
        return a;
      }, "high");
      const ch = await step(async () => {
        alive();
        const r = await fetch(`${base}/api/challenge`, { credentials: "omit", cache: "no-store", signal });
        if (!r.ok) throw new Error(`FAUCET: challenge ${r.status}`);
        return r.json();
      }, "high");
      const solution = await solvePow(ch.nonce, ch.difficulty_bits, alive);
      return step(async () => {
        alive();
        const pow = { pow_nonce: ch.nonce, pow_solution: solution };
        const body =
          kind === "redeem"
            ? { code: msg.code, zephyr_address: msg.zephyr_address, ...pow }
            : kind === "zph"
              ? { zephyr_address: msg.zephyr_address, ...pow }
              : { solana_address: target, ...pow };
        const path = kind === "redeem" ? "/api/redeem/zephyr" : kind === "zph" ? "/api/drip/zph" : "/api/drip/sol";
        const r = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          credentials: "omit",
          body: JSON.stringify(body),
          signal,
        });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(`FAUCET: ${j.error || r.status}`);
        return { ...j, pow_bits: ch.difficulty_bits };
      }, "high");
    },
    { detached: true },
  ),

  // Network connection on unlock (and the Connect button): the same pin
  // verification `connect()` and background sync. Not user activity (it
  // never stretches the auto-lock); a lock aborts its requests and drops the
  // client. Below the quorum it connects nothing and reports why: spends
  // stay blocked. It never involves an external wallet (no popup).
  "auto-connect": Object.assign(
    async () => {
      requireWallet();
      const epoch = state.lockEpoch;
      if (!state.gate || !state.gate.shielded_spends_allowed) await probeAll();
      sameEpoch(epoch);
      if (!state.gate || !state.gate.shielded_spends_allowed) {
        return { connected: false, gate: state.gate, endpoints: publicEndpoints() };
      }
      const r = await connect();
      const c = requireClient();
      const shielded = c.shieldedAddress(0);
      const syncStarted = startSync(c, 25);
      return { connected: true, ...r, shielded_address: shielded, sync_started: syncStarted, endpoints: publicEndpoints() };
    },
    { activity: false },
  ),

  // `parnote-wallet-v1` export (local phrase wallets only): password
  // re-authentication by opening the stored vault, then a fresh-salt scrypt;
  // returns ciphertext bytes only. The auto-lock is held off throughout.
  async "export-file"(msg) {
    const w = requireWallet();
    return withSecretHold(async () => {
      const bytes = w.exportFile(String(msg.password || ""));
      return { file: bytes, address: w.solanaAddress(), bytes: bytes.length };
    });
  },

  // `parnote-wallet-v1` import. The whole parse, decryption and address
  // verification completes before the overwrite guard and before any
  // storage write: a failed import leaves the stored vault, WAL and OPFS
  // slots untouched. With a stored vault and no confirmation, it reports the
  // verified address (for the confirmation dialog) and stores nothing.
  async "import-file"(msg) {
    requireWriter();
    const buf = msg.file instanceof ArrayBuffer ? new Uint8Array(msg.file) : msg.file instanceof Uint8Array ? msg.file : null;
    if (!buf) throw new Error("FILE_FORMAT: no wallet file was given");
    if (buf.byteLength > MAX_WALLET_FILE_BYTES) throw new Error("FILE_TOO_LARGE: the wallet file is larger than 64 KiB");
    return withSecretHold(async () => {
      const w = sdk.WasmWallet.importFile(buf, String(msg.password || ""));
      // The file is its own backup: no Step 2. `addWallet` frees the
      // decrypted wallet on any refusal (an already saved wallet, the limit).
      return { ...(await addWallet(w, msg, true)), imported: true };
    });
  },
};

// Test and diagnostic operations: present only in the local end-to-end
// harness build (`e2e-local`); a published Worker answers UNKNOWN_OP.
const E2E_HANDLERS = {
  async "wal-probe"(msg) {
    // Durability check of the WAL append path (append + flush + read-back,
    // surviving a reload) in its own `probe-<id>.log` namespace: it never
    // touches a real `wal-<id>.log`.
    requireWriter();
    if (!state.opfs) throw new Error(`STORAGE: ${state.ephemeralReason}`);
    const id = String(msg.swapId || "probe").replace(/[^0-9a-f]/gi, "").slice(0, 64) || "probe";
    await opfsOpen(probeName(id));
    const host = makeHost(probeName);
    if (msg.write) {
      host.walAppend(id, new TextEncoder().encode(String(msg.write)));
      host.walSync(id);
    }
    return { contents: new TextDecoder().decode(host.walReadAll(id)) };
  },

  "oracle-raw"(msg) {
    return JSON.parse(sdk.verifyOracleSnapshot(String(msg.raw), undefined, undefined, Number(msg.now) || Date.now() / 1000));
  },

  "lock-verdict"(msg) {
    return JSON.parse(
      sdk.lockVerdictDual(
        swapAsset(msg.asset),
        msg.incoming,
        msg.aTxs,
        msg.bTxs,
        msg.aHeaders,
        msg.bHeaders,
        msg.split,
        msg.viewKey,
        amountArg(msg.target),
        Number(msg.minConf),
      ),
    );
  },

  async "wipe-local"() {
    // Removes every local copy of the wallet (vault, device key, OPFS) for
    // the seed-only recovery drill; the recovery phrase is the backup.
    requireWriter();
    lockWallet("local data wiped");
    for (const name of [...state.opfsHandles.keys()]) opfsClose(name);
    state.slotFiles.clear();
    for (const key of await idbKeys("vault")) await idbDelete("vault", key);
    await idbDelete("meta", "device-key");
    await idbDelete("meta", "auto-lock-s");
    await idbDelete("meta", VAULT_ANCHOR_META_KEY);
    try {
      const dir = await navigator.storage.getDirectory();
      for await (const name of dir.keys()) await dir.removeEntry(name);
    } catch (_) {
      /* no OPFS */
    }
    state.endpoints = defaultEndpoints();
    return null;
  },

  async "test-busy"(msg) {
    // Holds the job queue for `ms` with an await inside (an async job such
    // as a proving-key download) to test the auto-lock race.
    await new Promise((r) => setTimeout(r, Math.min(60000, Number(msg.ms) || 0)));
    return { unlocked: !!state.wallet };
  },

  "test-secret-in-flight"(msg) {
    state.secretInFlight = !!msg.on;
    post("secret", { in_flight: state.secretInFlight });
    return { secret_in_flight: state.secretInFlight };
  },

  // Harness swap leg: runs the real WAL-logged lock or sweep flow
  // (`zephyrRelay`, `zephyrSweepJoint`) against a scripted wallet double, so
  // the page states, the WAL records and the message guard are exercised
  // without a funded Zephyr chain.
  async "zephyr-harness"(msg) {
    requireWallet();
    const asset = swapAsset(msg.asset);
    const ticker = tickerOf(asset);
    const outcome = ["accepted", "unknown", "rejected"].includes(msg.outcome) ? msg.outcome : "accepted";
    const swapId = String(msg.swapId || "00000000000000000000000000000001");
    const dest = String(msg.address || state.zephyr.address || `ZEPHYR${"1".repeat(92)}`);
    const amount = msg.amount === undefined ? null : BigInt(amountArg(msg.amount));
    const calls = [];
    const tx = (a) => ({ hash: "ab".repeat(32), sourceAsset: ticker, destinationAsset: ticker, destinations: [{ address: dest, amount: a }], amount: a, fee: 300000000n });
    const double = {
      async prepareTransfer(cfg) {
        calls.push("prepareTransfer");
        const a = cfg.destinations[0].amount;
        return { token: "f".repeat(32), build: { multipleTxs: !!msg.split, txs: msg.split ? [tx(a), tx(a)] : [tx(a)] } };
      },
      async prepareSweepUnlocked() {
        calls.push("prepareSweepUnlocked");
        return { token: "e".repeat(32), build: { multipleTxs: false, totalAmount: 5n * 10n ** 12n, totalFee: 300000000n, txs: [tx(5n * 10n ** 12n)] } };
      },
      async relayPrepared() {
        calls.push("relayPrepared");
        // As myzephyr-ts: with nothing accepted in this call, relayPrepared
        // rejects with a ZephyrWalletError (a fixed code and diagnostic).
        if (outcome === "unknown") throw Object.assign(new Error("ZephyrWalletError"), { name: "ZephyrWalletError", code: "RELAY_UNKNOWN", diagnostic: "NO_ANSWER" });
        if (outcome === "rejected") throw Object.assign(new Error("ZephyrWalletError"), { name: "ZephyrWalletError", code: "TX_REJECTED", diagnostic: "DOUBLE_SPEND" });
        return { complete: true, txs: [{ hash: "ab".repeat(32), outcome: "accepted", notRelayed: false }] };
      },
      async discardPrepared() {
        calls.push("discardPrepared");
        return true;
      },
      async sync() {
        calls.push("sync");
        return { numBlocksFetched: 0, receivedMoney: false };
      },
      async close() {
        calls.push("close");
      },
    };
    let result;
    let error = null;
    try {
      if (msg.kind === "sweep") {
        result = await zephyrSweepJoint({ swapId, asset, jointSpendKey: String(msg.jointKey), restoreHeight: 481800, open: async () => double });
      } else {
        result = await zephyrRelay({ kind: "lock", swapId, asset, address: dest, amount, wallet: double });
      }
    } catch (e) {
      error = errText(e);
    }
    const id = swapId.toLowerCase();
    let wal = "";
    try {
      wal = new TextDecoder().decode(readAll(opfsHandle(`zwal-${id}.log`)));
    } catch (_) {
      wal = "";
    }
    return { result: result || null, error, calls, wal, guarded: secretGuard.size };
  },

  // The swap suite's loopback mock Zephyr chain (lock verdicts, relays,
  // confirmations): replaces the daemon and the library wallets of the swap
  // legs; the write-ahead-logged relay flow, the guard and the epochs stay real.
  "swap-zephyr-mock"(msg) {
    const base = msg.api === null ? null : String(msg.api);
    if (base !== null && !LOOPBACK_SERVICE.test(`${base}/`)) throw new Error("CONFIG: the mock chain is loopback-only");
    state.zmock = base;
    return { zmock: state.zmock };
  },

  // Headless engines may refuse `navigator.storage.persist()` (no user
  // engagement) or strict IndexedDB durability: the swap suite records the
  // real answer and then lifts only these two blockers for its own profile.
  "test-durable-grant"() {
    const real = { persisted: state.persisted, idb_strict: state.idbStrict === true };
    state.persisted = true;
    state.idbStrict = true;
    return real;
  },

  "test-clock-offset"(msg) {
    state.clockOffsetS = Math.max(0, Math.min(7200, Math.floor(Number(msg.seconds) || 0)));
    return { offset: state.clockOffsetS };
  },

  "zephyr-guard-probe"(msg) {
    // Posts a message that carries a guarded secret: the guard must refuse it.
    secretGuard.add(String(msg.secret));
    try {
      post("progress", { what: "probe", message: `leak ${String(msg.secret)}` });
    } finally {
      secretGuard.delete(String(msg.secret));
    }
    return { posted: true };
  },

  "test-opfs-names": async () => {
    const dir = await navigator.storage.getDirectory();
    const names = [];
    for await (const name of dir.keys()) names.push(name);
    return { names: names.sort() };
  },
};

function clampAutoLock(v) {
  const n = Number(v);
  return Math.min(MAX_AUTOLOCK_S, Math.max(MIN_AUTOLOCK_S, Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_AUTOLOCK_S));
}

/** Service base URL: the pinned profile endpoint, or (only in the local
 *  end-to-end build) a loopback override passed by the test page. */
function serviceBase(kind, override) {
  if (override !== undefined && override !== null && state.e2eBuild) {
    const o = String(override);
    if (!LOOPBACK_SERVICE.test(o)) throw new Error("CONFIG: service overrides are loopback-only (http://127.0.0.1 or http://localhost)");
    return o;
  }
  return state.profile.endpoints[kind];
}

/** The pinned default legs (profile.rs `default_legs`): the same-origin
 *  `/rpc/a` proxy, resolved against this Worker's own origin, plus the
 *  independent public Devnet operator. A fresh wallet meets the quorum with
 *  zero manual entry. */
function defaultEndpoints() {
  return state.profile.default_legs.map((l) => ({
    url: l.same_origin ? new URL(l.url, self.location.origin).href : l.url,
    operator_id: l.operator_id,
    rps_cap: l.rps_cap,
    bearer_token: null,
  }));
}

/** Keyless proof of work in chunks, each its own low-priority queued job
 *  (not user activity): user operations and the queued auto-lock run
 *  between chunks. `alive()` throws once the flow was cancelled. */
async function solvePow(nonce, bits, alive = () => {}) {
  const chunk = 50000;
  for (let start = 0; start <= 1e9; start += chunk) {
    const s = await step(() => {
      alive();
      return sdk.solvePow(nonce, bits, start, chunk);
    }, "low");
    if (s !== undefined && s !== null) return s;
    post("progress", { what: "pow", message: `proof of work: ${start + chunk} hashes` });
  }
  throw new Error("FAUCET: proof of work exceeded its budget");
}

async function status() {
  return {
    ready: state.ready,
    features: state.profile ? state.profile.build_features : BUILD.features,
    profile: state.profile,
    manifest: state.manifest ? { name: state.manifest.name, build_id: state.manifest.build_id, files: Object.keys(state.manifest.files).length } : null,
    writer: state.writer,
    persisted: state.persisted,
    opfs: state.opfs,
    idb_strict: state.idbStrict === true,
    ephemeral_reason: state.ephemeralReason,
    unlocked: !!state.wallet,
    wallet: await walletInfo(),
    connected: !!state.client,
    endpoints: publicEndpoints(),
    gate: state.gate,
    auto_lock_s: state.autoLockS,
    auto_lock_text: durationText(state.autoLockS),
    secret_in_flight: state.secretInFlight,
    syncing: state.syncing,
    assets: state.assets,
    zephyr: zephyrView(),
  };
}
