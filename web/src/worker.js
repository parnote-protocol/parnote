// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: the dedicated wallet Worker.
//
// Every secret lives here and nowhere else: the recovery phrase, the 64-byte
// root and every derived key stay inside `parnote-sdk-wasm` (Rust memory);
// the vault's WebCrypto device key is non-extractable; RPC tokens are kept in
// the vault store, wrapped by the same device key. The page receives public
// data and signatures only, plus the recovery phrase on an explicit export
// after password re-authentication (never copied to the clipboard).
//
// The Worker is single-threaded. Jobs run one per macrotask in two priority
// lanes: user operations (shield, transfer, unshield, swap steps) always run
// before cooperative wallet-sync slices.

import init, * as sdk from "./pkg/parnote_sdk_wasm.js";
import { TransactWitness } from "./lib/witness.js";

// Replaced by the build (scripts/build.mjs); a missing value fails closed.
const BUILD = {
  wasmUrl: "__PARNOTE_WASM_URL__",
  wasmSri: "__PARNOTE_WASM_SRI__",
  features: "__PARNOTE_FEATURES__",
};

const DB_NAME = "parnote-wallet";
const DB_VERSION = 1;
const WRITER_LOCK = "parnote-wallet-writer";
const MIN_AUTOLOCK_S = 5;
const MAX_AUTOLOCK_S = 3600;
const HTTP_TIMEOUT_MS = 20000;

const state = {
  ready: false,
  manifestBytes: null,
  manifestSig: null,
  manifest: null,
  profile: null,
  writer: false,
  persisted: false,
  opfs: false,
  ephemeralReason: null,
  wallet: null,
  client: null,
  witness: null,
  proverLoaded: false,
  endpoints: [],
  liveEndpoints: [],
  gate: null,
  oraclePrev: null,
  autoLockS: 300,
  lastActivity: Date.now(),
  syncing: false,
  opfsHandles: new Map(),
  memState: new Map(),
};

// ------------------------------------------------------------- messaging --

function post(type, payload) {
  self.postMessage({ type, ...payload });
}

const high = [];
const low = [];
let pumping = false;

function schedule(job, priority = "high") {
  (priority === "high" ? high : low).push(job);
  if (!pumping) {
    pumping = true;
    setTimeout(pump, 0);
  }
}

async function pump() {
  const job = high.shift() || low.shift();
  if (job) {
    try {
      await job();
    } catch (e) {
      post("error", { message: errText(e) });
    }
  }
  if (high.length || low.length) setTimeout(pump, 0);
  else pumping = false;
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
  const handler = HANDLERS[op];
  const reply = (ok, data) => post("reply", { id, ok, ...data });
  if (!handler) {
    reply(false, { code: "UNKNOWN_OP", message: `unknown operation ${op}` });
    return;
  }
  const run = async () => {
    try {
      const data = await handler(msg);
      reply(true, { data: data === undefined ? null : data });
    } catch (e) {
      reply(false, { code: errCode(e), message: errText(e) });
    }
  };
  schedule(run, handler.priority || "high");
};

// -------------------------------------------------------------- integrity --

async function sriFetch(url, integrity) {
  if (!integrity || integrity.startsWith("__")) throw new Error("INTEGRITY: missing build integrity value");
  const r = await fetch(url, { integrity, cache: "no-cache", credentials: "omit" });
  if (!r.ok) throw new Error(`INTEGRITY: ${url} answered ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
}

/** Loads a large artifact through the Cache API, verifying its SHA-256
 *  against the signed manifest on every load (cache hits included). */
async function artifact(path) {
  const entry = state.manifest.files[path];
  if (!entry) throw new Error(`MANIFEST: ${path} is not in the signed manifest`);
  const url = `${path}?v=${entry.sha256.slice(0, 16)}`;
  let bytes = null;
  let cache = null;
  try {
    cache = await caches.open("parnote-artifacts-v1");
    const hit = await cache.match(url);
    if (hit) bytes = new Uint8Array(await hit.arrayBuffer());
  } catch (_) {
    cache = null;
  }
  if (bytes) {
    try {
      sdk.checkArtifact(state.manifestBytes, state.manifestSig, path, bytes);
      return { bytes, cached: true };
    } catch (e) {
      // A tampered or stale cache entry is discarded and fetched again.
      post("integrity", { path, message: errText(e) });
      if (cache) await cache.delete(url);
    }
  }
  const r = await fetch(url, { cache: "no-cache", credentials: "omit" });
  if (!r.ok) throw new Error(`MANIFEST: ${path} answered ${r.status}`);
  bytes = new Uint8Array(await r.arrayBuffer());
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

/** Durable write: `durability: "strict"`, then an independent read-back. */
async function idbPut(store, key, value, compare) {
  const db = await idb();
  try {
    await new Promise((resolve, reject) => {
      let tx;
      try {
        tx = db.transaction(store, "readwrite", { durability: "strict" });
      } catch (_) {
        tx = db.transaction(store, "readwrite");
      }
      tx.objectStore(store).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("transaction aborted"));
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
      const tx = db.transaction(store, "readwrite", { durability: "strict" });
      tx.objectStore(store).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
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

async function wrap(bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await deviceKey(), bytes);
  return { iv, ct: new Uint8Array(ct) };
}

async function unwrap(rec) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: rec.iv }, await deviceKey(), rec.ct);
  return new Uint8Array(pt);
}

async function saveVault(sealed) {
  const rec = await wrap(sealed);
  await idbPut("vault", "main", rec, (b) => b && sameBytes(b.ct, rec.ct) && sameBytes(b.iv, rec.iv));
}

async function loadVault() {
  const rec = await idbGet("vault", "main");
  return rec ? unwrap(rec) : null;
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

function opfsRead(name) {
  const h = opfsHandle(name);
  const size = h.getSize();
  const buf = new Uint8Array(size);
  if (size) h.read(buf, { at: 0 });
  return buf;
}

function opfsReplace(name, bytes) {
  const h = opfsHandle(name);
  h.truncate(0);
  h.write(bytes, { at: 0 });
  h.flush();
  if (!sameBytes(opfsRead(name), bytes)) throw new Error(`STORAGE: read-back of ${name} failed`);
}

const pendingWal = new Map();

async function openWal(swapId) {
  await opfsOpen(`wal-${swapId}.log`);
  await opfsOpen(`head-${swapId}.bin`);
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
}

// ------------------------------------------------------------ host object --

function xhr(method, url, headers, body) {
  const x = new XMLHttpRequest();
  x.open(method, url, false);
  x.responseType = "arraybuffer";
  x.timeout = HTTP_TIMEOUT_MS;
  for (const [k, v] of headers) x.setRequestHeader(k, v);
  x.send(body || null);
  const ra = x.getResponseHeader("Retry-After");
  return {
    status: x.status,
    retryAfterS: ra && /^\d+$/.test(ra.trim()) ? Number(ra.trim()) : null,
    body: new Uint8Array(x.response || new ArrayBuffer(0)),
  };
}

function makeHost() {
  const t0 = performance.now();
  return {
    httpPost: (url, headers, body) => xhr("POST", url, headers, body),
    httpGet: (url, headers) => xhr("GET", url, headers, null),
    nowUtc: () => Math.floor(Date.now() / 1000),
    monoMs: () => Math.floor(performance.now() - t0),
    walAppend: (id, bytes) => {
      const p = pendingWal.get(id) || [];
      p.push(bytes.slice());
      pendingWal.set(id, p);
    },
    walSync: (id) => {
      const name = `wal-${id}.log`;
      const h = opfsHandle(name);
      const parts = pendingWal.get(id) || [];
      let at = h.getSize();
      const start = at;
      for (const p of parts) {
        h.write(p, { at });
        at += p.byteLength;
      }
      h.flush();
      // Read back every appended byte before the engine may act on it (a
      // secret broadcast follows a synced SECRET_BROADCAST record).
      const back = new Uint8Array(at - start);
      h.read(back, { at: start });
      let off = 0;
      for (const p of parts) {
        if (!sameBytes(back.subarray(off, off + p.byteLength), p)) throw new Error("STORAGE: WAL read-back mismatch");
        off += p.byteLength;
      }
      pendingWal.set(id, []);
    },
    walReadAll: (id) => opfsRead(`wal-${id}.log`),
    walTruncate: (id, len) => {
      const h = opfsHandle(`wal-${id}.log`);
      h.truncate(len);
      h.flush();
      pendingWal.set(id, []);
    },
    headRead: (id) => {
      const b = opfsRead(`head-${id}.bin`);
      return b.byteLength ? b : null;
    },
    headWrite: (id, bytes) => opfsReplace(`head-${id}.bin`, bytes),
    headDelete: (id) => opfsReplace(`head-${id}.bin`, new Uint8Array(0)),
    stateLoad: (key) => {
      const name = `state-${key}.bin`;
      if (state.opfsHandles.has(name)) {
        const b = opfsRead(name);
        return b.byteLength ? b : null;
      }
      return state.memState.get(key) || null;
    },
    stateSave: (key, bytes) => {
      if (!state.writer) throw new Error("STORAGE: this tab is read-only");
      const name = `state-${key}.bin`;
      if (state.opfsHandles.has(name)) opfsReplace(name, bytes);
      else state.memState.set(key, bytes.slice());
    },
    witness: (inputJson) => {
      if (!state.witness) throw new Error("PROVER: witness generator not loaded");
      return state.witness.wtns(JSON.parse(inputJson));
    },
  };
}

// ------------------------------------------------------------- endpoints --

function endpointConfig() {
  return state.endpoints.map((e) => ({
    url: e.url,
    operator_id: e.operator_id,
    caps: ["quorum", "bulk"],
    rps_cap: e.rps_cap || 25,
    bearer_token: e.bearer_token || undefined,
  }));
}

function publicEndpoints() {
  return state.endpoints.map((e) => ({
    url: e.url,
    operator_id: e.operator_id,
    has_token: !!e.bearer_token,
    live: state.liveEndpoints.some((l) => l.url === e.url),
    status: e.status || "unprobed",
  }));
}

async function probeEndpoint(e) {
  const headers = { "content-type": "application/json" };
  if (e.bearer_token) headers.authorization = `Bearer ${e.bearer_token}`;
  try {
    const r = await fetch(e.url, {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getEpochInfo", params: [{ commitment: "finalized" }] }),
      credentials: "omit",
      cache: "no-store",
    });
    if (r.status === 410) return "gone (410): token revoked or expired";
    if (r.status === 401 || r.status === 403) return `refused (${r.status}): token missing or invalid`;
    if (!r.ok) return `HTTP ${r.status}`;
    const j = await r.json();
    if (!j || !j.result || typeof j.result.blockHeight !== "number") return "not a Solana RPC answer";
    return "live";
  } catch (err) {
    return `unreachable: ${errText(err)}`;
  }
}

async function probeAll() {
  const live = [];
  for (const e of state.endpoints) {
    e.status = await probeEndpoint(e);
    if (e.status === "live") live.push({ operator_id: e.operator_id, url: e.url });
  }
  state.liveEndpoints = live;
  state.gate = JSON.parse(sdk.quorumGate(JSON.stringify(live)));
  if (state.client) state.client.setLiveEndpoints(JSON.stringify(live));
  return { endpoints: publicEndpoints(), gate: state.gate };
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

function walletInfo() {
  const w = state.wallet;
  return w ? { kind: w.kind(), solana_address: w.solanaAddress() } : null;
}

function dropClient() {
  if (state.client) {
    try {
      state.client.free();
    } catch (_) {
      /* already freed */
    }
  }
  state.client = null;
  state.proverLoaded = false;
}

function lockWallet(reason) {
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
  post("locked", { reason });
}

setInterval(() => {
  if (state.wallet && Date.now() - state.lastActivity > state.autoLockS * 1000) {
    lockWallet(`locked after ${state.autoLockS} s of inactivity`);
  }
}, 1000);

async function installWallet(w, persistVault) {
  if (state.wallet) lockWallet("replaced");
  if (persistVault) {
    requireWriter();
    await saveVault(w.sealed());
  }
  state.wallet = w;
  state.lastActivity = Date.now();
  return walletInfo();
}

async function connect() {
  const w = requireWallet();
  if (!state.gate || !state.gate.shielded_spends_allowed) await probeAll();
  dropClient();
  if (state.writer && state.opfs) {
    await opfsOpen("state-burned-keys.bin");
    await opfsOpen("state-key-allocator.bin");
  } else if (state.opfs) {
    // Read-only tab: read the persisted state without taking the file locks.
    const dir = await navigator.storage.getDirectory();
    for (const key of ["burned-keys", "key-allocator"]) {
      try {
        const f = await (await dir.getFileHandle(`state-${key}.bin`)).getFile();
        state.memState.set(key, new Uint8Array(await f.arrayBuffer()));
      } catch (_) {
        /* nothing persisted yet */
      }
    }
  }
  state.client = new sdk.WasmClient(w, makeHost(), JSON.stringify(endpointConfig()));
  state.client.setLiveEndpoints(JSON.stringify(state.liveEndpoints));
  return { main_address: state.client.mainAddress(), gate: JSON.parse(state.client.quorumGate()) };
}

async function ensureProver() {
  if (state.proverLoaded) return;
  const c = requireClient();
  post("progress", { what: "prover", message: "loading the 10.3 MB proving key (verified against the signed manifest)" });
  const { bytes } = await artifact("prover/transact_pk.ark");
  c.loadProver(bytes, state.manifestBytes, state.manifestSig);
  state.proverLoaded = true;
}

function spendGate() {
  requireWriter();
  const c = requireClient();
  const g = JSON.parse(c.quorumGate());
  if (!g.shielded_spends_allowed) throw new Error(`QUORUM_BLOCKED: ${g.reason}`);
  return c;
}

function swapBlockers() {
  const b = [];
  if (!state.writer) b.push("another tab holds this wallet (this tab is read-only)");
  if (!state.gate || !state.gate.swaps_allowed) b.push("fewer than 2 diverse RPC legs are live");
  if (!state.opfs) b.push(`storage is ephemeral (${state.ephemeralReason}); a swap needs a durable write-ahead log`);
  if (!state.persisted) {
    b.push("the browser has not granted persistent storage; it may evict the swap log (WebKit evicts script-written storage after 7 days without interaction)");
  }
  b.push("this build has no pinned Zephyr WASM wallet layer for locking and sweeping ZPH (open item before audit)");
  return b;
}

// ----------------------------------------------------------------- sync ----

function runSyncSlice(slice) {
  const c = state.client;
  if (!c) {
    state.syncing = false;
    return;
  }
  try {
    const done = c.syncStep();
    if (done) {
      state.syncing = false;
      post("synced", { summary: JSON.parse(done), balance: JSON.parse(c.shieldedBalance()) });
    } else {
      post("progress", { what: "sync", message: "syncing (cooperative slice)" });
      schedule(() => runSyncSlice(slice), "low");
    }
  } catch (e) {
    state.syncing = false;
    post("sync-error", { code: errCode(e), message: errText(e) });
  }
}

// -------------------------------------------------------------- handlers ---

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
    const circ = await artifact("circuit/transact.wasm");
    state.witness = await TransactWitness.create(await WebAssembly.compile(circ.bytes));
    if (msg.autoLockS) state.autoLockS = Math.min(MAX_AUTOLOCK_S, Math.max(MIN_AUTOLOCK_S, Number(msg.autoLockS)));
    await probeStorage();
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
    state.ready = true;
    return status();
  },

  status: () => status(),

  async "vault-status"() {
    return { exists: !!(await idbGet("vault", "main")) };
  },

  async "request-persist"() {
    try {
      state.persisted = !!(await navigator.storage.persist());
    } catch (_) {
      state.persisted = false;
    }
    return { persisted: state.persisted };
  },

  async create(msg) {
    requireWriter();
    return installWallet(sdk.WasmWallet.create(msg.password), true);
  },

  async restore(msg) {
    requireWriter();
    return installWallet(sdk.WasmWallet.restore(msg.phrase, msg.password), true);
  },

  async unlock(msg) {
    const sealed = await loadVault();
    if (!sealed) throw new Error("NO_VAULT: no wallet is stored in this browser");
    return installWallet(sdk.WasmWallet.unlock(sealed, msg.password), false);
  },

  lock() {
    lockWallet("locked by the user");
    return null;
  },

  "external-message"(msg) {
    return { message: Array.from(sdk.derivationMessage(msg.wallet)) };
  },

  async "external-finish"(msg) {
    requireWriter();
    const w = sdk.WasmWallet.fromExternal(
      msg.wallet,
      new Uint8Array(msg.sig1),
      new Uint8Array(msg.sig2),
      msg.passphrase || undefined,
      !!msg.allowSignatureOnly,
      msg.password,
    );
    return installWallet(w, true);
  },

  "export-phrase"(msg) {
    return { phrase: requireWallet().exportPhrase(msg.password) };
  },

  "export-zephyr"(msg) {
    return { spend_key_hex: requireWallet().exportZephyrSpendKey(msg.password) };
  },

  async "set-autolock"(msg) {
    state.autoLockS = Math.min(MAX_AUTOLOCK_S, Math.max(MIN_AUTOLOCK_S, Number(msg.seconds) || 300));
    return { seconds: state.autoLockS };
  },

  async "add-endpoint"(msg) {
    requireWriter();
    const parsed = JSON.parse(sdk.splitBearerUrl(String(msg.url || "").trim()));
    const op = String(msg.operator_id || "").trim();
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/i.test(op)) throw new Error("CONFIG: operator label: 2 to 63 letters, digits, dot, dash");
    state.endpoints = state.endpoints.filter((e) => e.url !== parsed.url);
    state.endpoints.push({ url: parsed.url, operator_id: op, bearer_token: parsed.bearer_token || null });
    await saveEndpoints(state.endpoints);
    return probeAll();
  },

  async "remove-endpoint"(msg) {
    requireWriter();
    state.endpoints = state.endpoints.filter((e) => e.url !== msg.url);
    await saveEndpoints(state.endpoints);
    return probeAll();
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
      if (leg && leg.bearer_token) headers.authorization = `Bearer ${leg.bearer_token}`;
      const r = await fetch(state.liveEndpoints[0].url, {
        method: "POST",
        headers,
        credentials: "omit",
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [w.solanaAddress(), { commitment: "finalized" }] }),
      });
      const j = await r.json();
      out.public_lamports = j && j.result ? j.result.value : null;
      out.view_only = true;
    }
    return out;
  },

  sync: Object.assign(
    async (msg) => {
      const c = requireClient();
      if (state.syncing) return { started: false };
      state.syncing = true;
      c.syncBegin(Math.max(1, Math.min(100, Number(msg.slice) || 25)));
      schedule(() => runSyncSlice(msg.slice), "low");
      return { started: true };
    },
    { priority: "low" },
  ),

  "shielded-address"(msg) {
    return { address: requireClient().shieldedAddress(Number(msg.index) || 0) };
  },

  async shield(msg) {
    const c = spendGate();
    await ensureProver();
    post("progress", { what: "prove", message: "proving in the Worker (single-threaded)" });
    return JSON.parse(c.deposit(Number(msg.lamports), Number(msg.keyIndex) || 0));
  },

  async transfer(msg) {
    const c = spendGate();
    await ensureProver();
    post("progress", { what: "prove", message: "proving in the Worker (single-threaded)" });
    return JSON.parse(c.transfer(String(msg.to), Number(msg.lamports), Number(msg.changeIndex) || 1));
  },

  async unshield(msg) {
    const c = spendGate();
    await ensureProver();
    post("progress", { what: "prove", message: "proving in the Worker (single-threaded)" });
    return JSON.parse(c.withdraw(String(msg.to), Number(msg.lamports), Number(msg.changeIndex) || 2));
  },

  "signature-status"(msg) {
    return { status: requireClient().signatureStatus(String(msg.signature)) };
  },

  "funding-message"(msg) {
    requireWriter();
    const c = requireClient();
    const blockhash = c.finalizedBlockhash();
    const to = msg.to || c.mainAddress();
    const m = sdk.fundingMessage(msg.from, to, Number(msg.lamports), blockhash);
    return { message: Array.from(m), blockhash, to };
  },

  "funding-submit"(msg) {
    requireWriter();
    const c = requireClient();
    const wire = sdk.attachFundingSignature(msg.from, msg.to, Number(msg.lamports), msg.blockhash, new Uint8Array(msg.signature));
    return JSON.parse(c.broadcastWire(wire));
  },

  async oracle(msg) {
    const url = `${serviceBase("oracle_api", msg.api)}/latest`;
    const r = await fetch(url, { credentials: "omit", cache: "no-store" });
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

  "oracle-raw"(msg) {
    return JSON.parse(sdk.verifyOracleSnapshot(String(msg.raw), undefined, undefined, Number(msg.now) || Date.now() / 1000));
  },

  async registry() {
    return JSON.parse(requireClient().fetchRegistry(0));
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

  "lock-verdict"(msg) {
    return JSON.parse(sdk.lockVerdictDual(msg.incoming, msg.aTxs, msg.bTxs, msg.aHeaders, msg.bHeaders, msg.split, msg.viewKey, Number(msg.target), Number(msg.minConf)));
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
      cap_ok: sdk.devnetSwapCapOk(Number(msg.payout_lamports)),
      cap_lamports: state.profile.devnet_swap_cap_lamports,
      blockers: swapBlockers(),
    };
  },

  "swap-blockers"() {
    return { blockers: swapBlockers() };
  },

  async quotes(msg) {
    const base = serviceBase("maker_api", msg.api);
    const r = await fetch(`${base}/quote/indicative?asset=zephyr:ZPH`, { credentials: "omit", cache: "no-store" });
    if (!r.ok) throw new Error(`MAKER: ${r.status}`);
    return r.json();
  },

  async "faucet-info"(msg) {
    const base = serviceBase("faucet", msg.api);
    const r = await fetch(`${base}/api/info`, { credentials: "omit", cache: "no-store" });
    if (!r.ok) throw new Error(`FAUCET: ${r.status}`);
    return r.json();
  },

  async "faucet-drip"(msg) {
    requireWriter();
    const base = serviceBase("faucet", msg.api);
    const ch = await (await fetch(`${base}/api/challenge`, { credentials: "omit", cache: "no-store" })).json();
    const solution = await solvePow(ch.nonce, ch.difficulty_bits);
    const body =
      msg.kind === "redeem"
        ? { code: msg.code, zephyr_address: msg.zephyr_address, pow_nonce: ch.nonce, pow_solution: solution }
        : msg.kind === "zph"
          ? { zephyr_address: msg.zephyr_address, pow_nonce: ch.nonce, pow_solution: solution }
          : { solana_address: msg.address || requireWallet().solanaAddress(), pow_nonce: ch.nonce, pow_solution: solution };
    const path = msg.kind === "redeem" ? "/api/redeem/zephyr" : msg.kind === "zph" ? "/api/drip/zph" : "/api/drip/sol";
    const r = await fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      credentials: "omit",
      body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`FAUCET: ${j.error || r.status}`);
    return { ...j, pow_bits: ch.difficulty_bits };
  },

  async "wal-probe"(msg) {
    // Durability check of the swap WAL path: append + flush + read-back,
    // surviving a reload (`tab-reload resume`).
    requireWriter();
    if (!state.opfs) throw new Error(`STORAGE: ${state.ephemeralReason}`);
    const id = String(msg.swapId || "probe").replace(/[^0-9a-f]/gi, "").slice(0, 64) || "probe";
    await openWal(id);
    const host = makeHost();
    if (msg.write) {
      host.walAppend(id, new TextEncoder().encode(String(msg.write)));
      host.walSync(id);
    }
    return { contents: new TextDecoder().decode(host.walReadAll(id)) };
  },

  async "wipe-local"() {
    // Removes every local copy of the wallet (vault, device key, OPFS). Used
    // by the seed-only recovery drill; the recovery phrase is the backup.
    requireWriter();
    lockWallet("local data wiped");
    for (const h of state.opfsHandles.values()) {
      try {
        h.close();
      } catch (_) {
        /* closed */
      }
    }
    state.opfsHandles.clear();
    await idbDelete("vault", "main");
    await idbDelete("vault", "endpoints");
    await idbDelete("meta", "device-key");
    try {
      const dir = await navigator.storage.getDirectory();
      for await (const name of dir.keys()) await dir.removeEntry(name);
    } catch (_) {
      /* no OPFS */
    }
    state.endpoints = defaultEndpoints();
    return null;
  },
};

/** Service base URL: the pinned profile endpoint, or (only in the local
 *  end-to-end build) a loopback override passed by the test page. */
function serviceBase(kind, override) {
  if (override && BUILD.features.includes("e2e-local")) return String(override);
  return state.profile.endpoints[kind];
}

function defaultEndpoints() {
  const p = state.profile;
  return [
    { url: p.endpoints.sol_gateway_a, operator_id: "parnote-devnet", bearer_token: null },
    { url: p.endpoints.sol_public, operator_id: "solana-foundation-devnet", bearer_token: null },
  ];
}

async function solvePow(nonce, bits) {
  let start = 0;
  const chunk = 50000;
  for (;;) {
    const s = sdk.solvePow(nonce, bits, start, chunk);
    if (s !== undefined && s !== null) return s;
    start += chunk;
    post("progress", { what: "pow", message: `proof of work: ${start} hashes` });
    // Yield so higher-priority jobs and messages are not starved.
    await new Promise((r) => setTimeout(r, 0));
    if (start > 1e9) throw new Error("FAUCET: proof of work exceeded its budget");
  }
}

function status() {
  return {
    ready: state.ready,
    features: BUILD.features,
    profile: state.profile,
    manifest: state.manifest ? { name: state.manifest.name, build_id: state.manifest.build_id, files: Object.keys(state.manifest.files).length } : null,
    writer: state.writer,
    persisted: state.persisted,
    opfs: state.opfs,
    ephemeral_reason: state.ephemeralReason,
    unlocked: !!state.wallet,
    wallet: walletInfo(),
    connected: !!state.client,
    endpoints: publicEndpoints(),
    gate: state.gate,
    auto_lock_s: state.autoLockS,
    secret_in_flight: false,
  };
}
