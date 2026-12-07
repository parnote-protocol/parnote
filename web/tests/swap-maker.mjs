// SPDX-License-Identifier: AGPL-3.0-or-later
// Counterparty of the live browser swap suite (W-2): a local test maker and
// a mock Zephyr chain, on 127.0.0.1:8414 (the test server proxies
// `/maker/quote`, `/maker/swap/*` and `/zmock/*` to it).
//
// The maker is the real swap engine, not a script: it loads the same
// `e2e-local` `parnote-sdk-wasm` build as the page (`build/pkg-e2e`) in
// Node and drives `WasmClient` + `WasmSwapSession` in the maker's role
// (Bob for `sol_to_zph`, Alice for `zph_to_sol`) against the local
// validator that runs the pinned Devnet escrow ELF (tests/localnet.mjs).
// It answers `GET /maker/quote` with a single-use PoW challenge and a
// signed-quote echo bound to it, verifies the Section 5.1 proof of work on
// `/swap/init`, builds `SwapTermsV3` with the real maker's timelock rules,
// checks the taker's proofs of knowledge with `check_agreed_terms` on
// `/swap/confirm`, and then steps its own session to completion.
//
// The Zephyr chain is mocked (no Zephyr daemon in CI): a ledger of outputs
// with a height that advances every `PARNOTE_ZMOCK_BLOCK_MS` (2 s). It
// serves the lock verdict (not found, pending with confirmations,
// confirmed; another asset or a short amount is rejected: `Neg-2`), the
// confirmation depth of a sweep, and a prepare/relay pair that the page's
// real write-ahead-logged relay flow drives through a wallet double.
//
//   node tests/swap-maker.mjs        (after tests/localnet.mjs is ready)
//
// Prints `swap maker ready <main address>` and stays in the foreground.

import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MessageChannel, Worker, receiveMessageOnPort } from "node:worker_threads";
import { PRICES_E8, atomicAt } from "./prices.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const PKG = process.env.PARNOTE_WASM_PKG || join(here, "../build/pkg-e2e");
const PORT = Number(process.env.PARNOTE_SWAP_MAKER_PORT || 8414);
const BLOCK_MS = Number(process.env.PARNOTE_ZMOCK_BLOCK_MS || 2000);
const RPC = "http://127.0.0.1:8899";
const LEGS = [
  { url: "http://127.0.0.1:8413/rpc-a", operator_id: "local-a", caps: ["quorum", "bulk"], rps_cap: 50 },
  { url: "http://localhost:8413/rpc-b", operator_id: "local-b", caps: ["quorum", "bulk"], rps_cap: 50 },
];
const POW_BITS = 8;
const STIPEND = 5_000_000n;
const MIN_CONF = 10;
const NEGOTIATION_TTL_S = 300;

const log = (...a) => console.log(new Date().toISOString(), ...a);

// ------------------------------------------------------- sync HTTP (host) --
// The SDK's host callbacks are synchronous (a browser Worker uses sync XHR);
// Node has no synchronous fetch, so a helper thread performs the request and
// the main thread blocks on an Atomics wait until it posts the answer.
const httpWorker = new Worker(
  `const { parentPort } = require("node:worker_threads");
   parentPort.on("message", async ({ port, signal, method, url, headers, body }) => {
     let out;
     try {
       const r = await fetch(url, { method, headers: Object.fromEntries(headers), body: body ? Buffer.from(body) : undefined });
       const buf = new Uint8Array(await r.arrayBuffer());
       out = { status: r.status, retryAfterS: /^\\d+$/.test(r.headers.get("retry-after") || "") ? Number(r.headers.get("retry-after")) : null, body: buf };
     } catch (e) {
       out = { status: 0, retryAfterS: null, body: new Uint8Array(0), error: String(e && e.message || e) };
     }
     port.postMessage(out);
     Atomics.store(signal, 0, 1);
     Atomics.notify(signal, 0);
   });`,
  { eval: true },
);
httpWorker.unref();

function syncHttp(method, url, headers, body) {
  const signal = new Int32Array(new SharedArrayBuffer(4));
  const { port1, port2 } = new MessageChannel();
  httpWorker.postMessage({ port: port2, signal, method, url, headers: headers || [], body: body ? Array.from(body) : null }, [port2]);
  Atomics.wait(signal, 0, 0, 30000);
  const m = receiveMessageOnPort(port1);
  port1.close();
  if (!m) throw new Error(`HTTP ${method} ${url}: no answer`);
  if (m.message.error) throw new Error(`HTTP ${method} ${url}: ${m.message.error}`);
  return m.message;
}

function memHost() {
  const wal = new Map();
  const heads = new Map();
  const st = new Map();
  const t0 = performance.now();
  return {
    httpPost: (url, headers, body) => syncHttp("POST", url, headers, body),
    httpGet: (url, headers) => syncHttp("GET", url, headers, null),
    nowUtc: () => Math.floor(Date.now() / 1000),
    monoMs: () => Math.floor(performance.now() - t0),
    walAppend: (id, bytes) => wal.set(id, Buffer.concat([wal.get(id) || Buffer.alloc(0), Buffer.from(bytes)])),
    walSync: () => {},
    walReadAll: (id) => new Uint8Array(wal.get(id) || Buffer.alloc(0)),
    walTruncate: (id, len) => wal.set(id, (wal.get(id) || Buffer.alloc(0)).subarray(0, len)),
    headRead: (id) => (heads.has(id) ? new Uint8Array(heads.get(id)) : null),
    headWrite: (id, bytes) => heads.set(id, Buffer.from(bytes)),
    headDelete: (id) => heads.delete(id),
    stateLoad: (k) => (st.has(k) ? new Uint8Array(st.get(k)) : null),
    stateSave: (k, b) => st.set(k, Buffer.from(b)),
    witness: () => {
      throw new Error("the test maker never proves");
    },
  };
}

// ------------------------------------------------------- mock Zephyr chain --

const chain = {
  start: Date.now(),
  base: 600_000,
  outputs: [], // { hash, address, asset, amount (bigint), height, spent }
  prepared: new Map(),
  get height() {
    return this.base + Math.floor((Date.now() - this.start) / BLOCK_MS);
  },
  conf(o) {
    return o.height === null ? 0 : Math.max(0, this.height - o.height + 1);
  },
  hash() {
    return randomBytes(32).toString("hex");
  },
  prepare({ kind, from, asset, address, amount }) {
    let a;
    if (kind === "sweep") {
      const mine = this.outputs.filter((o) => o.address === from && o.asset === asset && !o.spent && this.conf(o) >= 1);
      a = mine.reduce((s, o) => s + o.amount, 0n) - 300_000_000n;
      if (a <= 0n) throw new Error("nothing to sweep");
    } else a = BigInt(amount);
    const token = randomBytes(16).toString("hex");
    const p = { kind, from, asset, address, amount: a, fee: 300_000_000n, hash: this.hash() };
    this.prepared.set(token, p);
    return { token, hash: p.hash, address, amount: a.toString(), fee: p.fee.toString() };
  },
  relay(token) {
    const p = this.prepared.get(token);
    if (!p) return { accepted: false };
    this.prepared.delete(token);
    if (p.kind === "sweep") for (const o of this.outputs) if (o.address === p.from && o.asset === p.asset) o.spent = true;
    this.outputs.push({ hash: p.hash, address: p.address, asset: p.asset, amount: p.amount, height: this.height + 1 });
    log("zmock", p.kind, p.asset, p.amount.toString(), "->", p.address.slice(0, 12), p.hash.slice(0, 12));
    return { accepted: true, hash: p.hash };
  },
  verdict({ address, asset, amount, min_conf }) {
    const outs = this.outputs.filter((o) => o.address === address);
    if (!outs.length) return { verdict: "not_found" };
    const o = outs[0];
    if (o.asset !== asset || o.amount < BigInt(amount) || outs.length > 1) return { verdict: "rejected", reasons: [o.asset !== asset ? `wire asset_type is not exactly "${asset}"` : "amount below target_amount"] };
    const c = this.conf(o);
    if (c < Number(min_conf)) return { verdict: "pending", tx_hash: o.hash, confirmations: c };
    return { verdict: "confirmed", tx_hash: o.hash, output_key: createHash("sha256").update(o.hash).digest("hex"), amount: o.amount.toString() };
  },
  confirmed(hashes, minConf) {
    const o = this.outputs.find((x) => hashes.includes(x.hash) && this.conf(x) >= minConf);
    return o ? o.hash : null;
  },
};

// ---------------------------------------------------------------- maker ----

const { default: init, ...sdk } = await import(join(PKG, "parnote_sdk_wasm.js"));
await init({ module_or_path: readFileSync(join(PKG, "parnote_sdk_wasm_bg.wasm")) });
const profile = JSON.parse(sdk.buildInfo()).profile;
if (!profile.e2e_local_build) throw new Error("the test maker needs the e2e-local build");

const wallet = sdk.WasmWallet.create("test maker password, never a real wallet");
const client = new sdk.WasmClient(wallet, memHost(), JSON.stringify(LEGS));
const MAKER_MAIN = client.mainAddress();
const MAKER_KEY = MAKER_MAIN; // the maker's quote identity (public key, base58)

async function rpc(method, params) {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

async function airdrop(addr, lamports) {
  const sig = await rpc("requestAirdrop", [addr, lamports]);
  for (let i = 0; i < 120; i++) {
    const s = await rpc("getSignatureStatuses", [[sig]]);
    if (s.value[0] && s.value[0].confirmationStatus === "finalized") return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("airdrop not finalized");
}

await airdrop(MAKER_MAIN, 20_000_000_000);

const quotes = new Map(); // nonce -> quote
const pending = new Map(); // swap id -> negotiation
const sessions = new Map(); // swap id -> { session, role, log }

function jcs(v) {
  if (v === null || typeof v === "boolean" || typeof v === "number") return JSON.stringify(v);
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  const keys = Object.keys(v).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
}

function b58decode(s) {
  const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let n = 0n;
  for (const c of s) n = n * 58n + BigInt(A.indexOf(c));
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const lead = s.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, "hex")]);
}

function powOk(nonce, requestHash, solutionHex) {
  const d = createHash("sha256")
    .update(Buffer.from("parnote-pow-v1"))
    .update(b58decode(MAKER_KEY))
    .update(Buffer.from(nonce, "hex"))
    .update(requestHash)
    .update(Buffer.from(solutionHex, "hex"))
    .digest();
  let z = 0;
  for (const b of d) {
    if (b === 0) z += 8;
    else {
      z += Math.clz32(b) - 24;
      break;
    }
  }
  return z >= POW_BITS;
}

function err(res, status, code, message) {
  send(res, status, { error: { code, message } });
}

function send(res, status, obj) {
  res.writeHead(status, { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "no-store" });
  res.end(JSON.stringify(obj));
}

function quote(url) {
  const direction = url.searchParams.get("direction");
  const asset = url.searchParams.get("asset");
  const payout = BigInt(url.searchParams.get("payout_amount") || "0");
  if (!["sol_to_zph", "zph_to_sol"].includes(direction) || !/^zephyr:(ZPH|ZSD|ZRS|ZYS)$/.test(asset) || payout <= 0n) return null;
  const nonce = randomBytes(16).toString("hex");
  const now = Math.floor(Date.now() / 1000);
  // Priced on the indicative quote the page displayed (tests/prices.mjs):
  // the taker sending SOL gets the bid, the taker sending Zephyr pays the ask.
  const [bid, ask] = PRICES_E8[asset];
  const price = direction === "sol_to_zph" ? bid : ask;
  const q = {
    quote_id: nonce,
    direction,
    asset,
    maker_key: MAKER_KEY,
    escrow_program_id: profile.escrow.program_id,
    deployer_fee_bps: profile.escrow.deployer_fee_bps,
    deployer_fee_lamports: ((payout * BigInt(profile.escrow.deployer_fee_bps)) / 10000n).toString(),
    bid_e8: String(bid),
    ask_e8: String(ask),
    price_e8: String(price),
    payout_amount: payout.toString(),
    target_amount: atomicAt(payout, price).toString(),
    claim_stipend_lamports: STIPEND.toString(),
    target_min_conf: MIN_CONF,
    t0_offset_s: 3600,
    claim_window_s: 1800,
    t2_offset_s: 14400,
    expires_at: now + 120,
    include_oracle_memo_default: false,
    asset_status: "OK",
    pow_challenge: { expires_at: now + 120, maker_key: MAKER_KEY, nonce_hex: nonce, pow_bits: POW_BITS },
    signed_quote: { quote_id: nonce, direction, asset, payout_amount: payout.toString(), expires_at: now + 120 },
  };
  quotes.set(nonce, q);
  return q;
}

function swapInit(body) {
  const nonce = body.pow && body.pow.nonce_hex;
  const q = quotes.get(nonce);
  if (!q) return [401, "POW_INVALID", "unknown or used nonce"];
  quotes.delete(nonce);
  const stripped = JSON.parse(JSON.stringify(body));
  delete stripped.pow.solution_hex;
  const requestHash = createHash("sha256").update(jcs(stripped)).digest();
  if (!powOk(nonce, requestHash, body.pow.solution_hex || "")) return [401, "POW_INVALID", "insufficient proof of work"];
  if (body.signed_quote.quote_id !== nonce || body.direction !== q.direction || body.asset !== q.asset || body.payout_amount !== q.payout_amount || body.target_amount !== q.target_amount) {
    return [400, "INVALID_REQUEST", "the request does not match the quote"];
  }
  const makerRole = q.direction === "sol_to_zph" ? "bob" : "alice";
  const t0Profile = makerRole === "bob" ? "maker_bob" : "standard";
  const tip = chain.height;
  const hint = Math.min(Number(body.zeph_height_hint), tip);
  const now = Math.floor(Date.now() / 1000);
  const floor = makerRole === "bob" ? 3600 : 900;
  const t0 = now + floor + NEGOTIATION_TTL_S + 120 + (makerRole === "bob" ? 600 : 0);
  const tReady = t0 + Math.max(MIN_CONF * 240, 3600) + 60;
  const t2 = tReady + 1800 + 7200 + 60;
  const keyIndex = client.swapKeyIndex(makerRole);
  const offer = JSON.parse(client.swapOffer(makerRole));
  const auth = client.swapAuthAddress(makerRole, keyIndex);
  const t = body.taker_offer;
  const alice = makerRole === "alice" ? { auth, ...offer } : { auth: body.taker_auth_pubkey, ...t };
  const bob = makerRole === "bob" ? { auth, ...offer } : { auth: body.taker_auth_pubkey, ...t };
  const terms = {
    asset_chain_tag: q.asset,
    alice_refund_auth: alice.auth,
    bob_claim_auth: bob.auth,
    s_a_hex: alice.spend_pub_hex,
    s_b_hex: bob.spend_pub_hex,
    u_a_hex: alice.view_pub_hex,
    u_b_hex: bob.view_pub_hex,
    alice_salt_hex: alice.salt_hex,
    bob_salt_hex: bob.salt_hex,
    zeph_height_hint: hint,
    payout_amount: Number(q.payout_amount),
    claim_stipend: Number(STIPEND),
    target_amount: Number(q.target_amount),
    t0,
    t_ready_deadline: tReady,
    t2,
    claim_window: 1800,
    target_min_conf: MIN_CONF,
  };
  const poks = JSON.parse(client.swapProveKeys(makerRole, JSON.stringify(terms)));
  const derived = JSON.parse(sdk.swapTermsIds(JSON.stringify(terms)));
  const token = randomBytes(18).toString("base64url");
  pending.set(derived.swap_id_hex, { terms, makerRole, keyIndex, t0Profile, token });
  return [
    200,
    {
      swap_id_hex: derived.swap_id_hex,
      state_pda: derived.state_pda,
      terms_hex: derived.terms_hex,
      maker_poks: poks,
      bid_e8: q.bid_e8,
      ask_e8: q.ask_e8,
      include_oracle_memo: false,
      oracle_memo: null,
      session_token: token,
      expires_at: now + NEGOTIATION_TTL_S,
    },
  ];
}

function swapConfirm(body) {
  const p = pending.get(body.swap_id_hex);
  if (!p || p.token !== body.session_token) return [404, "NOT_FOUND", "unknown swap"];
  pending.delete(body.swap_id_hex);
  const checked = client.swapCheckTerms(p.makerRole, JSON.stringify(p.terms), JSON.stringify(body.taker_poks), p.t0Profile, chain.height);
  const session = client.swapOpen(
    JSON.stringify({
      role: p.makerRole,
      terms: p.terms,
      key_index: p.keyIndex,
      opening: p.makerRole === "alice" ? "open_swap_public" : null,
      t0_profile: p.t0Profile,
      settle_destination: MAKER_MAIN,
      checked_terms_token: JSON.parse(checked),
      include_oracle_memo: false,
      oracle_memo: null,
    }),
  );
  const entry = { session, role: p.makerRole, lockTx: null, sweepTxs: null, done: false };
  sessions.set(body.swap_id_hex, entry);
  log("maker", p.makerRole, "session", body.swap_id_hex.slice(0, 16));
  setTimeout(() => drive(body.swap_id_hex), 200);
  return [200, { ok: true }];
}

/** The maker's own step loop (mock chain for the Zephyr side). */
function drive(id) {
  const e = sessions.get(id);
  if (!e || e.done) return;
  let delay = 2000;
  try {
    const planText = e.session.observePlan();
    const plan = planText ? JSON.parse(planText) : null;
    const obs = { tip: chain.height, paused: false };
    if (plan) {
      // A sweep-only plan (a settled swap resumed, W2-03) has no split address.
      if (plan.split_address) obs.lock = chain.verdict({ address: plan.split_address, asset: plan.asset, amount: plan.target_amount, min_conf: plan.min_conf });
      if (plan.sweep_query) obs.sweep_confirmed = chain.confirmed(plan.sweep_query.tx_hashes, plan.sweep_query.min_conf);
    }
    obs.own_outgoing = e.lockTx ? { status: "found", tx_hash: e.lockTx } : { status: e.lockTried ? "unknown" : "not_found" };
    if (e.sweepTxs) obs.sweep_receipt = { tx_hashes: e.sweepTxs };
    const r = JSON.parse(e.session.step(JSON.stringify(obs)));
    const a = r.action;
    if (a.type !== "wait" || r.tx_signature) log("maker", e.role, id.slice(0, 8), JSON.stringify(a), r.tx_signature ? r.tx_signature.slice(0, 16) : "");
    if (r.deferred && r.deferred.type === "BuildAndRelayLock") {
      e.lockTried = true;
      const p = chain.prepare({ kind: "transfer", from: "maker", asset: r.deferred.asset, address: r.deferred.split_address, amount: r.deferred.amount_atomic });
      e.lockTx = chain.relay(p.token).hash;
      delay = 200;
    } else if (r.deferred && r.deferred.type === "SweepJoint") {
      const keys = JSON.parse(e.session.takeSweepKeys());
      try {
        const p = chain.prepare({ kind: "sweep", from: keys.address, asset: r.deferred.asset, address: r.deferred.destination_address });
        e.sweepTxs = [chain.relay(p.token).hash];
      } catch (err2) {
        log("maker sweep", String(err2.message || err2));
      }
      delay = 200;
    } else if (a.type === "done") {
      log("maker", e.role, id.slice(0, 8), "done", a.outcome);
      e.done = true;
      return;
    } else if (a.type === "escrow") delay = 1500;
  } catch (err2) {
    log("maker step error", id.slice(0, 8), String(err2.message || err2).slice(0, 240));
    delay = 4000;
  }
  setTimeout(() => drive(id), delay);
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const p = url.pathname;
  if (req.method === "OPTIONS") {
    res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST", "access-control-allow-headers": "content-type" });
    res.end();
    return;
  }
  try {
    if (p === "/maker/quote") {
      const q = quote(url);
      if (!q) err(res, 400, "INVALID_REQUEST", "invalid quote request");
      else send(res, 200, q);
    } else if (p === "/maker/swap/init" && req.method === "POST") {
      const [status, a, b] = swapInit(JSON.parse(await readBody(req)));
      if (status === 200) send(res, 200, a);
      else err(res, status, a, b);
    } else if (p === "/maker/swap/confirm" && req.method === "POST") {
      const [status, a, b] = swapConfirm(JSON.parse(await readBody(req)));
      if (status === 200) send(res, 200, a);
      else err(res, status, a, b);
    } else if (p === "/zmock/tip") {
      send(res, 200, { height: chain.height, paused: false });
    } else if (p === "/zmock/verdict") {
      const g = (k) => url.searchParams.get(k);
      send(res, 200, chain.verdict({ address: g("address"), asset: g("asset"), amount: g("amount"), min_conf: g("min_conf") }));
    } else if (p === "/zmock/confirmed") {
      send(res, 200, { tx_hash: chain.confirmed((url.searchParams.get("hashes") || "").split(","), Number(url.searchParams.get("min_conf"))) });
    } else if (p === "/zmock/prepare" && req.method === "POST") {
      send(res, 200, chain.prepare(JSON.parse(await readBody(req))));
    } else if (p === "/zmock/relay" && req.method === "POST") {
      send(res, 200, chain.relay(JSON.parse(await readBody(req)).token));
    } else if (p === "/zmock/state") {
      send(res, 200, {
        height: chain.height,
        outputs: chain.outputs.map((o) => ({ ...o, amount: o.amount.toString() })),
        swaps: [...sessions.entries()].map(([id, e]) => ({ id, role: e.role, done: e.done, lock_tx: e.lockTx })),
      });
    } else {
      err(res, 404, "NOT_FOUND", "not found");
    }
  } catch (e) {
    log("error", p, String(e && e.message ? e.message : e).slice(0, 300));
    err(res, 500, "INTERNAL", String(e && e.message ? e.message : e).slice(0, 300));
  }
}).listen(PORT, "127.0.0.1", () => log(`swap maker ready ${MAKER_MAIN}`));
