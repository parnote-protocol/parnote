// SPDX-License-Identifier: AGPL-3.0-or-later
// Test server of the web wallet suite (never deployed).
//
//   node tests/server.mjs
//
// - :8411 serves dist/ (the production build) with the exact production
//   headers of scripts/csp.mjs.
// - :8412 serves dist-e2e/ (the `e2e-local` build) with the same headers,
//   except that the Worker's connect-src additionally lists the loopback
//   service origins below (the only test deviation from production).
// - :8413 serves CORS-enabled mock services: the faucet API (real HMAC
//   proof-of-work check, SOL via the local validator's requestAirdrop), a
//   maker quote, and two JSON-RPC legs in front of the local validator
//   (`127.0.0.1` and `localhost`: distinct host keys) whose leg B can be
//   switched to `410 Gone` to emulate a revoked soak token.
// - :8413 also forwards the live swap suite's routes (`/maker/quote`,
//   `/maker/swap/*`, `/zmock/*`) to the local test maker and mock Zephyr
//   chain of tests/swap-maker.mjs on :8414 (W-2), when it runs.
// - POST /__test/tamper on :8411 / :8412 serves a corrupted manifest or
//   app.js until reset (integrity tests); `target=foreign-manifest` serves
//   the other build's validly signed manifest (cross-build replay test).
// - POST /rpc/a on :8411 / :8412 emulates the same-origin RPC proxy of
//   services/wallet-dev/nginx.conf (POST only, then `Origin` must be this
//   server's own origin and a present `Sec-Fetch-Site` must be
//   `same-origin`), forwarding to the local validator (or answering the
//   leg probe when none runs). It records the browser-sent `Origin`,
//   `Sec-Fetch-Site`, `Referer` and whether an `Authorization` header was
//   present (GET /__test/rpc-a-log, DELETE to reset): the cross-browser
//   proof that the Worker's same-origin requests carry the exact `Origin`
//   under `Referrer-Policy: no-referrer`.

import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { COMMON_HEADERS, contentType, routeHeaders } from "../scripts/csp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const VALIDATOR = process.env.PARNOTE_LOCAL_RPC || "http://127.0.0.1:8899";
const SVC_ORIGINS = ["http://127.0.0.1:8413", "http://localhost:8413"];
const PROBE_BODY = { jsonrpc: "2.0", id: 1, result: { absoluteSlot: 1, blockHeight: 1, epoch: 0, slotIndex: 1, slotsInEpoch: 432000, transactionCount: 1 } };

async function rpcProxy(port, req, res, log) {
  const origin = `http://127.0.0.1:${port}`;
  const send = (status, obj) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" });
    res.end(JSON.stringify(obj));
  };
  if (req.method !== "POST") return send(405, { error: "method not allowed" });
  const raw = await body(req);
  let methods = [];
  try {
    const j = JSON.parse(raw.toString() || "null");
    methods = (Array.isArray(j) ? j : [j]).map((c) => (c && c.method) || "?");
  } catch (_) {
    methods = ["(not JSON)"];
  }
  const h = req.headers;
  log.push({ methods, probe: raw.toString() === JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getEpochInfo", params: [{ commitment: "finalized" }] }), origin: h.origin ?? null, sec_fetch_site: h["sec-fetch-site"] ?? null, referer: h.referer ?? null, authorization: "authorization" in h, cookie: "cookie" in h });
  if (h.origin !== origin) return send(403, { error: "foreign origin" });
  if (h["sec-fetch-site"] !== undefined && h["sec-fetch-site"] !== "same-origin") return send(403, { error: "cross-site request" });
  const up = httpRequest(VALIDATOR, { method: "POST", headers: { "content-type": "application/json" } }, (u) => {
    res.writeHead(u.statusCode, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" });
    u.pipe(res);
  });
  up.on("error", () => (methods.length === 1 && methods[0] === "getEpochInfo" ? send(200, PROBE_BODY) : send(503, { error: "no local validator" })));
  up.end(raw);
}

function staticServer(port, dir, extraConnect, otherDir) {
  const tamper = { target: null };
  const rpcLog = [];
  // Requests per static path (W-1: proves the lazy Zephyr library load).
  const hits = new Map();
  createServer((req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    if (url.pathname === "/__test/tamper" && req.method === "POST") {
      tamper.target = url.searchParams.get("target") || null;
      res.writeHead(204).end();
      return;
    }
    if (url.pathname === "/__test/rpc-a-log") {
      if (req.method === "DELETE") rpcLog.length = 0;
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(rpcLog));
      return;
    }
    if (url.pathname === "/__test/hits") {
      if (req.method === "DELETE") hits.clear();
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(Object.fromEntries(hits)));
      return;
    }
    hits.set(url.pathname, (hits.get(url.pathname) || 0) + 1);
    if (url.pathname === "/rpc/a") {
      rpcProxy(port, req, res, rpcLog).catch(() => res.writeHead(500).end());
      return;
    }
    let path = url.pathname === "/" ? "/index.html" : url.pathname;
    path = normalize(path).replace(/^(\.\.[/\\])+/, "");
    const file = join(dir, path);
    if (!file.startsWith(dir) || !existsSync(file)) {
      res.writeHead(404, { "content-type": "text/plain" }).end("not found");
      return;
    }
    let body = readFileSync(file);
    if (tamper.target === "foreign-manifest" && /^\/manifest\.(json|sig)$/.test(path) && otherDir) body = readFileSync(join(otherDir, path));
    if (tamper.target === "manifest" && path === "/manifest.json") body = Buffer.from(body.toString().replace('"devnet"', '"devnet" '));
    if (tamper.target === "app" && path === "/app.js") body = Buffer.concat([body, Buffer.from("\n// tampered\n")]);
    if (tamper.target === "circuit" && path === "/circuit/transact.wasm") body = Buffer.from(body).fill(0, 100, 200);
    if (tamper.target === "zephyr-wasm" && path === "/zephyr/zephyr.wasm") body = Buffer.from(body).fill(0, 4096, 4160);
    // The same per-path decisions as deploy/headers.conf (scripts/csp.mjs).
    const route = routeHeaders(url.pathname, url.searchParams, extraConnect);
    const headers = { ...COMMON_HEADERS, "content-type": contentType(extname(file).slice(1)) };
    headers["Content-Security-Policy"] = route.csp;
    headers["Cache-Control"] = route.cache;
    res.writeHead(200, headers).end(body);
  }).listen(port, "127.0.0.1");
}

// ---------------------------------------------------------------- services -

const POW_KEY = randomBytes(32);
const POW_BITS = 12;
const used = new Set();
const legs = { a: "live", b: "live" };

function json(res, status, obj, extra = {}) {
  res.writeHead(status, {
    "content-type": "application/json",
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "content-type, authorization",
    "access-control-expose-headers": "retry-after",
    ...extra,
  });
  res.end(JSON.stringify(obj));
}

async function body(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}

function rpc(method, params) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
    const r = httpRequest(VALIDATOR, { method: "POST", headers: { "content-type": "application/json" } }, (res) => {
      const parts = [];
      res.on("data", (d) => parts.push(d));
      res.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(parts).toString()));
        } catch (e) {
          reject(e);
        }
      });
    });
    r.on("error", reject);
    r.end(data);
  });
}

function powCheck(nonce, solution) {
  const m = /^(\d+)\.([0-9a-f]{16})\.([0-9a-f]{16})$/.exec(String(nonce || ""));
  if (!m) return "bad nonce";
  const mac = createHmac("sha256", POW_KEY).update(`${m[1]}.${m[2]}`).digest("hex").slice(0, 16);
  if (mac !== m[3]) return "nonce not issued here";
  if (Number(m[1]) < Date.now() / 1000) return "nonce expired";
  if (used.has(nonce)) return "nonce already used";
  const d = createHash("sha256").update(`${nonce}${solution}`).digest();
  let z = 0;
  for (const b of d) {
    if (b === 0) z += 8;
    else {
      z += Math.clz32(b) - 24;
      break;
    }
  }
  if (z < POW_BITS) return "proof of work does not meet the difficulty";
  used.add(nonce);
  return null;
}

const services = createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost:8413");
  if (req.method === "OPTIONS") {
    json(res, 204, {});
    return;
  }
  // Phase 3.5b: `/mode/<name>/...` selects a mock maker behaviour per page
  // (the page's `?services=` base), so tests stay stateless.
  let p = url.pathname;
  let mockMode = "ok";
  const m = /^\/mode\/([a-z0-9-]{1,32})(\/.*)$/.exec(p);
  if (m) {
    mockMode = m[1];
    p = m[2];
  }
  try {
    if (p === "/control/leg" && req.method === "POST") {
      legs[url.searchParams.get("leg")] = url.searchParams.get("mode");
      json(res, 200, legs);
    } else if (p === "/rpc-a" || p === "/rpc-b") {
      const leg = p.slice(-1);
      if (legs[leg] === "gone") {
        json(res, 410, { error: "token revoked" });
        return;
      }
      const raw = await body(req);
      const r = httpRequest(VALIDATOR, { method: "POST", headers: { "content-type": "application/json" } }, (up) => {
        res.writeHead(up.statusCode, { "content-type": "application/json", "access-control-allow-origin": "*", "access-control-allow-headers": "content-type, authorization" });
        up.pipe(res);
      });
      r.on("error", (e) => json(res, 502, { error: String(e) }));
      r.end(raw);
    } else if (p === "/maker/quote" || p.startsWith("/maker/swap/") || p.startsWith("/zmock/")) {
      // The live swap suite's test maker and mock Zephyr chain (tests/swap-maker.mjs).
      const raw = await body(req);
      const up = httpRequest(`http://127.0.0.1:8414${p}${url.search}`, { method: req.method, headers: { "content-type": "application/json" } }, (u) => {
        res.writeHead(u.statusCode, { "content-type": "application/json", "access-control-allow-origin": "*", "access-control-allow-headers": "content-type", "cache-control": "no-store" });
        u.pipe(res);
      });
      up.on("error", () => json(res, 503, { error: { code: "MAKER_DOWN", message: "the test maker (tests/swap-maker.mjs) is not running" } }));
      up.end(req.method === "GET" ? undefined : raw);
    } else if (p === "/slow-rpc") {
      // A leg that answers only after 20 s (the lock-aborts-requests test).
      const t = setTimeout(() => json(res, 200, { jsonrpc: "2.0", id: 1, result: { blockHeight: 1 } }), 20_000);
      req.on("close", () => clearTimeout(t));
    } else if (p === "/faucet/api/info") {
      json(res, 200, { ok: true, pow: { difficulty_bits: POW_BITS }, network: "localnet-test" });
    } else if (p === "/faucet/api/challenge") {
      const exp = Math.floor(Date.now() / 1000) + 300;
      const rnd = randomBytes(8).toString("hex");
      const mac = createHmac("sha256", POW_KEY).update(`${exp}.${rnd}`).digest("hex").slice(0, 16);
      json(res, 200, { nonce: `${exp}.${rnd}.${mac}`, difficulty_bits: POW_BITS, expires_unix: exp });
    } else if (p === "/faucet/api/drip/sol" && req.method === "POST") {
      const b = JSON.parse((await body(req)).toString() || "{}");
      const err = powCheck(b.pow_nonce, b.pow_solution);
      if (err) {
        json(res, 400, { ok: false, error: err });
        return;
      }
      const r = await rpc("requestAirdrop", [b.solana_address, 2_000_000_000]);
      if (r.error) json(res, 502, { ok: false, error: r.error.message });
      else json(res, 200, { ok: true, signature: r.result, message: "2 SOL sent (local validator airdrop)" });
    } else if (p === "/faucet/api/redeem/zephyr" && req.method === "POST") {
      const b = JSON.parse((await body(req)).toString() || "{}");
      const err = powCheck(b.pow_nonce, b.pow_solution);
      if (err) {
        json(res, 400, { ok: false, error: err });
        return;
      }
      if (!/^PF-ZPH-[0-9A-Z]{4}-[0-9A-Z]{4}$/.test(String(b.code || ""))) {
        json(res, 400, { ok: false, error: "invalid redeem code (expected PF-ZPH-XXXX-XXXX)" });
        return;
      }
      json(res, 200, { ok: true, message: "Starter Pack queued (mock)", zephyr_address: b.zephyr_address });
    } else if (p === "/maker/quote/indicative") {
      const asset = url.searchParams.get("asset") || "zephyr:ZPH";
      const prices = {
        "zephyr:ZPH": [76008493934, 77927803654],
        "zephyr:ZSD": [6428000000, 6590000000],
        "zephyr:ZRS": [130200000000, 133500000000],
        "zephyr:ZYS": [3080000000, 3158000000],
      };
      if (!prices[asset] || (mockMode === "zph-only" && asset !== "zephyr:ZPH")) {
        json(res, 400, { error: { code: "INVALID_REQUEST", message: "invalid request parameters", correlation_id: "mk-0" } });
        return;
      }
      if (mockMode === "multi" && asset === "zephyr:ZYS") {
        json(res, 503, {
          error: { code: "PAUSED", message: "asset paused: Zephyr reserve ratio below the maker threshold or unavailable", correlation_id: "mk-1" },
        });
        return;
      }
      const payload = {
        asset: mockMode === "zrs-mismatch" && asset === "zephyr:ZRS" ? "zephyr:ZPH" : asset,
        asset_status: mockMode === "multi" && asset === "zephyr:ZSD" ? "RESERVE_RATIO_WIDENED" : "OK",
        bid_e8: prices[asset][0],
        ask_e8: prices[asset][1],
        deployer_fee_bps: 50,
        include_oracle_memo: url.searchParams.get("memo") !== "off",
        timelock_profiles: [
          { direction: 1, t0_offset: 3600, claim_window: 1800, t2_offset: 604800 },
          { direction: 1, t0_offset: 3600, claim_window: 1800, t2_offset: 259200 },
        ],
      };
      if (asset !== "zephyr:ZPH") payload.reserve_ratio_bps = mockMode === "multi" && asset === "zephyr:ZSD" ? "42150" : "54959";
      // Mode "status": ZSD is "UNAVAILABLE", ZRS and ZYS carry values outside the spec allowlist.
      if (mockMode === "status") {
        const statuses = { "zephyr:ZSD": "UNAVAILABLE", "zephyr:ZRS": "<b>PAUSED-RAW</b>", "zephyr:ZYS": 7 };
        if (asset in statuses) payload.asset_status = statuses[asset];
      }
      json(res, 200, mockMode === "signed" ? { payload, signature: "00".repeat(64) } : payload);
    } else if (p === "/oracle/latest") {
      json(res, 200, JSON.parse(readFileSync(join(here, "../../sdk/parnote-sdk-wasm/tests/fixtures/oracle_dev_snapshot_seq147.json"), "utf8")));
    } else {
      json(res, 404, { error: "not found" });
    }
  } catch (e) {
    json(res, 500, { error: String(e && e.message ? e.message : e) });
  }
});
services.listen(8413, "127.0.0.1");
// "localhost" may resolve to ::1 first: serve the same handler there too.
const services6 = createServer((req, res) => services.emit("request", req, res));
services6.on("error", () => {});
services6.listen(8413, "::1");

staticServer(8411, join(here, "../dist"), [], join(here, "../dist-e2e"));
if (existsSync(join(here, "../dist-e2e"))) staticServer(8412, join(here, "../dist-e2e"), SVC_ORIGINS, join(here, "../dist"));
console.log("parnote web test server: 8411 (prod), 8412 (e2e), 8413 (services)");
