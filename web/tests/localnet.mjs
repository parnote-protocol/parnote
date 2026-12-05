// SPDX-License-Identifier: AGPL-3.0-or-later
// Local chain for the end-to-end suite: a `solana-test-validator` whose
// genesis holds the pinned Devnet `parnote-pool` and primary escrow ELFs at
// their Devnet program IDs as immutable (`--final`) upgradeable programs, so
// the wallet's real pin check (ProgramData, ELF SHA-256, authority `None`)
// passes exactly as on Devnet. The pool is initialized with one transaction
// (CreateAccount RootHistory + `initialize`), built here with a minimal
// legacy-message encoder and `node:crypto` Ed25519.
//
//   PARNOTE_POOL_SO=<onchain-pool.so> PARNOTE_ESCROW_SO=<onchain-50bps.so> node tests/localnet.mjs
//
// Prints `localnet ready` once the pool is initialized and stays in the
// foreground until killed.

import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const POOL = "DSRza3fXMUFMJZawn58Pq6rb97QoHMFczMj9s96CMfha";
const ESCROW = "4fNuwwzj4g5uZeQYKbo3YhExmaJ9kGC9ts2rywifBj7Q";
const POOL_SHA = "e962915e713592bf57c6888e2b5002f854ef9b66078729ed273aa5cb63e447f0";
const ESCROW_SHA = "11d32a7c43ef57ebd73ccff4230176d3a6eca29ae6985c33959a770a69ccd428";
// PDAs of the Devnet pool program (`GATE3_CHAOS_REPORT.md` Section 13.3).
const POOL_STATE = "3aKhfJosH2G1ESJ192V8tntZidJr2HHTTdAg3hPg7GgP";
const POOL_VAULT = "9KbgkJr6urrxHaJncphgn2Qp2AVMnZ1SYbp24WhkyztE";
const SYSTEM = "11111111111111111111111111111111";
const LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const RPC = "http://127.0.0.1:8899";
const ROOT_HISTORY_BYTES = 131072;

const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function b58encode(buf) {
  let n = BigInt(`0x${Buffer.from(buf).toString("hex") || "0"}`);
  let s = "";
  while (n > 0n) {
    s = A[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of buf) {
    if (b !== 0) break;
    s = `1${s}`;
  }
  return s;
}
export function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const i = A.indexOf(c);
    if (i < 0) throw new Error("bad base58");
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
  let lead = 0;
  for (const c of s) {
    if (c !== "1") break;
    lead++;
  }
  return Buffer.concat([Buffer.alloc(lead), body]);
}

function keypair() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, pub: publicKey.export({ type: "spki", format: "der" }).subarray(12) };
}

function shortvec(n) {
  const out = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    if (v) b |= 0x80;
    out.push(b);
    if (!v) return Buffer.from(out);
  }
}

export async function rpc(method, params = []) {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}

async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (_) {
      /* not yet */
    }
    if (Date.now() > end) throw new Error(`timeout waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

async function finalTx(authority, programId) {
  // `solana program set-upgrade-authority --final`: loader instruction 4
  // (SetAuthority) with [programdata (w), current authority (s)] and no new
  // authority, which writes `None` into ProgramData.
  const prog = await rpc("getAccountInfo", [programId, { encoding: "base64", commitment: "finalized" }]);
  const programData = Buffer.from(prog.value.data[0], "base64").subarray(4, 36);
  const { value } = await rpc("getLatestBlockhash", [{ commitment: "finalized" }]);
  const keys = [authority.pub, programData, b58decode(LOADER)];
  const data = Buffer.alloc(4);
  data.writeUInt32LE(4, 0);
  const msg = Buffer.concat([
    Buffer.from([1, 0, 1]),
    shortvec(keys.length),
    ...keys,
    b58decode(value.blockhash),
    shortvec(1),
    Buffer.from([2]),
    shortvec(2),
    Buffer.from([1, 0]),
    shortvec(data.length),
    data,
  ]);
  const wire = Buffer.concat([shortvec(1), sign(null, msg, authority.privateKey), msg]);
  const sig = await rpc("sendTransaction", [wire.toString("base64"), { encoding: "base64", preflightCommitment: "confirmed" }]);
  await waitFor(async () => {
    const st = (await rpc("getSignatureStatuses", [[sig]])).value[0];
    if (st && st.err) throw new Error(`set-upgrade-authority --final failed: ${JSON.stringify(st.err)}`);
    return st && st.confirmationStatus === "finalized";
  }, 90000, "final");
  const pd = await rpc("getAccountInfo", [b58encode(programData), { encoding: "base64", commitment: "finalized" }]);
  if (Buffer.from(pd.value.data[0], "base64")[12] !== 0) throw new Error(`${programId} is not final`);
}

async function initializePool() {
  const payer = keypair();
  const rh = keypair();
  const air = await rpc("requestAirdrop", [b58encode(payer.pub), 10_000_000_000]);
  await waitFor(async () => (await rpc("getSignatureStatuses", [[air]])).value[0]?.confirmationStatus === "finalized", 60000, "airdrop");
  const rent = await rpc("getMinimumBalanceForRentExemption", [ROOT_HISTORY_BYTES]);
  const { value } = await rpc("getLatestBlockhash", [{ commitment: "finalized" }]);
  // Accounts: writable signers, writable non-signers, read-only non-signers.
  const keys = [payer.pub, rh.pub, b58decode(POOL_STATE), b58decode(POOL_VAULT), b58decode(SYSTEM), b58decode(POOL)];
  const header = Buffer.from([2, 0, 2]);
  const createData = Buffer.alloc(52);
  createData.writeUInt32LE(0, 0);
  createData.writeBigUInt64LE(BigInt(rent), 4);
  createData.writeBigUInt64LE(BigInt(ROOT_HISTORY_BYTES), 12);
  b58decode(POOL).copy(createData, 20);
  const ix = (prog, accts, data) => Buffer.concat([Buffer.from([prog]), shortvec(accts.length), Buffer.from(accts), shortvec(data.length), data]);
  const msg = Buffer.concat([
    header,
    shortvec(keys.length),
    ...keys,
    b58decode(value.blockhash),
    shortvec(2),
    ix(4, [0, 1], createData),
    ix(5, [0, 2, 3, 1, 4], Buffer.from([0])),
  ]);
  const sigs = [sign(null, msg, payer.privateKey), sign(null, msg, rh.privateKey)];
  const wire = Buffer.concat([shortvec(2), ...sigs, msg]);
  const sig = await rpc("sendTransaction", [wire.toString("base64"), { encoding: "base64", preflightCommitment: "confirmed" }]);
  await waitFor(async () => {
    const s = (await rpc("getSignatureStatuses", [[sig]])).value[0];
    if (s && s.err) throw new Error(`initialize failed: ${JSON.stringify(s.err)}`);
    return s && s.confirmationStatus === "finalized";
  }, 90000, "initialize");
  const ps = await rpc("getAccountInfo", [POOL_STATE, { encoding: "base64", commitment: "finalized" }]);
  if (!ps.value) throw new Error("PoolState missing after initialize");
  return sig;
}

async function main() {
  const poolSo = process.env.PARNOTE_POOL_SO;
  const escrowSo = process.env.PARNOTE_ESCROW_SO;
  if (!poolSo || !escrowSo) throw new Error("PARNOTE_POOL_SO and PARNOTE_ESCROW_SO are required");
  const h = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
  if (h(poolSo) !== POOL_SHA) throw new Error("pool ELF does not match the Devnet pin");
  if (h(escrowSo) !== ESCROW_SHA) throw new Error("escrow ELF does not match the Devnet pin");
  const ledger = process.env.PARNOTE_LOCALNET_DIR || mkdtempSync(join(tmpdir(), "parnote-localnet-"));
  // A genesis "none" authority is stored as Some(default) by the test
  // validator; deploy with a throwaway authority and make it final instead.
  const authority = keypair();
  const v = spawn(
    "solana-test-validator",
    // Keep the whole ledger: a wallet replays the pool history from genesis
    // (as against a full-history Devnet RPC), so purged slots would make the
    // accumulator unverifiable and the sync would (correctly) fail closed.
    ["--reset", "--quiet", "--limit-ledger-size", "200000000", "--ledger", ledger, "--rpc-port", "8899", "--faucet-port", "9910", "--bind-address", "127.0.0.1",
      "--upgradeable-program", POOL, poolSo, b58encode(authority.pub),
      "--upgradeable-program", ESCROW, escrowSo, b58encode(authority.pub)],
    { stdio: ["ignore", "inherit", "inherit"] },
  );
  const stop = () => v.kill("SIGTERM");
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  v.on("exit", (c) => process.exit(c ?? 0));
  await waitFor(async () => (await rpc("getHealth")) === "ok", 120000, "validator health");
  await waitFor(async () => (await rpc("getEpochInfo", [{ commitment: "finalized" }])).blockHeight > 2, 120000, "finalized blocks");
  const air = await rpc("requestAirdrop", [b58encode(authority.pub), 1_000_000_000]);
  await waitFor(async () => (await rpc("getSignatureStatuses", [[air]])).value[0]?.confirmationStatus === "finalized", 60000, "authority airdrop");
  await finalTx(authority, POOL);
  await finalTx(authority, ESCROW);
  const sig = await initializePool();
  console.log(`localnet ready (pool initialized: ${sig}, ledger ${ledger})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(String(e && e.stack ? e.stack : e));
    process.exit(1);
  });
}
