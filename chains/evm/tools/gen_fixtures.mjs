// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Generates the real-proof fixtures in chains/evm/test/fixtures/ with the
// DEVNET_TEST_ONLY proving key of circuits/transact.circom. Each scenario
// replays a deterministic sequence of pool calls; the Foundry tests replay
// the same sequence at the same addresses, timestamps and chain id (31337).
//
// The EVM encodings (ext_hash, terms_hash, bond ids, adapter hashes) are
// written here independently of the Solidity sources and serve as the
// reference encoder for the differential tests.
//
// Requirements (dev only): snarkjs 0.7.x on the global npm path, the zkey at
// ../.cache/ptau/transact_DEVNET_TEST_ONLY.zkey relative to the repository
// root (override with PARNOTE_ZKEY), and `bash circuits/scripts/build.sh`.
// Usage (from chains/evm): node tools/gen_fixtures.mjs

import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { merkleZeros, noteCommitment, ownerPk, poseidon, R_BN254, SparseMerkleTree } from "../../../circuits/test/lib/protocol.mjs";
import { buildTransact, ciphertext, makeNote } from "../../../circuits/test/lib/scenario.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const EVM = join(HERE, "..");
const REPO = join(EVM, "..", "..");
const OUT = join(EVM, "test", "fixtures");
const ZKEY = process.env.PARNOTE_ZKEY ?? join(REPO, "..", ".cache", "ptau", "transact_DEVNET_TEST_ONLY.zkey");
const ZKEY_SHA256 = "99ba11ccb6d7af6952e03b739ca808543293bcad47b6e92c2f41b5be98eac332";
const WASM = join(REPO, "circuits", "build", "transact_js", "transact.wasm");
const VK = JSON.parse(readFileSync(join(REPO, "circuits", "keys", "devnet_test_only", "verification_key.json"), "utf8"));

const requireGlobal = createRequire(join(execSync("npm root -g").toString().trim(), "noop.js"));
const snarkjs = requireGlobal("snarkjs");
const requireGen = createRequire(join(REPO, "spec", "vectors", "gen", "package.json"));
const { secp256k1 } = requireGen("@noble/curves/secp256k1");
const { ed25519 } = requireGen("@noble/curves/ed25519");
const { keccak_256 } = requireGen("@noble/hashes/sha3");

const P_BN254 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47n;
const CHAIN_ID = 31337n;
const GWEI = 1_000_000_000n;
const T = 1_800_000_000n; // deployment timestamp in every test setUp

// Fixed test addresses (see test/utils/Fixtures.sol).
export const A = {
  P_ETH: "0x5000000000000000000000000000000000000001",
  P_LUSD: "0x5000000000000000000000000000000000000002",
  ESC_ETH: "0x5000000000000000000000000000000000000003",
  ESC_LUSD: "0x5000000000000000000000000000000000000004",
  BOND: "0x5000000000000000000000000000000000000005",
  REDEEM: "0x5000000000000000000000000000000000000006",
  ESC_ED_ETH: "0x5000000000000000000000000000000000000007",
  ESC_ED_LUSD: "0x5000000000000000000000000000000000000008",
  RFQ: "0x5000000000000000000000000000000000000009",
  ED_TABLE: "0x500000000000000000000000000000000000000a",
  TOKEN: "0x500000000000000000000000000000000000000b",
  DEPOSITOR: "0xd000000000000000000000000000000000000001",
  RECIPIENT: "0xd000000000000000000000000000000000000002",
  FEE_RECIPIENT: "0xd000000000000000000000000000000000000003",
  REV_AUTH: "0xa000000000000000000000000000000000000001",
  FOL_AUTH: "0xa000000000000000000000000000000000000002",
  REV_AUTH2: "0xa000000000000000000000000000000000000003",
  FOL_AUTH2: "0xa000000000000000000000000000000000000004",
  COLD: "0xc000000000000000000000000000000000000001",
};

// ------------------------------------------------------------------ helpers
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const h32 = (x) => "0x" + BigInt(x).toString(16).padStart(64, "0");
const be = (x, n) => Buffer.from(BigInt(x).toString(16).padStart(2 * n, "0"), "hex");
const addr = (a) => Buffer.from(a.slice(2).padStart(40, "0"), "hex");
const ascii = (s) => Buffer.from(s, "ascii");
const toBig = (b) => BigInt("0x" + Buffer.from(b).toString("hex"));

// 01-SPEC-EVM-POOL.md Section 8.
export function extHashEvm({ chainId = CHAIN_ID, pool, flags, caller, recipient, feeRecipient, adapterDataHash, publicIn, publicOut, fee, ct }) {
  const zero20 = Buffer.alloc(20);
  const zero32 = Buffer.alloc(32);
  const ctHash = sha256(ascii("parnote-ct-evm-v1"), ct);
  const pre = Buffer.concat([
    ascii("parnote-ext-evm-v1"),
    be(chainId, 32),
    addr(pool),
    Buffer.from([flags]),
    BigInt(publicIn) > 0n ? addr(caller) : zero20,
    BigInt(publicOut) > 0n ? addr(recipient) : zero20,
    flags & 1 ? addr(feeRecipient) : zero20,
    flags & 2 ? Buffer.from(adapterDataHash.slice(2), "hex") : zero32,
    be(publicIn, 8),
    be(publicOut, 8),
    be(fee, 8),
    ctHash,
  ]);
  if (pre.length !== 219) throw new Error("ext preimage must be 219 bytes");
  return toBig(sha256(pre)) >> 8n;
}

// 02-SPEC Section 4.
export function termsHashEvm(escrow, terms) {
  if (terms.length !== 356) throw new Error("terms must be 356 bytes");
  return hex(sha256(ascii("parnote-secp-evm-v1"), addr(escrow), terms));
}

export function evmInstanceId(chainId, escrow) {
  return hex(sha256(ascii("parnote-evm-instance-v1"), be(chainId, 32), addr(escrow)));
}

// 03-SPEC Sections 6.1 and 8.
export function bondIdEvm(chainId, bond, cold, salt16) {
  return hex(sha256(ascii("parnote-bond-evm-v1"), be(chainId, 32), addr(bond), addr(cold), salt16));
}

export function bondAdapterHash(chainId, bond, pool, bondId, bonded, cold, hot) {
  return hex(
    sha256(
      ascii("parnote-bond-fund-evm-v1"),
      be(chainId, 32),
      addr(bond),
      addr(pool),
      Buffer.from(bondId.slice(2), "hex"),
      be(bonded, 8),
      addr(cold),
      Buffer.from(hot.slice(2), "hex"),
    ),
  );
}

export function pointOf(scalar) {
  const p = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(be(scalar, 32)), false));
  return { x: toBig(p.subarray(1, 33)), y: toBig(p.subarray(33, 65)) };
}

// 356-byte SwapTermsSecp256k1Evm.
export function encodeTerms(f) {
  const tag = Buffer.alloc(16);
  ascii(f.tag).copy(tag);
  const b = Buffer.concat([
    be(f.hostChainId, 8),
    tag,
    addr(f.alice),
    addr(f.bob),
    be(f.Ua.x, 32),
    be(f.Ua.y, 32),
    be(f.Ub.x, 32),
    be(f.Ub.y, 32),
    be(f.bobRefundXonly, 32),
    Buffer.from(f.aliceSalt.slice(2), "hex"),
    Buffer.from(f.bobSalt.slice(2), "hex"),
    be(f.targetHeightHint, 8),
    be(f.payoutGwei, 8),
    be(f.claimStipendGwei, 8),
    be(f.targetAmount, 8),
    be(f.t0, 8),
    be(f.tReadyDeadline, 8),
    be(f.tTargetRefund, 8),
    be(f.claimWindow, 4),
    be(f.targetMinConf, 4),
    Buffer.from(f.targetNetworkId.slice(2), "hex"),
    be(f.integratorId, 4),
  ]);
  if (b.length !== 356) throw new Error(`terms length ${b.length}`);
  return b;
}

// 04-SPEC Section 4: 452-byte SwapTermsEd25519Evm with affine points.
const ED_L = ed25519.CURVE.n;
const ED_INV8_L = (3n * ED_L + 1n) / 8n;
export function edPoint(scalar) {
  const a = ed25519.ExtendedPoint.BASE.multiply(scalar).toAffine();
  return { x: a.x, y: a.y };
}
// Cofactor witness Q = ED_INV8_L * P for P = s * B (Section 10.3).
export function edWitness(scalar) {
  return edPoint((scalar * ED_INV8_L) % ED_L);
}

export function encodeTermsEd(f) {
  const tag = Buffer.alloc(16);
  ascii(f.tag).copy(tag);
  const pts = [f.Sa, f.Sb, f.Ua, f.Ub].flatMap((p) => [be(p.x, 32), be(p.y, 32)]);
  const b = Buffer.concat([
    be(f.hostChainId, 8),
    tag,
    addr(f.alice),
    addr(f.bob),
    ...pts,
    Buffer.from(f.aliceSalt.slice(2), "hex"),
    Buffer.from(f.bobSalt.slice(2), "hex"),
    be(f.targetHeightHint, 8),
    be(f.payoutGwei, 8),
    be(f.claimStipendGwei, 8),
    be(f.targetAmount, 8),
    be(f.t0, 8),
    be(f.tReadyDeadline, 8),
    be(f.t2, 8),
    be(f.claimWindow, 4),
    be(f.targetMinConf, 4),
    Buffer.from(f.targetNetworkId.slice(2), "hex"),
    be(f.integratorId, 4),
  ]);
  if (b.length !== 452) throw new Error(`ed terms length ${b.length}`);
  return b;
}

export function termsHashEd(escrow, terms) {
  if (terms.length !== 452) throw new Error("ed terms must be 452 bytes");
  return hex(sha256(ascii("parnote-ed25519-evm-v1"), addr(escrow), terms));
}

// 06-SPEC Section 3: EIP-712 digest of a NativeToTokenQuote and the pool binding of Section 5.3.
const keccak = (...parts) => Buffer.from(keccak_256(Buffer.concat(parts)));
export function rfqQuoteDigest(chainId, router, q) {
  const domainType = keccak(ascii("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
  const ds = keccak(domainType, keccak(ascii("ParnoteRfqRouter")), keccak(ascii("1")), be(chainId, 32), be(BigInt(router), 32));
  const qt = keccak(
    ascii(
      "NativeToTokenQuote(address maker,address taker,address token,uint256 tokenAmount,uint64 nativeNetGwei,uint64 deadline,uint256 nonce,uint32 integratorId)",
    ),
  );
  const sh = keccak(
    qt,
    be(BigInt(q.maker), 32),
    be(BigInt(q.taker), 32),
    be(BigInt(q.token), 32),
    be(q.tokenAmount, 32),
    be(q.nativeNetGwei, 32),
    be(q.deadline, 32),
    be(q.nonce, 32),
    be(q.integratorId, 32),
  );
  return hex(keccak(Buffer.from([0x19, 0x01]), ds, sh));
}

export function rfqPoolBinding(digest, recipient) {
  const tag = keccak(ascii("parnote-rfq-pool-to-token-v1"));
  return hex(keccak(tag, Buffer.from(digest.slice(2), "hex"), be(BigInt(recipient), 32)));
}

export function ethAddressOf(sk) {
  const pub = Buffer.from(secp256k1.getPublicKey(Uint8Array.from(be(sk, 32)), false)).subarray(1);
  return "0x" + keccak(pub).subarray(12).toString("hex");
}

// ------------------------------------------------------------------ prover
function encodeProof(p) {
  const w = [
    BigInt(p.pi_a[0]),
    (P_BN254 - BigInt(p.pi_a[1])) % P_BN254,
    BigInt(p.pi_b[0][1]),
    BigInt(p.pi_b[0][0]),
    BigInt(p.pi_b[1][1]),
    BigInt(p.pi_b[1][0]),
    BigInt(p.pi_c[0]),
    BigInt(p.pi_c[1]),
  ];
  return w.map(h32);
}

// Pool simulator: one sparse tree plus the root ring, which advances on every
// insert (01-SPEC Section 10.3, EVM-P2-1); last_root_ts is recorded only.
class PoolSim {
  constructor(address, chainId = CHAIN_ID) {
    this.address = address;
    this.chainId = chainId;
    this.tree = new SparseMerkleTree();
    this.next = 0n;
    this.head = 0;
    this.lastTs = 0n;
    this.ring = new Map([[0, merkleZeros()[32]]]);
  }
  insert(cm0, cm1, ts) {
    this.tree.set(this.next, cm0);
    this.tree.set(this.next + 1n, cm1);
    const leaf = this.next;
    this.next += 2n;
    this.head = (this.head + 1) & 4095;
    this.lastTs = ts;
    this.ring.set(this.head, this.tree.root());
    return leaf;
  }
}

let nonceCounter = 1000n;
const dummy = () => ({ dummyNonce: nonceCounter++ });

// One transact: builds witness inputs, proves, checks, records.
async function prove(sim, step) {
  const ct0 = ciphertext(step.ctSeed);
  const ct1 = ciphertext(step.ctSeed + 1);
  const ct = Buffer.concat([ct0, ct1]);
  const flags = step.flags ?? 0;
  const ext = extHashEvm({
    chainId: sim.chainId,
    pool: sim.address,
    flags,
    caller: step.caller,
    recipient: step.recipient ?? "0x0000000000000000000000000000000000000000",
    feeRecipient: step.feeRecipient ?? "0x0000000000000000000000000000000000000000",
    adapterDataHash: step.adapterDataHash ?? h32(0),
    publicIn: step.publicIn ?? 0n,
    publicOut: step.publicOut ?? 0n,
    fee: step.fee ?? 0n,
    ct,
  });
  const rootIndex = step.rootIndex ?? sim.head;
  const root = sim.ring.get(rootIndex);
  const { input, publicSignals } = buildTransact({
    tree: sim.tree,
    root,
    inputs: step.inputs,
    outputs: step.outputs.map((n) => ({ amount: n.amount, pk: n.pk, blind: n.blind })),
    publicIn: step.publicIn ?? 0n,
    publicOut: step.publicOut ?? 0n,
    fee: step.fee ?? 0n,
    ext: { value: ext },
  });
  const { proof, publicSignals: ps } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
  if (ps.map(BigInt).join() !== publicSignals.join()) throw new Error("public signal mismatch");
  if (!(await snarkjs.groth16.verify(VK, ps, proof))) throw new Error("snarkjs verify failed");
  const args = {
    proof: encodeProof(proof),
    root: h32(root),
    nf0: h32(input.nf_0),
    nf1: h32(input.nf_1),
    cm0: h32(input.cm_0),
    cm1: h32(input.cm_1),
    publicIn: Number(step.publicIn ?? 0n),
    publicOut: Number(step.publicOut ?? 0n),
    fee: Number(step.fee ?? 0n),
    rootIndex,
    flags,
    recipient: step.recipient ?? "0x0000000000000000000000000000000000000000",
    feeRecipient: step.feeRecipient ?? "0x0000000000000000000000000000000000000000",
    adapterDataHash: step.adapterDataHash ?? h32(0),
    ct: hex(ct),
    extHash: h32(ext),
    caller: step.caller,
    ts: Number(step.ts),
  };
  // Amounts above 2^53 are not used by any scenario; keep JSON numbers exact.
  for (const k of ["publicIn", "publicOut", "fee"]) {
    if (!Number.isSafeInteger(args[k])) throw new Error(`${k} not a safe integer`);
  }
  const leafIndex = sim.next;
  sim.insert(input.cm_0, input.cm_1, BigInt(step.ts));
  args.leafIndex = Number(leafIndex);
  args.newRoot = h32(sim.tree.root());
  args.newRootIndex = sim.head;
  process.stderr.write(`proved ${step.name} (${sim.address} leaf ${leafIndex})\n`);
  return args;
}

const note = (amount, sk, blind) => makeNote(amount, sk, blind);
const zeroNote = (seed) => note(0n, 900n + BigInt(seed), 700n + BigInt(seed));

// ------------------------------------------------------------------ scenarios
async function scenarioPoolEth() {
  const sim = new PoolSim(A.P_ETH);
  const nA = note(1_500_000_000n, 11n, 21n);
  const nB = note(500_000_000n, 12n, 22n);
  const nC = note(1_000_000_000n, 13n, 23n);
  const nD = note(500_000_000n, 14n, 24n);
  const deposit = await prove(sim, {
    name: "eth.deposit",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: 2_000_000_000n,
    inputs: [dummy(), dummy()],
    outputs: [nA, nB],
    ctSeed: 1,
  });
  const transfer = await prove(sim, {
    name: "eth.transfer",
    caller: A.RECIPIENT,
    ts: T + 20n,
    inputs: [{ note: nA, leafIndex: 0n }, dummy()],
    outputs: [nC, nD],
    ctSeed: 3,
  });
  const withdraw = await prove(sim, {
    name: "eth.withdraw",
    caller: A.FEE_RECIPIENT,
    ts: T + 30n,
    publicOut: 1_400_000_000n,
    fee: 100_000_000n,
    flags: 0x01,
    recipient: A.RECIPIENT,
    feeRecipient: A.FEE_RECIPIENT,
    inputs: [
      { note: nB, leafIndex: 1n },
      { note: nC, leafIndex: 2n },
    ],
    outputs: [zeroNote(1), zeroNote(2)],
    ctSeed: 5,
  });
  return { deposit, transfer, withdraw };
}

async function scenarioPoolLusd() {
  const sim = new PoolSim(A.P_LUSD);
  const nA = note(600_000_000_000n, 31n, 41n);
  const nB = note(400_000_000_000n, 32n, 42n);
  const deposit = await prove(sim, {
    name: "lusd.deposit",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: 1_000_000_000_000n,
    inputs: [dummy(), dummy()],
    outputs: [nA, nB],
    ctSeed: 11,
  });
  const withdraw = await prove(sim, {
    name: "lusd.withdraw",
    caller: A.DEPOSITOR,
    ts: T + 20n,
    publicOut: 500_000_000_000n,
    fee: 100_000_000_000n,
    flags: 0x00,
    recipient: A.RECIPIENT,
    inputs: [{ note: nA, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(3), zeroNote(4)],
    ctSeed: 13,
  });
  return { deposit, withdraw };
}

// Same-chain 2-sided P[ETH] <-> P[LUSD] swap under one scalar k.
// Outer leg: ETH escrow (Revealer funds, Follower claims).
// Inner leg: LUSD escrow (Follower funds, Revealer claims).
async function scenarioSwap2s() {
  const simE = new PoolSim(A.P_ETH);
  const simL = new PoolSim(A.P_LUSD);
  const k = 0x5ec3e70000000000000000000000000000000000000000000000000000000001n;
  const uaOuter = 0xa11ce_0001n;
  const uaInner = 0xf011_0002n;
  const K = pointOf(k);
  const bps = 5n;
  const P1 = 1_000_000_000n; // 1 ETH (gwei)
  const S1 = 2_000_000n; // 0.002 ETH stipend
  const F1 = (P1 * bps) / 10_000n;
  const V1 = P1 + F1 + S1;
  const DROP = 3_000_000n; // 0.003 ETH gas drop to the outer funder
  const P2 = 2_000_000_000_000n; // 2,000 LUSD (10^-9 LUSD units)
  const S2 = 5_000_000_000n; // 5 LUSD stipend
  const F2 = (P2 * bps) / 10_000n;
  const V2 = P2 + F2 + S2;
  const outerFields = {
    hostChainId: CHAIN_ID,
    tag: "ethereum:LUSD",
    alice: A.REV_AUTH,
    bob: A.FOL_AUTH,
    Ua: pointOf(uaOuter),
    Ub: K,
    bobRefundXonly: pointOf(0xb0b_0001n).x,
    aliceSalt: "0x" + "a1".repeat(16),
    bobSalt: "0x" + "b1".repeat(16),
    targetHeightHint: 21_000_000n,
    payoutGwei: P1,
    claimStipendGwei: S1,
    targetAmount: P2,
    t0: T + 3_600n,
    tReadyDeadline: T + 7_200n,
    tTargetRefund: T + 7_200n + 50_000n + 172_800n,
    claimWindow: 50_000n,
    targetMinConf: 1n,
    targetNetworkId: evmInstanceId(CHAIN_ID, A.ESC_LUSD),
    integratorId: 0xc0ffee01n,
  };
  const innerFields = {
    hostChainId: CHAIN_ID,
    tag: "ethereum:ETH",
    alice: A.FOL_AUTH2,
    bob: A.REV_AUTH2,
    Ua: pointOf(uaInner),
    Ub: K,
    bobRefundXonly: pointOf(0xb0b_0002n).x,
    aliceSalt: "0x" + "a2".repeat(16),
    bobSalt: "0x" + "b2".repeat(16),
    targetHeightHint: 21_000_001n,
    payoutGwei: P2,
    claimStipendGwei: S2,
    targetAmount: P1,
    t0: T + 9_000n,
    tReadyDeadline: T + 10_800n,
    tTargetRefund: T + 10_800n + 3_600n + 172_800n,
    claimWindow: 3_600n,
    targetMinConf: 1n,
    targetNetworkId: evmInstanceId(CHAIN_ID, A.ESC_ETH),
    integratorId: 7n,
  };
  const outerTerms = encodeTerms(outerFields);
  const innerTerms = encodeTerms(innerFields);
  const outerHash = termsHashEvm(A.ESC_ETH, outerTerms);
  const innerHash = termsHashEvm(A.ESC_LUSD, innerTerms);

  const nE = note(V1 + DROP, 51n, 61n);
  const nL = note(V2, 52n, 62n);
  const depEth = await prove(simE, {
    name: "swap.depositEth",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: V1 + DROP,
    inputs: [dummy(), dummy()],
    outputs: [nE, zeroNote(5)],
    ctSeed: 21,
  });
  const depLusd = await prove(simL, {
    name: "swap.depositLusd",
    caller: A.DEPOSITOR,
    ts: T + 20n,
    publicIn: V2,
    inputs: [dummy(), dummy()],
    outputs: [nL, zeroNote(6)],
    ctSeed: 23,
  });
  const fundOuter = await prove(simE, {
    name: "swap.fundOuter",
    caller: A.ESC_ETH,
    ts: T + 100n,
    publicOut: V1 + DROP,
    flags: 0x02,
    recipient: A.ESC_ETH,
    adapterDataHash: outerHash,
    inputs: [{ note: nE, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(7), zeroNote(8)],
    ctSeed: 25,
  });
  const fundInner = await prove(simL, {
    name: "swap.fundInner",
    caller: A.ESC_LUSD,
    ts: T + 110n,
    publicOut: V2,
    flags: 0x02,
    recipient: A.ESC_LUSD,
    adapterDataHash: innerHash,
    inputs: [{ note: nL, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(9), zeroNote(10)],
    ctSeed: 27,
  });
  // Both stipends are disbursed at setReady, so each winner gets exactly the payout.
  const settleInner = await prove(simL, {
    name: "swap.settleInner",
    caller: A.ESC_LUSD,
    ts: T + 600n,
    publicIn: P2,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(P2, 71n, 81n), zeroNote(11)],
    ctSeed: 29,
  });
  const settleOuter = await prove(simE, {
    name: "swap.settleOuter",
    caller: A.ESC_ETH,
    ts: T + 700n,
    publicIn: P1,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(P1, 72n, 82n), zeroNote(12)],
    ctSeed: 31,
  });
  return {
    k: h32(k),
    uaOuter: h32(uaOuter),
    uaInner: h32(uaInner),
    K: { x: h32(K.x), y: h32(K.y) },
    outer: { terms: hex(outerTerms), termsHash: outerHash, vault: Number(V1), fee: Number(F1), drop: Number(DROP) },
    inner: { terms: hex(innerTerms), termsHash: innerHash, vault: Number(V2), fee: Number(F2) },
    depEth,
    depLusd,
    fundOuter,
    fundInner,
    settleInner,
    settleOuter,
  };
}

// Ed25519 escrow (04-SPEC): shielded fundSwapFromPool and settleToPool on both leaves.
async function scenarioEscrowEd() {
  const bps = 5n;
  const mk = (escrow, tag, P, S, seedBase, integratorId) => {
    const sa = (0x5a000000000000000000000000000000000000000000000000000000000001n + seedBase) % ED_L;
    const sb = (0x5b000000000000000000000000000000000000000000000000000000000002n + seedBase) % ED_L;
    const ua = (0x0a000000000000000000000000000000000000000000000000000000000003n + seedBase) % ED_L;
    const ub = (0x0b000000000000000000000000000000000000000000000000000000000004n + seedBase) % ED_L;
    const f = {
      hostChainId: CHAIN_ID,
      tag,
      alice: A.REV_AUTH,
      bob: A.FOL_AUTH,
      Sa: edPoint(sa),
      Sb: edPoint(sb),
      Ua: edPoint(ua),
      Ub: edPoint(ub),
      aliceSalt: "0x" + "a5".repeat(16),
      bobSalt: "0x" + "b5".repeat(16),
      targetHeightHint: 1_500_000n,
      payoutGwei: P,
      claimStipendGwei: S,
      targetAmount: 1_000_000_000_000n,
      t0: T + 3_600n,
      tReadyDeadline: T + 7_200n,
      t2: T + 7_200n + 3_600n + 172_800n,
      claimWindow: 3_600n,
      targetMinConf: 10n,
      targetNetworkId: hex(sha256(ascii("zephyr-testnet-genesis-placeholder"))),
      integratorId,
    };
    const terms = encodeTermsEd(f);
    const q = [sa, sb, ua, ub].flatMap((s) => {
      const w = edWitness(s);
      return [h32(w.x), h32(w.y)];
    });
    const F = (P * bps) / 10_000n;
    return {
      sa: h32(sa),
      sb: h32(sb),
      terms: hex(terms),
      termsHash: termsHashEd(escrow, terms),
      q,
      payout: Number(P),
      stipend: Number(S),
      fee: Number(F),
      vault: Number(P + F + S),
    };
  };
  // ETH leaf: gas drop to Alice; claimed and punished settlements.
  const simE = new PoolSim(A.P_ETH);
  const eth = mk(A.ESC_ED_ETH, "zephyr:tZPH", 1_000_000_000n, 2_000_000n, 0n, 0xc0ffee02n);
  const DROP = 3_000_000n;
  const vE = BigInt(eth.vault);
  const nE = note(vE + DROP, 101n, 111n);
  const ethDeposit = await prove(simE, {
    name: "ed.eth.deposit",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: vE + DROP,
    inputs: [dummy(), dummy()],
    outputs: [nE, zeroNote(21)],
    ctSeed: 61,
  });
  const ethFund = await prove(simE, {
    name: "ed.eth.fund",
    caller: A.ESC_ED_ETH,
    ts: T + 100n,
    publicOut: vE + DROP,
    flags: 0x02,
    recipient: A.ESC_ED_ETH,
    adapterDataHash: eth.termsHash,
    inputs: [{ note: nE, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(22), zeroNote(23)],
    ctSeed: 63,
  });
  const P1 = BigInt(eth.payout);
  const F1 = BigInt(eth.fee);
  const ethSettleClaimed = await prove(simE, {
    name: "ed.eth.settleClaimed",
    caller: A.ESC_ED_ETH,
    ts: T + 700n,
    publicIn: P1,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(P1, 121n, 131n), zeroNote(24)],
    ctSeed: 65,
  });
  const ethSettlePunished = await prove(simE, {
    name: "ed.eth.settlePunished",
    caller: A.ESC_ED_ETH,
    ts: T + 200_000n,
    publicIn: P1 + F1,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(P1 + F1, 122n, 132n), zeroNote(25)],
    ctSeed: 67,
  });
  // LUSD leaf: exact publicOut == vault, claimed settlement.
  const simL = new PoolSim(A.P_LUSD);
  const lusd = mk(A.ESC_ED_LUSD, "monero:sXMR", 2_000_000_000_000n, 5_000_000_000n, 16n, 9n);
  const vL = BigInt(lusd.vault);
  const nL = note(vL, 102n, 112n);
  const lusdDeposit = await prove(simL, {
    name: "ed.lusd.deposit",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: vL,
    inputs: [dummy(), dummy()],
    outputs: [nL, zeroNote(26)],
    ctSeed: 71,
  });
  const lusdFund = await prove(simL, {
    name: "ed.lusd.fund",
    caller: A.ESC_ED_LUSD,
    ts: T + 100n,
    publicOut: vL,
    flags: 0x02,
    recipient: A.ESC_ED_LUSD,
    adapterDataHash: lusd.termsHash,
    inputs: [{ note: nL, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(27), zeroNote(28)],
    ctSeed: 73,
  });
  const P2 = BigInt(lusd.payout);
  const lusdSettleClaimed = await prove(simL, {
    name: "ed.lusd.settleClaimed",
    caller: A.ESC_ED_LUSD,
    ts: T + 700n,
    publicIn: P2,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(P2, 123n, 133n), zeroNote(29)],
    ctSeed: 75,
  });
  return {
    eth: { ...eth, drop: Number(DROP), deposit: ethDeposit, fund: ethFund, settleClaimed: ethSettleClaimed, settlePunished: ethSettlePunished },
    lusd: { ...lusd, deposit: lusdDeposit, fund: lusdFund, settleClaimed: lusdSettleClaimed },
  };
}

// RFQ router (06-SPEC): fillTokenToPool deposit and fillPoolToToken adapter-bound withdrawal.
async function scenarioRfq() {
  const bps = 5n;
  // toPool: the router deposits nativeNetGwei for the taker (ext_hash binds caller = router).
  const simA = new PoolSim(A.P_ETH);
  const toPoolNet = 250_000_000n; // 0.25 ETH
  const toPoolDeposit = await prove(simA, {
    name: "rfq.toPool.deposit",
    caller: A.RFQ,
    ts: T + 10n,
    publicIn: toPoolNet,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(toPoolNet, 141n, 151n), zeroNote(31)],
    ctSeed: 81,
  });
  // fromPool: Alice withdraws the gross amount to the router, bound to (quote digest, recipient).
  const simB = new PoolSim(A.P_ETH);
  const makerSk = 0x6d616b65720000000000000000000000000000000000000000000000000001n;
  const quote = {
    maker: ethAddressOf(makerSk),
    taker: "0x0000000000000000000000000000000000000000",
    token: A.TOKEN,
    tokenAmount: 1_234_000_000n, // 1,234 units of a 6-decimal token
    nativeNetGwei: 400_000_000n, // 0.4 ETH to the maker
    deadline: T + 3_600n,
    nonce: 77n,
    integratorId: 0xc0ffee03n,
  };
  const fee = (quote.nativeNetGwei * bps) / 10_000n;
  const gross = quote.nativeNetGwei + fee;
  const digest = rfqQuoteDigest(CHAIN_ID, A.RFQ, quote);
  const binding = rfqPoolBinding(digest, A.RECIPIENT);
  const nA = note(gross, 142n, 152n);
  const fromPoolDeposit = await prove(simB, {
    name: "rfq.fromPool.deposit",
    caller: A.DEPOSITOR,
    ts: T + 10n,
    publicIn: gross,
    inputs: [dummy(), dummy()],
    outputs: [nA, zeroNote(32)],
    ctSeed: 83,
  });
  const fromPoolWithdraw = await prove(simB, {
    name: "rfq.fromPool.withdraw",
    caller: A.RFQ,
    ts: T + 100n,
    publicOut: gross,
    flags: 0x02,
    recipient: A.RFQ,
    adapterDataHash: binding,
    inputs: [{ note: nA, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(33), zeroNote(34)],
    ctSeed: 85,
  });
  const json = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === "bigint" ? Number(v) : v]));
  return {
    toPool: { nativeNetGwei: Number(toPoolNet), fee: Number((toPoolNet * bps) / 10_000n), deposit: toPoolDeposit },
    fromPool: {
      makerSk: h32(makerSk),
      quote: json(quote),
      digest,
      recipient: A.RECIPIENT,
      adapterDataHash: binding,
      fee: Number(fee),
      gross: Number(gross),
      deposit: fromPoolDeposit,
      withdraw: fromPoolWithdraw,
    },
  };
}

async function scenarioBond() {
  const sim = new PoolSim(A.P_ETH);
  const bonded = 50_000_000n; // 0.05 ETH
  const salt = Buffer.from("0123456789abcdef0123456789abcdef", "hex");
  const hot = h32(0x407);
  const bondId = bondIdEvm(CHAIN_ID, A.BOND, A.COLD, salt);
  const adh = bondAdapterHash(CHAIN_ID, A.BOND, A.P_ETH, bondId, bonded, A.COLD, hot);
  const nA = note(bonded, 91n, 92n);
  const deposit = await prove(sim, {
    name: "bond.deposit",
    caller: A.COLD,
    ts: T + 10n,
    publicIn: bonded,
    inputs: [dummy(), dummy()],
    outputs: [nA, zeroNote(13)],
    ctSeed: 41,
  });
  const fund = await prove(sim, {
    name: "bond.fund",
    caller: A.BOND,
    ts: T + 100n,
    publicOut: bonded,
    flags: 0x02,
    recipient: A.BOND,
    adapterDataHash: adh,
    inputs: [{ note: nA, leafIndex: 0n }, dummy()],
    outputs: [zeroNote(14), zeroNote(15)],
    ctSeed: 43,
  });
  const withdrawToPool = await prove(sim, {
    name: "bond.withdrawToPool",
    caller: A.BOND,
    ts: T + 100n + 604_800n + 10n,
    publicIn: bonded,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(bonded, 93n, 94n), zeroNote(16)],
    ctSeed: 45,
  });
  return { bonded: Number(bonded), salt: hex(salt), hot, bondId, adapterDataHash: adh, deposit, fund, withdrawToPool };
}

async function scenarioRedeem() {
  const sim = new PoolSim(A.P_ETH);
  const ethToPoolGwei = 500_000_000n; // 0.5 ETH
  const deposit = await prove(sim, {
    name: "redeem.deposit",
    caller: A.REDEEM,
    ts: T + 10n,
    publicIn: ethToPoolGwei,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(ethToPoolGwei, 95n, 96n), zeroNote(17)],
    ctSeed: 51,
  });
  return { ethToPoolGwei: Number(ethToPoolGwei), deposit };
}

// Ethereum mainnet fork suite (test/fork/LiquityMainnetFork.t.sol): chain id 1 and the
// fork deployment addresses below, each proof against the empty tree of a fresh pool.
export const FORK = {
  P_ETH: "0x50000000000000000000000000000000000000f1",
  P_LUSD: "0x50000000000000000000000000000000000000f2",
  ESC_LUSD: "0x50000000000000000000000000000000000000f4",
  REDEEM: "0x50000000000000000000000000000000000000f6",
};
const FORK_LUSD_OWNER_SK = 0x10a5f0e4000000000000000000000000000000000000000000000000000000f1n;

function addressOf(sk) {
  const pub = secp256k1.getPublicKey(be(sk, 32), false);
  return "0x" + Buffer.from(keccak_256(pub.slice(1))).subarray(12).toString("hex");
}

async function scenarioForkMainnet() {
  const owner = addressOf(FORK_LUSD_OWNER_SK);
  const simL = new PoolSim(FORK.P_LUSD, 1n);
  const lusdUnits = 1_000_000_000_000n; // 1,000 LUSD in 10^-9 LUSD pool units
  const lusdDeposit = await prove(simL, {
    name: "fork.lusd.deposit",
    caller: owner,
    ts: 0n,
    publicIn: lusdUnits,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(lusdUnits, 61n, 62n), zeroNote(31)],
    ctSeed: 71,
  });
  const simE = new PoolSim(FORK.P_ETH, 1n);
  const ethToPoolGwei = 500_000_000n; // 0.5 ETH
  const redeemDeposit = await prove(simE, {
    name: "fork.redeem.deposit",
    caller: FORK.REDEEM,
    ts: 0n,
    publicIn: ethToPoolGwei,
    rootIndex: 0,
    inputs: [dummy(), dummy()],
    outputs: [note(ethToPoolGwei, 63n, 64n), zeroNote(33)],
    ctSeed: 73,
  });
  return {
    fork: { chainId: 1, addresses: FORK, lusdOwner: owner, lusdOwnerSk: h32(FORK_LUSD_OWNER_SK) },
    ethToPoolGwei: Number(ethToPoolGwei),
    lusdDeposit,
    redeemDeposit,
  };
}

// ------------------------------------------------------------------ main
async function main() {
  if (!existsSync(WASM)) throw new Error("circuits/build missing: run circuits/scripts/build.sh");
  if (!existsSync(ZKEY)) throw new Error("zkey missing: set PARNOTE_ZKEY");
  const zsha = createHash("sha256").update(readFileSync(ZKEY)).digest("hex");
  if (zsha !== ZKEY_SHA256) throw new Error("zkey SHA-256 mismatch");
  if (merkleZeros()[1] !== poseidon([0n, 0n])) throw new Error("zeros");
  void noteCommitment;
  void ownerPk;
  void R_BN254;
  mkdirSync(OUT, { recursive: true });
  const meta = { chainId: Number(CHAIN_ID), deployTs: Number(T), addresses: A, zkeySha256: ZKEY_SHA256 };
  const scenarios = {
    pool_eth: scenarioPoolEth,
    pool_lusd: scenarioPoolLusd,
    swap_2s: scenarioSwap2s,
    bond: scenarioBond,
    redeem: scenarioRedeem,
    escrow_ed: scenarioEscrowEd,
    rfq: scenarioRfq,
    fork_mainnet: scenarioForkMainnet,
  };
  const only = process.argv[2];
  for (const [name, fn] of Object.entries(scenarios)) {
    if (only && only !== name) continue;
    const data = { meta, ...(await fn()) };
    writeFileSync(join(OUT, `${name}.json`), JSON.stringify(data, null, 2) + "\n");
  }
  process.exit(0);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
