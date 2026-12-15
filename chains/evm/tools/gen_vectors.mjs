// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Generates spec/vectors/evm_escrow_secp_v1_vectors.json (02-SPEC-EVM-ESCROW-SECP256K1.md
// Section 13.2) with an encoder written independently of the Solidity sources
// (Node crypto SHA-256, @noble/curves secp256k1, @noble/hashes keccak). The
// Foundry suite test/escrow/EvmVectors.t.sol replays every family on-chain.
//
// Usage (from chains/evm): node tools/gen_vectors.mjs

import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeTerms, evmInstanceId, pointOf, termsHashEvm } from "./gen_fixtures.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..", "..");
const OUT = join(REPO, "spec", "vectors", "evm_escrow_secp_v1_vectors.json");
const requireGen = createRequire(join(REPO, "spec", "vectors", "gen", "package.json"));
const { keccak_256 } = requireGen("@noble/hashes/sha3");
const { PublicKey } = requireGen("@solana/web3.js");

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const ESCROW = "0x5000000000000000000000000000000000000003";
const CHAINS = [1n, 11155111n, 8453n, 84532n];
const h32 = (x) => "0x" + BigInt(x).toString(16).padStart(64, "0");
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const sha256 = (...p) => {
  const h = createHash("sha256");
  for (const x of p) h.update(x);
  return h.digest();
};
const be = (x, n) => Buffer.from(BigInt(x).toString(16).padStart(2 * n, "0"), "hex");
const addrOf = (P) => "0x" + Buffer.from(keccak_256(Buffer.concat([be(P.x, 32), be(P.y, 32)]))).subarray(12).toString("hex");
const modpow = (b, e, m) => {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
};

function baseFields(hostChainId) {
  return {
    hostChainId,
    tag: "bitcoin:tBTC",
    alice: "0xa11ce00000000000000000000000000000000001",
    bob: "0xb0b0000000000000000000000000000000000002",
    Ua: pointOf(0xa11cen),
    Ub: pointOf(0xb0bn),
    bobRefundXonly: pointOf(0xcafen).x,
    aliceSalt: "0x" + "a1".repeat(16),
    bobSalt: "0x" + "b1".repeat(16),
    targetHeightHint: 900_000n,
    payoutGwei: 1_000_000_000n,
    claimStipendGwei: 1_000_000n,
    targetAmount: 100_000_000n,
    t0: 1_800_003_600n,
    tReadyDeadline: 1_800_007_200n,
    tTargetRefund: 1_800_007_200n + 3_600n + 172_800n,
    claimWindow: 3_600n,
    targetMinConf: 1n,
    targetNetworkId: "0x0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    integratorId: 0xc0ffee01n,
  };
}

const layout = [
  ["host_chain_id", 0, 8],
  ["asset_chain_tag", 8, 16],
  ["alice_refund_auth", 24, 20],
  ["bob_claim_auth", 44, 20],
  ["U_a", 64, 64],
  ["U_b", 128, 64],
  ["bob_refund_xonly", 192, 32],
  ["alice_salt", 224, 16],
  ["bob_salt", 240, 16],
  ["target_height_hint", 256, 8],
  ["payout_gwei", 264, 8],
  ["claim_stipend_gwei", 272, 8],
  ["target_amount", 280, 8],
  ["t0", 288, 8],
  ["t_ready_deadline", 296, 8],
  ["t_target_refund", 304, 8],
  ["claim_window", 312, 4],
  ["target_min_conf", 316, 4],
  ["target_network_id", 320, 32],
  ["integrator_id", 352, 4],
];

function main() {
  const f = baseFields(31337n);
  const terms = encodeTerms(f);
  const decoded = Object.fromEntries(layout.map(([n, o, l]) => [n, hex(terms.subarray(o, o + l))]));

  const rejections = [];
  const rej = (name, mut, code) => {
    const g = { ...baseFields(31337n), ...mut };
    rejections.push({ name, terms_hex: hex(encodeTerms(g)), expected_error: "0x" + code.toString(16) });
  };
  rej("tag_without_colon", { tag: "bitcointBTC" }, 0x7002);
  rej("authority_zero", { alice: "0x0000000000000000000000000000000000000000" }, 0x7003);
  rej("U_b_same_x_as_U_a", { Ub: { x: pointOf(0xa11cen).x, y: (0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn - pointOf(0xa11cen).y) } }, 0x7004);
  rej("xonly_equals_U_a_x", { bobRefundXonly: pointOf(0xa11cen).x }, 0x7005);
  rej("payout_zero", { payoutGwei: 0n }, 0x7006);
  rej("claim_window_below_1200", { claimWindow: 1_199n }, 0x7007);
  rej("refund_gap_below_86400", { tTargetRefund: 1_800_007_200n + 3_600n + 86_399n }, 0x7007);
  rej("host_chain_id_mismatch", { hostChainId: 1n }, 0x7008);
  rej("target_min_conf_zero", { targetMinConf: 0n }, 0x7008);

  const termsHash = CHAINS.map((c) => {
    const t = encodeTerms(baseFields(c));
    return { host_chain_id: Number(c), escrow: ESCROW, terms_hex: hex(t), terms_hash: termsHashEvm(ESCROW, t) };
  });

  const instance = CHAINS.map((c) => ({ chain_id: Number(c), escrow: ESCROW, evm_instance_id: evmInstanceId(c, ESCROW) }));
  const programId = sha256(Buffer.from("parnote-example-escrow-secp256k1-program-id", "ascii"));
  const solInstance = [
    ["mainnet-beta", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"],
    ["devnet", "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"],
  ].map(([name, g58]) => {
    const g = Buffer.from(new PublicKey(g58).toBytes());
    return {
      cluster: name,
      genesis_hash_hex: hex(g),
      escrow_program_id_hex: hex(programId),
      sol_instance_id: hex(sha256(Buffer.from("parnote-sol-instance-v1", "ascii"), g, programId)),
    };
  });

  const half = N >> 1n;
  const gxInv = modpow(GX, N - 2n, N);
  const mulBase = [
    ["u_1_low_s_v27", 1n],
    ["u_2_high_s_v28", 2n],
    ["u_n_minus_1", N - 1n],
    ["s_equals_half_n", (half * gxInv) % N],
    ["s_equals_half_n_plus_1", ((half + 1n) * gxInv) % N],
  ].map(([name, u]) => {
    const s = (u * GX) % N;
    return { name, u: h32(u), s: h32(s), v: s <= half ? 27 : 28, expected_address: addrOf(pointOf(u)), result: true };
  });
  mulBase.push({ name: "u_zero", u: h32(0), result: false });
  mulBase.push({ name: "u_n", u: h32(N), result: false });

  const pts = [1n, 2n, 0xa11cen].map((k) => {
    const P = pointOf(k);
    return { scalar: h32(k), x: h32(P.x), y: h32(P.y), sec1: hex(Buffer.concat([Buffer.from([2 + Number(P.y & 1n)]), be(P.x, 32)])), address: addrOf(P) };
  });

  const packing = [
    { status: 2, flags: 1, t_claim_deadline: 1_800_010_800, settled_at: 0 },
    { status: 3, flags: 3, t_claim_deadline: 1_800_010_800, settled_at: 1_800_020_000 },
    { status: 5, flags: 0x0e, t_claim_deadline: 0, settled_at: 1_800_000_500 },
  ].map((w) => ({
    ...w,
    word: h32(BigInt(w.status) | (BigInt(w.flags) << 8n) | (BigInt(w.t_claim_deadline) << 16n) | (BigInt(w.settled_at) << 56n)),
  }));

  const fees = [
    [1_000_000_000n, 2_000_000n, false],
    [1_000_000_000n, 2_000_000n, true],
    [1_999n, 0n, false],
    [2_000n, 7n, false],
    [18_000_000_000_000_000_000n, 0n, false],
  ].map(([P, S, disbursed]) => {
    const F = (P * 5n) / 10_000n;
    const V = P + F + S;
    const sLeft = disbursed ? 0n : S;
    return {
      payout_gwei: P.toString(),
      claim_stipend_gwei: S.toString(),
      stipend_disbursed: disbursed,
      deployer_fee_gwei: F.toString(),
      vault_required_gwei: V.toString(),
      vault_fits_u64: V < 1n << 64n,
      claimed: { winner_gwei: (P + sLeft).toString(), fee_accrued_gwei: F.toString() },
      refunded_or_cancelled: { winner_gwei: (P + F + sLeft).toString(), fee_accrued_gwei: "0" },
    };
  });

  const alias = (a) => "0x" + ((BigInt(a) + 0x1111000000000000000000000000000000001111n) % (1n << 160n)).toString(16).padStart(40, "0");
  const forced = {
    alias: [
      { l1: "0x0000000000000000000000000000000000000000", l2: alias("0x0000000000000000000000000000000000000000") },
      { l1: "0xffffffffffffffffffffffffffffffffffffffff", l2: alias("0xffffffffffffffffffffffffffffffffffffffff") },
    ],
    opaque_data_layout: { mint: [0, 32], value: [32, 64], gas_limit: [64, 72], is_creation: [72, 73], data: [73, null] },
    claim_scalar_calldata_range: [36, 68],
    claim_scalar_opaque_data_range: [109, 141],
  };

  const out = {
    name: "evm_escrow_secp_v1_vectors",
    spec: "spec/evm/02-SPEC-EVM-ESCROW-SECP256K1.md Section 13.2",
    license: "CC0-1.0",
    generated_by: "chains/evm/tools/gen_vectors.mjs (Node crypto, @noble/curves, @noble/hashes, @solana/web3.js)",
    verified_by: ["chains/evm/test/escrow/EvmVectors.t.sol"],
    deferred_families: ["key_derivation_evm", "pok_evm", "taproot_handover_evm", "two_sided"],
    deferred_note: "Off-chain SDK families; generated with the EVM SDK task. The two_sided on-chain flow is covered by chains/evm/test/escrow/Swap2s.t.sol with real proofs.",
    constants: { deployer_fee_bps: 5, swap_terms_len: 356, terms_tag: "parnote-secp-evm-v1", instance_tag: "parnote-evm-instance-v1" },
    terms_evm: { fields: baseFields(31337n), terms_hex: hex(terms), layout: layout.map(([n, o, l]) => ({ field: n, offset: o, length: l })), decoded, rejections },
    terms_hash_evm: termsHash,
    evm_instance_id: instance,
    sol_instance_id: solInstance,
    mul_base_eq_evm: mulBase,
    addr_of_point: pts,
    swap_core_packing: packing,
    fee_and_conservation: fees,
    forced_deposit: forced,
  };
  writeFileSync(
    OUT,
    JSON.stringify(out, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n",
  );
  console.log(`wrote ${OUT}`);
}

main();
