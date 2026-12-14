// SPDX-License-Identifier: CC0-1.0
//
// Independent generator for spec/vectors/v3_test_vectors.json (Parnote v3, Gate 0).
//
// Independence rule: this generator is JavaScript (circomlibjs, @noble/hashes,
// @noble/curves, @solana/web3.js). It shares no code with the Rust verifier in
// spec/ref-vectors/ (sha2, sha3, curve25519-dalek, light-poseidon, ark-*).
// Values that were also observed live (KS1 Solana Devnet transactions, KS2 stock
// wallet2 transcripts) are recomputed here and asserted equal to the recorded
// evidence in inputs/, so every vector carries at least two independent sources.
//
// Usage: node gen_vectors.mjs [output_path]
// Default output: ../v3_test_vectors.json

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2';
import { keccak_256 } from '@noble/hashes/sha3';
import { ed25519 } from '@noble/curves/ed25519';
import { PublicKey } from '@solana/web3.js';
import { buildPoseidon } from 'circomlibjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = process.argv[2] ?? join(HERE, '..', 'v3_test_vectors.json');
const KS1 = JSON.parse(readFileSync(join(HERE, 'inputs', 'ks1_devnet_evidence.json'), 'utf8'));
const KS2 = JSON.parse(readFileSync(join(HERE, 'inputs', 'ks2_wallet2_evidence.json'), 'utf8'));
const PKG = JSON.parse(readFileSync(join(HERE, 'package.json'), 'utf8'));

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const P25519 = (1n << 255n) - 19n;
const U64_MAX = (1n << 64n) - 1n;
const LAMPORTS_PER_SOL = 1_000_000_000n;
const TVL_START = 100n * LAMPORTS_PER_SOL;
const TVL_END = 10_000n * LAMPORTS_PER_SOL;
const TVL_RAMP_S = 7_776_000n;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------
const enc = new TextEncoder();
const ascii = (s) => enc.encode(s);
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => {
  if (h.length % 2 !== 0) throw new Error(`odd hex ${h}`);
  return Uint8Array.from(Buffer.from(h, 'hex'));
};
const cat = (...parts) => {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const beN = (x, n) => {
  if (x < 0n || x >= 1n << BigInt(8 * n)) throw new Error(`be${n} range ${x}`);
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
};
const leN = (x, n) => beN(x, n).reverse();
const be32 = (x) => beN(x, 32);
const le32 = (x) => leN(x, 32);
const u64le = (x) => leN(BigInt(x), 8);
const u32le = (x) => leN(BigInt(x), 4);
const i64le = (x) => {
  let v = BigInt(x);
  if (v < -(1n << 63n) || v >= 1n << 63n) throw new Error('i64 range');
  if (v < 0n) v += 1n << 64n;
  return leN(v, 8);
};
const fromBe = (b) => BigInt('0x' + (hex(b) || '00'));
const fromLe = (b) => fromBe(Uint8Array.from(b).reverse());
const eqBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const assert = (cond, msg) => { if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`); };
const assertEqHex = (a, b, msg) => assert(a.toLowerCase() === b.toLowerCase(), `${msg}: ${a} != ${b}`);
const bits = (x) => x.toString(2).length;
const zeros = (n) => new Uint8Array(n);
const fill = (n, f) => Uint8Array.from({ length: n }, (_, i) => f(i) & 0xff);
const tagged = (label) => sha256(ascii(label)); // deterministic 32-byte test filler
const slug = (s) => s.replace(/\+/g, ' plus ').replace(/ - /g, ' minus ').replace(/\^/g, ' pow ').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '');

// ---------------------------------------------------------------------------
// Primitives (JavaScript implementations, independent of the Rust verifier)
// ---------------------------------------------------------------------------
const truncate248 = (digest32) => cat(Uint8Array.of(0), digest32.slice(0, 31));
const domain = (tag) => fromBe(sha256(ascii(tag))) % R;
const Hs = (bytes) => fromLe(keccak_256(bytes)) % L; // sc_reduce32(Keccak256(x))
const EP = ed25519.ExtendedPoint;
const G = EP.BASE;
const ptHex = (p) => hex(p.toRawBytes());
const mulG = (s) => (s === 0n ? EP.ZERO : G.multiply(s));

// Escrow point check: strict RFC 8032 decode (y < p, no -0, canonical),
// not identity, prime-order subgroup via l*P == O (equivalently (l-1)*P + P == O).
function escrowPointCheck(bytes) {
  let pt;
  try { pt = EP.fromHex(bytes, false); } catch { return { accept: false, reason: 'decode' }; }
  if (!eqBytes(pt.toRawBytes(), bytes)) return { accept: false, reason: 'non-canonical' };
  if (pt.equals(EP.ZERO)) return { accept: false, reason: 'identity' };
  if (!pt.multiplyUnsafe(L - 1n).add(pt).equals(EP.ZERO)) return { accept: false, reason: 'not-prime-order' };
  return { accept: true, reason: 'ok' };
}
const scalarCanonical = (le) => { const s = fromLe(le); return s >= 1n && s <= L - 1n; };

function packAmounts(pin, pout, fee) {
  return be32(BigInt(pin) + (BigInt(pout) << 64n) + (BigInt(fee) << 128n));
}

function extHash({ programId, flags, depositor, recipient, feeRecipient, adapterDataHash, publicIn, publicOut, fee, ct }) {
  assert(ct.length === 178, 'ct length 178');
  assert((flags & ~0x03) === 0, 'flags reserved bits');
  const ctHash = sha256(cat(ascii('parnote-ct-v3'), ct));
  const pre = cat(
    ascii('parnote-ext-v3'), programId, Uint8Array.of(flags),
    BigInt(publicIn) > 0n ? depositor : zeros(32),
    BigInt(publicOut) > 0n ? recipient : zeros(32),
    (flags & 1) ? feeRecipient : zeros(32),
    (flags & 2) ? adapterDataHash : zeros(32),
    u64le(publicIn), u64le(publicOut), u64le(fee), ctHash,
  );
  const full = sha256(pre);
  return { ctHash, pre, full, ext: truncate248(full) };
}

function tvlCap(deployTs, nowTs) {
  const elapsed = BigInt(nowTs) - BigInt(deployTs);
  if (elapsed <= 0n) return TVL_START;
  if (elapsed >= TVL_RAMP_S) return U64_MAX;
  return TVL_START + ((TVL_END - TVL_START) * elapsed) / TVL_RAMP_S;
}

const deployerFee = (payout, bps) => (BigInt(payout) * BigInt(bps)) / 10_000n;

function serializeTerms(t) {
  const tag = ascii(t.asset_chain_tag);
  assert(tag.length <= 16, 'asset_chain_tag <= 16 bytes');
  const tag16 = cat(tag, zeros(16 - tag.length));
  const out = cat(
    tag16, t.alice_refund_auth, t.bob_claim_auth,
    t.S_a, t.S_b, t.U_a, t.U_b, t.alice_salt, t.bob_salt,
    u64le(t.zeph_height_hint), u64le(t.payout_amount), u64le(t.claim_stipend),
    u64le(t.target_amount),
    i64le(t.t0), i64le(t.t_ready_deadline), i64le(t.t2),
    u32le(t.claim_window), u32le(t.target_min_conf), u32le(t.integrator_id),
  );
  assert(out.length === 308, 'SwapTermsV3 is 308 bytes');
  return out;
}

const pda = (seeds, programId) => {
  const [addr, bump] = PublicKey.findProgramAddressSync(seeds.map((s) => Buffer.from(s)), new PublicKey(programId));
  return { address_b58: addr.toBase58(), address_hex: hex(addr.toBytes()), bump };
};

// ---------------------------------------------------------------------------
// Provenance labels
// ---------------------------------------------------------------------------
const V = PKG.dependencies;
const NODE = (libs) => ({ kind: 'node-script', ref: `spec/vectors/gen/gen_vectors.mjs (${libs.length ? libs.map((l) => `${l}@${V[l]}`).join(', ') : 'BigInt arithmetic only'})` });
const PY = { kind: 'python-script', ref: 'spec/vectors/gen/xcheck_vectors.py (CPython standard library only)' };
const ks1Sig = (group, label) => {
  const s = KS1.signatures.find((x) => x.group === group && x.label === label);
  assert(s, `KS1 signature for ${group} / ${label}`);
  return { kind: 'ks1-devnet-tx', ref: s.signature, note: `KS1 Solana Devnet case "${group} / ${label}" (asserted on chain)` };
};
const ks2 = (note) => ({ kind: 'ks2-wallet2', ref: 'stock zephyr-wallet-rpc v2.3.0-67c5f53b8 on zephyrd-devnet (KS2_ZEPHYR_REPORT.md)', note });

const vectors = [];
const push = (v) => {
  assert(!vectors.some((x) => x.id === v.id), `duplicate id ${v.id}`);
  assert(Array.isArray(v.provenance) && v.provenance.length > 0, `provenance for ${v.id}`);
  vectors.push(v);
};

// ---------------------------------------------------------------------------
// 1. DOMAIN_* constants and Poseidon (2- and 4-input)
// ---------------------------------------------------------------------------
const poseidon = await buildPoseidon();
const H = (inputs) => be32(poseidon.F.toObject(poseidon(inputs.map((x) => (typeof x === 'bigint' ? x : fromBe(x))))));

const DOMAINS = { DOMAIN_PK: 'parnote-pk-v3', DOMAIN_CM: 'parnote-cm-v3', DOMAIN_REAL_NF: 'parnote-real-nf-v3', DOMAIN_DUMMY_NF: 'parnote-dummy-nf-v3' };
const D = {};
for (const [name, tag] of Object.entries(DOMAINS)) {
  const raw = fromBe(sha256(ascii(tag)));
  const val = domain(tag);
  D[name] = val;
  const ev = KS1.poseidon.domains[name];
  assertEqHex(hex(be32(val)), ev.value_be_hex, `KS1 ${name}`);
  assert(ev.bits === bits(val), `KS1 ${name} bits`);
  push({
    id: `domain.${name}`,
    family: 'domain_constant',
    description: `${name} = BigEndian(SHA256(ascii("${tag}"))) mod r_BN254, 32-byte big-endian`,
    provenance: [NODE(['@noble/hashes']), PY, ks1Sig('B-poseidon-BE', `[${name}, 1${name === 'DOMAIN_CM' || name === 'DOMAIN_REAL_NF' ? ', 2, 3' : ''}]`)],
    input: { tag },
    expected: {
      sha256_be_hex: hex(sha256(ascii(tag))),
      sha256_ge_r: raw >= R,
      value_be_hex: hex(be32(val)),
      bit_length: bits(val),
    },
  });
}

for (const ev of KS1.poseidon.vectors) {
  const ins = ev.inputs_be_hex.map(unhex);
  const out = H(ins);
  assertEqHex(hex(out), ev.expected_be_hex, `KS1 Poseidon ${ev.label}`);
  push({
    id: `poseidon.${slug(ev.label)}`,
    family: 'poseidon',
    description: `Poseidon BN254 x5 (circomlib parameters, t = ${ins.length + 1}) over ${ev.label}; inputs and output 32-byte big-endian`,
    provenance: [NODE(['circomlibjs']), ks1Sig('B-poseidon-BE', ev.label), ks1Sig('B-poseidon-LE', ev.label)],
    input: { inputs_be_hex: ev.inputs_be_hex },
    expected: { output_be_hex: hex(out) },
  });
}

// ---------------------------------------------------------------------------
// 2. Canonical < r check and Truncate248_MSB
// ---------------------------------------------------------------------------
const nf0 = unhex(KS1.composite.publics_be_hex.nf_0);
const canonCases = [
  ['zero', 0n, true, null],
  ['one', 1n, true, null],
  ['r_minus_1', R - 1n, true, null],
  ['r', R, false, null],
  ['r_plus_1', R + 1n, false, null],
  ['ks1_nf0_plus_r', fromBe(nf0) + R, false, '5b nf_0 + r alias, WITH < r guard'],
  ['two_pow_256_minus_1', (1n << 256n) - 1n, false, null],
];
assertEqHex(hex(be32(fromBe(nf0) + R)), KS1.composite.nf_0_plus_r_be_hex, 'KS1 nf_0 + r');
for (const [name, x, ok, ks1label] of canonCases) {
  const prov = [NODE([]), PY];
  if (ks1label) prov.push(ks1Sig('C-groth16', ks1label), ks1Sig('C-groth16', '5a nf_0 + r alias, NO < r guard (record behaviour)'));
  push({
    id: `bn254_canonical.${name}`,
    family: 'bn254_canonical',
    description: 'Public-input canonicality: accept iff u256_be(x) < r_BN254. MUST run before nullifier PDA derivation, RootHistory lookup and Groth16 verification.',
    provenance: prov,
    input: { x_be_hex: hex(be32(x)) },
    expected: { canonical: ok },
  });
}

const truncCases = [
  ['sha256_empty', sha256(new Uint8Array())],
  ['sha256_abc', sha256(ascii('abc'))],
  ['all_ff', fill(32, () => 0xff)],
  ['ks1_composite_ext', unhex(KS1.composite.ext_sha256_full_hex)],
];
for (const [name, d] of truncCases) {
  const t = truncate248(d);
  assert(fromBe(t) < R, 'truncate248 < r');
  const prov = [NODE(['@noble/hashes']), PY];
  if (name === 'ks1_composite_ext') {
    assertEqHex(hex(t), KS1.composite.publics_be_hex.ext_hash, 'KS1 ext_hash truncation');
    prov.push(ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000'));
  }
  push({
    id: `truncate248.${name}`,
    family: 'truncate248',
    description: 'Truncate248_MSB(H) = [0x00, H[0], H[1], ..., H[30]] read as a 32-byte big-endian BN254 scalar (always < 2^248 < r)',
    provenance: prov,
    input: { digest_hex: hex(d) },
    expected: { truncated_be_hex: hex(t) },
  });
}

// ---------------------------------------------------------------------------
// 3. packed_amounts
// ---------------------------------------------------------------------------
const packCases = [
  ['all_zero', 0n, 0n, 0n, true],
  ['deposit_1_sol', 1_000_000_000n, 0n, 0n, true],
  ['ks1_withdraw_1_sol_fee_5000', 0n, 1_000_000_000n, 5_000n, true],
  ['private_transfer_fee_only', 0n, 0n, 7n, true],
  ['byte_markers', 0x0102030405060708n, 0n, 0x1112131415161718n, true],
  ['max_in_and_fee', U64_MAX, 0n, U64_MAX, true],
  ['max_out_and_fee', 0n, U64_MAX, U64_MAX, true],
  ['all_max_packing_only', U64_MAX, U64_MAX, U64_MAX, false],
];
for (const [name, pin, pout, fee, valid] of packCases) {
  const b = packAmounts(pin, pout, fee);
  assert(eqBytes(b.slice(0, 8), zeros(8)), 'packed bytes 0..8 zero');
  assert(fromBe(b.slice(8, 16)) === fee && fromBe(b.slice(16, 24)) === pout && fromBe(b.slice(24, 32)) === pin, 'packed offsets');
  const prov = [NODE([]), PY];
  if (name === 'ks1_withdraw_1_sol_fee_5000') {
    assertEqHex(hex(b), KS1.composite.publics_be_hex.packed_amounts, 'KS1 packed');
    prov.push(ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000'));
  }
  push({
    id: `packed_amounts.${name}`,
    family: 'packed_amounts',
    description: 'packed_amounts = public_in + public_out * 2^64 + fee * 2^128 as 32-byte big-endian: bytes[0..8] = 0, bytes[8..16] = fee (BE), bytes[16..24] = public_out (BE), bytes[24..32] = public_in (BE)',
    provenance: prov,
    input: { public_in: pin.toString(), public_out: pout.toString(), fee: fee.toString() },
    expected: {
      packed_be_hex: hex(b),
      bytes_0_8_hex: hex(b.slice(0, 8)), fee_bytes_8_16_hex: hex(b.slice(8, 16)),
      public_out_bytes_16_24_hex: hex(b.slice(16, 24)), public_in_bytes_24_32_hex: hex(b.slice(24, 32)),
      transact_amount_rule_ok: !(pin > 0n && pout > 0n),
      transact_valid: valid && !(pin > 0n && pout > 0n),
    },
  });
}

// ---------------------------------------------------------------------------
// 4. ext_hash (all 4 flag combinations; deposit, public withdrawal, private transfer)
// ---------------------------------------------------------------------------
const POOL_PID_TEST = sha256(ascii('parnote-gate0-test-pool-program-id-v3'));
const ESCROW_PID_TEST = sha256(ascii('parnote-gate0-test-escrow-program-id-v3'));
const keyD = tagged('parnote-gate0-test-depositor');
const keyR = tagged('parnote-gate0-test-recipient');
const keyF = tagged('parnote-gate0-test-fee-recipient');
const adH = tagged('parnote-gate0-test-adapter-data');
const ctT = fill(178, (i) => i * 13 + 5);
const recipientSignerRequired = (flags, pout) => BigInt(pout) > 0n && (flags & 2) !== 0;
const extCases = [
  { name: 'flags00_public_withdrawal_open_bounty', flags: 0b00, pin: 0n, pout: 2_500_000_000n, fee: 10_000n },
  { name: 'flags01_public_withdrawal_bound_fee_recipient', flags: 0b01, pin: 0n, pout: 2_500_000_000n, fee: 10_000n },
  { name: 'flags10_deposit_with_adapter_data_hash', flags: 0b10, pin: 3_000_000_000n, pout: 0n, fee: 0n },
  { name: 'flags11_private_transfer_bound_fee_and_adapter', flags: 0b11, pin: 0n, pout: 0n, fee: 15_000n },
  { name: 'deposit_flags00', flags: 0b00, pin: 1_000_000_000n, pout: 0n, fee: 0n },
  { name: 'private_transfer_flags00_zero_fee', flags: 0b00, pin: 0n, pout: 0n, fee: 0n },
  { name: 'flags10_adapter_bound_withdrawal_recipient_must_sign', flags: 0b10, pin: 0n, pout: 2_500_000_000n, fee: 10_000n },
  { name: 'flags11_adapter_bound_withdrawal_bound_fee_recipient_must_sign', flags: 0b11, pin: 0n, pout: 2_500_000_000n, fee: 10_000n },
];
for (const c of extCases) {
  const inp = { programId: POOL_PID_TEST, flags: c.flags, depositor: keyD, recipient: keyR, feeRecipient: keyF, adapterDataHash: adH, publicIn: c.pin, publicOut: c.pout, fee: c.fee, ct: ctT };
  const r = extHash(inp);
  push({
    id: `ext_hash.${c.name}`,
    family: 'ext_hash',
    description: 'ext_hash = Truncate248_MSB(SHA256("parnote-ext-v3" || program_id || flags || dep|0 || rcpt|0 || fee_rcpt|0 || adapter|0 || u64_le(public_in) || u64_le(public_out) || u64_le(fee) || SHA256("parnote-ct-v3" || ct_0[89] || ct_1[89]))). Raw keys are given; the verifier MUST apply the conditional zeroing rule. recipient_signer_required = (public_out > 0 && flags & 0x02 != 0): transact MUST reject such a call unless the recipient account is a signer.',
    provenance: [NODE(['@noble/hashes']), PY],
    input: {
      program_id_hex: hex(POOL_PID_TEST), flags: c.flags,
      depositor_hex: hex(keyD), recipient_hex: hex(keyR), fee_recipient_hex: hex(keyF), adapter_data_hash_hex: hex(adH),
      public_in: c.pin.toString(), public_out: c.pout.toString(), fee: c.fee.toString(),
      ct_0_hex: hex(ctT.slice(0, 89)), ct_1_hex: hex(ctT.slice(89)),
    },
    expected: { ct_hash_hex: hex(r.ctHash), preimage_hex: hex(r.pre), preimage_len: r.pre.length, sha256_full_hex: hex(r.full), ext_hash_be_hex: hex(r.ext), recipient_signer_required: recipientSignerRequired(c.flags, c.pout) },
  });
}
{
  const c = KS1.composite;
  const r = extHash({
    programId: unhex(c.program_id_hex), flags: c.flags, depositor: unhex(c.depositor_hex), recipient: unhex(c.recipient_hex),
    feeRecipient: unhex(c.fee_recipient_hex), adapterDataHash: unhex(c.adapter_data_hash_hex),
    publicIn: c.public_in, publicOut: c.public_out, fee: c.fee, ct: unhex(c.ct_hex),
  });
  assertEqHex(hex(r.ctHash), c.ct_hash_hex, 'KS1 ct hash');
  assertEqHex(hex(r.full), c.ext_sha256_full_hex, 'KS1 ext full');
  assertEqHex(hex(r.ext), c.publics_be_hex.ext_hash, 'KS1 ext_hash');
  push({
    id: 'ext_hash.ks1_devnet_flags01_public_withdrawal',
    family: 'ext_hash',
    description: 'KS1 composite transact: flags = 0b01 (bind_fee_recipient), public withdrawal of 1 SOL, fee 5000; ext_hash recomputed on chain by the KS1 spike and compared to Groth16 public input 7',
    provenance: [NODE(['@noble/hashes']), PY, ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000')],
    input: {
      program_id_hex: c.program_id_hex, program_id_b58: c.program_id, flags: c.flags,
      depositor_hex: c.depositor_hex, recipient_hex: c.recipient_hex, fee_recipient_hex: c.fee_recipient_hex, adapter_data_hash_hex: c.adapter_data_hash_hex,
      public_in: String(c.public_in), public_out: String(c.public_out), fee: String(c.fee),
      ct_0_hex: c.ct_hex.slice(0, 178), ct_1_hex: c.ct_hex.slice(178),
    },
    expected: { ct_hash_hex: hex(r.ctHash), preimage_hex: hex(r.pre), preimage_len: r.pre.length, sha256_full_hex: hex(r.full), ext_hash_be_hex: hex(r.ext), recipient_signer_required: recipientSignerRequired(c.flags, c.public_out) },
  });
}

// ---------------------------------------------------------------------------
// 5. Depth-32 Merkle tree (Poseidon(2)); zero leaf, zero subtrees, order, pair insert
// ---------------------------------------------------------------------------
const Z = [zeros(32)];
for (let i = 0; i < 32; i++) Z.push(H([Z[i], Z[i]]));
assertEqHex(hex(Z[32]), KS1.composite.empty_root_be_hex, 'KS1 empty root');
push({
  id: 'merkle.zero_subtrees',
  family: 'merkle_zeros',
  description: 'Depth-32 tree: zero leaf zeros[0] = 32 zero bytes (field element 0); zeros[i+1] = Poseidon(zeros[i], zeros[i]); zeros[32] = empty root',
  provenance: [NODE(['circomlibjs']), ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000')],
  input: { depth: 32 },
  expected: { zeros_be_hex: Z.map(hex), empty_root_be_hex: hex(Z[32]) },
});
{
  const a = be32(11n), b = be32(22n);
  const ab = H([a, b]), ba = H([b, a]);
  assert(!eqBytes(ab, ba), 'order matters');
  push({
    id: 'merkle.child_order',
    family: 'merkle_order',
    description: 'parent = Poseidon(left, right) where left is the child with the even index (path bit 0) and right the odd index (path bit 1)',
    provenance: [NODE(['circomlibjs'])],
    input: { left_be_hex: hex(a), right_be_hex: hex(b) },
    expected: { parent_be_hex: hex(ab), swapped_parent_be_hex: hex(ba) },
  });
}
class Tree {
  constructor() { this.filled = Array.from({ length: 32 }, (_, i) => Z[i]); this.next = 0n; this.root = Z[32]; }
  insertPair(l, r) {
    assert(this.next % 2n === 0n && this.next < 1n << 32n, 'pair insert index');
    const leafIdx = this.next;
    let node = H([l, r]);
    let idx = leafIdx >> 1n;
    for (let lvl = 1; lvl < 32; lvl++) {
      if ((idx & 1n) === 0n) { this.filled[lvl] = node; node = H([node, Z[lvl]]); } else { node = H([this.filled[lvl], node]); }
      idx >>= 1n;
    }
    this.root = node; this.next += 2n;
    return { leafIdx, root: node };
  }
}
// Naive full recomputation for cross-checking the incremental algorithm.
function naiveRoot(leaves) {
  let level = leaves.slice();
  for (let d = 0; d < 32; d++) {
    const nxt = [];
    for (let i = 0; i < Math.max(1, Math.ceil(level.length / 2)); i++) {
      const l = level[2 * i] ?? Z[d], r = level[2 * i + 1] ?? Z[d];
      nxt.push(H([l, r]));
    }
    level = nxt;
  }
  return level[0];
}
{
  const t = new Tree();
  const cm0 = unhex(KS1.composite.publics_be_hex.cm_0), cm1 = unhex(KS1.composite.publics_be_hex.cm_1);
  const pk = H([D.DOMAIN_PK, 4242n]);
  const leaves = [cm0, cm1,
    H([D.DOMAIN_CM, 5n, pk, 101n]), H([D.DOMAIN_CM, 6n, pk, 102n]),
    H([D.DOMAIN_CM, 7n, pk, 103n]), H([D.DOMAIN_CM, 8n, pk, 104n])];
  const steps = [];
  const inserted = [];
  for (let k = 0; k < 3; k++) {
    const l = leaves[2 * k], r = leaves[2 * k + 1];
    const res = t.insertPair(l, r);
    inserted.push(l, r);
    assert(eqBytes(res.root, naiveRoot(inserted)), 'incremental == naive');
    if (k === 0) assertEqHex(hex(res.root), KS1.composite.expected_new_root_be_hex, 'KS1 new root');
    steps.push({ cm_0_be_hex: hex(l), cm_1_be_hex: hex(r), leaf_idx: res.leafIdx.toString(), new_root_be_hex: hex(res.root), next_leaf_index_after: t.next.toString(), return_data_hex: hex(cat(u64le(res.leafIdx), res.root)) });
  }
  push({
    id: 'merkle.pair_insert_sequence',
    family: 'merkle_insert',
    description: 'Each transact inserts (cm_0, cm_1) at leaves (2k, 2k + 1): node = Poseidon(cm_0, cm_1) at level 1, then 31 levels with filled subtrees / zero subtrees. Step 0 is the KS1 composite insert (new root computed on chain). return_data = u64_le(leaf_idx) || new_root.',
    provenance: [NODE(['circomlibjs']), ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000')],
    input: { initial_root_be_hex: hex(Z[32]), initial_next_leaf_index: '0' },
    expected: { steps },
  });
}

// ---------------------------------------------------------------------------
// 6. TVL cap (unix_timestamp ramp)
// ---------------------------------------------------------------------------
const DEPLOY_TS = 1_800_000_000n;
for (const [name, dt] of [['before_deploy', -1n], ['at_deploy', 0n], ['plus_1s', 1n], ['half_ramp', 3_888_000n], ['ramp_minus_1s', 7_775_999n], ['ramp_end', 7_776_000n], ['ramp_plus_1s', 7_776_001n]]) {
  push({
    id: `tvl_cap.${name}`,
    family: 'tvl_cap',
    description: 'cap(now) = 100 SOL if now <= deploy_ts; u64::MAX if now - deploy_ts >= 7,776,000; else 100 SOL + floor(9,900 SOL * (now - deploy_ts) / 7,776,000) in u128 lamports',
    provenance: [NODE([]), PY],
    input: { deploy_ts: DEPLOY_TS.toString(), now_ts: (DEPLOY_TS + dt).toString() },
    expected: { cap_lamports: tvlCap(DEPLOY_TS, DEPLOY_TS + dt).toString() },
  });
}
for (const [name, tracked, newTvl, dt] of [
  ['increase_within_cap', 50n * LAMPORTS_PER_SOL, 100n * LAMPORTS_PER_SOL, 0n],
  ['increase_over_cap', 50n * LAMPORTS_PER_SOL, 100n * LAMPORTS_PER_SOL + 1n, 0n],
  ['decrease_above_cap_allowed', 500n * LAMPORTS_PER_SOL, 400n * LAMPORTS_PER_SOL, 0n],
  ['equal_above_cap_allowed', 500n * LAMPORTS_PER_SOL, 500n * LAMPORTS_PER_SOL, 0n],
  ['increase_after_ramp', 20_000n * LAMPORTS_PER_SOL, 30_000n * LAMPORTS_PER_SOL, 7_776_000n],
]) {
  const cap = tvlCap(DEPLOY_TS, DEPLOY_TS + dt);
  push({
    id: `tvl_cap.decision_${name}`,
    family: 'tvl_cap_decision',
    description: 'The cap is enforced only when new_tvl > tracked_tvl: accept iff new_tvl <= tracked_tvl || new_tvl <= cap(now)',
    provenance: [NODE([]), PY],
    input: { deploy_ts: DEPLOY_TS.toString(), now_ts: (DEPLOY_TS + dt).toString(), tracked_tvl: tracked.toString(), new_tvl: newTvl.toString() },
    expected: { cap_lamports: cap.toString(), accept: newTvl <= tracked || newTvl <= cap },
  });
}

// ---------------------------------------------------------------------------
// 7. sync_accumulator and PDAs (pool)
// ---------------------------------------------------------------------------
{
  let acc = zeros(32);
  const steps = [];
  const items = [
    { inserted: 1, cm0: tagged('sync-cm0-a'), cm1: tagged('sync-cm1-a'), nf0: tagged('sync-nf0-a'), nf1: tagged('sync-nf1-a'), ct: fill(178, (i) => i) },
    { inserted: 1, cm0: tagged('sync-cm0-b'), cm1: tagged('sync-cm1-b'), nf0: tagged('sync-nf0-b'), nf1: tagged('sync-nf1-b'), ct: fill(178, (i) => 255 - i) },
    { inserted: 0, cm0: zeros(32), cm1: zeros(32), nf0: tagged('sync-nf0-c'), nf1: tagged('sync-nf1-c'), ct: fill(178, (i) => i * 7) },
  ];
  for (const it of items) {
    for (const x of [it.cm0, it.cm1, it.nf0, it.nf1]) x[0] &= 0x1f; // keep < r for realism
    const pre = cat(ascii('parnote-sync-v3'), acc, Uint8Array.of(it.inserted), it.cm0, it.cm1, it.nf0, it.nf1, it.ct);
    assert(pre.length === 15 + 32 + 1 + 128 + 178, 'sync preimage length');
    const nxt = sha256(pre);
    steps.push({ prev_acc_hex: hex(acc), inserted_flag: it.inserted, cm_0_hex: hex(it.cm0), cm_1_hex: hex(it.cm1), nf_0_hex: hex(it.nf0), nf_1_hex: hex(it.nf1), ct_0_hex: hex(it.ct.slice(0, 89)), ct_1_hex: hex(it.ct.slice(89)), new_acc_hex: hex(nxt) });
    acc = nxt;
  }
  push({
    id: 'sync_accumulator.three_steps',
    family: 'sync_accumulator',
    description: 'acc_0 = 32 zero bytes; acc_{n+1} = SHA256("parnote-sync-v3" || acc_n || inserted_flag || cm_0 || cm_1 || nf_0 || nf_1 || ct_0[89] || ct_1[89]); inserted_flag = 0 only for a terminal exit',
    provenance: [NODE(['@noble/hashes']), PY],
    input: { genesis_acc_hex: hex(zeros(32)) },
    expected: { steps },
  });
}
{
  const pid = KS1.composite.program_id;
  const nf1 = unhex(KS1.composite.publics_be_hex.nf_1);
  const a = pda([ascii('nf'), nf0], pid);
  const b = pda([ascii('nf'), nf1], pid);
  assert(a.bump === 255 && b.bump === 253, 'KS1 nf PDA bumps 255 and 253');
  push({
    id: 'pda.ks1_nullifiers',
    family: 'pda',
    description: 'Nullifier PDA = canonical find_program_address(["nf", nf_i], program_id) (highest bump whose SHA256(seeds || bump || program_id || "ProgramDerivedAddress") is off-curve). KS1 found bumps 255 and 253 on chain.',
    provenance: [NODE(['@solana/web3.js']), PY, ks1Sig('D-composite', 'composite transact (pair insert, 32 Poseidon) @ CU limit 280000')],
    input: { program_id_b58: pid, program_id_hex: KS1.composite.program_id_hex, seeds_hex: [[hex(ascii('nf')), hex(nf0)], [hex(ascii('nf')), hex(nf1)]] },
    expected: { pdas: [a, b] },
  });
  const poolPid = new PublicKey(POOL_PID_TEST).toBase58();
  push({
    id: 'pda.pool_singletons',
    family: 'pda',
    description: 'PoolState PDA = find_program_address(["pool-state"]); pool vault PDA = find_program_address(["pool-vault"])',
    provenance: [NODE(['@solana/web3.js']), PY],
    input: { program_id_b58: poolPid, program_id_hex: hex(POOL_PID_TEST), seeds_hex: [[hex(ascii('pool-state'))], [hex(ascii('pool-vault'))]] },
    expected: { pdas: [pda([ascii('pool-state')], poolPid), pda([ascii('pool-vault')], poolPid)] },
  });
}

// ---------------------------------------------------------------------------
// 8. Groth16 128 B compressed proof convention (KS1 Devnet)
// ---------------------------------------------------------------------------
{
  const g = KS1.groth16;
  const proof = unhex(g.proof_compressed_128_hex);
  const alt = unhex(g.alt_a_negb_c_proof_128_hex);
  assert(proof.length === 128 && alt.length === 128, 'proof sizes');
  assert((proof[0] & 0x80) !== 0 && (proof[32] & 0x80) === 0, 'neg A flag set, B flag clear');
  assert((alt[32] & 0x80) !== 0, '(A, -B, C): -B flag in byte 0 of the G2 encoding');
  for (const [i, x] of g.publics_be_hex.entries()) assert(fromBe(unhex(x)) < R, `public ${i} < r`);
  push({
    id: 'groth16.ks1_toy7_proof',
    family: 'groth16_encoding',
    description: '128 B proof = -A (G1, 32 B) || B (G2, 64 B, x_c1 || x_c0) || C (G1, 32 B), big-endian; flag bit 7 (0x80) of byte 0 of each element = y is lexicographically largest; bit 6 (0x40) = infinity. G2 flag lives in byte 0 of the 64-byte G2 encoding (proof byte 32), not byte 32 of it. Toy 7-input circuit (KS1); the verifying key is a test key, never a production key.',
    provenance: [{ kind: 'snarkjs-groth16', ref: 'KS1 circuit/toy7.circom, snarkjs 0.7.6 prove + verify OK!, compressed by two independent paths (arkworks and plain BigInt JS)' },
      ks1Sig('C-groth16', '1 valid proof + 7 canonical inputs'), ks1Sig('C-groth16', '6 (A, -B, C): -B byte0 bit7 set -> must verify'),
      ks1Sig('C-groth16', '7 (A, -B, C) with byte0 bit7 cleared (= B)'), ks1Sig('C-groth16', '8 (A, -B, C) with flag moved to G2 byte 32')],
    input: { vk_snarkjs: g.vk_snarkjs, publics_be_hex: g.publics_be_hex },
    expected: {
      proof_neg_a_b_c_128_hex: g.proof_compressed_128_hex, proof_neg_a_b_c_verifies: true,
      proof_a_neg_b_c_128_hex: g.alt_a_negb_c_proof_128_hex, proof_a_neg_b_c_verifies_with_flipped_pairing: true,
      neg_a_byte0: '0x' + proof[0].toString(16), b_byte0: '0x' + proof[32].toString(16), c_byte0: '0x' + proof[96].toString(16),
      alt_neg_b_byte0: '0x' + alt[32].toString(16),
    },
  });
}

// ---------------------------------------------------------------------------
// 9. Ed25519: escrow point check, scalar range, shared split vectors, View-ECDH
// ---------------------------------------------------------------------------
for (const m of KS1.point_matrix) {
  const r = escrowPointCheck(unhex(m.point_hex));
  assert(r.accept === m.expect_accept, `KS1 point verdict ${m.label}`);
  push({
    id: `ed25519_point_check.${m.category}.${slug(m.label)}`,
    family: 'ed25519_point_check',
    description: 'escrow_point_check(P): decodes, y < p, no -0, canonical re-encoding, P != O, add(mul(l-1, P), P) == O',
    provenance: [NODE(['@noble/curves']), PY, ks1Sig('A-point', `${m.category} | ${m.label}`)],
    input: { point_hex: m.point_hex, category: m.category },
    expected: { accept: m.expect_accept },
  });
}
for (const c of KS1.scalar_cases) {
  const le = unhex(c.s_le_hex);
  const ok = scalarCanonical(le);
  let mulOk = false;
  if (ok) mulOk = ptHex(mulG(fromLe(le))) === c.S_hex;
  assert((ok && mulOk) === c.expect_accept, `KS1 scalar ${c.label}`);
  push({
    id: `ed25519_scalar_check.${slug(c.label)}`,
    family: 'ed25519_scalar_check',
    description: 'Revealed scalar check: accept iff 1 <= u256_le(s) <= l - 1 AND s * G == S. The syscall itself returns O for s = 0, so s != 0 MUST be checked in program code.',
    provenance: [NODE(['@noble/curves']), PY, ks1Sig('A-scalar', c.label)],
    input: { s_le_hex: c.s_le_hex, S_hex: c.S_hex },
    expected: { accept: c.expect_accept, scalar_canonical: ok },
  });
}
const ks1Pair = (id) => KS2.ks1_shared_pairs.find((p) => p.id === id);
for (const id of ['ks1-split-nowrap', 'ks1-split-wrap']) {
  const p = ks1Pair(id);
  const sa = fromLe(unhex(p.s_a_le_hex)), sb = fromLe(unhex(p.s_b_le_hex));
  const Sa = mulG(sa), Sb = mulG(sb);
  assertEqHex(ptHex(Sa), p.S_a_hex, `${id} S_a`); assertEqHex(ptHex(Sb), p.S_b_hex, `${id} S_b`);
  const ssum = (sa + sb) % L;
  assertEqHex(hex(le32(ssum)), p.s_sum_le_hex, `${id} s_sum`);
  assertEqHex(ptHex(Sa.add(Sb)), p.S_sum_hex, `${id} S_sum`);
  assert((sa + sb >= L) === p.s_a_plus_s_b_ge_l, `${id} wrap flag`);
  const x = KS2.ks1_cross_check.find((q) => q.id === id);
  const v = Hs(cat(ascii('parnote-ks2-ks1pair-view-v3'), Sa.toRawBytes(), Sb.toRawBytes()));
  assertEqHex(hex(le32(v)), x.v_le_hex, `${id} KS2 test view key`);
  assertEqHex(ptHex(mulG(v)), x.V_hex, `${id} V`);
  push({
    id: `ed25519_split.${id}`,
    family: 'ed25519_split',
    description: `KS1 shared split pair (${p.s_a_plus_s_b_ge_l ? 's_a + s_b >= l' : 's_a + s_b < l'}): s * G == S for each share, S_sum = S_a + S_b = ((s_a + s_b) mod l) * G. Locked to (S_sum, V) and swept by stock wallet2 with s_sum. The view key here is KS2 test-only (KS1 pairs carry no U keys).`,
    provenance: [NODE(['@noble/curves', '@noble/hashes']), PY,
      ks1Sig('A-shared', `${id} s_a*G == S_a`), ks1Sig('A-shared', `${id} on-chain add(S_a, S_b) == S_sum`),
      ks2(`live lock + view-only verify + full-key claim sweep (test ${id === 'ks1-split-nowrap' ? 'ks1-nowrap' : 'ks1-wrap'})`)],
    input: { s_a_le_hex: p.s_a_le_hex, s_b_le_hex: p.s_b_le_hex, ks2_test_view_key_rule: x.ks2_test_view_key_derivation },
    expected: { S_a_hex: p.S_a_hex, S_b_hex: p.S_b_hex, s_sum_le_hex: p.s_sum_le_hex, S_sum_hex: p.S_sum_hex, s_a_plus_s_b_ge_l: p.s_a_plus_s_b_ge_l, v_le_hex: x.v_le_hex, V_hex: x.V_hex, address: x.address },
  });
}
for (const p of KS2.v3_pairs) {
  const seedA = unhex(p.seed_a_hex), seedB = unhex(p.seed_b_hex), pid = unhex(p.program_id_hex);
  assertEqHex(hex(keccak_256(ascii('parnote-ks2-test-seed-alice-v3'))), p.seed_a_hex, 'seed A');
  assertEqHex(hex(keccak_256(ascii('parnote-ks2-test-seed-bob-v3'))), p.seed_b_hex, 'seed B');
  assertEqHex(hex(keccak_256(ascii('parnote-ks2-test-escrow-program-id-v3'))), p.program_id_hex, 'program id');
  const saltA = unhex(p.alice_salt_hex), saltB = unhex(p.bob_salt_hex);
  const sa = Hs(cat(ascii('parnote-sa-v3'), seedA, pid, saltA));
  const ua = Hs(cat(ascii('parnote-ua-v3'), seedA, pid, saltA));
  const sb = Hs(cat(ascii('parnote-sb-v3'), seedB, pid, saltB));
  const ub = Hs(cat(ascii('parnote-ub-v3'), seedB, pid, saltB));
  const Sa = mulG(sa), Sb = mulG(sb), Ua = mulG(ua), Ub = mulG(ub);
  const Zab = Ub.multiply(ua), Zba = Ua.multiply(ub);
  assert(Zab.equals(Zba), 'CDH symmetry');
  const v = Hs(cat(ascii('parnote-view-v3'), Zab.toRawBytes(), Ua.toRawBytes(), Ub.toRawBytes()));
  assert(v !== 0n, 'v != 0');
  const chk = [['s_a_le_hex', hex(le32(sa))], ['u_a_le_hex', hex(le32(ua))], ['s_b_le_hex', hex(le32(sb))], ['u_b_le_hex', hex(le32(ub))],
    ['S_a_hex', ptHex(Sa)], ['S_b_hex', ptHex(Sb)], ['U_a_hex', ptHex(Ua)], ['U_b_hex', ptHex(Ub)], ['Z_uv_hex', ptHex(Zab)],
    ['v_le_hex', hex(le32(v))], ['V_hex', ptHex(mulG(v))], ['S_sum_hex', ptHex(Sa.add(Sb))], ['s_sum_le_hex', hex(le32((sa + sb) % L))]];
  for (const [k, val] of chk) assertEqHex(val, p[k], `${p.id} ${k}`);
  for (const P of [Sa, Sb, Ua, Ub]) assert(escrowPointCheck(P.toRawBytes()).accept, 'v3 key passes escrow point check');
  assert(!Sa.equals(Sb) && !Sa.equals(Sb.negate()) && !Sa.add(Sb).equals(EP.ZERO), 'no rogue cancellation');
  push({
    id: `ed25519_split.${p.id}`,
    family: 'ed25519_split',
    description: `v3 seed-derived split + View-ECDH (${p.s_a_plus_s_b_ge_l ? 's_a + s_b >= l' : 's_a + s_b < l'}): s_x / u_x = H_s("parnote-{sa,ua,sb,ub}-v3" || seed || program_id || salt), Z_uv = u_a * U_b = u_b * U_a, v = H_s("parnote-view-v3" || Z_uv || U_a || U_b), H_s = sc_reduce32(Keccak-256) (original Keccak, not NIST SHA3-256). Test seeds and program_id are public test constants.`,
    provenance: [NODE(['@noble/curves', '@noble/hashes']), PY,
      ks2(`live claim sweep, refund sweep and fresh-process seed-only recovery for Alice and Bob (tests ${p.id}-claim, ${p.id}-refund, ${p.id}-recover-alice, ${p.id}-recover-bob)`),
      ks2('H_s cross-checked against wallet2 deterministic view-key derivation sc_reduce32(Keccak256(spend_secret))')],
    input: {
      seed_a_hex: p.seed_a_hex, seed_b_hex: p.seed_b_hex, program_id_hex: p.program_id_hex, alice_salt_hex: p.alice_salt_hex, bob_salt_hex: p.bob_salt_hex,
      seed_rule: KS2.test_seed_derivation, program_id_rule: KS2.program_id_derivation,
    },
    expected: Object.fromEntries([...chk, ['s_a_plus_s_b_ge_l', p.s_a_plus_s_b_ge_l], ['view_counter', p.view_counter], ['address', p.address]]),
  });
}
for (const t of KS2.torsion_E8) {
  const Tb = unhex(t.T_hex);
  assert(!escrowPointCheck(Tb).accept, 'torsion rejected');
  assert(!escrowPointCheck(unhex(t.S_a_plus_T_hex)).accept, 'S_a + T rejected');
  const Tp = EP.fromHex(Tb, false);
  assert(Tp.multiplyUnsafe(8n).equals(EP.ZERO), '8T == O');
}
push({
  id: 'ed25519_split.rogue_key_cancellation',
  family: 'ed25519_rogue',
  description: 'S_b = -S_a passes escrow_point_check but S_a + S_b == O: create_swap / open_swap_public (on chain) and parnote-sdk MUST reject S_b == S_a, S_b == -S_a and S_a + S_b == O',
  provenance: [NODE(['@noble/curves']), PY, ks1Sig('A-split', 'S_b == -S_a'), ks1Sig('A-split', 'S_b == S_a')],
  input: { S_a_hex: KS2.v3_pairs[0].S_a_hex, S_b_neg_hex: ptHex(EP.fromHex(unhex(KS2.v3_pairs[0].S_a_hex)).negate()), S_b_eq_hex: KS2.v3_pairs[0].S_a_hex },
  expected: { neg_passes_point_check: escrowPointCheck(EP.fromHex(unhex(KS2.v3_pairs[0].S_a_hex)).negate().toRawBytes()).accept, sum_is_identity: true, split_accept_neg: false, split_accept_eq: false },
});

// ---------------------------------------------------------------------------
// 10. Un-cofactored Schnorr PoK ("parnote-pok-v3")
// ---------------------------------------------------------------------------
const ROLE = { alice_spend: 0x01, alice_view_ecdh: 0x02, bob_spend: 0x03, bob_view_ecdh: 0x04 };
const ROLE_KEY = { 0x01: 'S_a', 0x02: 'U_a', 0x03: 'S_b', 0x04: 'U_b' };
const tag16 = (s) => cat(ascii(s), zeros(16 - ascii(s).length));
// Swap context bound into every PoK: chain, escrow program, both salts and all four public keys
// (so a proof cannot be replayed into another deployment, swap or counterparty key set).
const pokContextBytes = (x) => {
  const out = cat(x.chain_id, x.program_id, x.alice_salt, x.bob_salt, x.S_a, x.S_b, x.U_a, x.U_b);
  assert(out.length === 208, 'PoK context is 208 bytes');
  return out;
};
function pokChallenge(role, ctx, K) {
  const pre = cat(ascii('parnote-pok-v3'), Uint8Array.of(role), pokContextBytes(ctx), K);
  assert(pre.length === 255, 'PoK preimage is 255 bytes');
  return Hs(pre);
}
function pokVerify(role, ctx, Kb, zLe) {
  const z = fromLe(zLe);
  if (!(z >= 1n && z <= L - 1n)) return false;
  const Pb = ctx[ROLE_KEY[role]];
  if (!Pb) return false;
  if (!escrowPointCheck(Pb).accept || !escrowPointCheck(Kb).accept) return false;
  const c = pokChallenge(role, ctx, Kb);
  return mulG(z).equals(EP.fromHex(Kb).add(EP.fromHex(Pb).multiplyUnsafe(c)));
}
const ctxHex = (x) => ({
  chain_id_hex: hex(x.chain_id), chain_id_ascii: Buffer.from(x.chain_id).toString('latin1').replace(/\0+$/, ''), program_id_hex: hex(x.program_id),
  alice_salt_hex: hex(x.alice_salt), bob_salt_hex: hex(x.bob_salt),
  S_a_hex: hex(x.S_a), S_b_hex: hex(x.S_b), U_a_hex: hex(x.U_a), U_b_hex: hex(x.U_b),
});
{
  const p = KS2.v3_pairs[0];
  const q = KS2.v3_pairs[1];
  const ctx = {
    chain_id: tag16('zephyr:ZPH'), program_id: unhex(p.program_id_hex), alice_salt: unhex(p.alice_salt_hex), bob_salt: unhex(p.bob_salt_hex),
    S_a: unhex(p.S_a_hex), S_b: unhex(p.S_b_hex), U_a: unhex(p.U_a_hex), U_b: unhex(p.U_b_hex),
  };
  // Contexts that differ in exactly one bound item; a valid proof MUST fail under each of them.
  const rebinds = {
    other_program_id: { ...ctx, program_id: ESCROW_PID_TEST },
    other_chain_id: { ...ctx, chain_id: tag16('monero:XMR') },
    other_alice_salt: { ...ctx, alice_salt: unhex(q.alice_salt_hex) },
    other_bob_salt: { ...ctx, bob_salt: unhex(q.bob_salt_hex) },
  };
  for (const [roleName, xHex] of [['alice_spend', p.s_a_le_hex], ['alice_view_ecdh', p.u_a_le_hex], ['bob_spend', p.s_b_le_hex], ['bob_view_ecdh', p.u_b_le_hex]]) {
    const role = ROLE[roleName];
    const x = fromLe(unhex(xHex));
    const P = mulG(x).toRawBytes();
    assert(eqBytes(P, ctx[ROLE_KEY[role]]), 'role selects the proven key');
    const k = Hs(cat(ascii('parnote-pok-test-nonce-v3'), Uint8Array.of(role), le32(x)));
    const K = mulG(k).toRawBytes();
    const c = pokChallenge(role, ctx, K);
    const z = (k + c * x) % L;
    assert(pokVerify(role, ctx, K, le32(z)), 'PoK verifies');
    assert(!pokVerify(role ^ 0x07, ctx, K, le32(z)), 'PoK bound to role');
    for (const [name, other] of Object.entries(rebinds)) assert(!pokVerify(role, other, K, le32(z)), `PoK bound to context: ${name}`);
    // Counterparty key binding: swap in a different (valid) counterparty key.
    const cpField = role <= 0x02 ? 'S_b' : 'S_a';
    const otherCp = { ...ctx, [cpField]: unhex(q[`${cpField}_hex`]) };
    assert(!pokVerify(role, otherCp, K, le32(z)), 'PoK bound to the counterparty keys');
    push({
      id: `pok.v3_nowrap_${roleName}`,
      family: 'pok',
      description: 'Un-cofactored Schnorr PoK bound to the swap context: c = H_s("parnote-pok-v3" || role[1] || chain_id[16] || escrow_program_id[32] || alice_salt[16] || bob_salt[16] || S_a[32] || S_b[32] || U_a[32] || U_b[32] || K[32]) (255-byte preimage); the proven key P is S_a, U_a, S_b or U_b for role 0x01, 0x02, 0x03, 0x04; valid iff P, K pass escrow_point_check, 1 <= z <= l - 1 and z * G == K + c * P (never 8z * G == 8(K + c * P)). The same (K, z) MUST fail under every context in rebind_contexts and under counterparty_rebind. Test nonce k = H_s("parnote-pok-test-nonce-v3" || role || x_le) is for vectors only.',
      provenance: [NODE(['@noble/curves', '@noble/hashes']), PY],
      input: {
        role: roleName, role_byte: role, context: ctxHex(ctx), x_le_hex: xHex, k_le_hex: hex(le32(k)),
        rebind_contexts: Object.fromEntries(Object.entries(rebinds).map(([n, o]) => [n, ctxHex(o)])),
        counterparty_rebind: ctxHex(otherCp),
      },
      expected: { P_hex: hex(P), K_hex: hex(K), preimage_len: 255, c_le_hex: hex(le32(c)), z_le_hex: hex(le32(z)), valid: true, valid_under_rebind_contexts: false, valid_under_counterparty_rebind: false },
    });
  }
  // Negative: torsioned S_a' = S_a + T8 passes a cofactored check but fails the strict one.
  const x = fromLe(unhex(p.s_a_le_hex));
  const T8 = EP.fromHex(unhex(KS1.torsion[0].hex));
  const Pp = mulG(x).add(T8).toRawBytes();
  const tctx = { ...ctx, S_a: Pp };
  const k = Hs(cat(ascii('parnote-pok-test-nonce-v3'), Uint8Array.of(0x01), le32(x), ascii('torsion')));
  const K = mulG(k).toRawBytes();
  const c = pokChallenge(0x01, tctx, K);
  const z = (k + c * x) % L;
  const lhs = mulG(z), rhs = EP.fromHex(K).add(EP.fromHex(Pp).multiplyUnsafe(c));
  const cofactoredAccepts = lhs.multiplyUnsafe(8n).equals(rhs.multiplyUnsafe(8n));
  const strictEq = lhs.equals(rhs);
  assert(cofactoredAccepts && !strictEq && !pokVerify(0x01, tctx, K, le32(z)), 'torsion PoK negative');
  push({
    id: 'pok.negative_torsioned_P_cofactored_would_accept',
    family: 'pok',
    description: "S_a' = s_a * G + T (T of order 8) placed in the context as S_a. A cofactored verifier (8z * G == 8(K + c * S_a')) accepts; the mandated strict verifier rejects (S_a' fails escrow_point_check and z * G != K + c * S_a').",
    provenance: [NODE(['@noble/curves', '@noble/hashes']), PY],
    input: { role: 'alice_spend', role_byte: 1, context: ctxHex(tctx), K_hex: hex(K), z_le_hex: hex(le32(z)) },
    expected: { P_hex: hex(Pp), preimage_len: 255, c_le_hex: hex(le32(c)), cofactored_check_would_accept: true, strict_equation_holds: false, valid: false },
  });
}

// ---------------------------------------------------------------------------
// 11. terms_hash, escrow PDAs, deployer fee, window guards, SDK floors
// ---------------------------------------------------------------------------
const MIN_CLAIM_WINDOW = 1_200n, MIN_REFUND_WINDOW = 86_400n;
const SDK_T0_FLOOR = 900n, SDK_CLAIM_WINDOW_FLOOR = 1_800n;
// Confirmation tier for payout_amount (lamports): unambiguous band edges.
const HALF_SOL = 500_000_000n;
function minConfTier(payout) {
  const p = BigInt(payout);
  if (p <= HALF_SOL) return 10;
  if (p < 2n * LAMPORTS_PER_SOL) return 15;
  if (p < 10n * LAMPORTS_PER_SOL) return 30;
  if (p <= 25n * LAMPORTS_PER_SOL) return 60;
  return 90;
}
const readyDeadlineFloor = (t0, minConf) => BigInt(t0) + (3_600n > BigInt(minConf) * 240n ? 3_600n : BigInt(minConf) * 240n);
function sdkProfileFloors(t, openTs) {
  const tier = minConfTier(t.payout_amount);
  const floor = readyDeadlineFloor(t.t0, t.target_min_conf);
  const r = {
    t0_floor_ok: BigInt(t.t0) >= BigInt(openTs) + SDK_T0_FLOOR,
    min_conf_tier: tier,
    conf_tier_ok: Number(t.target_min_conf) >= tier,
    ready_deadline_floor: floor.toString(),
    ready_deadline_floor_ok: BigInt(t.t_ready_deadline) >= floor,
    claim_window_floor_ok: BigInt(t.claim_window) >= SDK_CLAIM_WINDOW_FLOOR,
  };
  r.all_ok = r.t0_floor_ok && r.conf_tier_ok && r.ready_deadline_floor_ok && r.claim_window_floor_ok;
  return r;
}
function openSwapGuards(t, openTs) {
  const o = BigInt(openTs), t0 = BigInt(t.t0), trd = BigInt(t.t_ready_deadline), cw = BigInt(t.claim_window), t2 = BigInt(t.t2);
  return o < t0 && t0 <= trd && cw >= MIN_CLAIM_WINDOW && trd + cw + MIN_REFUND_WINDOW <= t2;
}
{
  const p = KS2.v3_pairs[0];
  const base = {
    asset_chain_tag: 'zephyr:ZPH',
    alice_refund_auth: tagged('parnote-gate0-test-alice-refund-auth'),
    bob_claim_auth: tagged('parnote-gate0-test-bob-claim-auth'),
    S_a: unhex(p.S_a_hex), S_b: unhex(p.S_b_hex), U_a: unhex(p.U_a_hex), U_b: unhex(p.U_b_hex),
    alice_salt: unhex(p.alice_salt_hex), bob_salt: unhex(p.bob_salt_hex),
    zeph_height_hint: 481_990n, target_amount: 5_000_000_000_000n,
  };
  const OPEN = 1_830_000_000n;
  const profiles = [
    { name: 'maker_alice_zeph_to_sol', payout: 2_000_000_000n, stipend: 0n, conf: 30, t0: OPEN + 900n, trd: OPEN + 8_100n, cw: 7_200, t2: OPEN + 259_200n, set_ready_ts: OPEN + 5_400n, integrator: 0 },
    { name: 'mobile_taker_alice_sol_to_zeph', payout: 1_000_000_000n, stipend: 3_000_000n, conf: 15, t0: OPEN + 3_600n, trd: OPEN + 10_800n, cw: 1_800, t2: OPEN + 604_800n, set_ready_ts: OPEN + 5_400n, integrator: 0x8001e240 },
  ];
  for (const pr of profiles) {
    const t = { ...base, target_min_conf: pr.conf, payout_amount: pr.payout, claim_stipend: pr.stipend, t0: pr.t0, t_ready_deadline: pr.trd, claim_window: pr.cw, t2: pr.t2, integrator_id: pr.integrator };
    const ser = serializeTerms(t);
    const th = sha256(cat(ascii('parnote-terms-v3'), ESCROW_PID_TEST, ser));
    const pidB58 = new PublicKey(ESCROW_PID_TEST).toBase58();
    const st = pda([ascii('escrow-state'), th], pidB58);
    const vt = pda([ascii('escrow-vault'), th], pidB58);
    const fees = Object.fromEntries([0, 5, 50, 200].map((bps) => [`bps_${bps}`, { deployer_fee: deployerFee(pr.payout, bps).toString(), vault_required: (pr.payout + deployerFee(pr.payout, bps) + pr.stipend).toString() }]));
    assert(openSwapGuards(t, OPEN), 'profile passes guards');
    const floors = sdkProfileFloors(t, OPEN);
    assert(floors.all_ok, 'profile passes the normative SDK floors');
    assert(BigInt(pr.set_ready_ts) <= pr.trd, 'set_ready before the deadline');
    const tcd = BigInt(pr.set_ready_ts) + BigInt(pr.cw);
    assert(pr.t2 - tcd >= MIN_REFUND_WINDOW, 'refund window');
    // fund_swap_from_pool: the proof binds recipient = escrow_vault_pda and adapter_data_hash = terms_hash.
    const fundOut = pr.payout + deployerFee(pr.payout, 5) + pr.stipend;
    const fund = extHash({ programId: POOL_PID_TEST, flags: 0b10, depositor: zeros(32), recipient: unhex(vt.address_hex), feeRecipient: zeros(32), adapterDataHash: th, publicIn: 0n, publicOut: fundOut, fee: 0n, ct: ctT });
    push({
      id: `terms_hash.${pr.name}`,
      family: 'terms_hash',
      description: 'terms_hash = SHA256("parnote-terms-v3" || program_id[32] || SwapTermsV3[308]); SwapTermsV3 little-endian, absolute timestamps (t0, t_ready_deadline, t2) as i64 unix seconds, relative durations (claim_window) as u32 seconds, the opaque integrator_id (u32, 0 = no integrator, never validated on chain) at offset 304; escrow_state = PDA(["escrow-state", terms_hash]), escrow_vault = PDA(["escrow-vault", terms_hash]). sdk_profile_floors are the normative SDK checks of ESCROW_ED25519.md Section 6.4 (t0 >= open_ts + 900; target_min_conf >= tier(payout_amount); t_ready_deadline >= t0 + max(3600, target_min_conf * 240); claim_window >= 1800).',
      provenance: [NODE(['@noble/hashes', '@solana/web3.js']), PY],
      input: {
        program_id_hex: hex(ESCROW_PID_TEST), program_id_b58: pidB58,
        terms: {
          asset_chain_tag: t.asset_chain_tag, alice_refund_auth_hex: hex(t.alice_refund_auth), bob_claim_auth_hex: hex(t.bob_claim_auth),
          S_a_hex: p.S_a_hex, S_b_hex: p.S_b_hex, U_a_hex: p.U_a_hex, U_b_hex: p.U_b_hex, alice_salt_hex: p.alice_salt_hex, bob_salt_hex: p.bob_salt_hex,
          zeph_height_hint: t.zeph_height_hint.toString(), payout_amount: t.payout_amount.toString(), claim_stipend: t.claim_stipend.toString(),
          target_amount: t.target_amount.toString(), t0: t.t0.toString(), t_ready_deadline: t.t_ready_deadline.toString(), t2: t.t2.toString(),
          claim_window: String(t.claim_window), target_min_conf: String(t.target_min_conf), integrator_id: String(t.integrator_id),
        },
        open_ts: OPEN.toString(), set_ready_ts: pr.set_ready_ts.toString(),
      },
      expected: {
        terms_serialized_hex: hex(ser), terms_len: ser.length, terms_hash_hex: hex(th),
        escrow_state_pda: st, escrow_vault_pda: vt,
        timelock_encoding: { t0: 'absolute i64 LE at offset 272', t_ready_deadline: 'absolute i64 LE at offset 280', t2: 'absolute i64 LE at offset 288', claim_window: 'relative u32 LE at offset 296 (seconds after set_ready)', integrator_id: 'opaque u32 LE at offset 304' },
        open_swap_guards_pass: true, sdk_profile_floors: floors,
        fund_swap_from_pool_binding: {
          note: 'Tx 2 of a shielded opening at DEPLOYER_FEE_BPS = 5: the escrow invokes transact with flags | 0x02, adapter_data_hash = terms_hash and recipient = escrow_vault_pda (signer via invoke_signed). Instruction data to the escrow is 0x0a || 493 B; the CPI data is 0x01 || 493 B || terms_hash = 526 B.',
          pool_program_id_hex: hex(POOL_PID_TEST), flags: 2, recipient_hex: vt.address_hex, adapter_data_hash_hex: hex(th),
          public_in: '0', public_out: fundOut.toString(), fee: '0', ct_0_hex: hex(ctT.slice(0, 89)), ct_1_hex: hex(ctT.slice(89)),
          escrow_instruction_data_len: 494, pool_cpi_data_len: 526, recipient_signer_required: recipientSignerRequired(0b10, fundOut),
          ext_preimage_hex: hex(fund.pre), ext_hash_be_hex: hex(fund.ext),
        }, t_claim_deadline_if_set_ready_at_set_ready_ts: tcd.toString(),
        fees_by_deployer_fee_bps: fees,
      },
    });
  }
  // Guard negatives (one field perturbed at a time from the mobile profile).
  const good = { t0: OPEN + 3_600n, t_ready_deadline: OPEN + 10_800n, claim_window: 1_800n, t2: OPEN + 604_800n };
  const minT2 = good.t_ready_deadline + good.claim_window + MIN_REFUND_WINDOW;
  for (const [name, patch, ok] of [
    ['valid_minimum_t2', { t2: minT2 }, true],
    ['t2_one_second_short', { t2: minT2 - 1n }, false],
    ['t0_equals_open_ts', { t0: OPEN }, false],
    ['t0_after_ready_deadline', { t0: good.t_ready_deadline + 1n }, false],
    ['t0_equals_ready_deadline', { t0: good.t_ready_deadline }, true],
    ['claim_window_1199', { claim_window: 1_199n, t2: good.t_ready_deadline + 1_199n + MIN_REFUND_WINDOW }, false],
    ['claim_window_1200', { claim_window: 1_200n, t2: good.t_ready_deadline + 1_200n + MIN_REFUND_WINDOW }, true],
    ['refund_window_7199', { t2: good.t_ready_deadline + good.claim_window + 7_199n }, false],
    ['refund_window_1200_old_floor', { t2: good.t_ready_deadline + good.claim_window + 1_200n }, false],
  ]) {
    const t = { ...good, ...patch };
    const res = openSwapGuards(t, OPEN);
    assert(res === ok, `guard ${name}`);
    push({
      id: `open_swap_guards.${name}`,
      family: 'open_swap_guards',
      description: 'Window guards of create_swap / open_swap_public: open_ts < t0 <= t_ready_deadline; claim_window >= MIN_CLAIM_WINDOW (1,200 s); t_ready_deadline + claim_window + MIN_REFUND_WINDOW (86,400 s) <= t2',
      provenance: [NODE([]), PY],
      input: { open_ts: OPEN.toString(), t0: t.t0.toString(), t_ready_deadline: t.t_ready_deadline.toString(), claim_window: t.claim_window.toString(), t2: t.t2.toString() },
      expected: { accept: ok },
    });
  }
  // Confirmation tiers: band edges (lamports) and the t_ready_deadline coupling.
  for (const [name, payout] of [
    ['rent_minimum', 890_880n], ['half_sol', HALF_SOL], ['half_sol_plus_1', HALF_SOL + 1n],
    ['two_sol_minus_1', 2n * LAMPORTS_PER_SOL - 1n], ['two_sol', 2n * LAMPORTS_PER_SOL],
    ['ten_sol_minus_1', 10n * LAMPORTS_PER_SOL - 1n], ['ten_sol', 10n * LAMPORTS_PER_SOL],
    ['twenty_five_sol', 25n * LAMPORTS_PER_SOL], ['twenty_five_sol_plus_1', 25n * LAMPORTS_PER_SOL + 1n], ['u64_max', U64_MAX],
  ]) {
    push({
      id: `conf_tier.${name}`,
      family: 'conf_tier',
      description: 'Minimum target_min_conf for payout_amount (lamports): <= 0.5 SOL: 10; (0.5, 2) SOL: 15; [2, 10) SOL: 30; [10, 25] SOL: 60; > 25 SOL: 90',
      provenance: [NODE([]), PY],
      input: { payout_amount: payout.toString() },
      expected: { min_conf: minConfTier(payout) },
    });
  }
  for (const [name, conf, dt, ok] of [
    ['conf_10_floor_3600', 10, 3_600n, true], ['conf_10_one_second_short', 10, 3_599n, false],
    ['conf_15_floor_3600', 15, 3_600n, true], ['conf_16_floor_3840', 16, 3_840n, true], ['conf_16_one_second_short', 16, 3_839n, false],
    ['conf_30_floor_7200', 30, 7_200n, true], ['conf_30_old_maker_profile_2700', 30, 2_700n, false], ['conf_90_floor_21600', 90, 21_600n, true],
  ]) {
    const t0 = OPEN + 900n;
    const floor = readyDeadlineFloor(t0, conf);
    assert((t0 + dt >= floor) === ok, `ready floor ${name}`);
    push({
      id: `ready_deadline_floor.${name}`,
      family: 'ready_deadline_floor',
      description: 'SDK coupling (ESCROW_ED25519.md Section 6.4): t_ready_deadline >= t0 + max(3600, target_min_conf * 240)',
      provenance: [NODE([]), PY],
      input: { t0: t0.toString(), t_ready_deadline: (t0 + dt).toString(), target_min_conf: conf },
      expected: { floor: floor.toString(), accept: ok },
    });
  }
  for (const [payout, bps] of [[1_000_000_000n, 0], [1_000_000_000n, 5], [1_000_000_000n, 50], [1_000_000_000n, 200], [19_999n, 5], [U64_MAX, 50], [U64_MAX, 200]]) {
    const f = deployerFee(payout, bps);
    push({
      id: `deployer_fee.payout_${payout}_bps_${bps}`,
      family: 'deployer_fee',
      description: 'deployer_fee = ((payout_amount as u128 * DEPLOYER_FEE_BPS as u128) / 10_000) as u64, DEPLOYER_FEE_BPS in 0..=200 (floor division; never overflows)',
      provenance: [NODE([]), PY],
      input: { payout_amount: payout.toString(), deployer_fee_bps: bps },
      expected: { deployer_fee: f.toString() },
    });
  }
}

// ---------------------------------------------------------------------------
// Emit
// ---------------------------------------------------------------------------
const doc = {
  name: 'Parnote v3 test vectors',
  spec_version: 'v3',
  status: 'FROZEN',
  license: 'CC0-1.0',
  generated_by: 'spec/vectors/gen/gen_vectors.mjs (independent JavaScript generator; never the Rust verifier)',
  verified_by: ['spec/ref-vectors (Rust: sha2, sha3, curve25519-dalek, light-poseidon, ark-groth16)', 'spec/vectors/gen/xcheck_vectors.py (CPython standard library; every vector that lists python-script provenance)'],
  provenance_rule: 'Every vector lists at least one independent source: a KS1 Solana Devnet transaction signature (ks1-devnet-tx), a KS2 stock wallet2 transcript (ks2-wallet2), the JavaScript generator (node-script), the Python cross-checker (python-script), or snarkjs (snarkjs-groth16). No vector is generated and asserted by the same Rust crate.',
  encoding: {
    bn254_scalar: '32-byte big-endian, canonical (< r)',
    ed25519_scalar: '32-byte little-endian, canonical (< l)',
    ed25519_point: '32-byte compressed Edwards-Y (RFC 8032), canonical',
    integers: 'decimal strings (u64/i64 exceed JSON safe integers)',
    solana_pubkey: '32 bytes hex, base58 where given',
  },
  constants: {
    r_bn254_dec: R.toString(), r_bn254_be_hex: hex(be32(R)),
    ed25519_l_dec: L.toString(), ed25519_l_le_hex: hex(le32(L)), ed25519_p_dec: P25519.toString(),
    tvl_start_lamports: TVL_START.toString(), tvl_end_lamports: TVL_END.toString(), tvl_ramp_seconds: TVL_RAMP_S.toString(),
    min_claim_window_s: MIN_CLAIM_WINDOW.toString(), min_refund_window_s: MIN_REFUND_WINDOW.toString(),
    escrow_retention_s: '2592000', escrow_state_full_len: 400, escrow_state_settled_len: 220, sdk_t0_floor_s: SDK_T0_FLOOR.toString(), sdk_claim_window_floor_s: SDK_CLAIM_WINDOW_FLOOR.toString(), ct_len: 89, root_history_len: 4096, tree_depth: 32,
    test_pool_program_id_rule: 'SHA256("parnote-gate0-test-pool-program-id-v3")', test_pool_program_id_hex: hex(POOL_PID_TEST),
    test_escrow_program_id_rule: 'SHA256("parnote-gate0-test-escrow-program-id-v3")', test_escrow_program_id_hex: hex(ESCROW_PID_TEST),
    test_key_rule: 'Test account keys are SHA256(ascii(label)) for the labels "parnote-gate0-test-*"; they are test constants, not real accounts.',
  },
  vectors,
};
writeFileSync(OUT, JSON.stringify(doc, null, 2) + '\n');
const fams = {};
for (const v of vectors) fams[v.family] = (fams[v.family] ?? 0) + 1;
console.log(`wrote ${vectors.length} vectors to ${OUT.replace(/^.*\/spec\//, 'spec/')}`);
console.log(JSON.stringify(fams));
