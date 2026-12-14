// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Builds the transact.circom inputs of the Phase 5 PEX LiteSVM proof fixtures
// (fixtures/pex_proofs.json) with the frozen circuit test helpers
// (circuits/test/lib): parnote-bond funding (including one proof per tampered
// adapter_data_hash field) and withdraw_to_pool deposits, and
// parnote-escrow-secp256k1 funding and settle_to_pool deposits. Actors come
// from ../params.json and the PEX PDAs and hashes from ../pex_params.json
// (`cargo test --release --test pex_params write_pex_params -- --ignored`).
//
// The canonical prefix notes are rebuilt exactly as gen_inputs.mjs builds them
// (its pre_j proofs live in fixtures/proofs.json and are not re-emitted here).
//
// The fixture set is designed so that valid proofs stay valid under arbitrary
// interleavings, which the differential fuzzer relies on:
//
//   * pre_1 .. pre_6: the canonical prefix. Six top-level deposits from the
//     depositor D (dummy inputs, so each proves against the empty root at
//     RootHistory[0]); run in this order, each in its own slot, they leave the
//     root after pre_j at RootHistory[j].
//   * Withdrawals spend the two notes of exactly one prefix deposit pre_j and
//     prove against RootHistory[j]; they are order-independent. Several
//     alternative withdrawals of the same notes share their nullifiers and are
//     mutually exclusive (fund_swap_from_pool versus a plain withdrawal, ...).
//   * Deposits (top-level and settle_to_pool) use dummy inputs against the empty
//     root at RootHistory[0]; the settle_to_pool variants of one swap share their
//     dummy nullifiers (one settlement per swap).
//
// ext_hash is computed for the placeholder pool program ID
// `parnote-pool-UNSET-PHASE5-DEPLOY`, which the circuit allows because ext_hash
// is a free public input bound only by its square.
//
// Usage: node gen_pex_inputs.mjs <parnote/circuits dir> <params.json> <pex_params.json> <out dir>
// Writes <out>/<name>_input.json, <out>/<name>_meta.json and <out>/manifest.json.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [circuitsDir, paramsPath, pexPath, outDir] = process.argv.slice(2).map((p) => resolve(p));
const lib = (f) => import(pathToFileURL(join(circuitsDir, "test", "lib", f)).href);
const { buildTransact, makeNote, treeWith, ciphertext } = await lib("scenario.mjs");
const { SparseMerkleTree } = await lib("protocol.mjs");

const P = JSON.parse(readFileSync(paramsPath, "utf8"));
const PEX = JSON.parse(readFileSync(pexPath, "utf8"));
const hex = (h) => Buffer.from(h, "hex");
const programId = hex(P.pool_program_id_hex);
const D = hex(P.depositor_hex);
const PAYER = hex(P.payer_hex);
const X = hex(P.recipient_hex);
const R = hex(P.relayer_hex);
const W = hex(P.wallet_hex);
const zero32 = Buffer.alloc(32);
const SOL = 1_000_000_000n;

mkdirSync(outDir, { recursive: true });
const manifest = [];
let ctSeed = 9_000;
// Fixture slots retired from the set (each held one manifest index and two
// ciphertext seeds): skipping them keeps every later input, and so every
// committed proof, unchanged.
let retired = 0;
const slot = () => BigInt(manifest.length + retired);
const retire = (n) => {
  retired += n;
  ctSeed += 2 * n;
};
const toJson = (v) => (Array.isArray(v) ? v.map(toJson) : BigInt(v).toString());

function emit(name, kind, note, s, ext, rootIndex) {
  const input = Object.fromEntries(Object.entries(s.input).map(([k, v]) => [k, toJson(v)]));
  writeFileSync(join(outDir, `${name}_input.json`), JSON.stringify(input, null, 2) + "\n");
  writeFileSync(join(outDir, `${name}_meta.json`), JSON.stringify({
    name, kind, note,
    publics_be_hex: s.publicSignals.map((x) => x.toString(16).padStart(64, "0")),
    flags: ext.flags, public_in: ext.publicIn.toString(), public_out: ext.publicOut.toString(), fee: ext.fee.toString(),
    ct_0_hex: Buffer.from(ext.ct0).toString("hex"), ct_1_hex: Buffer.from(ext.ct1).toString("hex"),
    root_index: rootIndex,
    adapter_data_hash_hex: ext.flags & 2 ? Buffer.from(ext.adapterDataHash).toString("hex") : null,
  }, null, 2) + "\n");
  manifest.push(name);
}

const ext = (o) => ({
  programId, flags: 0, depositor: zero32, recipient: zero32, feeRecipient: zero32, adapterDataHash: zero32,
  publicIn: 0n, publicOut: 0n, fee: 0n, ct0: ciphertext(ctSeed++), ct1: ciphertext(ctSeed++), ...o,
});

// ---------------------------------------------------------------------------
// 1. Canonical prefix: pre_j deposits notes (a_j, b_j) at leaves 2(j-1), 2(j-1)+1.
// ---------------------------------------------------------------------------
const preAmounts = [[3n, 2n], [3n, 2n], [1n, 1n], [3n, 2n], [3n, 2n], [3n, 2n]].map(([a, b]) => [a * SOL, b * SOL]);
const preNotes = [];
const placements = [];
const preTrees = [];
preAmounts.forEach(([a, b], i) => {
  const j = i + 1;
  const na = makeNote(a, 0x1000n + BigInt(2 * j), 0x2000n + BigInt(2 * j));
  const nb = makeNote(b, 0x1000n + BigInt(2 * j + 1), 0x2000n + BigInt(2 * j + 1));
  const e = ext({ depositor: D, publicIn: a + b });
  const s = buildTransact({
    tree: new SparseMerkleTree(),
    inputs: [{ dummyNonce: 0x100n + BigInt(2 * j) }, { dummyNonce: 0x100n + BigInt(2 * j + 1) }],
    outputs: [{ amount: na.amount, pk: na.pk, blind: na.blind }, { amount: nb.amount, pk: nb.pk, blind: nb.blind }],
    publicIn: e.publicIn, fee: 0n, ext: e,
  });
  if (s.input.cm_0 !== na.cm || s.input.cm_1 !== nb.cm) throw new Error("commitment mismatch");
  // pre_j itself is in fixtures/proofs.json; only its notes and tree are needed here.
  preNotes.push([na, nb]);
  placements.push([2 * i, na], [2 * i + 1, nb]);
  preTrees.push(treeWith([...placements]));
});

// Withdrawal spending the notes of pre_j against RootHistory[j].
function withdraw(name, kind, note, j, o) {
  const [na, nb] = preNotes[j - 1];
  const e = ext(o);
  const change = na.amount + nb.amount - e.publicOut - e.fee;
  if (change < 0n) throw new Error(`${name}: overdraft`);
  const sk = 0x9000n + slot();
  const s = buildTransact({
    tree: preTrees[j - 1],
    inputs: [{ note: na, leafIndex: 2 * (j - 1) }, { note: nb, leafIndex: 2 * (j - 1) + 1 }],
    outputs: [{ amount: change, pk: makeNote(0n, sk, 0n).pk, blind: sk + 1n }, { amount: 0n, pk: makeNote(0n, sk + 2n, 0n).pk, blind: sk + 3n }],
    publicOut: e.publicOut, fee: e.fee, ext: e,
  });
  emit(name, kind, note, s, e, j);
}

// Dummy-input deposit against the empty root (RootHistory[0]).
function deposit(name, kind, note, nonces, o) {
  const e = ext(o);
  if (e.fee > e.publicIn) throw new Error(`${name}: fee above the deposit`);
  const sk = 0xa000n + slot();
  const s = buildTransact({
    tree: new SparseMerkleTree(),
    inputs: [{ dummyNonce: nonces[0] }, { dummyNonce: nonces[1] }],
    outputs: [{ amount: e.publicIn - e.fee, pk: makeNote(0n, sk, 0n).pk, blind: sk + 1n }, { amount: 0n, pk: makeNote(0n, sk + 2n, 0n).pk, blind: sk + 3n }],
    publicIn: e.publicIn, fee: e.fee, ext: e,
  });
  emit(name, kind, note, s, e, 0);
}

// ---------------------------------------------------------------------------
// parnote-bond.
// ---------------------------------------------------------------------------
const A = PEX.bond_a;
const B = PEX.bond_b;
const vaultA = hex(A.vault_pda_hex);
const bondedA = BigInt(A.bonded_lamports);
const C = PEX.bond_c;
withdraw("bfund_a", "bond-fund", "fund_bond_from_pool bond A: public_out = bonded_lamports (1 SOL), adapter_data_hash bound", 1,
  { flags: 2, recipient: vaultA, adapterDataHash: hex(A.adapter_data_hash_hex), publicOut: bondedA });
withdraw("bfund_a_bind", "bond-fund", "fund_bond_from_pool bond A with a 5,000 relayer fee bound to R (flags 0x03)", 2,
  { flags: 3, recipient: vaultA, feeRecipient: R, adapterDataHash: hex(A.adapter_data_hash_hex), publicOut: bondedA, fee: 5_000n });
for (const [field, h] of Object.entries(A.tampered)) {
  withdraw(`bfund_a_t_${field}`, "bond-fund-tampered", `fund_bond_from_pool bond A with an adapter_data_hash over a tampered ${field}`, 1,
    { flags: 2, recipient: vaultA, adapterDataHash: hex(h), publicOut: bondedA });
}
withdraw("bfund_b", "bond-fund", "fund_bond_from_pool bond B: public_out = 5 SOL (zero change)", 4,
  { flags: 2, recipient: hex(B.vault_pda_hex), adapterDataHash: hex(B.adapter_data_hash_hex), publicOut: BigInt(B.bonded_lamports) });
withdraw("bfund_c", "bond-fund", "fund_bond_from_pool bond C: public_out = the 0.05 SOL floor", 6,
  { flags: 2, recipient: hex(C.vault_pda_hex), adapterDataHash: hex(C.adapter_data_hash_hex), publicOut: BigInt(C.bonded_lamports) });
// parnote-bond is zero-fee (BOND-D12): every withdraw_to_pool deposits the full bond.
deposit("bdep_a_0", "bond-deposit", "withdraw_to_pool bond A (zero-fee bond): public_in = bonded_lamports from vault_pda", [0x700n, 0x701n],
  { depositor: vaultA, publicIn: bondedA });
deposit("bdep_a_0_fee", "bond-deposit", "withdraw_to_pool bond A (zero-fee bond): public_in = bonded_lamports with an open 5,000 pool relayer fee", [0x700n, 0x701n],
  { depositor: vaultA, publicIn: bondedA, fee: 5_000n });
// The v2.2 fee builds had two more bond deposits here (bdep_a_200 and bdep_a_200_fee).
retire(2);

// ---------------------------------------------------------------------------
// parnote-escrow-secp256k1.
// ---------------------------------------------------------------------------
const S = PEX.secp_swaps.map((s) => ({
  vault: hex(s.vault_hex), th: hex(s.terms_hash_hex), payout: BigInt(s.payout), stipend: BigInt(s.stipend),
  fee5: BigInt(s.fee_5bps), fee200: BigInt(s.fee_200bps),
}));
withdraw("sfund0", "secp-fund", "fund_swap_from_pool S0: public_out = payout + fee(200 bps) + stipend", 3,
  { flags: 2, recipient: S[0].vault, adapterDataHash: S[0].th, publicOut: S[0].payout + S[0].fee200 + S[0].stipend });
withdraw("sfund1", "secp-fund", "fund_swap_from_pool S1: public_out = payout + fee(200 bps) + stipend", 5,
  { flags: 2, recipient: S[1].vault, adapterDataHash: S[1].th, publicOut: S[1].payout + S[1].fee200 + S[1].stipend });
for (const [label, fee] of [["", 0n], ["_f5", S[0].fee5], ["_f200", S[0].fee200]]) {
  deposit(`ssettle0${label}`, "secp-settle", `settle_to_pool S0: public_in = ${S[0].payout + fee} from escrow_vault`, [0x710n, 0x711n],
    { depositor: S[0].vault, publicIn: S[0].payout + fee });
}
deposit("ssettle1", "secp-settle", `settle_to_pool S1 (Claimed): public_in = payout from escrow_vault`, [0x720n, 0x721n],
  { depositor: S[1].vault, publicIn: S[1].payout });

writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`${manifest.length} PEX fixture inputs written to ${outDir}`);
