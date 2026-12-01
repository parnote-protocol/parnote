// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Builds the transact.circom inputs of the Gate 2 LiteSVM and fuzzing proof
// fixtures with the frozen circuit test helpers (circuits/test/lib), for the
// actors and swaps fixed in ../params.json (written by
// `cargo test --test fixture_params write_params -- --ignored`).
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
// Usage: node gen_inputs.mjs <parnote/circuits dir> <params.json> <out dir>
// Writes <out>/<name>_input.json, <out>/<name>_meta.json and <out>/manifest.json.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [circuitsDir, paramsPath, outDir] = process.argv.slice(2).map((p) => resolve(p));
const lib = (f) => import(pathToFileURL(join(circuitsDir, "test", "lib", f)).href);
const { buildTransact, makeNote, treeWith, ciphertext } = await lib("scenario.mjs");
const { SparseMerkleTree } = await lib("protocol.mjs");

const P = JSON.parse(readFileSync(paramsPath, "utf8"));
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
let ctSeed = 100;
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
  emit(`pre_${j}`, "prefix-deposit", `prefix deposit ${j}: ${a + b} lamports from D (dummy inputs, empty root)`, s, e, 0);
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
  const sk = 0x3000n + BigInt(manifest.length);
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
  const sk = 0x4000n + BigInt(manifest.length);
  const s = buildTransact({
    tree: new SparseMerkleTree(),
    inputs: [{ dummyNonce: nonces[0] }, { dummyNonce: nonces[1] }],
    outputs: [{ amount: e.publicIn - e.fee, pk: makeNote(0n, sk, 0n).pk, blind: sk + 1n }, { amount: 0n, pk: makeNote(0n, sk + 2n, 0n).pk, blind: sk + 3n }],
    publicIn: e.publicIn, fee: e.fee, ext: e,
  });
  emit(name, kind, note, s, e, 0);
}

const sw = P.swaps.map((s) => ({
  vault: hex(s.escrow_vault_hex), th: hex(s.terms_hash_hex),
  payout: BigInt(s.payout), stipend: BigInt(s.stipend), fee5: BigInt(s.fee_5bps), fee200: BigInt(s.fee_200bps),
}));

// ---------------------------------------------------------------------------
// 2. Withdrawals.
// ---------------------------------------------------------------------------
// pre_1 notes: fund SW0 (exact for 200 bps, excess dust for 0 and 5 bps), an
// underfunded fund, a plain withdrawal and a full withdrawal (no change).
withdraw("fund0", "fund", "fund_swap_from_pool SW0: public_out = payout + fee(200 bps) + stipend", 1,
  { flags: 2, recipient: sw[0].vault, adapterDataHash: sw[0].th, publicOut: sw[0].payout + sw[0].fee200 + sw[0].stipend });
withdraw("fund0_short", "fund", "fund_swap_from_pool SW0: public_out = payout + stipend - 1 (underfunded)", 1,
  { flags: 2, recipient: sw[0].vault, adapterDataHash: sw[0].th, publicOut: sw[0].payout + sw[0].stipend - 1n });
withdraw("wd1", "withdraw", "plain withdrawal of 4 SOL to X, fee 5,000 bound to R", 1,
  { flags: 1, recipient: X, feeRecipient: R, publicOut: 4n * SOL, fee: 5_000n });
withdraw("wd1_full", "withdraw", "withdrawal of all 5 SOL of pre_1 to X (zero change)", 1,
  { flags: 0, recipient: X, publicOut: 5n * SOL });
// pre_2 notes: fund SW1 (stipend > 0), fund SW1 with a bound relayer fee, an
// adapter-bound withdrawal to a keypair recipient that signs.
withdraw("fund1", "fund", "fund_swap_from_pool SW1: public_out = payout + fee(200 bps) + stipend", 2,
  { flags: 2, recipient: sw[1].vault, adapterDataHash: sw[1].th, publicOut: sw[1].payout + sw[1].fee200 + sw[1].stipend });
withdraw("fund1_fee", "fund", "fund_swap_from_pool SW1 with a 20,000 fee bound to R (flags 0x03)", 2,
  { flags: 3, recipient: sw[1].vault, feeRecipient: R, adapterDataHash: sw[1].th, publicOut: sw[1].payout + sw[1].fee200 + sw[1].stipend, fee: 20_000n });
withdraw("wd2_adapter", "withdraw", "adapter-bound withdrawal (flags 0x02) of 1 SOL to the keypair X", 2,
  { flags: 2, recipient: X, adapterDataHash: Buffer.alloc(32, 0x77), publicOut: 1n * SOL });
// pre_3 notes: fund SW2 and an underfunded fund.
withdraw("fund2", "fund", "fund_swap_from_pool SW2: public_out = payout + fee(200 bps) + stipend", 3,
  { flags: 2, recipient: sw[2].vault, adapterDataHash: sw[2].th, publicOut: sw[2].payout + sw[2].fee200 + sw[2].stipend });
withdraw("fund2_short", "fund", "fund_swap_from_pool SW2: public_out = payout + stipend - 1 (underfunded)", 3,
  { flags: 2, recipient: sw[2].vault, adapterDataHash: sw[2].th, publicOut: sw[2].payout + sw[2].stipend - 1n });
// pre_4 .. pre_6 notes.
withdraw("wd4", "withdraw", "withdrawal of 4.5 SOL to X with an open 10,000 fee (any fee_recipient)", 4,
  { flags: 0, recipient: X, publicOut: 4_500_000_000n, fee: 10_000n });
withdraw("wd5", "withdraw", "withdrawal of 4.99 SOL to W, fee 5,000 bound to R", 5,
  { flags: 1, recipient: W, feeRecipient: R, publicOut: 4_990_000_000n, fee: 5_000n });
withdraw("wd6", "withdraw", "withdrawal of all 5 SOL of pre_6 to X (zero change)", 6,
  { flags: 0, recipient: X, publicOut: 5n * SOL });

// ---------------------------------------------------------------------------
// 3. Deposits against the empty root.
// ---------------------------------------------------------------------------
deposit("dep_a", "deposit", "deposit of 1 SOL from D", [0x500n, 0x501n], { depositor: D, publicIn: 1n * SOL });
deposit("dep_b", "deposit", "deposit of 0.5 SOL from D with an open 10,000 fee", [0x502n, 0x503n],
  { depositor: D, publicIn: 500_000_000n, fee: 10_000n });
deposit("dep_big", "deposit", "deposit of 80 SOL from D (above the 100 SOL cap at deploy after the prefix)", [0x504n, 0x505n],
  { depositor: D, publicIn: 80n * SOL });
deposit("dep_payer", "deposit", "deposit of 2 SOL from the payer P with an open 7,000 fee", [0x506n, 0x507n],
  { depositor: PAYER, publicIn: 2n * SOL, fee: 7_000n });

// settle_to_pool deposits: depositor = escrow_vault_pda, public_in = each possible
// winner_amount of the swap under the 0, 5 and 200 bps builds.
sw.forEach((s, i) => {
  const nonces = [0x600n + BigInt(16 * i), 0x601n + BigInt(16 * i)];
  const amounts = new Map();
  for (const [label, fee] of [["", 0n], ["_f5", s.fee5], ["_f200", s.fee200]]) {
    amounts.set(`settle${i}${label}`, s.payout + fee);
    if (s.stipend > 0n) amounts.set(`settle${i}${label}_st`, s.payout + fee + s.stipend);
  }
  for (const [name, amount] of amounts) {
    deposit(name, "settle", `settle_to_pool SW${i}: public_in = ${amount} from escrow_vault_pda`, nonces,
      { depositor: s.vault, publicIn: amount });
  }
});
deposit("settle0_fee", "settle", "settle_to_pool SW0: public_in = payout with an open 5,000 pool fee", [0x600n, 0x601n],
  { depositor: sw[0].vault, publicIn: sw[0].payout, fee: 5_000n });

writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`${manifest.length} fixture inputs written to ${outDir}`);
preTrees.forEach((t, i) => console.log(`R_${i + 1} ${t.root().toString(16)}`));
