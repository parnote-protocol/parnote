// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent cross-check of the Parnote 89 B note encryption (ND-25) with
// Node's built-in crypto (OpenSSL X25519, HKDF and ChaCha20-Poly1305), and
// of the Read-Only Origin Receipt v1 Poseidon linkage (owner_pk, commitment,
// nullifier) with circomlibjs, the same independent library that generated
// the frozen spec vectors (resolved from spec/vectors/gen/node_modules).
//
// Usage: node note_xcheck.mjs spec/vectors/note_encryption_v1.json spec/vectors/origin_receipt_v1.json
// Prints PASS (receipt linkage SKIP only if circomlibjs is not installed).

import { readFileSync, existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
const TAG = Buffer.from('parnote-note-v3');
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex');
const priv = (raw) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8_X25519, raw]), format: 'der', type: 'pkcs8' });
const pub = (raw) => crypto.createPublicKey({ key: Buffer.concat([SPKI_X25519, raw]), format: 'der', type: 'spki' });
const rawPub = (k) => crypto.createPublicKey(k).export({ format: 'der', type: 'spki' }).subarray(12);
const dh = (sk, pk) => crypto.diffieHellman({ privateKey: priv(sk), publicKey: pub(pk) });

function derive(shared, epk, viewPub) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', shared, TAG, Buffer.concat([epk, viewPub]), 45));
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32, 44), tag: okm[44] };
}

function encrypt(esk, viewPub, amount, blind) {
  const epk = rawPub(priv(esk));
  const shared = dh(esk, viewPub);
  const { key, nonce, tag } = derive(shared, epk, viewPub);
  const pt = Buffer.alloc(40);
  pt.writeBigUInt64LE(BigInt(amount), 0);
  blind.copy(pt, 8);
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(Buffer.concat([TAG, epk, Buffer.from([tag])]));
  const body = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
  return { ct: Buffer.concat([epk, Buffer.from([tag]), body]), shared, key, nonce, tag };
}

function decryptWithShared(shared, viewPub, ct) {
  const epk = ct.subarray(0, 32);
  const { key, nonce, tag } = derive(shared, epk, viewPub);
  if (tag !== ct[32]) return null;
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  d.setAAD(Buffer.concat([TAG, epk, Buffer.from([tag])]));
  d.setAuthTag(ct.subarray(73));
  try {
    const pt = Buffer.concat([d.update(ct.subarray(33, 73)), d.final()]);
    return { amount: pt.readBigUInt64LE(0), blind: pt.subarray(8) };
  } catch {
    return null;
  }
}

const hex = (s) => Buffer.from(s, 'hex');
const assert = (c, m) => { if (!c) throw new Error(`MISMATCH: ${m}`); };

const notes = JSON.parse(readFileSync(process.argv[2], 'utf8'));
let n = 0;
for (const v of notes.vectors) {
  const i = v.input, e = v.expected;
  const viewSecret = hex(i.view_secret_hex);
  const viewPub = rawPub(priv(viewSecret));
  assert(viewPub.toString('hex') === i.view_pub_hex, `${v.id} view_pub`);
  const r = encrypt(hex(i.esk_hex), viewPub, i.amount, hex(i.blind_hex));
  assert(r.ct.length === 89, 'length');
  assert(r.ct.toString('hex') === e.ct_hex, `${v.id} ct`);
  assert(r.shared.toString('hex') === e.shared_hex, `${v.id} shared`);
  assert(r.key.toString('hex') === e.key_hex && r.nonce.toString('hex') === e.nonce_hex && r.tag === e.view_tag, `${v.id} kdf`);
  const back = decryptWithShared(dh(viewSecret, r.ct.subarray(0, 32)), viewPub, r.ct);
  assert(back && back.amount === BigInt(i.amount) && back.blind.toString('hex') === i.blind_hex, `${v.id} decrypt`);
  n++;
}
for (const v of notes.negative) {
  const viewSecret = hex(v.input.view_secret_hex);
  const viewPub = rawPub(priv(viewSecret));
  const ct = hex(v.input.ct_hex);
  let shared = null;
  try { shared = dh(viewSecret, ct.subarray(0, 32)); } catch { shared = null; }
  if (shared && !shared.equals(Buffer.alloc(32))) {
    const got = decryptWithShared(shared, viewPub, ct);
    assert(got === null || BigInt('0x' + got.blind.toString('hex')) >= R, `${v.id} must be rejected`);
  }
  n++;
}

// Receipt: ciphertext disclosures and Poseidon linkage.
const rc = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const byId = Object.fromEntries(rc.receipts.map((r) => [r.id, r]));
function disclosuresOk(notesList, events) {
  for (const note of notesList) {
    const ev = events.find((e) => e.signature_hex === note.created_in_hex);
    const slot = BigInt(ev.leaf_idx) === BigInt(note.leaf_index) ? 0 : 1;
    const got = decryptWithShared(hex(note.disclosure_shared_hex), hex(note.disclosure_view_pub_hex), hex(ev.ct_hex[slot]));
    if (!(got && got.amount === BigInt(note.amount) && got.blind.toString('hex') === note.blind_hex)) return false;
  }
  return true;
}
// Parse the disclosed notes of a negative receipt (canonical layout).
function parseNotes(body) {
  let o = 8 + 32 + 64 + 4 + 32;
  const count = body.readUInt32LE(o); o += 4;
  const out = [];
  for (let k = 0; k < count; k++) {
    const created_in_hex = body.subarray(o, o + 64).toString('hex'); o += 64;
    const leaf_index = body.readBigUInt64LE(o).toString(); o += 8;
    const amount = body.readBigUInt64LE(o).toString(); o += 8;
    const blind_hex = body.subarray(o, o + 32).toString('hex'); o += 32;
    const sk_hex = body.subarray(o, o + 32).toString('hex'); o += 32;
    const flag = body[o]; o += 1;
    let disclosure_view_pub_hex = null, disclosure_shared_hex = null;
    if (flag === 1) {
      disclosure_view_pub_hex = body.subarray(o, o + 32).toString('hex');
      disclosure_shared_hex = body.subarray(o + 32, o + 64).toString('hex');
      o += 64;
    }
    out.push({ created_in_hex, leaf_index, amount, blind_hex, sk_hex, disclosure_view_pub_hex, disclosure_shared_hex });
  }
  return out;
}
let disclosures = 0;
for (const r of rc.receipts) {
  assert(disclosuresOk(r.notes, r.events), `${r.id} receipt disclosure`);
  const origins = r.events.filter((e) => BigInt(e.public_in) > 0n).map((e) => e.signature_hex).sort();
  assert(JSON.stringify(origins) === JSON.stringify(r.expected.origins.map((o) => o.deposit_hex).sort()), `${r.id} origins`);
  disclosures += r.notes.length;
}
for (const neg of rc.negative.filter((x) => x.check === 'disclosure')) {
  assert(!disclosuresOk(parseNotes(hex(neg.receipt_hex)), byId[neg.base].events), `${neg.id} must fail`);
}

let linkage = 'SKIP (circomlibjs not installed in spec/vectors/gen)';
const genPkg = join(HERE, '../../../spec/vectors/gen/package.json');
if (existsSync(join(HERE, '../../../spec/vectors/gen/node_modules/circomlibjs'))) {
  const require = createRequire(genPkg);
  const { buildPoseidon } = require('circomlibjs');
  const poseidon = await buildPoseidon();
  const H = (xs) => poseidon.F.toObject(poseidon(xs));
  const be = (b) => BigInt('0x' + b);
  const DOMAIN = (t) => BigInt('0x' + crypto.createHash('sha256').update(t).digest('hex')) % R;
  const [PK, CM, NF] = [DOMAIN('parnote-pk-v3'), DOMAIN('parnote-cm-v3'), DOMAIN('parnote-real-nf-v3')];
  const linked = (note, events) => {
    const sk = be(note.sk_hex);
    const ownerPk = H([PK, sk]);
    const cm = H([CM, BigInt(note.amount), ownerPk, be(note.blind_hex)]);
    const nf = H([NF, sk, cm, BigInt(note.leaf_index)]);
    const ev = events.find((e) => e.signature_hex === note.created_in_hex);
    return ev.cm_hex.map(be).includes(cm) && events.some((e) => e.nf_hex.map(be).includes(nf));
  };
  let count = 0;
  for (const r of rc.receipts) {
    for (const note of r.notes) {
      assert(linked(note, r.events), `${r.id} commitment created by the cited transaction, nullifier on the path`);
      count++;
    }
  }
  for (const neg of rc.negative.filter((x) => x.check === 'linkage')) {
    assert(!parseNotes(hex(neg.receipt_hex)).every((note) => linked(note, byId[neg.base].events)), `${neg.id} must fail linkage`);
  }
  linkage = `PASS (${count} notes)`;
}
console.log(`notes ${n} receipt-disclosures ${disclosures} poseidon-linkage ${linkage}`);
console.log('PASS');
