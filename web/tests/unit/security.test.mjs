// SPDX-License-Identifier: AGPL-3.0-or-later
// Web wallet security hardening unit tests:
// - SDH-02: fail-closed BUILD.features vs. SRI-pinned WASM profile.build_features
// - SDH-03: sealed vault v2 AAD authentication, monotonic seq anti-rollback,
//   cross-wallet swap rejection, downgrade rejection, and multi-wallet compatibility.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { verifyBuildFeatures } from "../../src/lib/build.js";
import { SlotFile } from "../../src/lib/storage.js";
import {
  VAULT_ENVELOPE_VERSION,
  addressCommitment,
  emptyAnchor,
  encodeAnchorBytes,
  indexAad,
  mergeAnchors,
  nextIndexSeq,
  nextVaultSeq,
  parseAnchorBytes,
  vaultAad,
  verifyIndexEnvelope,
  verifyUnlockedAddress,
  verifyVaultEnvelope,
} from "../../src/lib/vault.js";

const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");
const sha256Bytes = (b) => new Uint8Array(createHash("sha256").update(b).digest());

const ADDR_A = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const ADDR_B = "4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo";
const ID_A = "w-00000000000000aa";
const ID_B = "w-00000000000000bb";

class MemHandle {
  constructor() {
    this.data = new Uint8Array(0);
  }
  getSize() {
    return this.data.byteLength;
  }
  read(buf, { at }) {
    const n = Math.max(0, Math.min(buf.byteLength, this.data.byteLength - at));
    buf.set(this.data.subarray(at, at + n));
    return n;
  }
  write(buf, { at }) {
    const end = at + buf.byteLength;
    if (end > this.data.byteLength) {
      const grown = new Uint8Array(end);
      grown.set(this.data);
      this.data = grown;
    }
    this.data.set(buf, at);
    return buf.byteLength;
  }
  truncate(n) {
    this.data = n <= this.data.byteLength ? this.data.slice(0, n) : new Uint8Array(n);
  }
  flush() {}
}

async function sealV2(key, plaintext, seq, address) {
  const commit = addressCommitment(address, sha256Hex);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const aad = vaultAad(seq, commit);
  const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plaintext));
  return { v: VAULT_ENVELOPE_VERSION, vault_seq: seq, address_commitment: commit, iv, ct };
}

async function openV2(key, rec, walletId, anchor) {
  const meta = verifyVaultEnvelope(rec, walletId, anchor);
  const alg = meta.aad ? { name: "AES-GCM", iv: rec.iv, additionalData: meta.aad } : { name: "AES-GCM", iv: rec.iv };
  const pt = new Uint8Array(await webcrypto.subtle.decrypt(alg, key, rec.ct));
  return { pt, meta };
}

// ----------------------------------------------------------------- SDH-02 --

test("SDH-02: matching BUILD.features and WASM profile.build_features succeed", () => {
  assert.equal(verifyBuildFeatures("none", "none"), false);
  assert.equal(verifyBuildFeatures("e2e-local", "e2e-local"), true);
});

test("SDH-02: mismatched or missing build features fail closed with FATAL_BUILD_MISMATCH", () => {
  assert.throws(() => verifyBuildFeatures("e2e-local", "none"), /^Error: FATAL_BUILD_MISMATCH: js=e2e-local wasm=none$/);
  assert.throws(() => verifyBuildFeatures("none", "e2e-local"), /^Error: FATAL_BUILD_MISMATCH: js=none wasm=e2e-local$/);
  assert.throws(() => verifyBuildFeatures("__PARNOTE_FEATURES__", "none"), /^Error: FATAL_BUILD_MISMATCH: /);
  assert.throws(() => verifyBuildFeatures("", "none"), /^Error: FATAL_BUILD_MISMATCH: /);
  assert.throws(() => verifyBuildFeatures("none", undefined), /^Error: FATAL_BUILD_MISMATCH: /);
  assert.throws(() => verifyBuildFeatures("none", ""), /^Error: FATAL_BUILD_MISMATCH: /);
});

// ----------------------------------------------------------------- SDH-03 --

test("SDH-03: v2 vault envelope authenticates seq + address commitment and rejects rollback", async () => {
  const key = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const sf = new SlotFile("vault-anchor.bin", new MemHandle(), new MemHandle(), sha256Bytes);
  const pt1 = new TextEncoder().encode("sealed-wallet-gen-1");
  const pt2 = new TextEncoder().encode("sealed-wallet-gen-2");

  // Save generation 1.
  let anchor = parseAnchorBytes(sf.load());
  const seq1 = nextVaultSeq(anchor, ID_A);
  assert.equal(seq1, 1);
  const rec1 = await sealV2(key, pt1, seq1, ADDR_A);
  anchor.wallets[ID_A] = { vault_seq: seq1, address_commitment: rec1.address_commitment };
  sf.write(encodeAnchorBytes(anchor));

  // Unlock generation 1 succeeds.
  const opened1 = await openV2(key, rec1, ID_A, parseAnchorBytes(sf.load()));
  assert.deepEqual(opened1.pt, pt1);
  verifyUnlockedAddress(ADDR_A, opened1.meta, { id: ID_A, address: ADDR_A }, ID_A, parseAnchorBytes(sf.load()), sha256Hex);

  // Save generation 2 and advance OPFS SlotFile anchor.
  anchor = parseAnchorBytes(sf.load());
  const seq2 = nextVaultSeq(anchor, ID_A);
  assert.equal(seq2, 2);
  const rec2 = await sealV2(key, pt2, seq2, ADDR_A);
  anchor.wallets[ID_A] = { vault_seq: seq2, address_commitment: rec2.address_commitment };
  sf.write(encodeAnchorBytes(anchor));

  // Unlock generation 2 succeeds.
  const latestAnchor = parseAnchorBytes(sf.load());
  const opened2 = await openV2(key, rec2, ID_A, latestAnchor);
  assert.deepEqual(opened2.pt, pt2);

  // Replaying the captured generation 1 record fails closed.
  assert.throws(
    () => verifyVaultEnvelope(rec1, ID_A, latestAnchor),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: vault sequence 1 is older than anchor sequence 2/,
  );

  // Forging vault_seq=2 on the generation 1 ciphertext fails AES-GCM AAD verification.
  const forged = { ...rec1, vault_seq: 2 };
  await assert.rejects(() => openV2(key, forged, ID_A, latestAnchor));

  // Downgrading to an unversioned v1 record fails closed.
  const v1Downgrade = { iv: rec1.iv, ct: rec1.ct };
  assert.throws(
    () => verifyVaultEnvelope(v1Downgrade, ID_A, latestAnchor),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: unversioned vault record cannot replace a versioned vault/,
  );
});

test("SDH-03: cross-wallet swap and index rollback fail closed across multi-wallet layout", async () => {
  const key = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const anchor = emptyAnchor();

  // Two wallets coexist independently in the anchor.
  const recA = await sealV2(key, new TextEncoder().encode("wallet-a"), 1, ADDR_A);
  const recB = await sealV2(key, new TextEncoder().encode("wallet-b"), 1, ADDR_B);
  anchor.wallets[ID_A] = { vault_seq: 1, address_commitment: recA.address_commitment };
  anchor.wallets[ID_B] = { vault_seq: 1, address_commitment: recB.address_commitment };
  anchor.index_seq = 2;

  // Swapping wallet B's valid v2 record into wallet A's slot fails closed.
  assert.throws(
    () => verifyVaultEnvelope(recB, ID_A, anchor),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: vault address commitment does not match/,
  );

  // Even without an anchor entry, unlocked address mismatch against the index fails closed.
  const metaB = verifyVaultEnvelope(recB, "main", emptyAnchor());
  assert.throws(
    () => verifyUnlockedAddress(ADDR_B, metaB, { id: ID_A, address: ADDR_A }, "main", emptyAnchor(), sha256Hex),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: unlocked wallet address does not match the wallet index/,
  );

  // Index rollback (seq 1 when anchor is at 2) and downgrade (v1) fail closed.
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const idx1 = {
    v: VAULT_ENVELOPE_VERSION,
    vault_seq: 1,
    iv,
    ct: new Uint8Array(await webcrypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: indexAad(1) }, key, new Uint8Array(4))),
  };
  assert.throws(
    () => verifyIndexEnvelope(idx1, anchor),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: wallet index sequence 1 is older than anchor sequence 2/,
  );
  assert.throws(
    () => verifyIndexEnvelope({ iv, ct: idx1.ct }, anchor),
    /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: unversioned wallet index cannot replace a versioned index/,
  );

  // Valid current index passes.
  const idx2 = { ...idx1, vault_seq: 2 };
  assert.equal(verifyIndexEnvelope(idx2, anchor).vault_seq, 2);
  assert.equal(nextIndexSeq(anchor), 3);
});

test("SDH-03: mergeAnchors takes monotonic high-water mark and rejects conflicting commitments", () => {
  const cA = addressCommitment(ADDR_A, sha256Hex);
  const cB = addressCommitment(ADDR_B, sha256Hex);
  const opfs = { v: 1, index_seq: 3, wallets: { [ID_A]: { vault_seq: 2, address_commitment: cA } } };
  const meta = {
    v: 1,
    index_seq: 1,
    wallets: {
      [ID_A]: { vault_seq: 1, address_commitment: cA },
      [ID_B]: { vault_seq: 4, address_commitment: cB },
    },
  };
  const merged = mergeAnchors(opfs, meta);
  assert.equal(merged.index_seq, 3);
  assert.equal(merged.wallets[ID_A].vault_seq, 2);
  assert.equal(merged.wallets[ID_B].vault_seq, 4);

  const conflict = { v: 1, index_seq: 3, wallets: { [ID_A]: { vault_seq: 2, address_commitment: cB } } };
  assert.throws(() => mergeAnchors(opfs, conflict), /^Error: VAULT_ROLLBACK_OR_SWAP_DETECTED: conflicting address commitments/);
});
