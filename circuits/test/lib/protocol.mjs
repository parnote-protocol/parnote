// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Test-only JavaScript reference for the Parnote v3 encodings the circuit
// depends on (PROTOCOL_POOL.md Sections 2, 6, 7.1, 9, 13). Every function is
// checked against spec/vectors/v3_test_vectors.json in test/vectors.test.mjs
// before the transact tests rely on it.

import { createHash } from "node:crypto";
import { poseidon, R_BN254 } from "../../scripts/lib/poseidon.mjs";

export { poseidon, R_BN254 };

export const TREE_DEPTH = 32;
export const U64_MAX = (1n << 64n) - 1n;
export const CT_LEN = 89;

export const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

export const hexToBigInt = (hex) => BigInt("0x" + (hex.length ? hex : "0"));
export const bigIntToHex32 = (x) => x.toString(16).padStart(64, "0");
export const bytesToBigInt = (buf) => hexToBigInt(Buffer.from(buf).toString("hex"));

export function u64le(x) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(x));
  return b;
}

// Section 2.1: DOMAIN_X = BigEndian(SHA256(tag)) mod r.
export function domainFromTag(tag) {
  return bytesToBigInt(sha256(Buffer.from(tag, "ascii"))) % R_BN254;
}

export const DOMAIN_PK = domainFromTag("parnote-pk-v3");
export const DOMAIN_CM = domainFromTag("parnote-cm-v3");
export const DOMAIN_REAL_NF = domainFromTag("parnote-real-nf-v3");
export const DOMAIN_DUMMY_NF = domainFromTag("parnote-dummy-nf-v3");

// Section 2.2.
export function truncate248(digest) {
  const d = Buffer.from(digest);
  if (d.length !== 32) throw new Error("digest must be 32 bytes");
  return Buffer.concat([Buffer.from([0]), d.subarray(0, 31)]);
}

// Section 7.1.
export function packAmounts(publicIn, publicOut, fee) {
  return BigInt(publicIn) + (BigInt(publicOut) << 64n) + (BigInt(fee) << 128n);
}

// Section 6. Raw keys are given; the conditional zeroing rule is applied here.
export function extHashPreimage({
  programId,
  flags,
  depositor,
  recipient,
  feeRecipient,
  adapterDataHash,
  publicIn,
  publicOut,
  fee,
  ct0,
  ct1,
}) {
  const zero = Buffer.alloc(32);
  const key = (b) => {
    const k = Buffer.from(b);
    if (k.length !== 32) throw new Error("keys and hashes must be 32 bytes");
    return k;
  };
  if (Buffer.from(ct0).length !== CT_LEN || Buffer.from(ct1).length !== CT_LEN) {
    throw new Error("ciphertexts must be exactly 89 bytes");
  }
  const ctHash = sha256(Buffer.from("parnote-ct-v3", "ascii"), Buffer.from(ct0), Buffer.from(ct1));
  const preimage = Buffer.concat([
    Buffer.from("parnote-ext-v3", "ascii"),
    key(programId),
    Buffer.from([flags]),
    BigInt(publicIn) > 0n ? key(depositor) : zero,
    BigInt(publicOut) > 0n ? key(recipient) : zero,
    flags & 0x01 ? key(feeRecipient) : zero,
    flags & 0x02 ? key(adapterDataHash) : zero,
    u64le(publicIn),
    u64le(publicOut),
    u64le(fee),
    ctHash,
  ]);
  return { preimage, ctHash };
}

export function extHash(params) {
  const { preimage, ctHash } = extHashPreimage(params);
  const full = sha256(preimage);
  const truncated = truncate248(full);
  return { preimage, ctHash, full, truncated, value: bytesToBigInt(truncated) };
}

// Section 13 item 2 and item 4.
export const ownerPk = (sk) => poseidon([DOMAIN_PK, sk]);
export const noteCommitment = (amount, pk, blind) => poseidon([DOMAIN_CM, amount, pk, blind]);
export const realNullifier = (sk, cm, leafIndex) => poseidon([DOMAIN_REAL_NF, sk, cm, leafIndex]);
export const dummyNullifier = (nonce) => poseidon([DOMAIN_DUMMY_NF, nonce]);

// Section 9: zeros[0] = 0, zeros[k + 1] = Poseidon(zeros[k], zeros[k]).
let zerosCache = null;
export function merkleZeros() {
  if (!zerosCache) {
    zerosCache = [0n];
    for (let k = 0; k < TREE_DEPTH; k++) zerosCache.push(poseidon([zerosCache[k], zerosCache[k]]));
  }
  return zerosCache;
}

// Sparse depth-32 tree: only non-empty nodes are stored.
export class SparseMerkleTree {
  constructor() {
    this.levels = Array.from({ length: TREE_DEPTH + 1 }, () => new Map());
  }

  get(level, index) {
    const v = this.levels[level].get(index);
    return v === undefined ? merkleZeros()[level] : v;
  }

  set(index, leaf) {
    let idx = BigInt(index);
    if (idx < 0n || idx >= 1n << BigInt(TREE_DEPTH)) throw new Error("leaf index out of range");
    this.levels[0].set(idx, leaf);
    for (let k = 0; k < TREE_DEPTH; k++) {
      const left = this.get(k, idx & ~1n);
      const right = this.get(k, idx | 1n);
      idx >>= 1n;
      this.levels[k + 1].set(idx, poseidon([left, right]));
    }
  }

  root() {
    return this.get(TREE_DEPTH, 0n);
  }

  path(index) {
    let idx = BigInt(index);
    const elements = [];
    for (let k = 0; k < TREE_DEPTH; k++) {
      elements.push(this.get(k, idx ^ 1n));
      idx >>= 1n;
    }
    return elements;
  }
}

// Section 9 incremental pair insert, exactly as the on-chain program runs it.
export class IncrementalPairTree {
  constructor() {
    const zeros = merkleZeros();
    this.filled = zeros.slice(0, TREE_DEPTH);
    this.nextLeafIndex = 0n;
    this.root = zeros[TREE_DEPTH];
  }

  insertPair(cm0, cm1) {
    if (this.nextLeafIndex % 2n !== 0n || this.nextLeafIndex >= 1n << BigInt(TREE_DEPTH)) {
      throw new Error("invalid next_leaf_index");
    }
    const zeros = merkleZeros();
    const leafIdx = this.nextLeafIndex;
    let node = poseidon([cm0, cm1]);
    let index = leafIdx >> 1n;
    for (let level = 1; level < TREE_DEPTH; level++) {
      if ((index & 1n) === 0n) {
        this.filled[level] = node;
        node = poseidon([node, zeros[level]]);
      } else {
        node = poseidon([this.filled[level], node]);
      }
      index >>= 1n;
    }
    this.root = node;
    this.nextLeafIndex += 2n;
    return { leafIdx, root: node };
  }
}
