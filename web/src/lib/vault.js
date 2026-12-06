// SPDX-License-Identifier: AGPL-3.0-or-later
// Sealed vault anti-rollback and address-commitment helpers (wallet Worker
// only; pure functions, no I/O).
//
// Each v2 vault record binds `{ v: 2, vault_seq, address_commitment }` as
// AES-GCM Additional Authenticated Data (AAD), and the multi-wallet index
// binds `{ v: 2, vault_seq }` as AAD. A monotonic high-water anchor is
// mirrored to OPFS (`SlotFile("vault-anchor.bin")`) and IndexedDB `meta`, so
// replaying an older vault or index record, downgrading to an unversioned v1
// record, or swapping another wallet's ciphertext fails closed with
// `VAULT_ROLLBACK_OR_SWAP_DETECTED`.

export const VAULT_ENVELOPE_VERSION = 2;
export const ANCHOR_VERSION = 1;
export const VAULT_ANCHOR_SLOT = "vault-anchor.bin";
export const VAULT_ANCHOR_META_KEY = "vault-anchor";

const HEX64_RE = /^[0-9a-f]{64}$/;
const enc = new TextEncoder();
const dec = new TextDecoder();

/** SHA-256 commitment to a wallet's Solana address (domain-separated). */
export function addressCommitment(solanaAddress, sha256Hex) {
  if (typeof solanaAddress !== "string" || !solanaAddress) {
    throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: missing wallet address for commitment");
  }
  return sha256Hex(enc.encode(`parnote-wallet-id-v1:${solanaAddress}`));
}

/** AES-GCM AAD for a v2 sealed vault record. */
export function vaultAad(vaultSeq, addressCommit) {
  return enc.encode(`parnote-vault-v2:${vaultSeq}:${addressCommit}`);
}

/** AES-GCM AAD for a v2 wallet index record. */
export function indexAad(indexSeq) {
  return enc.encode(`parnote-index-v2:${indexSeq}`);
}

export function emptyAnchor() {
  return { v: ANCHOR_VERSION, index_seq: 0, wallets: {} };
}

function validateAnchor(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("STATE_CORRUPT: vault anchor is not an object");
  }
  if (obj.v !== ANCHOR_VERSION) {
    throw new Error(`STATE_CORRUPT: unsupported vault anchor version ${String(obj.v)}`);
  }
  if (!Number.isSafeInteger(obj.index_seq) || obj.index_seq < 0) {
    throw new Error("STATE_CORRUPT: vault anchor index_seq is invalid");
  }
  if (!obj.wallets || typeof obj.wallets !== "object" || Array.isArray(obj.wallets)) {
    throw new Error("STATE_CORRUPT: vault anchor wallets map is invalid");
  }
  const wallets = {};
  for (const [id, entry] of Object.entries(obj.wallets)) {
    if (
      !entry ||
      typeof entry !== "object" ||
      !Number.isSafeInteger(entry.vault_seq) ||
      entry.vault_seq < 1 ||
      typeof entry.address_commitment !== "string" ||
      !HEX64_RE.test(entry.address_commitment)
    ) {
      throw new Error(`STATE_CORRUPT: vault anchor entry for ${id} is invalid`);
    }
    wallets[id] = { vault_seq: entry.vault_seq, address_commitment: entry.address_commitment };
  }
  return { v: ANCHOR_VERSION, index_seq: obj.index_seq, wallets };
}

export function parseAnchorBytes(bytes) {
  if (bytes === null || bytes === undefined) return emptyAnchor();
  let parsed;
  try {
    parsed = JSON.parse(dec.decode(bytes));
  } catch (_) {
    throw new Error("STATE_CORRUPT: vault anchor is not valid JSON");
  }
  return validateAnchor(parsed);
}

export function parseAnchorObject(obj) {
  if (obj === null || obj === undefined) return emptyAnchor();
  return validateAnchor(obj);
}

export function encodeAnchorBytes(anchor) {
  return enc.encode(JSON.stringify(validateAnchor(anchor)));
}

/** Merges two anchors (OPFS and IndexedDB `meta`) by taking the monotonic
 *  high-water sequence for each wallet and the index; fails closed on any
 *  conflicting address commitment for the same wallet id. */
export function mergeAnchors(a, b) {
  const left = a ? validateAnchor(a) : emptyAnchor();
  const right = b ? validateAnchor(b) : emptyAnchor();
  const wallets = {};
  const ids = new Set([...Object.keys(left.wallets), ...Object.keys(right.wallets)]);
  for (const id of ids) {
    const l = left.wallets[id];
    const r = right.wallets[id];
    if (l && r) {
      if (l.address_commitment !== r.address_commitment) {
        throw new Error(`VAULT_ROLLBACK_OR_SWAP_DETECTED: conflicting address commitments for wallet ${id}`);
      }
      wallets[id] = {
        vault_seq: Math.max(l.vault_seq, r.vault_seq),
        address_commitment: l.address_commitment,
      };
    } else {
      wallets[id] = { ...(l || r) };
    }
  }
  return {
    v: ANCHOR_VERSION,
    index_seq: Math.max(left.index_seq, right.index_seq),
    wallets,
  };
}

export function nextVaultSeq(anchor, walletId) {
  const cur = anchor.wallets[walletId] ? anchor.wallets[walletId].vault_seq : 0;
  return cur + 1;
}

export function nextIndexSeq(anchor) {
  return (anchor.index_seq || 0) + 1;
}

/** Validates a stored vault record header against the persisted anchor and
 *  returns its expected AES-GCM AAD (`null` only for an unpinned legacy v1
 *  record). Throws `VAULT_ROLLBACK_OR_SWAP_DETECTED` on rollback, swap, or
 *  downgrade. */
export function verifyVaultEnvelope(rec, walletId, anchor) {
  if (!rec || typeof rec !== "object" || !rec.iv || !rec.ct) {
    throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: malformed vault record");
  }
  const pinned = anchor.wallets[walletId] || null;
  if (rec.v === VAULT_ENVELOPE_VERSION) {
    if (
      !Number.isSafeInteger(rec.vault_seq) ||
      rec.vault_seq < 1 ||
      typeof rec.address_commitment !== "string" ||
      !HEX64_RE.test(rec.address_commitment)
    ) {
      throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: malformed v2 vault envelope header");
    }
    if (pinned) {
      if (pinned.address_commitment !== rec.address_commitment) {
        throw new Error(
          "VAULT_ROLLBACK_OR_SWAP_DETECTED: vault address commitment does not match the persisted anchor; recover from your recovery phrase",
        );
      }
      if (rec.vault_seq < pinned.vault_seq) {
        throw new Error(
          `VAULT_ROLLBACK_OR_SWAP_DETECTED: vault sequence ${rec.vault_seq} is older than anchor sequence ${pinned.vault_seq}; recover from your recovery phrase`,
        );
      }
    }
    return {
      version: VAULT_ENVELOPE_VERSION,
      vault_seq: rec.vault_seq,
      address_commitment: rec.address_commitment,
      aad: vaultAad(rec.vault_seq, rec.address_commitment),
    };
  }
  if (rec.v !== undefined) {
    throw new Error(`VAULT_ROLLBACK_OR_SWAP_DETECTED: unsupported vault envelope version ${String(rec.v)}`);
  }
  if (pinned) {
    throw new Error(
      "VAULT_ROLLBACK_OR_SWAP_DETECTED: unversioned vault record cannot replace a versioned vault; recover from your recovery phrase",
    );
  }
  return { version: 1, vault_seq: 0, address_commitment: null, aad: null };
}

/** Verifies that the decrypted wallet's Solana address matches the
 *  authenticated v2 envelope, the wallet index entry (if known), and the
 *  persisted anchor (if present). */
export function verifyUnlockedAddress(solanaAddress, envMeta, indexEntry, walletId, anchor, sha256Hex) {
  const commit = addressCommitment(solanaAddress, sha256Hex);
  if (envMeta.version === VAULT_ENVELOPE_VERSION && envMeta.address_commitment !== commit) {
    throw new Error(
      "VAULT_ROLLBACK_OR_SWAP_DETECTED: unlocked wallet address does not match the authenticated vault envelope; recover from your recovery phrase",
    );
  }
  if (indexEntry && indexEntry.address && indexEntry.address !== solanaAddress) {
    throw new Error(
      "VAULT_ROLLBACK_OR_SWAP_DETECTED: unlocked wallet address does not match the wallet index; recover from your recovery phrase",
    );
  }
  const pinned = anchor.wallets[walletId] || null;
  if (pinned && pinned.address_commitment !== commit) {
    throw new Error(
      "VAULT_ROLLBACK_OR_SWAP_DETECTED: unlocked wallet address does not match the persisted anchor; recover from your recovery phrase",
    );
  }
  return commit;
}

/** Validates a stored wallet index record header against the persisted anchor
 *  and returns its expected AES-GCM AAD (`null` only for an unpinned legacy v1
 *  index record). */
export function verifyIndexEnvelope(rec, anchor) {
  if (!rec || typeof rec !== "object" || !rec.iv || !rec.ct) {
    throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: malformed wallet index record");
  }
  if (rec.v === VAULT_ENVELOPE_VERSION) {
    if (!Number.isSafeInteger(rec.vault_seq) || rec.vault_seq < 1) {
      throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: malformed v2 wallet index header");
    }
    if (anchor.index_seq > 0 && rec.vault_seq < anchor.index_seq) {
      throw new Error(
        `VAULT_ROLLBACK_OR_SWAP_DETECTED: wallet index sequence ${rec.vault_seq} is older than anchor sequence ${anchor.index_seq}`,
      );
    }
    return {
      version: VAULT_ENVELOPE_VERSION,
      vault_seq: rec.vault_seq,
      aad: indexAad(rec.vault_seq),
    };
  }
  if (rec.v !== undefined) {
    throw new Error(`VAULT_ROLLBACK_OR_SWAP_DETECTED: unsupported wallet index version ${String(rec.v)}`);
  }
  if (anchor.index_seq > 0) {
    throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: unversioned wallet index cannot replace a versioned index");
  }
  return { version: 1, vault_seq: 0, aad: null };
}
