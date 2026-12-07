// SPDX-License-Identifier: AGPL-3.0-or-later
// Sealed vault anti-rollback and address-commitment helpers (wallet Worker
// only). Pure functions, plus `createVaultStore`, which orders the vault and
// anchor writes over I/O the caller injects (unit-tested with doubles).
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

function anchorCovers(a, b) {
  if (a.index_seq < b.index_seq) return false;
  for (const [id, e] of Object.entries(b.wallets)) {
    const x = a.wallets[id];
    if (!x || x.vault_seq < e.vault_seq || x.address_commitment !== e.address_commitment) return false;
  }
  return true;
}

/** Vault storage over injected I/O (the Worker passes IndexedDB, OPFS and
 *  WebCrypto; the unit tests pass in-memory doubles). `io`:
 *
 *    writer()                  this tab holds the write locks;
 *    readOpfsAnchor()          the OPFS anchor bytes, or null;
 *    opfsSlot()                the writable OPFS `SlotFile` of the anchor
 *                              (synchronous `load()` / `write(bytes)`), or
 *                              null when this tab cannot write OPFS;
 *    readMetaAnchor()          the IndexedDB `meta` anchor object, or null;
 *    vaultGet(key), vaultKeys()
 *    commit(entries, anchor)   puts every `[key, record]` of `entries` into
 *                              the `vault` store and `anchor` into `meta`
 *                              in ONE strict-durability transaction (both
 *                              or neither), then reads them back;
 *    wrap(bytes, aad), unwrap(rec, aad), sha256Hex(bytes)
 *    reconcileIndex(raw, keys), isWalletKey(key), pickWallet(index, id)
 *
 *  Write order: the IndexedDB transaction (records and `meta` anchor) is
 *  committed FIRST and the OPFS anchor is written SECOND. A crash between
 *  the two leaves the OPFS anchor stale by one step, which `loadAnchor()`
 *  tolerates: the two copies are merged by high-water mark, so the newer
 *  `meta` anchor and the records committed with it agree. The opposite
 *  order could leave an anchor that is ahead of the stored records, a
 *  permanent false rollback alarm. A writer tab repairs a stale OPFS copy
 *  on the next load. */
export function createVaultStore(io) {
  const clone = (a) => validateAnchor(a);

  /** Merges the OPFS copy with `anchor` and writes the result back, with no
   *  await between the read and the write, so the OPFS copy never moves
   *  backwards even when two operations interleave. */
  async function writeOpfsAnchor(anchor) {
    const sf = await io.opfsSlot();
    if (!sf) return;
    const cur = parseAnchorBytes(sf.load());
    if (anchorCovers(cur, anchor)) return;
    sf.write(encodeAnchorBytes(mergeAnchors(cur, anchor)));
  }

  async function loadAnchor() {
    const opfsAnchor = parseAnchorBytes(await io.readOpfsAnchor());
    const metaAnchor = parseAnchorObject(await io.readMetaAnchor());
    const merged = mergeAnchors(opfsAnchor, metaAnchor);
    if (io.writer() && !anchorCovers(opfsAnchor, merged)) {
      try {
        await writeOpfsAnchor(merged);
      } catch (_) {
        /* best effort: the merged anchor is used either way */
      }
    }
    return merged;
  }

  /** IndexedDB (records + `meta` anchor, one transaction) first, OPFS
   *  second. Returns the anchor now in force. */
  async function commit(entries, anchor) {
    const next = clone(anchor);
    await io.commit(entries, next);
    await writeOpfsAnchor(next);
    return next;
  }

  async function indexRecord(index, seq) {
    const wrapped = await io.wrap(enc.encode(JSON.stringify(index)), indexAad(seq));
    return { v: VAULT_ENVELOPE_VERSION, vault_seq: seq, ...wrapped };
  }

  /** The wallet index, reconciled with the wallet records that really exist.
   *  Fails closed when the anchor records an index that is missing while
   *  wallet records exist, or when a v2 index does not authenticate. Only an unversioned legacy index that
   *  cannot be read is rebuilt from the records. */
  async function loadIndex(anchorArg) {
    const anchor = anchorArg || (await loadAnchor());
    const keys = await io.vaultKeys();
    let raw = null;
    if (keys.includes("index")) {
      const rec = await io.vaultGet("index");
      const env = verifyIndexEnvelope(rec, anchor);
      try {
        raw = JSON.parse(dec.decode(await io.unwrap(rec, env.aad)));
      } catch (_) {
        if (env.version === VAULT_ENVELOPE_VERSION) {
          throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: wallet index authentication failed; recover from your recovery phrase");
        }
        raw = null;
      }
    } else if (anchor.index_seq > 0 && keys.some((k) => io.isWalletKey(k))) {
      // Wallet records without the index the anchor records: an index was
      // deleted (or rolled back to none) to hide or swap records. A store
      // without any wallet record (site data cleared while the OPFS anchor
      // survived) holds nothing to roll back to and loads as empty, so the
      // wallet can still be restored from its recovery phrase.
      throw new Error(
        `VAULT_ROLLBACK_OR_SWAP_DETECTED: the wallet index is missing but the anchor records index sequence ${anchor.index_seq}; recover from your recovery phrase`,
      );
    }
    return io.reconcileIndex(raw, keys);
  }

  async function saveIndex(index, anchorArg) {
    const anchor = clone(anchorArg || (await loadAnchor()));
    const seq = nextIndexSeq(anchor);
    const rec = await indexRecord(index, seq);
    anchor.index_seq = seq;
    return commit([["index", rec]], anchor);
  }

  /** A new wallet record (v2 envelope), the index listing it and the anchor
   *  pinning both, in one IndexedDB transaction. */
  async function saveNewWallet(index, id, sealed, address) {
    const anchor = clone(await loadAnchor());
    const walletSeq = nextVaultSeq(anchor, id);
    const idxSeq = nextIndexSeq(anchor);
    const commitment = addressCommitment(address, io.sha256Hex);
    const wrapped = await io.wrap(sealed, vaultAad(walletSeq, commitment));
    const rec = { v: VAULT_ENVELOPE_VERSION, vault_seq: walletSeq, address_commitment: commitment, ...wrapped };
    const idxRec = await indexRecord(index, idxSeq);
    anchor.index_seq = idxSeq;
    anchor.wallets[id] = { vault_seq: walletSeq, address_commitment: commitment };
    return commit(
      [
        [id, rec],
        ["index", idxRec],
      ],
      anchor,
    );
  }

  async function loadVault(id, anchorArg) {
    if (!io.isWalletKey(id)) throw new Error("NO_VAULT: that wallet is not saved in this browser");
    const rec = await io.vaultGet(id);
    if (!rec) return null;
    const anchor = anchorArg || (await loadAnchor());
    const meta = verifyVaultEnvelope(rec, id, anchor);
    let bytes;
    try {
      bytes = await io.unwrap(rec, meta.aad);
    } catch (e) {
      if (meta.version === VAULT_ENVELOPE_VERSION) {
        throw new Error("VAULT_ROLLBACK_OR_SWAP_DETECTED: vault envelope authentication failed; recover from your recovery phrase");
      }
      throw e;
    }
    return { bytes, meta };
  }

  /** Unlocks one saved wallet. `open(bytes)` opens the sealed vault (the
   *  password check) and returns `{ address, kind }`; it may throw.
   *
   *  In the writer tab, a legacy unversioned v1 record is re-wrapped as a v2
   *  record (`vaultAad(1, commitment)`) and written together with the
   *  anchor entry that pins it, in one IndexedDB transaction: the anchor
   *  never pins a wallet whose stored record is still v1 (that would refuse
   *  the record at the next unlock). A reader tab writes nothing, so its v1
   *  record stays unpinned. Storage failures here never fail the unlock.
   *  Returns `{ entry, index, anchor, upgraded, persisted }`. */
  async function unlock(walletId, open) {
    let anchor = await loadAnchor();
    const index = await loadIndex(anchor);
    const entry = io.pickWallet(index, walletId);
    const loaded = await loadVault(entry.id, anchor);
    if (!loaded) throw new Error("NO_VAULT: no wallet is saved in this browser");
    const { address, kind } = open(loaded.bytes);
    const commitment = verifyUnlockedAddress(address, loaded.meta, entry, entry.id, anchor, io.sha256Hex);
    // A legacy record learns its address and kind at its first unlock.
    const changed = entry.address !== address || entry.kind !== kind || index.last_used !== entry.id;
    entry.address = address;
    entry.kind = kind;
    index.last_used = entry.id;
    let upgraded = false;
    let persisted = false;
    if (io.writer()) {
      const next = clone(anchor);
      const entries = [];
      const legacy = loaded.meta.version !== VAULT_ENVELOPE_VERSION;
      if (legacy) {
        const seq = nextVaultSeq(next, entry.id);
        const wrapped = await io.wrap(loaded.bytes, vaultAad(seq, commitment));
        entries.push([entry.id, { v: VAULT_ENVELOPE_VERSION, vault_seq: seq, address_commitment: commitment, ...wrapped }]);
        next.wallets[entry.id] = { vault_seq: seq, address_commitment: commitment };
      } else if (!next.wallets[entry.id]) {
        next.wallets[entry.id] = { vault_seq: loaded.meta.vault_seq, address_commitment: commitment };
      }
      if (changed) {
        const seq = nextIndexSeq(next);
        entries.push(["index", await indexRecord(index, seq)]);
        next.index_seq = seq;
      }
      if (entries.length || !anchor.wallets[entry.id]) {
        try {
          anchor = await commit(entries, next);
          upgraded = legacy;
          persisted = true;
        } catch (_) {
          /* the index and the upgrade are conveniences: the unlock stands,
             and a failed transaction left the v1 record unpinned */
        }
      }
    }
    return { entry, index, anchor, upgraded, persisted };
  }

  return { loadAnchor, loadIndex, saveIndex, saveNewWallet, loadVault, unlock, commit };
}
