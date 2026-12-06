// SPDX-License-Identifier: AGPL-3.0-or-later
// The wallet index of the multi-wallet vault (pure functions, no I/O).
//
// IndexedDB store `vault` holds one sealed vault record per wallet, keyed by
// the wallet id, and one `index` record (wrapped by the device key like
// every vault record) listing the wallets: id, name, Solana address, kind,
// creation time and whether the Step 2 backup was confirmed. Builds before
// the multi-wallet vault stored a single record under the key `main`: that
// record keeps its key and is adopted as a wallet whose address and kind are
// learned at its first unlock.

export const LEGACY_ID = "main";
export const MAX_WALLETS = 20;
export const MAX_NAME_CHARS = 40;
export const INDEX_VERSION = 1;
const ID_RE = /^w-[0-9a-f]{16}$/;
const ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/** `true` for a vault store key that holds a wallet record. */
export function isWalletKey(key) {
  return key === LEGACY_ID || (typeof key === "string" && ID_RE.test(key));
}

/** A fresh wallet id (`w-` and 16 lowercase hex characters). */
export function newWalletId(random = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  return `w-${[...random(8)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** A display name: trimmed, inner whitespace collapsed, control and
 *  bidirectional-override characters removed, at most 40 characters.
 *  Returns `null` for an empty result. */
export function cleanName(v) {
  const s = String(v === undefined || v === null ? "" : v)
    .replace(/\s+/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!s) return null;
  return [...s].slice(0, MAX_NAME_CHARS).join("");
}

/** The first free default name, `Wallet 1`, `Wallet 2`, ... */
export function defaultName(wallets) {
  const taken = new Set(wallets.map((w) => w.name));
  for (let i = wallets.length + 1; ; i++) if (!taken.has(`Wallet ${i}`)) return `Wallet ${i}`;
}

function cleanEntry(e) {
  if (!e || typeof e !== "object" || !isWalletKey(e.id)) return null;
  return {
    id: e.id,
    name: cleanName(e.name) || "Wallet",
    address: typeof e.address === "string" && ADDRESS_RE.test(e.address) ? e.address : null,
    kind: e.kind === "mnemonic" || e.kind === "external" ? e.kind : null,
    created_at: Number.isSafeInteger(e.created_at) ? e.created_at : null,
    backed_up: e.backed_up === true ? true : e.backed_up === false ? false : null,
  };
}

/** Reconciles a stored index (or `null`) with the wallet keys that really
 *  exist in the vault store: entries without a record are dropped, records
 *  without an entry (the legacy `main` record, or a record whose index
 *  write was lost) are adopted, duplicates are removed, and `last_used`
 *  always names an existing wallet (or `null`). */
export function reconcileIndex(raw, storeKeys) {
  const keys = new Set([...storeKeys].filter(isWalletKey));
  const seen = new Set();
  const wallets = [];
  const list = raw && typeof raw === "object" && Array.isArray(raw.wallets) ? raw.wallets : [];
  for (const e of list) {
    const c = cleanEntry(e);
    if (!c || !keys.has(c.id) || seen.has(c.id)) continue;
    seen.add(c.id);
    wallets.push(c);
  }
  // Adopted records keep a stable order: the legacy record first, then by key.
  const orphans = [...keys].filter((k) => !seen.has(k)).sort((a, b) => (a === LEGACY_ID ? -1 : b === LEGACY_ID ? 1 : a < b ? -1 : 1));
  for (const id of orphans) {
    wallets.push({ id, name: defaultName(wallets), address: null, kind: null, created_at: null, backed_up: null });
  }
  const last = raw && typeof raw === "object" && wallets.some((w) => w.id === raw.last_used) ? raw.last_used : null;
  return { version: INDEX_VERSION, wallets, last_used: last || (wallets[0] ? wallets[0].id : null) };
}

/** The wallet to unlock when the page names none: the last used one. */
export function pickWallet(index, id) {
  if (id !== undefined && id !== null && id !== "") {
    const w = index.wallets.find((x) => x.id === id);
    if (!w) throw new Error("NO_VAULT: that wallet is not saved in this browser");
    return w;
  }
  const w = index.wallets.find((x) => x.id === index.last_used) || index.wallets[0];
  if (!w) throw new Error("NO_VAULT: no wallet is saved in this browser");
  return w;
}

/** A wallet with this Solana address that is already saved, or `null`. */
export function findByAddress(index, address) {
  return index.wallets.find((w) => w.address && w.address === address) || null;
}

/** The public view of the index for the page (no secret is in it). */
export function publicIndex(index) {
  return {
    wallets: index.wallets.map((w) => ({ ...w })),
    last_used: index.last_used,
  };
}
