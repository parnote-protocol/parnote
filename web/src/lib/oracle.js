// SPDX-License-Identifier: AGPL-3.0-or-later
// Oracle snapshot chain checks of the wallet Worker (`ORACLE_AND_MEMO.md`,
// `O-08`), free of the SDK and the network so they can be unit-tested: the
// Worker injects `verify` (the SDK's `verifyOracleSnapshot`, parsed) and
// `fetchSnapshot` (`GET /snapshot/{seq}` of the same oracle API).
//
// Against the last snapshot this Worker accepted (`prev`):
// - a lower sequence is a rollback and a different snapshot at the same
//   sequence is equivocation: both are rejected;
// - the next sequence must link through `prev_snapshot_sha256`;
// - a gap (Razzer R2 N1) is bridged when it is at most
//   `ORACLE_GAP_FETCH_MAX` snapshots wide: every missed snapshot is fetched
//   and verified as of its own signing time, each linking to the one before,
//   and the latest must link to the last of them. A link that does not hold
//   is a fork of the signed chain: the snapshot is rejected. When the gap
//   cannot be bridged (too wide, or a missed snapshot is unavailable) the
//   snapshot stays usable, so a wallet back after hours offline keeps
//   working, but it carries `unverified_gap: true` and a `chain_note`, so a
//   value-bearing decision can see that equivocation across the gap was not
//   ruled out.
//
// Every verified result carries the booleans `unverified_gap` and
// `chain_anchored` (`false` for the first snapshot this Worker accepted,
// which has nothing to link to).

/** Most missed snapshots fetched to bridge one gap (one snapshot every few
 *  minutes: about two hours of history). */
export const ORACLE_GAP_FETCH_MAX = 32;

/** The signing time of a raw snapshot document, or `null`. */
export function snapshotTimestamp(raw) {
  try {
    const t = JSON.parse(raw).payload.timestamp;
    return Number.isSafeInteger(t) ? t : null;
  } catch {
    return null;
  }
}

/** Verifies the missed snapshots `prev.sequence + 1 .. latestSeq - 1` in
 *  order, then `raw` against the last of them. Returns `{ v }` (bridged),
 *  `{ unverified: note }` (not bridged, not contradicted) or
 *  `{ error }` (the chain does not hold). */
export async function bridgeOracleGap({ raw, prev, latestSeq, now, verify, fetchSnapshot, max = ORACLE_GAP_FETCH_MAX }) {
  const missing = latestSeq - prev.sequence - 1;
  if (missing > max) {
    return { unverified: `sequences ${prev.sequence + 1} to ${latestSeq - 1} were not observed (${missing} snapshots, more than the ${max} the Worker fetches); hash-chain linkage not checked across the gap` };
  }
  let anchor = prev;
  for (let seq = prev.sequence + 1; seq < latestSeq; seq++) {
    let r;
    try {
      r = await fetchSnapshot(seq);
    } catch {
      return { unverified: `snapshot ${seq} could not be fetched; hash-chain linkage not checked across sequences ${prev.sequence + 1} to ${latestSeq - 1}` };
    }
    if (!r || !r.ok) {
      return { unverified: `snapshot ${seq} is unavailable (HTTP ${r ? r.status : "?"}); hash-chain linkage not checked across sequences ${prev.sequence + 1} to ${latestSeq - 1}` };
    }
    const ts = snapshotTimestamp(r.text);
    if (ts === null) return { error: `oracle chain broken across the gap: snapshot ${seq} is not a snapshot document` };
    // As of its own signing time: an older snapshot has expired by now, but
    // its signature, delegation, env, genesis and chain link still hold.
    const s = verify(r.text, anchor.sequence, anchor.sha, Math.min(ts, now));
    if (!s.verified) return { error: `oracle chain broken across the gap at sequence ${seq}: ${s.error}` };
    anchor = { sequence: s.sequence, sha: s.payload_sha256 };
  }
  const v = verify(raw, anchor.sequence, anchor.sha, now);
  if (!v.verified) return { error: `oracle chain broken across the gap at sequence ${latestSeq}: ${v.error}` };
  return { v: { ...v, gap_bridged: missing } };
}

/** The whole check of a `/latest` snapshot `raw` against `prev` (or `null`).
 *  Returns the verification result and the new anchor (`null` keeps the old). */
export async function checkOracleSnapshot({ raw, prev, now, verify, fetchSnapshot, max = ORACLE_GAP_FETCH_MAX }) {
  // Signature chain, env, genesis, TTL and expiry first (no anchor).
  let v = verify(raw, undefined, undefined, now);
  if (v.verified && prev) {
    if (v.sequence < prev.sequence) {
      v = { verified: false, error: `rollback: sequence ${v.sequence} is below the ${prev.sequence} already seen` };
    } else if (v.sequence === prev.sequence && v.payload_sha256 !== prev.sha) {
      v = { verified: false, error: `equivocation: two different snapshots claim sequence ${v.sequence}` };
    } else if (v.sequence === prev.sequence + 1) {
      // Contiguous: the prev_snapshot_sha256 hash chain must link.
      v = verify(raw, prev.sequence, prev.sha, now);
    } else if (v.sequence > prev.sequence + 1) {
      const g = await bridgeOracleGap({ raw, prev, latestSeq: v.sequence, now, verify, fetchSnapshot, max });
      if (g.error) v = { verified: false, error: g.error };
      else if (g.v) v = g.v;
      else v = { ...v, unverified_gap: true, chain_note: g.unverified };
    }
  }
  if (v.verified) v = { ...v, unverified_gap: v.unverified_gap === true, chain_anchored: !!prev };
  const anchor = v.verified && (!prev || v.sequence > prev.sequence) ? { sequence: v.sequence, sha: v.payload_sha256 } : null;
  return { v, anchor };
}
