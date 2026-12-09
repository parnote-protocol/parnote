// SPDX-License-Identifier: AGPL-3.0-or-later
// Oracle snapshot chain checks of the Worker (src/lib/oracle.js), Razzer R2
// N1: rollback and equivocation are rejected, the next sequence must link,
// a sequence gap is bridged through /snapshot/{seq} (each missed snapshot
// verified as of its own signing time), a fork across the gap is rejected,
// and a gap that cannot be bridged keeps the snapshot usable but flags
// `unverified_gap: true` with a note.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ORACLE_GAP_FETCH_MAX, bridgeOracleGap, checkOracleSnapshot, snapshotTimestamp } from "../../src/lib/oracle.js";

const NOW = 1_796_350_000;
const TTL = 300;
const STEP = 120;

/** A fake signed chain: snapshot `seq` has sha `h<fork>-<seq>` and links to
 *  `h<fork>-<seq - 1>`; it was signed `STEP` s after its predecessor. */
function doc(seq, latest, fork = "a", linkFork = fork) {
  const timestamp = NOW - (latest - seq) * STEP;
  return JSON.stringify({ payload: { sequence: seq, timestamp, expires_at: timestamp + TTL, sha: `h${fork}-${seq}`, prev: `h${linkFork}-${seq - 1}` } });
}

/** The SDK's verifyOracleSnapshot semantics that matter here: expiry
 *  against `now`, and the contiguous link to an anchor when one is given. */
function verify(raw, prevSeq, prevSha, now) {
  const p = JSON.parse(raw).payload;
  if (now >= p.expires_at) return { verified: false, error: `snapshot expired: now_utc ${now} >= expires_at ${p.expires_at}` };
  if (prevSeq !== undefined) {
    if (p.sequence !== prevSeq + 1) return { verified: false, error: `sequence ${p.sequence} is not ${prevSeq + 1}` };
    if (p.prev !== prevSha) return { verified: false, error: "broken prev_snapshot_sha256 hash chain" };
  }
  return { verified: true, sequence: p.sequence, payload_sha256: p.sha, alerts: [], assets: [] };
}

function server(latest, { fork = {}, missing = [] } = {}) {
  const asked = [];
  const fetchSnapshot = async (seq) => {
    asked.push(seq);
    if (missing.includes(seq)) return { ok: false, status: 404, text: "" };
    const f = fork[seq];
    return { ok: true, status: 200, text: f ? doc(seq, latest, ...f) : doc(seq, latest) };
  };
  return { asked, fetchSnapshot };
}

const prevAt = (seq) => ({ sequence: seq, sha: `ha-${seq}` });

test("first snapshot: verified, no gap, not anchored, becomes the anchor", async () => {
  const { v, anchor } = await checkOracleSnapshot({ raw: doc(10, 10), prev: null, now: NOW, verify, fetchSnapshot: server(10).fetchSnapshot });
  assert.equal(v.verified, true);
  assert.equal(v.unverified_gap, false);
  assert.equal(v.chain_anchored, false);
  assert.deepEqual(anchor, prevAt(10));
});

test("contiguous snapshot links; a broken link, a rollback or a same-sequence fork is rejected", async () => {
  const s = server(11);
  let r = await checkOracleSnapshot({ raw: doc(11, 11), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, true);
  assert.equal(r.v.unverified_gap, false);
  assert.equal(r.v.chain_anchored, true);
  assert.deepEqual(s.asked, [], "no fetch without a gap");
  r = await checkOracleSnapshot({ raw: doc(11, 11, "b"), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, false);
  assert.equal(r.anchor, null);
  r = await checkOracleSnapshot({ raw: doc(9, 9), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.match(r.v.error, /^rollback/);
  r = await checkOracleSnapshot({ raw: doc(10, 10, "b"), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.match(r.v.error, /^equivocation/);
});

test("a gap is bridged: every missed snapshot is fetched and verified as of its own signing time", async () => {
  const s = server(20);
  const { v, anchor } = await checkOracleSnapshot({ raw: doc(20, 20), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(v.verified, true);
  assert.equal(v.unverified_gap, false);
  assert.equal(v.gap_bridged, 9);
  assert.deepEqual(s.asked, [11, 12, 13, 14, 15, 16, 17, 18, 19]);
  assert.deepEqual(anchor, prevAt(20));
  // The missed snapshots really are expired now: only their own time verifies them.
  assert.equal(verify(doc(11, 20), 10, "ha-10", NOW).verified, false);
});

test("a fork across the gap is rejected (equivocation is never papered over)", async () => {
  // Snapshot 15 does not link to 14: the signed chain forked inside the gap.
  let s = server(20, { fork: { 15: ["b", "b"] } });
  let r = await checkOracleSnapshot({ raw: doc(20, 20), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, false);
  assert.match(r.v.error, /oracle chain broken across the gap at sequence 15/);
  assert.equal(r.anchor, null, "a rejected snapshot never becomes the anchor");
  // The intermediate chain holds but the latest snapshot does not extend it.
  s = server(20);
  r = await checkOracleSnapshot({ raw: doc(20, 20, "c", "c"), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, false);
  assert.match(r.v.error, /at sequence 20/);
  // A server answering with another document than asked.
  s = { fetchSnapshot: async () => ({ ok: true, status: 200, text: "{}" }) };
  r = await checkOracleSnapshot({ raw: doc(13, 13), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.match(r.v.error, /is not a snapshot document/);
});

test("an unbridgeable gap keeps the snapshot usable but flags unverified_gap", async () => {
  // Too wide (a wallet back after hours offline): no fetch at all.
  const latest = 10 + ORACLE_GAP_FETCH_MAX + 2;
  let s = server(latest);
  let r = await checkOracleSnapshot({ raw: doc(latest, latest), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, true);
  assert.equal(r.v.unverified_gap, true);
  assert.match(r.v.chain_note, /not checked across the gap/);
  assert.deepEqual(s.asked, []);
  assert.deepEqual(r.anchor, prevAt(latest), "the wallet re-anchors and keeps working");
  // A missed snapshot is unavailable (pruned, or the API is down).
  s = server(15, { missing: [13] });
  r = await checkOracleSnapshot({ raw: doc(15, 15), prev: prevAt(10), now: NOW, verify, fetchSnapshot: s.fetchSnapshot });
  assert.equal(r.v.verified, true);
  assert.equal(r.v.unverified_gap, true);
  assert.match(r.v.chain_note, /snapshot 13 is unavailable \(HTTP 404\)/);
  // A network failure.
  r = await checkOracleSnapshot({
    raw: doc(15, 15),
    prev: prevAt(10),
    now: NOW,
    verify,
    fetchSnapshot: async () => {
      throw new Error("offline");
    },
  });
  assert.equal(r.v.unverified_gap, true);
  // Exactly the limit is still bridged.
  const edge = 10 + ORACLE_GAP_FETCH_MAX + 1;
  r = await checkOracleSnapshot({ raw: doc(edge, edge), prev: prevAt(10), now: NOW, verify, fetchSnapshot: server(edge).fetchSnapshot });
  assert.equal(r.v.unverified_gap, false);
  assert.equal(r.v.gap_bridged, ORACLE_GAP_FETCH_MAX);
});

test("helpers", async () => {
  assert.equal(snapshotTimestamp(doc(3, 3)), NOW);
  assert.equal(snapshotTimestamp("not json"), null);
  assert.equal(snapshotTimestamp('{"payload":{"timestamp":1.5}}'), null);
  const g = await bridgeOracleGap({ raw: doc(5, 5), prev: prevAt(1), latestSeq: 5, now: NOW, verify, fetchSnapshot: server(5).fetchSnapshot, max: 2 });
  assert.match(g.unverified, /3 snapshots, more than the 2/);
});
