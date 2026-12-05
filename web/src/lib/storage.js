// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: crash-safe storage primitives over OPFS synchronous
// access handles (wallet Worker only). Pure functions over a handle
// interface (`getSize`, `read`, `write`, `truncate`, `flush`), so the unit
// tests drive them with an in-memory handle and inject crashes.
//
// - `SlotFile`: an atomic replace for small state (WAL heads, burned keys,
//   the swap key allocator) as two slot files `<name>.a` / `<name>.b`. Each
//   write goes to the slot that does not hold the newest valid frame, so a
//   crash mid-write leaves the previous value intact in the other slot.
//   Frame: magic(8) | seq(u64 LE) | kind(u8) | len(u32 LE) | sha256(32) |
//   payload, where sha256 covers every header byte before it plus the
//   payload. A delete is an explicit tombstone frame, never an empty file.
//   Loading distinguishes "never existed" (both slots empty) from "corrupt"
//   (no valid frame, but bytes present): the latter fails closed with
//   `STATE_CORRUPT` instead of silently starting from an empty state.
// - `walAppendVerified`: the swap WAL append. Every `write()` byte count is
//   checked and every appended byte is read back after `flush()`; on any
//   failure the torn tail is truncated back to the pre-append size, flushed,
//   and a terminal `WAL_IO` error is raised.

export const SLOT_MAGIC = new TextEncoder().encode("PNSLOT1\0");
export const SLOT_HEADER = 8 + 8 + 1 + 4 + 32;
export const KIND_VALUE = 0;
export const KIND_TOMBSTONE = 1;

function equal(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Reads a whole handle (exact byte count checked). */
export function readAll(h) {
  const size = h.getSize();
  const buf = new Uint8Array(size);
  if (size) {
    const n = h.read(buf, { at: 0 });
    if (n !== size) throw new Error(`STORAGE: short read (${n} of ${size} bytes)`);
  }
  return buf;
}

/** Encodes one slot frame. `sha256(bytes) -> Uint8Array(32)` is synchronous. */
export function encodeFrame(seq, kind, payload, sha256) {
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error("STORAGE: slot sequence must be a positive integer");
  const out = new Uint8Array(SLOT_HEADER + payload.byteLength);
  const dv = new DataView(out.buffer);
  out.set(SLOT_MAGIC, 0);
  dv.setBigUint64(8, BigInt(seq), true);
  out[16] = kind;
  dv.setUint32(17, payload.byteLength, true);
  out.set(payload, SLOT_HEADER);
  const digest = sha256(concat(out.subarray(0, 21), payload));
  out.set(digest, 21);
  return out;
}

function concat(a, b) {
  const o = new Uint8Array(a.byteLength + b.byteLength);
  o.set(a, 0);
  o.set(b, a.byteLength);
  return o;
}

/** Decodes one slot's bytes: `{ status: "absent" | "corrupt" | "ok", ... }`. */
export function decodeFrame(bytes, sha256) {
  if (bytes.byteLength === 0) return { status: "absent" };
  if (bytes.byteLength < SLOT_HEADER) return { status: "corrupt", why: "truncated header" };
  if (!equal(bytes.subarray(0, 8), SLOT_MAGIC)) return { status: "corrupt", why: "bad magic" };
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seq = dv.getBigUint64(8, true);
  const kind = bytes[16];
  const len = dv.getUint32(17, true);
  if (kind !== KIND_VALUE && kind !== KIND_TOMBSTONE) return { status: "corrupt", why: "unknown kind" };
  if (len !== bytes.byteLength - SLOT_HEADER) return { status: "corrupt", why: "length mismatch (torn write)" };
  if (kind === KIND_TOMBSTONE && len !== 0) return { status: "corrupt", why: "tombstone with payload" };
  if (seq < 1n || seq > BigInt(Number.MAX_SAFE_INTEGER)) return { status: "corrupt", why: "sequence out of range" };
  const payload = bytes.slice(SLOT_HEADER);
  const want = sha256(concat(bytes.subarray(0, 21), payload));
  if (!equal(bytes.subarray(21, 53), want)) return { status: "corrupt", why: "checksum mismatch" };
  return { status: "ok", seq: Number(seq), kind, payload };
}

/** Picks the newest valid frame of two slots. Returns
 *  `{ exists, seq, active, payload }`; throws `STATE_CORRUPT` when bytes are
 *  present but no slot holds a valid frame. */
export function pickSlots(name, bytesA, bytesB, sha256) {
  const a = decodeFrame(bytesA, sha256);
  const b = decodeFrame(bytesB, sha256);
  const valid = [
    ["a", a],
    ["b", b],
  ].filter(([, f]) => f.status === "ok");
  if (!valid.length) {
    if (a.status === "absent" && b.status === "absent") return { exists: false, seq: 0, active: null, payload: null };
    const why = [a, b].filter((f) => f.status === "corrupt").map((f) => f.why).join(", ");
    throw new Error(`STATE_CORRUPT: ${name}: no valid slot (${why}); refusing to start from an empty state`);
  }
  valid.sort((x, y) => y[1].seq - x[1].seq);
  if (valid.length === 2 && valid[0][1].seq === valid[1][1].seq) {
    if (!equal(valid[0][1].payload, valid[1][1].payload) || valid[0][1].kind !== valid[1][1].kind) {
      throw new Error(`STATE_CORRUPT: ${name}: both slots claim sequence ${valid[0][1].seq} with different contents`);
    }
  }
  const [active, f] = valid[0];
  return { exists: f.kind === KIND_VALUE, seq: f.seq, active, payload: f.kind === KIND_VALUE ? f.payload : null };
}

/** Two-slot atomic replace over the handles of `<name>.a` and `<name>.b`. */
export class SlotFile {
  constructor(name, handleA, handleB, sha256) {
    this.name = name;
    this.h = { a: handleA, b: handleB };
    this.sha256 = sha256;
  }

  current() {
    return pickSlots(this.name, readAll(this.h.a), readAll(this.h.b), this.sha256);
  }

  /** The stored value, or `null` (never written, or deleted by a tombstone). */
  load() {
    const c = this.current();
    return c.exists ? c.payload : null;
  }

  write(payload) {
    this.put(KIND_VALUE, payload);
  }

  /** Explicit delete: a tombstone frame with a higher sequence. */
  tombstone() {
    this.put(KIND_TOMBSTONE, new Uint8Array(0));
  }

  put(kind, payload) {
    const c = this.current();
    const target = c.active === "a" ? "b" : "a";
    const frame = encodeFrame(c.seq + 1, kind, payload, this.sha256);
    const h = this.h[target];
    h.truncate(0);
    const n = h.write(frame, { at: 0 });
    if (n !== frame.byteLength) throw new Error(`STORAGE: short write to ${this.name}.${target} (${n} of ${frame.byteLength} bytes)`);
    h.flush();
    if (!equal(readAll(h), frame)) throw new Error(`STORAGE: read-back of ${this.name}.${target} failed`);
  }
}

/** Appends `parts` to the WAL handle `h`, verified; see the module note. */
export function walAppendVerified(h, parts, name) {
  const start = h.getSize();
  let at = start;
  try {
    for (const p of parts) {
      const n = h.write(p, { at });
      if (n !== p.byteLength) throw new Error(`short write (${n} of ${p.byteLength} bytes at offset ${at})`);
      at += n;
    }
    h.flush();
    // Read back every appended byte before the engine may act on it (a
    // secret broadcast follows a synced SECRET_BROADCAST record).
    const back = new Uint8Array(at - start);
    if (back.byteLength) {
      const r = h.read(back, { at: start });
      if (r !== back.byteLength) throw new Error(`short read-back (${r} of ${back.byteLength} bytes)`);
    }
    let off = 0;
    for (const p of parts) {
      if (!equal(back.subarray(off, off + p.byteLength), p)) throw new Error("read-back mismatch");
      off += p.byteLength;
    }
  } catch (e) {
    let rolled = "the torn tail was truncated back";
    try {
      h.truncate(start);
      h.flush();
    } catch (t) {
      rolled = `rolling the torn tail back failed too (${t && t.message ? t.message : t})`;
    }
    throw new Error(`WAL_IO: ${name}: ${e && e.message ? e.message : e}; ${rolled} to ${start} bytes; this swap log is closed`);
  }
}
