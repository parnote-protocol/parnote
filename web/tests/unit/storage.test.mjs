// SPDX-License-Identifier: AGPL-3.0-or-later
// Crash injection for the Worker's storage primitives (src/lib/storage.js):
// two-slot atomic state files and the verified WAL append, driven through an
// in-memory FileSystemSyncAccessHandle (node --test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { SLOT_HEADER, SlotFile, decodeFrame, encodeFrame, pickSlots, walAppendVerified } from "../../src/lib/storage.js";

const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const bytes = (s) => new TextEncoder().encode(s);
const text = (b) => (b === null ? null : new TextDecoder().decode(b));

/** In-memory sync access handle. `faults` injects crashes and short I/O. */
class MemHandle {
  constructor() {
    this.data = new Uint8Array(0);
    this.faults = {};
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
    if (this.faults.crashBeforeWrite) throw new Error("injected crash before write");
    let src = buf;
    if (this.faults.shortWrite) src = buf.subarray(0, Math.max(0, buf.byteLength - this.faults.shortWrite));
    const end = at + src.byteLength;
    if (end > this.data.byteLength) {
      const grown = new Uint8Array(end);
      grown.set(this.data);
      this.data = grown;
    }
    this.data.set(src, at);
    if (this.faults.corruptAfterWrite) this.data[at] ^= 0xff;
    if (this.faults.crashAfterWrite) throw new Error("injected crash after write");
    return src.byteLength;
  }
  truncate(n) {
    if (this.faults.truncateFails) throw new Error("injected truncate failure");
    if (n <= this.data.byteLength) this.data = this.data.slice(0, n);
    else {
      const grown = new Uint8Array(n);
      grown.set(this.data);
      this.data = grown;
    }
  }
  flush() {}
}

function slot() {
  const a = new MemHandle();
  const b = new MemHandle();
  return { a, b, f: new SlotFile("state-key-allocator-X.bin", a, b, sha256) };
}

test("frames round-trip and every corruption is detected", () => {
  const fr = encodeFrame(7, 0, bytes("hello"), sha256);
  assert.equal(fr.byteLength, SLOT_HEADER + 5);
  const d = decodeFrame(fr, sha256);
  assert.equal(d.status, "ok");
  assert.equal(d.seq, 7);
  assert.equal(text(d.payload), "hello");
  assert.equal(decodeFrame(new Uint8Array(0), sha256).status, "absent");
  for (const i of [0, 8, 16, 17, 21, 52, fr.byteLength - 1]) {
    const t = fr.slice();
    t[i] ^= 0x01;
    assert.equal(decodeFrame(t, sha256).status, "corrupt", `byte ${i}`);
  }
  assert.equal(decodeFrame(fr.slice(0, fr.byteLength - 1), sha256).status, "corrupt");
  assert.equal(decodeFrame(fr.slice(0, 20), sha256).status, "corrupt");
});

test("never written is distinct from deleted, and both load as null", () => {
  const { f } = slot();
  assert.equal(f.load(), null);
  assert.equal(f.current().seq, 0);
  f.write(bytes("v1"));
  assert.equal(text(f.load()), "v1");
  f.tombstone();
  assert.equal(f.load(), null);
  assert.equal(f.current().seq, 2, "a delete is an explicit tombstone frame, not an empty file");
  f.write(bytes("v3"));
  assert.equal(text(f.load()), "v3");
});

test("writes alternate slots, so the previous value always survives in the other slot", () => {
  const { a, b, f } = slot();
  f.write(bytes("one"));
  assert.ok(a.getSize() > 0 && b.getSize() === 0);
  f.write(bytes("two"));
  assert.ok(b.getSize() > 0);
  f.write(bytes("three"));
  assert.equal(decodeFrame(a.data, sha256).seq, 3);
  assert.equal(decodeFrame(b.data, sha256).seq, 2);
  assert.equal(text(f.load()), "three");
});

test("crash injection: a torn or failed write recovers the previous value from the other slot", () => {
  for (const fault of ["crashBeforeWrite", "crashAfterWrite", "shortWrite", "corruptAfterWrite"]) {
    const { a, b, f } = slot();
    f.write(bytes("committed-1"));
    f.write(bytes("committed-2"));
    // The next write targets slot a (it holds the older frame).
    a.faults[fault] = fault === "shortWrite" ? 9 : true;
    assert.throws(() => f.write(bytes("lost-3")), /injected|short write|read-back/, fault);
    a.faults = {};
    if (fault === "crashAfterWrite") {
      // The frame was complete before the crash: atomic means old or new,
      // never a mix and never empty.
      assert.ok(["committed-2", "lost-3"].includes(text(f.load())), fault);
    } else {
      assert.equal(text(f.load()), "committed-2", `${fault}: the last committed value survives`);
    }
    assert.equal(decodeFrame(b.data, sha256).seq, 2);
    // The store keeps working: the next write overwrites the damaged slot.
    f.write(bytes("committed-3"));
    assert.equal(text(f.load()), "committed-3");
  }
});

test("crash between truncate and write of the very first write: still 'never existed'", () => {
  const { a, f } = slot();
  a.faults.crashBeforeWrite = true;
  assert.throws(() => f.write(bytes("first")));
  a.faults = {};
  assert.equal(f.load(), null);
});

test("a truncated or garbage slot with a valid partner loads the partner", () => {
  const { a, b, f } = slot();
  f.write(bytes("alpha"));
  f.write(bytes("beta"));
  b.data = b.data.slice(0, 30); // torn newest frame
  assert.equal(text(f.load()), "alpha");
  b.data = bytes("garbage that is not a frame at all, longer than a header....");
  assert.equal(text(f.load()), "alpha");
  assert.equal(a.getSize() > 0, true);
});

test("double corruption fails closed with STATE_CORRUPT instead of resetting to empty", () => {
  const { a, b, f } = slot();
  f.write(bytes("alpha"));
  f.write(bytes("beta"));
  a.data[a.data.byteLength - 1] ^= 1;
  b.data = b.data.slice(0, 10);
  assert.throws(() => f.load(), /^Error: STATE_CORRUPT: /);
  assert.throws(() => f.write(bytes("gamma")), /STATE_CORRUPT/, "no write over unreadable state");
  // One corrupt slot and one empty slot is corrupt too, not "fresh".
  const s2 = slot();
  s2.a.data = bytes("x".repeat(80));
  assert.throws(() => s2.f.load(), /STATE_CORRUPT/);
});

test("two slots with the same sequence and different contents fail closed", () => {
  const fa = encodeFrame(4, 0, bytes("left"), sha256);
  const fb = encodeFrame(4, 0, bytes("right"), sha256);
  assert.throws(() => pickSlots("x", fa, fb, sha256), /STATE_CORRUPT/);
  assert.equal(text(pickSlots("x", fa, fa.slice(), sha256).payload), "left");
});

test("WAL append: verified, and a short write rolls the torn tail back with a terminal WAL_IO", () => {
  const h = new MemHandle();
  walAppendVerified(h, [bytes("NEGOTIATED|")], "wal-ab.log");
  assert.equal(text(h.data), "NEGOTIATED|");
  h.faults.shortWrite = 3;
  assert.throws(() => walAppendVerified(h, [bytes("LOCKED|"), bytes("SECRET_BROADCAST|")], "wal-ab.log"), /^Error: WAL_IO: wal-ab\.log: short write.*truncated back to 11 bytes/);
  h.faults = {};
  assert.equal(text(h.data), "NEGOTIATED|", "no torn record remains");
});

test("WAL append: a read-back mismatch and a crash mid-append both roll back", () => {
  const h = new MemHandle();
  walAppendVerified(h, [bytes("A|")], "wal-cd.log");
  h.faults.corruptAfterWrite = true;
  assert.throws(() => walAppendVerified(h, [bytes("B|")], "wal-cd.log"), /WAL_IO: .*read-back mismatch/);
  h.faults = {};
  assert.equal(text(h.data), "A|");
  h.faults.crashAfterWrite = true;
  assert.throws(() => walAppendVerified(h, [bytes("C|")], "wal-cd.log"), /WAL_IO/);
  h.faults = {};
  assert.equal(text(h.data), "A|");
  // If the rollback itself fails, the error says so.
  h.faults = { shortWrite: 1, truncateFails: true };
  assert.throws(() => walAppendVerified(h, [bytes("D|")], "wal-cd.log"), /rolling the torn tail back failed too/);
});
