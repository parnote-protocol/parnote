#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deterministic generator of the Ed25519 comb table and its derived values.

04-SPEC-EVM-ESCROW-ED25519.md Sections 3.2, 5.5 and 14.2. Pure Python, no
dependency; every curve value is computed here with an independent
implementation and then compared byte for byte with the Rust
curve25519-dalek helper in tools/ed25519-ref (`table`, `affine`).

Outputs:
  src/ed25519/ParnoteEd25519Table.sol   data contract: 0x00 STOP || 12_288-byte table
  src/ed25519/Ed25519Constants.sol      COMB_TABLE_SHA256, COMB_TABLE_CODEHASH and the
                                        derived self-test points (X2, Y2), (XH, YH), (QBX, QBY)
  spec/vectors/evm_escrow_ed25519_v1_vectors.json

Usage (from chains/evm):
  python3 -I tools/gen_ed25519_table.py           regenerate and cross-check with dalek
  python3 -I tools/gen_ed25519_table.py --check   fail on any drift of the three outputs
  add --no-dalek to skip the dalek cross-check (it needs cargo and the offline crate cache)
"""
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = ROOT.parent.parent
TABLE_SOL = ROOT / "src" / "ed25519" / "ParnoteEd25519Table.sol"
CONST_SOL = ROOT / "src" / "ed25519" / "Ed25519Constants.sol"
VECTORS = REPO / "spec" / "vectors" / "evm_escrow_ed25519_v1_vectors.json"
REF_DIR = ROOT / "tools" / "ed25519-ref"
REF_BIN = REF_DIR / "target" / "release" / "ed25519-ref"

# ------------------------------------------------------------------ field and curve
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
K2D = (2 * D) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
BX = 0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A
BY = (4 * pow(5, P - 2, P)) % P
INV8_L = (3 * L + 1) // 8
assert (8 * INV8_L) % L == 1
assert D == 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3
assert K2D == 0x2406D9DC56DFFCE7198E80F2EEF3D13000E0149A8283B156EBD69B9426B2F159
assert BY == 0x6666666666666666666666666666666666666666666666666666666666666658
assert pow(D, (P - 1) // 2, P) == P - 1, "D must be a non-square"
assert (SQRT_M1 * SQRT_M1) % P == P - 1


def inv(a):
    assert a % P != 0
    return pow(a, P - 2, P)


def on_curve(x, y):
    xx, yy = x * x % P, y * y % P
    return (yy - xx) % P == (1 + D * xx * yy) % P


def sqrt(a):
    """Square root mod P (P = 5 mod 8), or None."""
    a %= P
    r = pow(a, (P + 3) // 8, P)
    if r * r % P != a:
        r = r * SQRT_M1 % P
    return r if r * r % P == a else None


# Extended coordinates (X : Y : Z : T), unified addition (add-2008-hwcd-3, a = -1).
ID = (0, 1, 1, 0)


def ext(x, y):
    return (x, y, 1, x * y % P)


def add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * K2D * t2 % P
    d2 = 2 * z1 * z2 % P
    e, f, g, h = (b - a) % P, (d2 - c) % P, (d2 + c) % P, (b + a) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(k, pt):
    acc, base = ID, pt
    while k:
        if k & 1:
            acc = add(acc, base)
        base = add(base, base)
        k >>= 1
    return acc


def affine(pt):
    x, y, z, _ = pt
    zi = inv(z)
    return (x * zi % P, y * zi % P)


def neg(pt):
    return ((P - pt[0]) % P, pt[1])


B = ext(BX, BY)
assert on_curve(BX, BY)
assert affine(mul(L, B)) == (0, 1), "B must have order L"


def base_mul(s):
    return affine(mul(s % L, B))


# dbl-2008-hwcd exactly as in 04-SPEC Section 5.2 (T not read), projective output.
def dbl_formula(x1, y1, z1):
    a = x1 * x1 % P
    b = y1 * y1 % P
    c = 2 * z1 * z1 % P
    e = ((x1 + y1) * (x1 + y1) - a - b) % P
    g = (b - a) % P
    f = (g - c) % P
    h = (-(a + b)) % P
    return (e * f % P, g * h % P, f * g % P)


def point_check(x, y, qx, qy):
    """04-SPEC Section 5.3; returns 0 (accept), 0x8004 or 0x8005."""
    if x >= P or y >= P or y == 1 or not on_curve(x, y):
        return 0x8004
    if qx >= P or qy >= P or not on_curve(qx, qy):
        return 0x8005
    X, Y, Z = qx, qy, 1
    for _ in range(3):
        X, Y, Z = dbl_formula(X, Y, Z)
    if Z == 0 or X != Z * x % P or Y != Z * y % P:
        return 0x8005
    return 0


def mul_base_eq(s, x, y):
    if s == 0 or s >= L or x >= P or y >= P:
        return False
    return base_mul(s) == (x, y)


# ------------------------------------------------------------------ comb table (Section 5.5)
def comb_scalar(j, m):
    e = 2**114
    for t in range(6):
        e += (1 if (m >> t) & 1 else -1) * 2 ** (19 * t)
    return e * 2 ** (133 * j)


def comb_entry(j, m):
    e = comb_scalar(j, m)
    assert 0 < e < 2**248 < L
    xe, ye = base_mul(e)
    assert xe != 0 and ye != 0
    t2d = K2D * xe * ye % P
    assert t2d != 0
    return ((ye + xe) % P, (ye - xe) % P, t2d)


def build_table():
    out = bytearray()
    entries = []
    for j in range(2):
        for m in range(64):
            ent = comb_entry(j, m)
            entries.append((j, m, comb_scalar(j, m), ent))
            for v in ent:
                out += v.to_bytes(32, "big")
    assert len(out) == 12_288
    return bytes(out), entries


# ------------------------------------------------------------------ recoding (Section 5.4)
def recode(s):
    """Returns (s1, k, [(c, j, w, neg, m)]) in evaluation order, or None for rejected s."""
    if s == 0 or s >= L:
        return None
    s1 = s if s & 1 else s + L
    k = s1 >> 1
    assert s1 & 1 and k < 2**253
    bits = [(k >> i) & 1 for i in range(265)] + [1]
    triples = []
    for c in range(18, -1, -1):
        for j in range(2):
            w = sum(bits[133 * j + 19 * t + c] << t for t in range(7))
            ng = 1 - (w >> 6)
            m = (w ^ (0x3F * ng)) & 0x3F
            triples.append((c, j, w, ng, m))
    # The signed digits reconstruct s1 (EE-6).
    total = sum((2 * bits[i] - 1) * 2**i for i in range(266))
    assert total == s1
    return s1, k, triples


def comb_eval(s, entries):
    """Evaluates the comb exactly as Section 5.4 step 6 does, with affine entries."""
    rec = recode(s)
    acc = ID
    first = True
    for c, j, w, ng, m in rec[2]:
        if j == 0 and not first:
            acc = add(acc, acc)
        first = False
        e = comb_scalar(j, m)
        pt = mul(e, B)
        if ng:
            x, y, z, t = pt
            pt = ((P - x) % P, y, z, (P - t) % P)
        acc = add(acc, pt)
    return affine(acc)


# ------------------------------------------------------------------ torsion and halving
def halve_candidates(b, c):
    """All (x, y) with dbl_formula(x, y, 1) == (b, c) projectively (on any curve -x^2+y^2=1+d'x^2y^2)."""
    out = []
    r = sqrt(1 + b * b)
    if r is None:
        return out
    for sigma in (r, (P - r) % P):
        den = (c + sigma) % P
        if den == 0:
            continue
        s = 2 * c * inv(den) % P
        t = c * (2 - s) % P
        u = (t - s) * inv(2) % P
        v = (t + s) * inv(2) % P
        x0 = sqrt(u)
        if x0 is None or x0 == 0:
            continue
        w = b * s * inv(2) % P
        for x in (x0, (P - x0) % P):
            y = w * inv(x) % P
            if y * y % P != v:
                continue
            X, Y, Z = dbl_formula(x, y, 1)
            if Z != 0 and X == Z * b % P and Y == Z * c % P:
                out.append((x, y))
    return out


def torsion_points():
    t1 = (0, 1)
    t2 = (0, P - 1)
    t4 = [(SQRT_M1, 0), (P - SQRT_M1, 0)]
    # Order 8: 2T = (+-sqrt(-1), 0) forces y^2 = -x^2, and the curve equation then
    # gives d * x^4 - 2 * x^2 - 1 = 0, so x^2 = (1 +- sqrt(1 + d)) / d.
    t8 = []
    r = sqrt(1 + D)
    for rr in (r, (P - r) % P):
        x0 = sqrt((1 + rr) * inv(D))
        if x0 is None:
            continue
        for x in (x0, (P - x0) % P):
            for y in (SQRT_M1 * x % P, (P - SQRT_M1) * x % P):
                t8.append((x, y))
    pts = [t1, t2] + t4 + sorted(set(t8))
    assert len(pts) == 8 and all(on_curve(*q) for q in pts)
    for i, q in enumerate(pts):
        assert affine(mul(8, ext(*q))) == (0, 1)
        if i >= 4:
            assert affine(mul(4, ext(*q))) != (0, 1), "order exactly 8"
    return pts


def invalid_curve_witness():
    """An off-curve Q whose three formula doublings give the on-curve order-4 point (sqrt(-1), 0).

    Steps 1-3 and 5-6 of pointCheck accept (sqrt(-1), 0) with this Q; only step 4
    (onCurve(Q)) rejects it. Deterministic search over Q1 = (a, -sqrt(-1) * a).
    """
    target = (SQRT_M1, 0)
    for a in range(2, 10_000):
        q1 = (a, (P - SQRT_M1) * a % P)
        X, Y, Z = dbl_formula(q1[0], q1[1], 1)
        if not (Z != 0 and X == Z * target[0] % P and Y == Z * target[1] % P):
            continue
        for q2 in halve_candidates(*q1):
            for q3 in halve_candidates(*q2):
                if on_curve(*q3):
                    continue
                X, Y, Z = q3[0], q3[1], 1
                for _ in range(3):
                    X, Y, Z = dbl_formula(X, Y, Z)
                if Z != 0 and X == Z * target[0] % P and Y == Z * target[1] % P:
                    return target, q3
    raise SystemExit("no invalid-curve witness found")


# ------------------------------------------------------------------ keccak256 (original padding)
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg += b"\x00"
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        blk = msg[off : off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(blk[8 * i : 8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# ------------------------------------------------------------------ deterministic randomness
def drbg(label: str, i: int) -> int:
    return int.from_bytes(hashlib.sha256(f"parnote-ed25519-vectors-v1/{label}/{i}".encode()).digest(), "big")


# ------------------------------------------------------------------ dalek cross-check
def dalek(*args) -> str:
    if not REF_BIN.exists():
        subprocess.run(
            ["cargo", "build", "--release", "--offline", "--quiet", "--manifest-path", str(REF_DIR / "Cargo.toml")],
            check=True,
        )
    return subprocess.run([str(REF_BIN), *args], check=True, capture_output=True, text=True).stdout.strip()


def cross_check_dalek(table: bytes, derived: dict):
    got = bytes.fromhex(dalek("table"))
    if got != table:
        raise SystemExit("comb table differs from curve25519-dalek")
    for name, (s, xy) in derived.items():
        x, y = (int(v, 16) for v in dalek("affine", format(s, "x")).split())
        if (x, y) != xy:
            raise SystemExit(f"derived point {name} differs from curve25519-dalek")
    print("dalek cross-check: 12288 table bytes and 3 derived points identical", file=sys.stderr)


# ------------------------------------------------------------------ renderers
def h32(v: int) -> str:
    return "0x" + format(v, "064x")


def render_table_sol(table: bytes) -> str:
    lines = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        "// GENERATED by tools/gen_ed25519_table.py; do not edit. CI fails on drift.",
        "pragma solidity 0.8.28;",
        "",
        "/// @title ParnoteEd25519Table",
        "/// @notice Data-only contract holding the Ed25519 fixed-base comb table of",
        "/// 04-SPEC-EVM-ESCROW-ED25519.md Sections 5.5 and 14.2. Its runtime code is",
        "/// exactly 12_289 bytes: one 0x00 (STOP) byte followed by the 12_288-byte",
        "/// table (2 tables x 64 entries x 96 bytes: be32(y + x), be32(y - x),",
        "/// be32(2 * D * x * y)). Execution at any call stops at byte 0, so the table",
        "/// bytes are never executed. Deployed once with CREATE2 through the",
        "/// deterministic deployment proxy, salt SHA256(\"parnote-evm-ed25519-table-v1\"),",
        "/// at the same address on every chain. The escrows read it with EXTCODECOPY",
        "/// and pin its size, first byte, SHA-256 and code hash in their constructors.",
        "contract ParnoteEd25519Table {",
        "    constructor() {",
    ]
    # Layout equals `forge fmt` output: the STOP byte and the first word share the first line.
    for i in range(0, len(table), 32):
        j, rem = divmod(i, 6144)
        m, k = divmod(rem, 96)
        comment = f" // [{j}][{m}] {('ypx', 'ymx', 't2d')[k // 32]}"
        lead = "        bytes memory code = hex\"00\" " if i == 0 else "            "
        lines.append(f"{lead}hex\"{table[i:i + 32].hex()}\"" + ("" if i + 32 < len(table) else ";") + comment)
    lines += [
        "        assembly (\"memory-safe\") {",
        "            return(add(code, 0x20), mload(code))",
        "        }",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def render_const_sol(c: dict) -> str:
    rows = [
        ("COMB_TABLE_SHA256", "bytes32", c["COMB_TABLE_SHA256"], "SHA-256 of the 12_288 table bytes (ST-1)."),
        ("COMB_TABLE_CODEHASH", "bytes32", c["COMB_TABLE_CODEHASH"], "keccak256 of the 12_289-byte table runtime code."),
        ("X2", "uint256", c["X2"], "affine(2 * B).x (ST-3)."),
        ("Y2", "uint256", c["Y2"], "affine(2 * B).y (ST-3)."),
        ("XH", "uint256", c["XH"], "affine(2^252 * B).x (ST-5)."),
        ("YH", "uint256", c["YH"], "affine(2^252 * B).y (ST-5)."),
        ("QBX", "uint256", c["QBX"], "affine(ED_INV8_L * B).x (ST-10, ST-11)."),
        ("QBY", "uint256", c["QBY"], "affine(ED_INV8_L * B).y (ST-10, ST-11)."),
    ]
    lines = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        "// GENERATED by tools/gen_ed25519_table.py; do not edit. CI fails on drift.",
        "pragma solidity 0.8.28;",
        "",
        "/// @title Ed25519Constants",
        "/// @notice Generator-pinned values of 04-SPEC-EVM-ESCROW-ED25519.md Section 3.2:",
        "/// the comb table hashes and the three derived self-test points. Each value",
        "/// is computed by tools/gen_ed25519_table.py and cross-checked byte for byte",
        "/// against curve25519-dalek (tools/ed25519-ref); none is transcribed by hand.",
        "library Ed25519Constants {",
    ]
    for i, (name, ty, val, doc) in enumerate(rows):
        if i:
            lines.append("")
        lines.append(f"    /// @dev {doc}")
        lines.append(f"    {ty} internal constant {name} = {val};")
    lines += ["}", ""]
    return "\n".join(lines)


def build_vectors(table, entries, derived, torsion, icw):
    sha = hashlib.sha256(table).hexdigest()
    codehash = keccak256(b"\x00" + table).hex()
    x2, y2 = derived["X2Y2"][1]
    xh, yh = derived["XHYH"][1]
    qbx, qby = derived["QB"][1]
    nbx = (P - BX) % P
    nby = (P - BY) % P
    st = [
        {"id": "ST-1", "check": "sha256(table)", "expected": "0x" + sha},
        {"id": "ST-2", "fn": "mulBaseEq", "args": [h32(1), h32(BX), h32(BY)], "expected": True},
        {"id": "ST-3", "fn": "mulBaseEq", "args": [h32(2), h32(x2), h32(y2)], "expected": True},
        {"id": "ST-4", "fn": "mulBaseEq", "args": [h32(L - 1), h32(nbx), h32(BY)], "expected": True},
        {"id": "ST-5", "fn": "mulBaseEq", "args": [h32(2**252), h32(xh), h32(yh)], "expected": True},
        {"id": "ST-6", "fn": "mulBaseEq", "args": [h32(0), h32(BX), h32(BY)], "expected": False},
        {"id": "ST-7a", "fn": "mulBaseEq", "args": [h32(L), h32(BX), h32(BY)], "expected": False},
        {"id": "ST-7b", "fn": "mulBaseEq", "args": [h32(L + 1), h32(BX), h32(BY)], "expected": False},
        {"id": "ST-8", "fn": "mulBaseEq", "args": [h32(1), h32(nbx), h32(BY)], "expected": False},
        {"id": "ST-9a", "fn": "mulBaseEq", "args": [h32(1), h32(0), h32(P - 1)], "expected": False},
        {"id": "ST-9b", "fn": "pointCheck", "args": [h32(0), h32(P - 1), h32(0), h32(P - 1)], "expected": False},
        {"id": "ST-10", "fn": "pointCheck", "args": [h32(nbx), h32(nby), h32(qbx), h32(qby)], "expected": False},
        {"id": "ST-11", "fn": "pointCheck", "args": [h32(BX), h32(BY), h32(qbx), h32(qby)], "expected": True},
        {"id": "ST-12", "fn": "pointCheck", "args": [h32(0), h32(1), h32(0), h32(1)], "expected": False},
    ]
    for row in st:
        if "fn" not in row:
            continue
        a = [int(v, 16) for v in row["args"]]
        got = mul_base_eq(*a) if row["fn"] == "mulBaseEq" else point_check(*a) == 0
        assert got == row["expected"], row["id"]

    boundary = [1, 2, 3, L - 2, L - 1, 2**252, (L - 1) // 2, (L + 1) // 2, 2**252 - 1]
    recoding = []
    for s in boundary:
        s1, k, tr = recode(s)
        recoding.append(
            {
                "s": h32(s),
                "s1": h32(s1),
                "k": h32(k),
                "columns": [{"c": c, "j": j, "w": w, "neg": n, "m": m} for c, j, w, n, m in tr],
            }
        )
    # The comb evaluation equals the plain scalar multiplication for the boundary and 8 random scalars.
    for s in boundary + [drbg("comb-eval", i) % L or 1 for i in range(8)]:
        assert comb_eval(s, entries) == base_mul(s), hex(s)

    mbe = []
    for s in [0, 1, 2, 3, L - 2, L - 1, L, L + 1, 2**252, 2**253, 2**256 - 1, 2 * L]:
        x, y = base_mul(s)
        mbe.append({"s": h32(s), "x": h32(x), "y": h32(y), "expected": mul_base_eq(s, x, y)})
    for i in range(12):
        s = drbg("mbe", i) % L or 1
        x, y = base_mul(s)
        mbe.append({"s": h32(s), "x": h32(x), "y": h32(y), "expected": True})
        mbe.append({"s": h32(s), "x": h32((P - x) % P), "y": h32(y), "expected": False, "note": "negated point"})
        mbe.append({"s": h32(s), "x": h32(x + P), "y": h32(y), "expected": False, "note": "x + P"})
        mbe.append({"s": h32(s + L), "x": h32(x), "y": h32(y), "expected": False, "note": "s + L"})
    for r in mbe:
        assert mul_base_eq(int(r["s"], 16), int(r["x"], 16), int(r["y"], 16)) == r["expected"]

    pc = []

    def pcrow(note, x, y, qx, qy):
        code = point_check(x, y, qx, qy)
        pc.append({"note": note, "x": h32(x), "y": h32(y), "qx": h32(qx), "qy": h32(qy), "code": "0x%04x" % code})

    for i, t in enumerate(torsion):
        pcrow(f"torsion[{i}] self witness", t[0], t[1], t[0], t[1])
        pcrow(f"torsion[{i}] witness B", t[0], t[1], BX, BY)
        tq = affine(add(mul(INV8_L, B), ext(*t)))
        pcrow(f"B with witness Q_B + torsion[{i}]", BX, BY, tq[0], tq[1])
        mixed = affine(add(B, ext(*t)))
        if i:
            pcrow(f"mixed-order B + torsion[{i}]", mixed[0], mixed[1], qbx, qby)
    for i in range(6):
        s = drbg("pc", i) % L or 1
        x, y = base_mul(s)
        q = base_mul(INV8_L * s)
        pcrow("honest", x, y, q[0], q[1])
        pcrow("off-curve P", x, (y + 1) % P, q[0], q[1])
        pcrow("off-curve Q", x, y, q[0], (q[1] + 1) % P)
        pcrow("x + P", x + P, y, q[0], q[1])
        pcrow("qy + P", x, y, q[0], q[1] + P)
    (tx, ty), (iqx, iqy) = icw
    pcrow("invalid-curve witness for (sqrt(-1), 0)", tx, ty, iqx, iqy)
    assert pc[-1]["code"] == "0x8005"

    witness = []
    for i in range(6):
        s = drbg("witness", i) % L or 1
        x, y = base_mul(s)
        q = base_mul(INV8_L * s)
        assert point_check(x, y, q[0], q[1]) == 0
        witness.append({"s": h32(s), "x": h32(x), "y": h32(y), "qx": h32(q[0]), "qy": h32(q[1])})

    cn = []
    for s in [1, 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20, L - 1]:
        cn.append({"kind": "cn_scalar", "word": h32(s), "le32": "0x" + s.to_bytes(32, "little").hex()})
    for s in [1, 2, L - 1]:
        x, y = base_mul(s)
        enc = (y + ((x & 1) << 255)).to_bytes(32, "little")
        cn.append({"kind": "cn_point", "x": h32(x), "y": h32(y), "le32": "0x" + enc.hex()})
    cn.append({"kind": "decode_reject_neg_zero", "le32": "0x" + ((1 << 255) + 1).to_bytes(32, "little").hex()})
    cn.append({"kind": "decode_reject_neg_zero", "le32": "0x" + ((1 << 255) + P - 1).to_bytes(32, "little").hex()})

    return {
        "version": "evm_escrow_ed25519_v1",
        "license": "CC0-1.0",
        "spec": "spec/evm/04-SPEC-EVM-ESCROW-ED25519.md",
        "generator": "chains/evm/tools/gen_ed25519_table.py (pure Python), cross-checked against curve25519-dalek 4.1.3",
        "constants": {
            "ED_P": h32(P),
            "ED_L": h32(L),
            "ED_D": h32(D),
            "ED_K": h32(K2D),
            "ED_BX": h32(BX),
            "ED_BY": h32(BY),
            "ED_NEG_BX": h32(nbx),
            "ED_NEG_BY": h32(nby),
            "ED_INV8_L": h32(INV8_L),
            "SQRT_M1": h32(SQRT_M1),
            "COMB_TABLE_LEN": 12288,
            "COMB_TABLE_SHA256": "0x" + sha,
            "COMB_TABLE_CODEHASH": "0x" + codehash,
            "TABLE_RUNTIME_LEN": 12289,
            "SALT_ED25519_TABLE_PREIMAGE": "parnote-evm-ed25519-table-v1",
        },
        "self_test": {
            "X2": h32(x2),
            "Y2": h32(y2),
            "XH": h32(xh),
            "YH": h32(yh),
            "QBX": h32(qbx),
            "QBY": h32(qby),
            "rows": st,
        },
        "comb_table": [
            {"j": j, "m": m, "e": h32(e), "ypx": h32(ent[0]), "ymx": h32(ent[1]), "t2d": h32(ent[2])}
            for j, m, e, ent in entries
        ],
        "comb_recoding": recoding,
        "mul_base_eq_evm": mbe,
        "ed25519_point_check_evm": pc,
        "torsion_points": [{"x": h32(x), "y": h32(y)} for x, y in torsion],
        "ed25519_witness": witness,
        "cn_encoding": cn,
        "deferred_families": [
            "terms_evm",
            "terms_hash_evm",
            "evm_instance_id",
            "cn_networks",
            "swap_core_packing",
            "fee_and_conservation",
            "open_guards_evm",
            "conf_tier_gwei",
            "key_derivation_evm",
            "view_key_evm",
            "pok_evm",
            "forced_deposit",
        ],
    }


def main() -> int:
    check = "--check" in sys.argv
    table, entries = build_table()
    derived = {
        "X2Y2": (2, base_mul(2)),
        "XHYH": (2**252, base_mul(2**252)),
        "QB": (INV8_L, base_mul(INV8_L)),
    }
    torsion = torsion_points()
    icw = invalid_curve_witness()
    if "--no-dalek" not in sys.argv:
        cross_check_dalek(table, derived)
    consts = {
        "COMB_TABLE_SHA256": "0x" + hashlib.sha256(table).hexdigest(),
        "COMB_TABLE_CODEHASH": "0x" + keccak256(b"\x00" + table).hex(),
        "X2": h32(derived["X2Y2"][1][0]),
        "Y2": h32(derived["X2Y2"][1][1]),
        "XH": h32(derived["XHYH"][1][0]),
        "YH": h32(derived["XHYH"][1][1]),
        "QBX": h32(derived["QB"][1][0]),
        "QBY": h32(derived["QB"][1][1]),
    }
    outputs = {
        TABLE_SOL: render_table_sol(table),
        CONST_SOL: render_const_sol(consts),
        VECTORS: json.dumps(build_vectors(table, entries, derived, torsion, icw), indent=2) + "\n",
    }
    drift = []
    for path, text in outputs.items():
        if check:
            if not path.exists() or path.read_text(encoding="ascii") != text:
                drift.append(str(path.relative_to(REPO)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="ascii")
    if drift:
        print("generated Ed25519 outputs drifted:\n  " + "\n  ".join(drift), file=sys.stderr)
        return 1
    print(f"COMB_TABLE_SHA256 {consts['COMB_TABLE_SHA256']}", file=sys.stderr)
    print(f"COMB_TABLE_CODEHASH {consts['COMB_TABLE_CODEHASH']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
