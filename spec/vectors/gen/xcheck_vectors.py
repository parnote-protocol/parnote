#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Independent cross-checker for spec/vectors/v3_test_vectors.json.

CPython standard library only (hashlib.sha256 plus hand-written Keccak-f[1600],
Ed25519 arithmetic, base58 and Solana PDA derivation). Shares no code with the
JavaScript generator or the Rust verifier.

Every vector whose provenance lists "python-script" MUST be recomputed here;
the script exits non-zero if any such vector is not covered or does not match.

Usage: python3 -I xcheck_vectors.py [path/to/v3_test_vectors.json]
"""

import hashlib
import json
import os
import sys

R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
L = (1 << 252) + 27742317777372353535851937790883648493
P = (1 << 255) - 19
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
U64_MAX = (1 << 64) - 1


def sha256(b):
    return hashlib.sha256(b).digest()


def h2b(h):
    return bytes.fromhex(h)


def be32(x):
    return x.to_bytes(32, "big")


def le32(x):
    return x.to_bytes(32, "little")


def from_be(b):
    return int.from_bytes(b, "big")


def from_le(b):
    return int.from_bytes(b, "little")


# ---------------------------------------------------------------------------
# Keccak-256 (original Keccak padding 0x01, as in cn_fast_hash; NOT SHA3-256)
# ---------------------------------------------------------------------------
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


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


def keccak256(msg):
    rate = 136
    m = bytearray(msg)
    m.append(0x01)
    while len(m) % rate:
        m.append(0)
    m[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(m), rate):
        blk = m[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def hs(b):
    return from_le(keccak256(b)) % L


# ---------------------------------------------------------------------------
# Ed25519 (extended twisted Edwards coordinates)
# ---------------------------------------------------------------------------
def _inv(x):
    return pow(x, P - 2, P)


IDENT = (0, 1, 1, 0)


def padd(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * 2 * D * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def pmul(s, pt):
    q = IDENT
    while s > 0:
        if s & 1:
            q = padd(q, pt)
        pt = padd(pt, pt)
        s >>= 1
    return q


def pneg(pt):
    x, y, z, t = pt
    return (-x % P, y, z, -t % P)


def pequal(p1, p2):
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def pencode(pt):
    x, y, z, _ = pt
    zi = _inv(z)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def pdecode(b, strict=True):
    """Return point or None. strict: RFC 8032 (y < p, no -0)."""
    if len(b) != 32:
        return None
    v = from_le(b)
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    if strict and y >= P:
        return None
    y %= P
    u = (y * y - 1) % P
    w = (D * y * y + 1) % P
    x2 = u * _inv(w) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if x == 0 and sign == 1:
        if strict:
            return None
    if (x & 1) != sign:
        x = (-x) % P
    return (x, y, 1, x * y % P)


GY = 4 * _inv(5) % P
G = pdecode(GY.to_bytes(32, "little"))


def mul_g(s):
    return pmul(s, G)


def escrow_point_check(b):
    pt = pdecode(b, strict=True)
    if pt is None:
        return False
    if pencode(pt) != b:
        return False
    if pequal(pt, IDENT):
        return False
    return pequal(padd(pmul(L - 1, pt), pt), IDENT)


def on_curve(b):
    return pdecode(b, strict=False) is not None


# ---------------------------------------------------------------------------
# Base58, PDA
# ---------------------------------------------------------------------------
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(b):
    n = from_be(b)
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    pad = len(b) - len(b.lstrip(b"\0"))
    return "1" * pad + s


def find_pda(seeds, program_id):
    for bump in range(255, -1, -1):
        h = sha256(b"".join(seeds) + bytes([bump]) + program_id + b"ProgramDerivedAddress")
        if not on_curve(h):
            return h, bump
    raise ValueError("no PDA")


# ---------------------------------------------------------------------------
# Protocol functions (from the spec prose)
# ---------------------------------------------------------------------------
def truncate248(d):
    return b"\0" + d[:31]


def pack(pin, pout, fee):
    return be32(pin + (pout << 64) + (fee << 128))


def u64le(x):
    return int(x).to_bytes(8, "little")


def ext_hash(i):
    flags = i["flags"]
    assert flags & ~0x03 == 0
    pin, pout, fee = int(i["public_in"]), int(i["public_out"]), int(i["fee"])
    ct = h2b(i["ct_0_hex"]) + h2b(i["ct_1_hex"])
    assert len(ct) == 178
    cth = sha256(b"parnote-ct-v3" + ct)
    z = bytes(32)
    pre = (b"parnote-ext-v3" + h2b(i["program_id_hex"]) + bytes([flags])
           + (h2b(i["depositor_hex"]) if pin > 0 else z)
           + (h2b(i["recipient_hex"]) if pout > 0 else z)
           + (h2b(i["fee_recipient_hex"]) if flags & 1 else z)
           + (h2b(i["adapter_data_hash_hex"]) if flags & 2 else z)
           + u64le(pin) + u64le(pout) + u64le(fee) + cth)
    full = sha256(pre)
    return cth, pre, full, truncate248(full)


def tvl_cap(deploy, now):
    e = now - deploy
    if e <= 0:
        return 100 * 10**9
    if e >= 7_776_000:
        return U64_MAX
    return 100 * 10**9 + (9_900 * 10**9 * e) // 7_776_000


def i64le(x):
    return (x % (1 << 64)).to_bytes(8, "little")


def serialize_terms(t):
    tag = t["asset_chain_tag"].encode()
    assert len(tag) <= 16
    out = (tag + bytes(16 - len(tag)) + h2b(t["alice_refund_auth_hex"]) + h2b(t["bob_claim_auth_hex"])
           + h2b(t["S_a_hex"]) + h2b(t["S_b_hex"]) + h2b(t["U_a_hex"]) + h2b(t["U_b_hex"])
           + h2b(t["alice_salt_hex"]) + h2b(t["bob_salt_hex"])
           + u64le(t["zeph_height_hint"]) + u64le(t["payout_amount"]) + u64le(t["claim_stipend"])
           + u64le(t["target_amount"])
           + i64le(int(t["t0"])) + i64le(int(t["t_ready_deadline"])) + i64le(int(t["t2"]))
           + int(t["claim_window"]).to_bytes(4, "little") + int(t["target_min_conf"]).to_bytes(4, "little")
           + int(t["integrator_id"]).to_bytes(4, "little"))
    assert len(out) == 308
    return out


MIN_CLAIM_WINDOW = 1200
MIN_REFUND_WINDOW = 86400
SOL = 10**9


def guards(open_ts, t0, trd, cw, t2):
    return open_ts < t0 <= trd and cw >= MIN_CLAIM_WINDOW and trd + cw + MIN_REFUND_WINDOW <= t2


def min_conf_tier(payout):
    if payout * 2 <= SOL:
        return 10
    if payout < 2 * SOL:
        return 15
    if payout < 10 * SOL:
        return 30
    if payout <= 25 * SOL:
        return 60
    return 90


def ready_deadline_floor(t0, conf):
    return t0 + max(3600, conf * 240)


POK_ROLE_KEY = {1: "S_a_hex", 2: "U_a_hex", 3: "S_b_hex", 4: "U_b_hex"}
POK_CTX_ORDER = ("chain_id_hex", "program_id_hex", "alice_salt_hex", "bob_salt_hex", "S_a_hex", "S_b_hex", "U_a_hex", "U_b_hex")


def pok_challenge(role, ctx, k):
    pre = b"parnote-pok-v3" + bytes([role]) + b"".join(h2b(ctx[f]) for f in POK_CTX_ORDER) + k
    assert len(pre) == 255
    return hs(pre)


def pok_verify(role, ctx, k, z_le):
    z = from_le(z_le)
    if not (1 <= z <= L - 1):
        return False
    if role not in POK_ROLE_KEY:
        return False
    p = h2b(ctx[POK_ROLE_KEY[role]])
    if not (escrow_point_check(p) and escrow_point_check(k)):
        return False
    c = pok_challenge(role, ctx, k)
    return pequal(mul_g(z), padd(pdecode(k), pmul(c, pdecode(p))))


# ---------------------------------------------------------------------------
# Family checks
# ---------------------------------------------------------------------------
def chk(cond, msg):
    if not cond:
        raise AssertionError(msg)


def f_domain(v):
    tag = v["input"]["tag"].encode()
    raw = from_be(sha256(tag))
    e = v["expected"]
    chk(sha256(tag).hex() == e["sha256_be_hex"], "sha")
    chk((raw >= R) == e["sha256_ge_r"], "ge_r")
    chk(be32(raw % R).hex() == e["value_be_hex"], "value")
    chk((raw % R).bit_length() == e["bit_length"], "bits")


def f_canon(v):
    chk((from_be(h2b(v["input"]["x_be_hex"])) < R) == v["expected"]["canonical"], "canon")


def f_trunc(v):
    t = truncate248(h2b(v["input"]["digest_hex"]))
    chk(t.hex() == v["expected"]["truncated_be_hex"] and from_be(t) < R, "trunc")


def f_pack(v):
    i, e = v["input"], v["expected"]
    pin, pout, fee = int(i["public_in"]), int(i["public_out"]), int(i["fee"])
    b = pack(pin, pout, fee)
    chk(b.hex() == e["packed_be_hex"], "packed")
    chk(b[8:16].hex() == e["fee_bytes_8_16_hex"] and b[16:24].hex() == e["public_out_bytes_16_24_hex"]
        and b[24:32].hex() == e["public_in_bytes_24_32_hex"] and b[:8] == bytes(8), "offsets")
    chk(e["transact_amount_rule_ok"] == (not (pin > 0 and pout > 0)), "amount rule")


def f_ext(v):
    cth, pre, full, ext = ext_hash(v["input"])
    e = v["expected"]
    chk(cth.hex() == e["ct_hash_hex"] and pre.hex() == e["preimage_hex"] and len(pre) == e["preimage_len"], "pre")
    chk(full.hex() == e["sha256_full_hex"] and ext.hex() == e["ext_hash_be_hex"], "ext")
    i = v["input"]
    chk((int(i["public_out"]) > 0 and i["flags"] & 2 != 0) == e["recipient_signer_required"], "recipient signer rule")


def f_tvl(v):
    i = v["input"]
    chk(str(tvl_cap(int(i["deploy_ts"]), int(i["now_ts"]))) == v["expected"]["cap_lamports"], "cap")


def f_tvl_dec(v):
    i, e = v["input"], v["expected"]
    cap = tvl_cap(int(i["deploy_ts"]), int(i["now_ts"]))
    tr, nw = int(i["tracked_tvl"]), int(i["new_tvl"])
    chk(str(cap) == e["cap_lamports"] and e["accept"] == (nw <= tr or nw <= cap), "decision")


def f_sync(v):
    acc = h2b(v["input"]["genesis_acc_hex"])
    for s in v["expected"]["steps"]:
        chk(acc.hex() == s["prev_acc_hex"], "prev")
        pre = (b"parnote-sync-v3" + acc + bytes([s["inserted_flag"]]) + h2b(s["cm_0_hex"]) + h2b(s["cm_1_hex"])
               + h2b(s["nf_0_hex"]) + h2b(s["nf_1_hex"]) + h2b(s["ct_0_hex"]) + h2b(s["ct_1_hex"]))
        acc = sha256(pre)
        chk(acc.hex() == s["new_acc_hex"], "acc")


def f_pda(v):
    pid = h2b(v["input"]["program_id_hex"])
    chk(b58encode(pid) == v["input"]["program_id_b58"], "pid b58")
    for seeds, exp in zip(v["input"]["seeds_hex"], v["expected"]["pdas"]):
        a, bump = find_pda([h2b(s) for s in seeds], pid)
        chk(a.hex() == exp["address_hex"] and bump == exp["bump"] and b58encode(a) == exp["address_b58"], "pda")


def f_point(v):
    chk(escrow_point_check(h2b(v["input"]["point_hex"])) == v["expected"]["accept"], "point")


def f_scalar(v):
    s = from_le(h2b(v["input"]["s_le_hex"]))
    canon = 1 <= s <= L - 1
    ok = canon and pencode(mul_g(s)).hex() == v["input"]["S_hex"]
    chk(canon == v["expected"]["scalar_canonical"] and ok == v["expected"]["accept"], "scalar")


def f_split(v):
    i, e = v["input"], v["expected"]
    if "seed_a_hex" in i:
        sa_seed, sb_seed, pid = h2b(i["seed_a_hex"]), h2b(i["seed_b_hex"]), h2b(i["program_id_hex"])
        chk(keccak256(b"parnote-ks2-test-seed-alice-v3") == sa_seed, "seed a")
        chk(keccak256(b"parnote-ks2-test-seed-bob-v3") == sb_seed, "seed b")
        chk(keccak256(b"parnote-ks2-test-escrow-program-id-v3") == pid, "pid")
        salt_a, salt_b = h2b(i["alice_salt_hex"]), h2b(i["bob_salt_hex"])
        sa = hs(b"parnote-sa-v3" + sa_seed + pid + salt_a)
        ua = hs(b"parnote-ua-v3" + sa_seed + pid + salt_a)
        sb = hs(b"parnote-sb-v3" + sb_seed + pid + salt_b)
        ub = hs(b"parnote-ub-v3" + sb_seed + pid + salt_b)
        Sa, Sb, Ua, Ub = mul_g(sa), mul_g(sb), mul_g(ua), mul_g(ub)
        z1, z2 = pmul(ua, Ub), pmul(ub, Ua)
        chk(pequal(z1, z2), "cdh")
        vv = hs(b"parnote-view-v3" + pencode(z1) + pencode(Ua) + pencode(Ub))
        got = {"s_a_le_hex": le32(sa), "u_a_le_hex": le32(ua), "s_b_le_hex": le32(sb), "u_b_le_hex": le32(ub),
               "S_a_hex": pencode(Sa), "S_b_hex": pencode(Sb), "U_a_hex": pencode(Ua), "U_b_hex": pencode(Ub),
               "Z_uv_hex": pencode(z1), "v_le_hex": le32(vv), "V_hex": pencode(mul_g(vv)),
               "S_sum_hex": pencode(padd(Sa, Sb)), "s_sum_le_hex": le32((sa + sb) % L)}
        for k, val in got.items():
            chk(val.hex() == e[k], k)
        chk((sa + sb >= L) == e["s_a_plus_s_b_ge_l"], "wrap")
        for pt in (Sa, Sb, Ua, Ub):
            chk(escrow_point_check(pencode(pt)), "prime order")
    else:
        sa, sb = from_le(h2b(i["s_a_le_hex"])), from_le(h2b(i["s_b_le_hex"]))
        Sa, Sb = mul_g(sa), mul_g(sb)
        chk(pencode(Sa).hex() == e["S_a_hex"] and pencode(Sb).hex() == e["S_b_hex"], "S")
        chk(le32((sa + sb) % L).hex() == e["s_sum_le_hex"] and pencode(padd(Sa, Sb)).hex() == e["S_sum_hex"], "sum")
        chk(pencode(mul_g((sa + sb) % L)).hex() == e["S_sum_hex"], "s_sum G")
        chk((sa + sb >= L) == e["s_a_plus_s_b_ge_l"], "wrap")
        vv = hs(b"parnote-ks2-ks1pair-view-v3" + pencode(Sa) + pencode(Sb))
        chk(le32(vv).hex() == e["v_le_hex"] and pencode(mul_g(vv)).hex() == e["V_hex"], "test view key")


def f_rogue(v):
    i, e = v["input"], v["expected"]
    Sa = pdecode(h2b(i["S_a_hex"]))
    neg = h2b(i["S_b_neg_hex"])
    chk(pencode(pneg(Sa)) == neg, "neg")
    chk(escrow_point_check(neg) == e["neg_passes_point_check"], "neg passes")
    chk(pequal(padd(Sa, pdecode(neg)), IDENT) == e["sum_is_identity"], "sum O")


def f_pok(v):
    i, e = v["input"], v["expected"]
    ctx = i["context"]
    role = i["role_byte"]
    chk(e["preimage_len"] == 255, "preimage length")
    if e["valid"]:
        x, k = from_le(h2b(i["x_le_hex"])), from_le(h2b(i["k_le_hex"]))
        p, kk = pencode(mul_g(x)), pencode(mul_g(k))
        chk(p.hex() == ctx[POK_ROLE_KEY[role]], "role selects the proven key")
        c = pok_challenge(role, ctx, kk)
        z = (k + c * x) % L
        chk(p.hex() == e["P_hex"] and kk.hex() == e["K_hex"] and le32(c).hex() == e["c_le_hex"] and le32(z).hex() == e["z_le_hex"], "pok values")
        chk(pok_verify(role, ctx, kk, le32(z)), "pok verify")
        chk(not pok_verify(role ^ 7, ctx, kk, le32(z)), "role binding")
        chk(len(i["rebind_contexts"]) == 4, "four rebind contexts")
        for name, other in i["rebind_contexts"].items():
            chk(other != ctx, "rebind context differs: " + name)
            chk(pok_verify(role, other, kk, le32(z)) == e["valid_under_rebind_contexts"], "context binding: " + name)
        chk(i["counterparty_rebind"] != ctx, "counterparty rebind differs")
        chk(pok_verify(role, i["counterparty_rebind"], kk, le32(z)) == e["valid_under_counterparty_rebind"], "counterparty binding")
    else:
        p, kk, z = h2b(ctx[POK_ROLE_KEY[role]]), h2b(i["K_hex"]), h2b(i["z_le_hex"])
        chk(p.hex() == e["P_hex"], "P")
        c = pok_challenge(role, ctx, kk)
        chk(le32(c).hex() == e["c_le_hex"], "c")
        lhs = mul_g(from_le(z))
        rhs = padd(pdecode(kk), pmul(c, pdecode(p, strict=False)))
        chk(pequal(pmul(8, lhs), pmul(8, rhs)) == e["cofactored_check_would_accept"], "cofactored")
        chk(pequal(lhs, rhs) == e["strict_equation_holds"], "strict")
        chk(not pok_verify(role, ctx, kk, z), "reject")


def f_terms(v):
    i, e = v["input"], v["expected"]
    t = i["terms"]
    ser = serialize_terms(t)
    pid = h2b(i["program_id_hex"])
    th = sha256(b"parnote-terms-v3" + pid + ser)
    chk(ser.hex() == e["terms_serialized_hex"] and len(ser) == e["terms_len"] and th.hex() == e["terms_hash_hex"], "terms")
    for seed, key in ((b"escrow-state", "escrow_state_pda"), (b"escrow-vault", "escrow_vault_pda")):
        a, bump = find_pda([seed, th], pid)
        chk(a.hex() == e[key]["address_hex"] and bump == e[key]["bump"], key)
    chk(guards(int(i["open_ts"]), int(t["t0"]), int(t["t_ready_deadline"]), int(t["claim_window"]), int(t["t2"])) == e["open_swap_guards_pass"], "guards")
    fl = e["sdk_profile_floors"]
    payout, conf, t0 = int(t["payout_amount"]), int(t["target_min_conf"]), int(t["t0"])
    want = {
        "t0_floor_ok": t0 >= int(i["open_ts"]) + 900,
        "min_conf_tier": min_conf_tier(payout),
        "conf_tier_ok": conf >= min_conf_tier(payout),
        "ready_deadline_floor": str(ready_deadline_floor(t0, conf)),
        "ready_deadline_floor_ok": int(t["t_ready_deadline"]) >= ready_deadline_floor(t0, conf),
        "claim_window_floor_ok": int(t["claim_window"]) >= 1800,
    }
    want["all_ok"] = want["t0_floor_ok"] and want["conf_tier_ok"] and want["ready_deadline_floor_ok"] and want["claim_window_floor_ok"]
    chk(fl == want, "sdk profile floors")
    fb = e["fund_swap_from_pool_binding"]
    chk(fb["adapter_data_hash_hex"] == th.hex() and fb["recipient_hex"] == e["escrow_vault_pda"]["address_hex"] and fb["flags"] == 2, "fund binding inputs")
    chk(fb["public_out"] == e["fees_by_deployer_fee_bps"]["bps_5"]["vault_required"] and fb["public_in"] == "0", "fund amount")
    r = ext_hash({"program_id_hex": fb["pool_program_id_hex"], "flags": 2, "depositor_hex": "00" * 32, "recipient_hex": fb["recipient_hex"],
                  "fee_recipient_hex": "00" * 32, "adapter_data_hash_hex": fb["adapter_data_hash_hex"], "public_in": fb["public_in"],
                  "public_out": fb["public_out"], "fee": fb["fee"], "ct_0_hex": fb["ct_0_hex"], "ct_1_hex": fb["ct_1_hex"]})
    chk(r[1].hex() == fb["ext_preimage_hex"] and r[3].hex() == fb["ext_hash_be_hex"], "fund ext_hash")
    chk(fb["recipient_signer_required"] is True and fb["escrow_instruction_data_len"] == 1 + 493 and fb["pool_cpi_data_len"] == 1 + 493 + 32, "fund sizes")
    chk(str(int(i["set_ready_ts"]) + int(t["claim_window"])) == e["t_claim_deadline_if_set_ready_at_set_ready_ts"], "tcd")
    for k, f in e["fees_by_deployer_fee_bps"].items():
        bps = int(k.split("_")[1])
        fee = int(t["payout_amount"]) * bps // 10_000
        chk(str(fee) == f["deployer_fee"] and str(int(t["payout_amount"]) + fee + int(t["claim_stipend"])) == f["vault_required"], "fees")


def f_guards(v):
    i = v["input"]
    chk(guards(int(i["open_ts"]), int(i["t0"]), int(i["t_ready_deadline"]), int(i["claim_window"]), int(i["t2"])) == v["expected"]["accept"], "guards")


def f_tier(v):
    chk(min_conf_tier(int(v["input"]["payout_amount"])) == v["expected"]["min_conf"], "tier")


def f_ready(v):
    i, e = v["input"], v["expected"]
    floor = ready_deadline_floor(int(i["t0"]), i["target_min_conf"])
    chk(str(floor) == e["floor"] and (int(i["t_ready_deadline"]) >= floor) == e["accept"], "ready deadline floor")


def f_fee(v):
    chk(str(int(v["input"]["payout_amount"]) * v["input"]["deployer_fee_bps"] // 10_000) == v["expected"]["deployer_fee"], "fee")


FAMILIES = {
    "domain_constant": f_domain, "bn254_canonical": f_canon, "truncate248": f_trunc, "packed_amounts": f_pack,
    "ext_hash": f_ext, "tvl_cap": f_tvl, "tvl_cap_decision": f_tvl_dec, "sync_accumulator": f_sync, "pda": f_pda,
    "ed25519_point_check": f_point, "ed25519_scalar_check": f_scalar, "ed25519_split": f_split,
    "ed25519_rogue": f_rogue, "pok": f_pok, "terms_hash": f_terms, "open_swap_guards": f_guards, "deployer_fee": f_fee,
    "conf_tier": f_tier, "ready_deadline_floor": f_ready,
}


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v3_test_vectors.json")
    doc = json.load(open(path))
    chk(keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak self-test")
    chk(pencode(G).hex() == "5866666666666666666666666666666666666666666666666666666666666666", "basepoint self-test")
    checked = skipped = 0
    for v in doc["vectors"]:
        claims = any(p["kind"] == "python-script" for p in v["provenance"])
        fn = FAMILIES.get(v["family"])
        if claims and fn is None:
            raise SystemExit(f"FAIL {v['id']}: claims python-script provenance but family {v['family']} is not covered")
        if not claims:
            skipped += 1
            continue
        try:
            fn(v)
        except Exception as ex:  # noqa: BLE001
            raise SystemExit(f"FAIL {v['id']}: {ex!r}")
        checked += 1
    print(f"xcheck_vectors.py: PASS {checked} vectors recomputed; {skipped} vectors outside python scope (poseidon, merkle, groth16)")


if __name__ == "__main__":
    main()
