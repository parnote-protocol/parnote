# SPDX-License-Identifier: CC0-1.0
"""Deterministic generator of the Phase 5 PEX draft vectors.

Writes, next to this directory:

* ``../bond_v1_vectors.json`` (``spec/BOND.md``)
* ``../escrow_secp256k1_v2_vectors.json`` (``spec/ESCROW_SECP256K1.md``)
* ``../escrow_secp256k1_recovery_v1.json`` (``spec/ESCROW_SECP256K1.md`` Sections 8.2 to 8.7)

Independent provenance: plain Python big integers, ``hashlib`` and nothing
else (no Rust code and no third-party curve library). secp256k1, BIP340,
BIP327 ``KeyAgg`` and the BIP341 tweak are implemented from the BIP texts and
self-checked against published BIP test vectors before anything is written;
Solana PDAs are derived with the Ed25519 on-curve test of the runtime.

Usage: ``python3 -I gen_pex_vectors.py [--check]`` (``--check`` regenerates in
memory and fails if a committed file differs).
"""

import hashlib
import hmac
import json
import os
import sys

# ---------------------------------------------------------------- secp256k1

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
C = 2**256 - N
HALF_N = N // 2


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(pt, k):
    r = None
    for i in range(256):
        if (k >> i) & 1:
            r = point_add(r, pt)
        pt = point_add(pt, pt)
    return r


def b32(x):
    return x.to_bytes(32, "big")


def i32(b):
    return int.from_bytes(b, "big")


def compressed(pt):
    return bytes([2 + (pt[1] & 1)]) + b32(pt[0])


def uncompressed64(pt):
    return b32(pt[0]) + b32(pt[1])


def lift_x(x):
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y & 1 == 0 else P - y)


def decompress(b):
    pt = lift_x(i32(b[1:]))
    if pt is None or b[0] not in (2, 3):
        return None
    return pt if (pt[1] & 1) == (b[0] & 1) else (pt[0], P - pt[1])


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def sha256(b):
    return hashlib.sha256(b).digest()


# BIP340.
def bip340_pubkey(seckey):
    return b32(point_mul(G, seckey)[0])


def bip340_sign(seckey, msg, aux):
    pt = point_mul(G, seckey)
    d = seckey if pt[1] % 2 == 0 else N - seckey
    t = (d ^ i32(tagged_hash("BIP0340/aux", aux))).to_bytes(32, "big")
    k0 = i32(tagged_hash("BIP0340/nonce", t + b32(pt[0]) + msg)) % N
    assert k0 != 0
    r = point_mul(G, k0)
    k = k0 if r[1] % 2 == 0 else N - k0
    e = i32(tagged_hash("BIP0340/challenge", b32(r[0]) + b32(pt[0]) + msg)) % N
    sig = b32(r[0]) + b32((k + e * d) % N)
    assert bip340_verify(b32(pt[0]), msg, sig)
    return sig


def bip340_verify(pubkey, msg, sig):
    pt = lift_x(i32(pubkey))
    r, s = i32(sig[:32]), i32(sig[32:])
    if pt is None or r >= P or s >= N:
        return False
    e = i32(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg)) % N
    rr = point_add(point_mul(G, s), point_mul(pt, N - e))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


# BIP327 KeyAgg (no tweaks).
def key_agg(pubkeys):
    l_hash = tagged_hash("KeyAgg list", b"".join(pubkeys))
    second = next((pk for pk in pubkeys[1:] if pk != pubkeys[0]), b"\x00" * 33)
    coeffs = []
    q = None
    for pk in pubkeys:
        a = 1 if pk == second else i32(tagged_hash("KeyAgg coefficient", l_hash + pk)) % N
        coeffs.append(a)
        q = point_add(q, point_mul(decompress(pk), a))
    assert q is not None
    return q, coeffs, l_hash


# Minimal BIP-342 CScriptNum push of a locktime in [500_000_000, 0xFFFF_FFFF].
def cscriptnum_push(t):
    assert 500_000_000 <= t <= 0xFFFFFFFF
    le = t.to_bytes(4, "little")
    return (b"\x05" + le + b"\x00") if t >= 0x80000000 else (b"\x04" + le)


def tapleaf_script(terms_hash, t_target_refund, bob_refund_xonly):
    return (
        b"\x20" + terms_hash + b"\x75" + cscriptnum_push(t_target_refund) + b"\xb1\x75" + b"\x20" + bob_refund_xonly + b"\xac"
    )


def compact_size(n):
    assert n < 0xFD
    return bytes([n])


def key_handover(u_a, u_b, terms_hash, t_target_refund, bob_refund_xonly, msg):
    U_a, U_b = point_mul(G, u_a), point_mul(G, u_b)
    pks = [compressed(U_a), compressed(U_b)]
    q, coeffs, l_hash = key_agg(pks)
    script = tapleaf_script(terms_hash, t_target_refund, bob_refund_xonly)
    leaf = tagged_hash("TapLeaf", b"\xc0" + compact_size(len(script)) + script)
    p_even = lift_x(q[0])
    t = i32(tagged_hash("TapTweak", b32(q[0]) + leaf))
    assert t < N
    out = point_add(p_even, point_mul(G, t))
    # Aggregate secret for q, negated if q has odd y (p_even = -q), then tweaked.
    d = (coeffs[0] * u_a + coeffs[1] * u_b) % N
    if q[1] & 1:
        d = N - d
    d_q = (d + t) % N
    assert point_mul(G, d_q) == out
    sig = bip340_sign(d_q, msg, b"\x00" * 32)
    return {
        "u_a_hex": b32(u_a).hex(),
        "u_b_hex": b32(u_b).hex(),
        "U_a_hex": pks[0].hex(),
        "U_b_hex": pks[1].hex(),
        "keyagg_list_hash_hex": l_hash.hex(),
        "keyagg_coeff_a_hex": b32(coeffs[0]).hex(),
        "keyagg_coeff_b_hex": b32(coeffs[1]).hex(),
        "internal_key_xonly_hex": b32(q[0]).hex(),
        "internal_key_y_odd": bool(q[1] & 1),
        "terms_hash_hex": terms_hash.hex(),
        "t_target_refund": t_target_refund,
        "bob_refund_xonly_hex": bob_refund_xonly.hex(),
        "tapleaf_script_hex": script.hex(),
        "tapleaf_hash_hex": leaf.hex(),
        "taptweak_hex": b32(t).hex(),
        "output_key_xonly_hex": b32(out[0]).hex(),
        "script_pubkey_hex": ("5120" + b32(out[0]).hex()),
        "d_q_hex": b32(d_q).hex(),
        "sighash_msg_hex": msg.hex(),
        "bip340_sig_hex": sig.hex(),
    }


# mul_mod_n with the three folding rounds of Section 7 (for carry bookkeeping).
def fold_rounds(a, b):
    p0 = a * b
    p1 = (p0 % 2**256) + (p0 >> 256) * C
    p2 = (p1 % 2**256) + (p1 >> 256) * C
    p3 = (p2 % 2**256) + (p2 >> 256) * C
    assert p3 < 2 * N
    r = p3 - N if p3 >= N else p3
    assert r == p0 % N
    return r, int(p3 >= 2**256)


def mul_base_vector(name, u, note):
    sig_s, carry = fold_rounds(u, GX)
    call_s, v = (sig_s, 0) if sig_s <= HALF_N else (N - sig_s, 1)
    pt = point_mul(G, u)
    return {
        "name": name,
        "note": note,
        "u_hex": b32(u).hex(),
        "U_compressed_hex": compressed(pt).hex(),
        "sig_s_hex": b32(sig_s).hex(),
        "round3_carry": carry,
        "call_s_hex": b32(call_s).hex(),
        "v": v,
        "recover_sig_hex": (b32(GX) + b32(call_s)).hex(),
        "recovered_uncompressed_hex": uncompressed64(pt).hex(),
        "y_odd": bool(pt[1] & 1),
    }


# ---------------------------------------------------------------- Ed25519 / PDA

EP = 2**255 - 19
ED = (-121665 * pow(121666, EP - 2, EP)) % EP


def ed25519_on_curve(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    y %= EP
    u = (y * y - 1) % EP
    v = (ED * y * y + 1) % EP
    x2 = u * pow(v, EP - 2, EP) % EP
    return x2 == 0 or pow(x2, (EP - 1) // 2, EP) == 1


def create_program_address(seeds, program_id):
    h = sha256(b"".join(seeds) + program_id + b"ProgramDerivedAddress")
    return None if ed25519_on_curve(h) else h


def find_program_address(seeds, program_id):
    for bump in range(255, -1, -1):
        a = create_program_address(seeds + [bytes([bump])], program_id)
        if a is not None:
            return a, bump
    raise AssertionError("no PDA")


def label32(s):
    return sha256(s.encode())


PLACEHOLDER_POOL_ID = b"parnote-pool-UNSET-PHASE5-DEPLOY"
RENT_MIN_0 = 890_880
SYSTEM_ID = b"\x00" * 32


# ---------------------------------------------------------------- Tor v3 onion addresses


def b32_rfc4648_lower(b):
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    bits = int.from_bytes(b, "big")
    nbits = len(b) * 8
    assert nbits % 5 == 0
    return "".join(alphabet[(bits >> (nbits - 5 * (i + 1))) & 31] for i in range(nbits // 5))


def onion_v3_address(pubkey):
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    return b32_rfc4648_lower(pubkey + checksum + b"\x03") + ".onion"


# ---------------------------------------------------------------- Ed25519 public keys (SLIP-0010 authorities)

ED_BY = 4 * pow(5, EP - 2, EP) % EP
ED_L = 2**252 + 27742317777372353535851937790883648493


def ed_recover_x(y, sign):
    x2 = (y * y - 1) * pow(ED * y * y + 1, EP - 2, EP) % EP
    x = pow(x2, (EP + 3) // 8, EP)
    if (x * x - x2) % EP != 0:
        x = x * pow(2, (EP - 1) // 4, EP) % EP
    assert (x * x - x2) % EP == 0
    return EP - x if (x & 1) != sign else x


ED_B = (ed_recover_x(ED_BY, 0), ED_BY)


def ed_add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = ED * x1 * x2 * y1 * y2 % EP
    return ((x1 * y2 + x2 * y1) * pow(1 + t, EP - 2, EP) % EP, (y1 * y2 + x1 * x2) * pow(1 - t, EP - 2, EP) % EP)


def ed_mul(pt, k):
    r = (0, 1)
    while k:
        if k & 1:
            r = ed_add(r, pt)
        pt = ed_add(pt, pt)
        k >>= 1
    return r


def ed25519_pubkey(seed32):
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    x, y = ed_mul(ED_B, a)
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def hmac512(key, data):
    return hmac.new(key, data, hashlib.sha512).digest()


def slip10_ed25519(root, path):
    i = hmac512(b"ed25519 seed", root)
    for idx in path:
        i = hmac512(i[32:], b"\x00" + i[:32] + (idx | 0x80000000).to_bytes(4, "big"))
    return i[:32]


# ---------------------------------------------------------------- Section 8.2 key derivation

SECP_KEY_TAG = b"parnote-secp-key-v1"
ADAPTER_ID = b"escrow-secp256k1"


def secp_ctx(role, label, program_id, tag16_, network_id, salt):
    assert len(ADAPTER_ID) == 16 and len(tag16_) == 16 and len(network_id) == 32 and len(salt) == 16
    return (
        SECP_KEY_TAG + bytes([len(ADAPTER_ID)]) + ADAPTER_ID + role.to_bytes(4, "big") + bytes([len(label)]) + label
        + program_id + tag16_ + network_id + salt
    )


def secp_derive(seed_x, role, label, program_id, tag16_, network_id, salt):
    ctx = secp_ctx(role, label, program_id, tag16_, network_id, salt)
    for ctr in range(256):
        k = i32(hmac.new(seed_x, ctx + bytes([ctr]), hashlib.sha256).digest())
        if 1 <= k < N:
            return k, ctr, ctx
    raise AssertionError("no scalar in 256 counters")


# ---------------------------------------------------------------- BIP173 / BIP350 segwit addresses

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def convertbits(data, frombits, tobits, pad):
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def segwit_encode(hrp, version, program):
    data = [version] + convertbits(program, 8, 5, True)
    const = 1 if version == 0 else BECH32M_CONST
    pm = bech32_polymod(bech32_hrp_expand(hrp) + data + [0] * 6) ^ const
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def segwit_decode(expected_hrp, addr):
    if any(ord(c) < 33 or ord(c) > 126 for c in addr) or (addr.lower() != addr and addr.upper() != addr):
        return None
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr) or len(addr) > 90:
        return None
    hrp, data = addr[:pos], [BECH32_CHARSET.find(c) for c in addr[pos + 1:]]
    if hrp != expected_hrp or -1 in data:
        return None
    const = bech32_polymod(bech32_hrp_expand(hrp) + data)
    if const not in (1, BECH32M_CONST):
        return None
    version, prog = data[0], convertbits(data[1:-6], 5, 8, False)
    if prog is None or version > 16 or not (2 <= len(prog) <= 40):
        return None
    if version == 0 and len(prog) not in (20, 32):
        return None
    if (version == 0) != (const == 1):
        return None
    return version, bytes(prog)


# ---------------------------------------------------------------- transactions and BIP341 sighash


def ser_compact(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_tx(tx, with_witness):
    out = tx["version"].to_bytes(4, "little")
    wit = with_witness and any(i.get("witness") for i in tx["vin"])
    if wit:
        out += b"\x00\x01"
    out += ser_compact(len(tx["vin"]))
    for i in tx["vin"]:
        out += i["txid_le"] + i["vout"].to_bytes(4, "little") + ser_compact(len(i["script_sig"])) + i["script_sig"]
        out += i["sequence"].to_bytes(4, "little")
    out += ser_compact(len(tx["vout"]))
    for o in tx["vout"]:
        out += o["value"].to_bytes(8, "little") + ser_compact(len(o["spk"])) + o["spk"]
    if wit:
        for i in tx["vin"]:
            items = i.get("witness") or []
            out += ser_compact(len(items)) + b"".join(ser_compact(len(x)) + x for x in items)
    return out + tx["locktime"].to_bytes(4, "little")


def txid_le(tx):
    return hashlib.sha256(hashlib.sha256(ser_tx(tx, False)).digest()).digest()


def tx_weight(tx):
    return 3 * len(ser_tx(tx, False)) + len(ser_tx(tx, True))


def taproot_sighash(tx, idx, spent, hash_type=0, leaf_hash=None):
    """BIP341 SigMsg (no annex) for SIGHASH_DEFAULT / ALL; spent = [(amount, spk)] per input."""
    assert hash_type in (0, 1)
    m = b"\x00" + bytes([hash_type]) + tx["version"].to_bytes(4, "little") + tx["locktime"].to_bytes(4, "little")
    m += sha256(b"".join(i["txid_le"] + i["vout"].to_bytes(4, "little") for i in tx["vin"]))
    m += sha256(b"".join(a.to_bytes(8, "little") for a, _ in spent))
    m += sha256(b"".join(ser_compact(len(s)) + s for _, s in spent))
    m += sha256(b"".join(i["sequence"].to_bytes(4, "little") for i in tx["vin"]))
    m += sha256(b"".join(o["value"].to_bytes(8, "little") + ser_compact(len(o["spk"])) + o["spk"] for o in tx["vout"]))
    m += bytes([2 if leaf_hash is not None else 0]) + idx.to_bytes(4, "little")
    if leaf_hash is not None:
        m += leaf_hash + b"\x00" + b"\xff\xff\xff\xff"
    return tagged_hash("TapSighash", m)


def parse_tx_no_witness(raw):
    o, tx = 4, {"version": int.from_bytes(raw[0:4], "little"), "vin": [], "vout": []}
    n = raw[o]
    o += 1
    for _ in range(n):
        txid, vout = raw[o:o + 32], int.from_bytes(raw[o + 32:o + 36], "little")
        ln = raw[o + 36]
        o += 37
        ss = raw[o:o + ln]
        o += ln
        tx["vin"].append({"txid_le": txid, "vout": vout, "script_sig": ss, "sequence": int.from_bytes(raw[o:o + 4], "little")})
        o += 4
    n = raw[o]
    o += 1
    for _ in range(n):
        val, ln = int.from_bytes(raw[o:o + 8], "little"), raw[o + 8]
        tx["vout"].append({"value": val, "spk": raw[o + 9:o + 9 + ln]})
        o += 9 + ln
    tx["locktime"] = int.from_bytes(raw[o:o + 4], "little")
    assert o + 4 == len(raw)
    return tx

# ---------------------------------------------------------------- self-checks


def self_check():
    # BIP340 test vector 0 (seckey 3, aux 0, msg 0).
    assert bip340_pubkey(3).hex().upper() == "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
    sig = bip340_sign(3, b"\x00" * 32, b"\x00" * 32)
    assert sig.hex().upper() == (
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
    ), sig.hex()
    # BIP327 key_agg_vectors.json: KeyAgg([X1, X2, X3]).
    xs = [
        bytes.fromhex("02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"),
        bytes.fromhex("03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659"),
        bytes.fromhex("023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66"),
    ]
    q, _, _ = key_agg(xs)
    assert b32(q[0]).hex().upper() == "90539EEDE565F5D054F32CC0C220126889ED1E5D193BAF15AEF344FE59D4610C", b32(q[0]).hex()
    # The System program ID is a valid point (y = 0); a known PDA rule check.
    assert ed25519_on_curve(SYSTEM_ID)
    # BIP341 wallet-test-vectors.json, keyPathSpending[0]: SigMsg hashes of inputs 3 (SIGHASH_ALL) and 4 (SIGHASH_DEFAULT).
    raw = bytes.fromhex(
        "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def6"
        "1273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000ffffffff"
        "f0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd"
        "3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b"
        "88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7"
        "eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b00000000"
        "1976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f7"
        "8bab962b0065cd1d"
    )
    spent = [(a, bytes.fromhex(h)) for a, h in (
        (420000000, "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"),
        (462000000, "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"),
        (294000000, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"),
        (504000000, "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e"),
        (630000000, "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605"),
        (378000000, "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc"),
        (672000000, "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831"),
        (546000000, "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5"),
        (588000000, "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220"),
    )]
    tx = parse_tx_no_witness(raw)
    assert ser_tx(tx, False) == raw
    assert taproot_sighash(tx, 3, spent, 1).hex() == "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669"
    assert taproot_sighash(tx, 4, spent, 0).hex() == "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef"
    # BIP341 scriptPubKey[0]: key-path-only tweak and BIP350 address.
    p0 = lift_x(0xD6889CB081036E0FAEFA3A35157AD71086B123B2B144B649798B494C300A961D)
    tw = i32(tagged_hash("TapTweak", b32(p0[0])))
    assert b32(tw).hex() == "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70"
    assert segwit_encode("bc", 1, b32(point_add(p0, point_mul(G, tw))[0])) == "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5"
    # BIP173 / BIP350 decoding.
    assert segwit_decode("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0") == (1, b32(GX))
    assert segwit_decode("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4") == (0, bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
    assert segwit_decode("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh") is None
    # RFC 8032 test 1 (Ed25519 public key).
    assert ed25519_pubkey(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")).hex() == (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    # A published Tor v3 onion service address round-trips through its own checksum.
    onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad"
    bits = 0
    for ch in onion:
        bits = (bits << 5) | "abcdefghijklmnopqrstuvwxyz234567".index(ch)
    raw35 = bits.to_bytes(35, "big")
    assert raw35[34] == 3 and onion_v3_address(raw35[:32]) == onion + ".onion"


# ---------------------------------------------------------------- bond vectors


def bond_vectors():
    program_id = label32("parnote-pex-vector-bond-program-id-v1")
    MIN = 50_000_000
    cases = []
    for i, bonded in enumerate([MIN, 1_000_000_000, 123 * MIN]):
        cold = label32(f"parnote-pex-vector-cold-{i}")
        hot = label32(f"parnote-pex-vector-hot-{i}")
        salt = label32(f"parnote-pex-vector-salt-{i}")[:16]
        bond_pda, bond_bump = find_program_address([b"parnote-bond-v1", cold, salt], program_id)
        vault_pda, vault_bump = find_program_address([b"parnote-bond-vault-v1", bond_pda], program_id)
        pre = (
            b"parnote-bond-fund-v1" + program_id + PLACEHOLDER_POOL_ID + bond_pda + vault_pda
            + bonded.to_bytes(8, "little") + cold + hot
        )
        assert len(pre) == 220
        onion = label32(f"parnote-pex-vector-onion-{i}")
        assets = [0b0000001, 0b1100000, 0b1111111][i]
        state = (
            bytes([1, 1, bond_bump, vault_bump, 0, 0, 0, 0]) + bonded.to_bytes(8, "little") + cold + hot + onion
            + assets.to_bytes(8, "little") + (3).to_bytes(8, "little") + (1_000 + i).to_bytes(8, "little")
            + (0).to_bytes(8, "little") + (1_000 + i).to_bytes(8, "little") + salt
        )
        assert len(state) == 168
        create_ix = bytes([0x00]) + bonded.to_bytes(8, "little") + salt + onion + assets.to_bytes(8, "little")
        assert len(create_ix) == 65
        update_ix = bytes([0x03]) + onion + assets.to_bytes(8, "little")
        assert len(update_ix) == 41
        cases.append({
            "name": f"bond_{i}_{bonded}",
            "program_id_hex": program_id.hex(),
            "pool_program_id_hex": PLACEHOLDER_POOL_ID.hex(),
            "cold_authority_hex": cold.hex(),
            "hot_pubkey_hex": hot.hex(),
            "salt_hex": salt.hex(),
            "bond_pda_hex": bond_pda.hex(),
            "bond_bump": bond_bump,
            "vault_pda_hex": vault_pda.hex(),
            "vault_bump": vault_bump,
            "bonded_lamports": bonded,
            "adapter_hash_preimage_hex": pre.hex(),
            "adapter_data_hash_hex": sha256(pre).hex(),
            "onion_v3_pubkey_hex": onion.hex(),
            "onion_v3_address": onion_v3_address(onion),
            "supported_assets_bitmask": assets,
            "bond_state_active_hex": state.hex(),
            "bond_state_active_fields": {"version": 1, "state": 1, "descriptor_rev": 3, "funded_slot": 1_000 + i, "unlock_requested_slot": 0, "descriptor_updated_slot": 1_000 + i},
            "create_bond_ix_hex": create_ix.hex(),
            "update_descriptor_ix_hex": update_ix.hex(),
        })
    # Zero-fee withdrawals (BOND-D12): the full bonded amount leaves the vault.
    withdrawals = [
        {"bonded_lamports": bonded, "public_in_to_pool": bonded, "public_exit_lamports": bonded}
        for bonded in (MIN, 2 * MIN, 1_000_000_000, 5_000_000_000, 10_000_000_000, 250_000_000_000, 123 * MIN)
    ]
    flags = [{"caller_flags": f, "accepted": (f & ~0x03) == 0, "cpi_flags": ((f & 0x01) | 0x02) if (f & ~0x03) == 0 else None} for f in range(8)]
    negatives = [
        {"name": "bonded_zero", "bonded_lamports": 0, "error": "InvalidBondAmount"},
        {"name": "bonded_below_min", "bonded_lamports": MIN - 1, "error": "InvalidBondAmount"},
        {"name": "bonded_not_multiple_plus_1", "bonded_lamports": MIN + 1, "error": "InvalidBondAmount"},
        {"name": "bonded_not_multiple_1_5x", "bonded_lamports": MIN * 3 // 2, "error": "InvalidBondAmount"},
        {"name": "bonded_not_multiple_u64_max", "bonded_lamports": 2**64 - 1, "error": "InvalidBondAmount"},
        {"name": "cold_eq_hot", "error": "InvalidAuthority"},
        {"name": "onion_zero", "error": "InvalidOnionPubkey"},
    ]
    # Every u64 bitmask is accepted on create_bond and update_descriptor:
    # 0 is the discovery soft-pause, bits 7..=63 are forward-compatible assets.
    positive_assets = [
        {"name": "assets_zero_soft_pause", "supported_assets_bitmask": 0},
        {"name": "assets_bit7", "supported_assets_bitmask": 1 << 7},
        {"name": "assets_bit63", "supported_assets_bitmask": 1 << 63},
        {"name": "assets_all_bits", "supported_assets_bitmask": (1 << 64) - 1},
    ]
    return {
        "description": "Phase 5 PEX draft vectors for spec/BOND.md (generated by vectors/gen/gen_pex_vectors.py; independent Python provenance)",
        "spec": "BOND.md v2.3 draft (flexible bond sizing, forward-compatible bitmask, assets == 0 soft-pause, zero-fee withdrawals)",
        "constants": {
            "BOND_STATE_LEN": 168, "ADAPTER_HASH_PREIMAGE_LEN": 220, "ADAPTER_HASH_TAG": "parnote-bond-fund-v1",
            "CREATE_BOND_DATA_LEN": 65, "BOND_SEED": "parnote-bond-v1", "VAULT_SEED": "parnote-bond-vault-v1",
            "IX_ACCOUNTS": [5, 11, 5, 2, 3, 2, 2, 6, 13], "MAX_IX_ACCOUNTS": 13, "ENTRYPOINT_MAX_ACCOUNTS": 14,
            "MIN_BOND_LAMPORTS": MIN, "ASSETS_DEFINED_MASK": 0x7F,
            "devnet": {"ACTIVATION_DELAY_SLOTS": 150, "UNBONDING_DELAY_SLOTS": 600},
            "mainnet": {"ACTIVATION_DELAY_SLOTS": 216_000, "UNBONDING_DELAY_SLOTS": 1_512_000},
            "errors": {n: 0x1000 + i for i, n in enumerate([
                "InvalidInstructionData", "WrongAccountCount", "MissingSigner", "AccountNotWritable", "InvalidSystemProgram",
                "InvalidPoolProgram", "InvalidPda", "InvalidOwner", "AccountAlreadyInitialized", "InvalidState", "InvalidBondAmount",
                "InvalidAuthority", "InvalidOnionPubkey", "InvalidAssetsBitmask", "AliasedRecipient", "InvalidTransactArgs",
                "VaultBalanceMismatch", "UnbondingNotElapsed", "ArithmeticOverflow"])},
        },
        "bonds": cases,
        "withdraw_zero_fee": withdrawals,
        "fund_flags": flags,
        "create_negative": negatives,
        "create_positive_assets": positive_assets,
    }


# ---------------------------------------------------------------- escrow vectors


def tag16(s):
    return s.encode() + b"\x00" * (16 - len(s))


def terms_bytes(t):
    b = (
        tag16(t["tag"]) + t["alice"] + t["bob"] + t["U_a"] + t["U_b"] + t["bob_refund_xonly"] + b"\x00" * 6 + t["alice_salt"]
        + t["bob_salt"] + t["hint"].to_bytes(8, "little") + t["payout"].to_bytes(8, "little") + t["stipend"].to_bytes(8, "little")
        + t["target"].to_bytes(8, "little") + t["t0"].to_bytes(8, "little", signed=True)
        + t["t_ready_deadline"].to_bytes(8, "little", signed=True) + t["t_target_refund"].to_bytes(8, "little", signed=True)
        + t["claim_window"].to_bytes(4, "little") + t["conf"].to_bytes(4, "little") + t["network_id"]
        + t["integrator_id"].to_bytes(4, "little")
    )
    assert len(b) == 316
    return b


def escrow_vectors():
    program_id = label32("parnote-pex-vector-escrow-secp256k1-program-id-v1")
    mb = []
    mb.append(mul_base_vector("s_1", 1, "u = 1"))
    mb.append(mul_base_vector("s_2", 2, "u = 2"))
    mb.append(mul_base_vector("s_3", 3, "u = 3"))
    mb.append(mul_base_vector("s_n_minus_1", N - 1, "u = N - 1"))
    mb.append(mul_base_vector("s_n_minus_2", N - 2, "u = N - 2"))
    mb.append(mul_base_vector("s_half_n", HALF_N, "u = floor(N / 2)"))
    mb.append(mul_base_vector("s_half_n_plus_1", HALF_N + 1, "u = floor(N / 2) + 1"))
    for k in (64, 128, 192):
        for d, nm in ((-1, "minus_1"), (0, ""), (1, "plus_1")):
            u = 2**k + d
            mb.append(mul_base_vector(f"s_2pow{k}{'_' + nm if nm else ''}", u, f"limb carry boundary 2^{k}{'%+d' % d if d else ''}"))
    # Low-S boundary: sig_s == HALF_N exactly (v = 0) and HALF_N + 1 (v = 1).
    gx_inv = pow(GX, N - 2, N)
    mb.append(mul_base_vector("sig_s_eq_half_n", HALF_N * gx_inv % N, "sig_s == floor(N / 2): v = 0 (boundary)"))
    mb.append(mul_base_vector("sig_s_eq_half_n_plus_1", (HALF_N + 1) * gx_inv % N, "sig_s == floor(N / 2) + 1: v = 1 (boundary)"))
    seed = 1
    while len(mb) < 40:
        seed += 1
        u = i32(label32(f"parnote-pex-vector-scalar-{seed}")) % N
        if u:
            mb.append(mul_base_vector(f"random_{seed}", u, "deterministic pseudo-random scalar"))
    cover = {(v["v"], v["y_odd"]) for v in mb}
    assert cover == {(0, False), (0, True), (1, False), (1, True)}, cover
    neg = [
        {"name": "u_zero", "u_hex": b32(0).hex(), "reason": "u = 0 is not canonical"},
        {"name": "u_n", "u_hex": b32(N).hex(), "reason": "u = N is not canonical"},
        {"name": "u_max", "u_hex": "ff" * 32, "reason": "u = 2^256 - 1 is not canonical"},
        {"name": "wrong_parity", "u_hex": b32(1).hex(), "U_compressed_hex": ("03" + b32(GX).hex()), "reason": "y parity of -G"},
        {"name": "prefix_04", "u_hex": b32(1).hex(), "U_compressed_hex": ("04" + b32(GX).hex()), "reason": "prefix 0x04 rejected"},
        {"name": "x_eq_p", "u_hex": b32(1).hex(), "U_compressed_hex": ("02" + b32(P).hex()), "reason": "x >= P"},
        {"name": "x_zero", "u_hex": b32(1).hex(), "U_compressed_hex": ("02" + b32(0).hex()), "reason": "x = 0"},
    ]
    general = []
    for b_hex in (
        "c973e8ecba391009757a0ddaadba25f9135f879db6d9b0869f08007b20741055",
        "c973e8ecba391009757a0ddaadba4beba9dac73de09008a8a9ce16beb6051279",
        "c973e8f951779ed5190b0e72055b03a3ef01e72255939b966912084db9533a5c",
        "fbd0e327e8c7540bd2d891515928af7725da6f49f601d8a5e96b7d233d228aeb",
    ):
        a, b = 2**256 - 1, int(b_hex, 16)
        r, carry = fold_rounds(a, b)
        assert carry == 1
        general.append({"a_hex": b32(a).hex(), "b_hex": b_hex, "r_hex": b32(r).hex(), "round3_carry": 1})
    for a, b, nm in ((N - 1, N - 1, "n1_sq"), (2**256 - 1, 2**256 - 1, "max_sq"), (2**128, 2**128, "2pow128_sq"), (2**128 - 1, 2**128 + 1, "2pow128_pm1"), (GX, N - 1, "gx_n1")):
        r, carry = fold_rounds(a, b)
        general.append({"name": nm, "a_hex": b32(a).hex(), "b_hex": b32(b).hex(), "r_hex": b32(r).hex(), "round3_carry": carry})
    general[0]["name"], general[1]["name"], general[2]["name"], general[3]["name"] = "round3_a", "round3_b", "round3_c", "round3_d"
    # Truncation reference: dropping bit 256 yields lo(P_3) unreduced, off by exactly c from the true result.
    for g in general[:4]:
        a, b = int(g["a_hex"], 16), int(g["b_hex"], 16)
        p0 = a * b
        p1 = (p0 % 2**256) + (p0 >> 256) * C
        p2 = (p1 % 2**256) + (p1 >> 256) * C
        p3 = (p2 % 2**256) + (p2 >> 256) * C
        lo = p3 % 2**256
        wrong = lo - N if lo >= N else lo
        assert wrong != int(g["r_hex"], 16) and (int(g["r_hex"], 16) - wrong) % N == C % N
        g["truncated_wrong_r_hex"] = b32(wrong).hex()
    csn = []
    for t in (500_000_000, 1_700_000_000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        push = cscriptnum_push(t)
        csn.append({"t": t, "push_hex": push.hex(), "len": len(push) - 1})
    # Swap terms and key handover.
    swaps = []
    t0 = 1_800_000_000
    for i, (tag, cw, gap, t_ref_override) in enumerate((
        ("litecoin:LTC", 1_800, 86_400, None),
        ("bitcoin:BTC", 3_600, 86_400, None),
        ("bitcoin:tBTC", 3_600, 86_400, 0x80000000 + 12_345),
    )):
        u_a = i32(label32(f"parnote-pex-vector-u_a-{i}")) % N
        u_b = i32(label32(f"parnote-pex-vector-u_b-{i}")) % N
        r_key = i32(label32(f"parnote-pex-vector-bob-refund-{i}")) % N
        bob_refund_xonly = b32(point_mul(G, r_key)[0])
        U_a, U_b = compressed(point_mul(G, u_a)), compressed(point_mul(G, u_b))
        t_rd = t0 + 3_600 + i
        t_ref = t_ref_override if t_ref_override else t_rd + cw + gap
        terms = {
            "tag": tag, "alice": label32(f"alice-{i}"), "bob": label32(f"bob-{i}"), "U_a": U_a, "U_b": U_b,
            "bob_refund_xonly": bob_refund_xonly, "alice_salt": label32(f"alice-salt-{i}")[:16], "bob_salt": label32(f"bob-salt-{i}")[:16],
            "hint": 2_900_000 + i, "payout": [2_000_000_000, 1_500_000_000, 1_300_480][i], "stipend": [0, 3_000_000, 890_880][i],
            "target": [50_000_000, 100_000, 10_000][i], "t0": t0 + i, "t_ready_deadline": t_rd, "t_target_refund": t_ref,
            "claim_window": cw, "conf": [6, 2, 1][i], "network_id": label32(f"genesis-{tag}"),
            "integrator_id": [0, 0x0001E240, 0xFFFFFFFF][i],
        }
        tb = terms_bytes(terms)
        th = sha256(b"parnote-secp-v02" + program_id + tb)
        state_pda, state_bump = find_program_address([b"escrow-secp-st", th], program_id)
        vault_pda, vault_bump = find_program_address([b"escrow-secp-vt", th], program_id)
        kh = key_handover(u_a, u_b, th, t_ref, bob_refund_xonly, sha256(f"parnote-pex-vector-sighash-{i}".encode()))
        swaps.append({
            "name": f"swap_{i}_{tag.replace(':', '_')}",
            "program_id_hex": program_id.hex(),
            "terms_hex": tb.hex(),
            "terms_hash_hex": th.hex(),
            "integrator_id": terms["integrator_id"],
            "state_pda_hex": state_pda.hex(), "state_bump": state_bump,
            "vault_pda_hex": vault_pda.hex(), "vault_bump": vault_bump,
            "deployer_fee": {str(bps): terms["payout"] * bps // 10_000 for bps in (0, 5, 200)},
            "vault_required": {str(bps): terms["payout"] + terms["payout"] * bps // 10_000 + terms["stipend"] for bps in (0, 5, 200)},
            "key_handover": kh,
        })
    tags = [
        {"tag": "litecoin:LTC", "valid": True}, {"tag": "litecoin:tLTC", "valid": True}, {"tag": "bitcoin:BTC", "valid": True},
        {"tag": "bitcoin:tBTC", "valid": True}, {"tag": "bitcoin:sBTC", "valid": True}, {"tag": "", "valid": False},
        {"tag": "bitcoinBTC", "valid": False}, {"tag": "bitcoin BTC:", "valid": False}, {"tag": "a:bcdefghijklmno", "valid": True},
    ]
    assert all(len(t["tag"]) <= 16 for t in tags)
    return {
        "description": "Phase 5 PEX draft vectors for spec/ESCROW_SECP256K1.md (generated by vectors/gen/gen_pex_vectors.py; independent Python provenance)",
        "spec": "ESCROW_SECP256K1.md v2.3 draft",
        "constants": {
            "N_hex": b32(N).hex(), "HALF_N_hex": b32(HALF_N).hex(), "P_hex": b32(P).hex(), "G_X_hex": b32(GX).hex(), "C_hex": b32(C).hex(),
            "TERMS_TAG": "parnote-secp-v02", "ESCROW_STATE_SEED": "escrow-secp-st", "ESCROW_VAULT_SEED": "escrow-secp-vt",
            "SWAP_TERMS_LEN": 316, "ESCROW_STATE_FULL_LEN": 448, "ESCROW_STATE_SETTLED_LEN": 312,
            "SWAP_TERMS_INTEGRATOR_ID_OFFSET": 312, "ESCROW_STATE_FULL_INTEGRATOR_ID_OFFSET": 408,
            "ESCROW_STATE_SETTLED_INTEGRATOR_ID_OFFSET": 296,
            "IX_ACCOUNTS": [4, 5, 2, 2, 0, 3, 7, 13, 3, 3, 11, 4], "MAX_IX_ACCOUNTS": 13, "ENTRYPOINT_MAX_ACCOUNTS": 14,
            "MIN_CLAIM_WINDOW_S": 1_200, "MIN_TARGET_REFUND_GAP_S": 86_400, "SECRETLESS_REFUND_MARGIN_S": 3_600, "RETENTION_S": 2_592_000,
            "SDK_TARGET_REFUND_GAP_POLICY_S": 172_800, "STATE_VERSION": 1,
            "ESCROW_STATE_FULL_RESERVED_OFFSET": 412, "ESCROW_STATE_FULL_RESERVED_LEN": 36,
            "ESCROW_STATE_SETTLED_RESERVED_OFFSET": 300, "ESCROW_STATE_SETTLED_RESERVED_LEN": 12,
            "status": {"Open": 0, "Ready": 1, "Claimed": 2, "Refunded": 3, "Cancelled": 5, "Unfunded": 7},
        },
        "mul_base_eq": mb,
        "mul_base_eq_negative": neg,
        "mul_mod_n": general,
        "cscriptnum": csn,
        "asset_chain_tag": tags,
        "swaps": swaps,
    }


# ---------------------------------------------------------------- seed-only Taproot recovery vectors (Section 8.2 to 8.7)

SECP_NETWORKS = [
    ("bitcoin:BTC", "mainnet", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", "bc", False),
    ("bitcoin:tBTC", "testnet3", "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943", "tb", True),
    ("bitcoin:tBTC", "testnet4", "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043", "tb", True),
    ("bitcoin:tBTC", "regtest", "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206", "bcrt", True),
    ("bitcoin:sBTC", "signet", "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6", "tb", True),
    ("litecoin:LTC", "mainnet", "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2", "ltc", False),
    ("litecoin:tLTC", "testnet4", "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0", "tltc", True),
    ("litecoin:tLTC", "regtest", "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9", "rltc", True),
]

RECOVERY_CASES = [
    # name, network row index, outcome, destination kind, 5-byte CScriptNum, required (y_odd(P), y_odd(Q))
    ("btc_mainnet_claimed_keypath", 0, "claimed", "p2tr", False, (False, True)),
    ("btc_testnet3_refunded_keypath", 1, "refunded", "p2wpkh", False, (True, False)),
    ("btc_regtest_refunded_secretless_cltv", 3, "secretless", "p2tr", False, (True, True)),
    ("ltc_mainnet_claimed_keypath", 5, "claimed", "p2wpkh", False, (True, True)),
    ("ltc_testnet4_refunded_keypath", 6, "refunded", "p2tr", False, (False, False)),
    ("ltc_regtest_refunded_secretless_cltv_5byte", 7, "secretless", "p2wpkh", True, (True, False)),
]

SWEEP_FEE_RATE = 2
DUST_P2TR, DUST_P2WPKH = 330, 294
SECP_POK_TAG = "parnote-secp-pok-v1"


def secp_pok_msg(role, ctx210):
    assert len(ctx210) == 210
    return tagged_hash(SECP_POK_TAG, bytes([role]) + ctx210)


def secp_full_state(t, th, state_bump, vault_bump, status, flags, revealed, deployer_fee, tcd, settled_at):
    b = (
        bytes([1, 1, status, flags, state_bump, vault_bump, 0, 0]) + th + t["alice"] + t["bob"] + t["U_a"] + t["U_b"]
        + t["bob_refund_xonly"] + b"\x00" * 6 + t["alice_salt"] + t["bob_salt"] + revealed
        + t["payout"].to_bytes(8, "little") + deployer_fee.to_bytes(8, "little") + t["stipend"].to_bytes(8, "little")
        + t["target"].to_bytes(8, "little") + t["hint"].to_bytes(8, "little") + t["t0"].to_bytes(8, "little", signed=True)
        + t["t_ready_deadline"].to_bytes(8, "little", signed=True) + tcd.to_bytes(8, "little", signed=True)
        + t["t_target_refund"].to_bytes(8, "little", signed=True) + settled_at.to_bytes(8, "little", signed=True)
        + t["claim_window"].to_bytes(4, "little") + t["conf"].to_bytes(4, "little") + tag16(t["tag"]) + t["network_id"]
        + t["integrator_id"].to_bytes(4, "little") + b"\x00" * 36
    )
    assert len(b) == 448
    return b


def secp_settled_state(t, th, status, flags, settled_at, counterparty_u, recovery_salt, revealed):
    b = (
        bytes([1, 2, status, flags, 0, 0, 0, 0]) + settled_at.to_bytes(8, "little", signed=True) + t["hint"].to_bytes(8, "little")
        + t["alice"] + t["bob"] + th + t["bob_refund_xonly"] + t["t_target_refund"].to_bytes(8, "little", signed=True)
        + counterparty_u + b"\x00" * 7 + recovery_salt + revealed + tag16(t["tag"]) + t["network_id"]
        + t["integrator_id"].to_bytes(4, "little") + b"\x00" * 12
    )
    assert len(b) == 312
    return b


def recovery_vectors():
    program_id = label32("parnote-pex-vector-escrow-secp256k1-program-id-v1")
    cases = []
    for i, (name, net_idx, outcome, dest_kind, five, parity) in enumerate(RECOVERY_CASES):
        # The first salt variant whose Taproot keys have the required parities, so that every
        # combination of the BIP341 internal-key negation and the BIP340 output-key negation is covered.
        variant = 0
        while recovery_case(program_id, i, net_idx, five, variant)["parity"] != parity:
            variant += 1
        cases.append(recovery_case(program_id, i, net_idx, five, variant, name, outcome, dest_kind))
    return recovery_document(cases)


def recovery_case(program_id, i, net_idx, five, variant, name=None, outcome=None, dest_kind=None):
    tag, network, genesis_hex, hrp, enabled = SECP_NETWORKS[net_idx]
    network_id = bytes.fromhex(genesis_hex)
    alice_root = hashlib.sha512(f"parnote-secp-recovery-vector-alice-root-{i}".encode()).digest()
    bob_root = hashlib.sha512(f"parnote-secp-recovery-vector-bob-root-{i}".encode()).digest()
    alice_seed_x = hmac512(b"parnote-swap-seed-v3", alice_root)[:32]
    bob_seed_x = hmac512(b"parnote-swap-seed-v3", bob_root)[:32]
    alice_index, bob_index = i, 2 * i + 1
    alice_auth_seed = slip10_ed25519(alice_root, [44, 501, 20558, 5, alice_index])
    bob_auth_seed = slip10_ed25519(bob_root, [44, 501, 20558, 6, bob_index])
    alice, bob = ed25519_pubkey(alice_auth_seed), ed25519_pubkey(bob_auth_seed)
    alice_salt = label32(f"parnote-secp-recovery-vector-alice-salt-{i}-{variant}")[:16]
    bob_salt = label32(f"parnote-secp-recovery-vector-bob-salt-{i}-{variant}")[:16]
    t16 = tag16(tag)
    u_a, ctr_a, ctx_a = secp_derive(alice_seed_x, 5, b"u_a", program_id, t16, network_id, alice_salt)
    u_b, ctr_b, ctx_b = secp_derive(bob_seed_x, 6, b"u_b", program_id, t16, network_id, bob_salt)
    r_sk, ctr_r, ctx_r = secp_derive(bob_seed_x, 6, b"bob_refund", program_id, t16, network_id, bob_salt)
    U_a, U_b = compressed(point_mul(G, u_a)), compressed(point_mul(G, u_b))
    bob_refund_xonly = b32(point_mul(G, r_sk)[0])
    assert U_a[1:] != U_b[1:] and bob_refund_xonly not in (U_a[1:], U_b[1:])
    btc = tag.startswith("bitcoin:")
    cw = 3_600 if btc else 1_800
    t0 = 1_800_000_000 + 10_000 * i
    t_rd = t0 + 7_200
    t_ref = (0x80000000 + 777 + i) if five else t_rd + cw + 172_800
    assert t_ref - (t_rd + cw) >= 172_800 and 500_000_000 <= t_ref <= 0xFFFFFFFF
    terms = {
        "tag": tag, "alice": alice, "bob": bob, "U_a": U_a, "U_b": U_b, "bob_refund_xonly": bob_refund_xonly,
        "alice_salt": alice_salt, "bob_salt": bob_salt, "hint": (2_500_000 if btc else 2_900_000) + i,
        "payout": 1_000_000_000 + 1_000_000 * i, "stipend": 0, "target": [100_000, 250_000, 10_000, 5_000_000, 75_000, 12_345][i],
        "t0": t0, "t_ready_deadline": t_rd, "t_target_refund": t_ref, "claim_window": cw, "conf": 2 if btc else 6,
        "network_id": network_id, "integrator_id": [0, 0x8001E240, 0, 7, 0, 0xFFFFFFFF][i],
    }
    tb = terms_bytes(terms)
    th = sha256(b"parnote-secp-v02" + program_id + tb)
    state_pda, state_bump = find_program_address([b"escrow-secp-st", th], program_id)
    vault_pda, vault_bump = find_program_address([b"escrow-secp-vt", th], program_id)
    # Taproot output.
    q, coeffs, l_hash = key_agg([U_a, U_b])
    script = tapleaf_script(th, t_ref, bob_refund_xonly)
    leaf = tagged_hash("TapLeaf", b"\xc0" + compact_size(len(script)) + script)
    tweak = i32(tagged_hash("TapTweak", b32(q[0]) + leaf))
    assert tweak < N
    out = point_add(lift_x(q[0]), point_mul(G, tweak))
    assert out is not None
    if name is None:
        return {"parity": (bool(q[1] & 1), bool(out[1] & 1))}
    spk = b"\x51\x20" + b32(out[0])
    control = bytes([0xC0 | (out[1] & 1)]) + b32(q[0])
    d = (coeffs[0] * u_a + coeffs[1] * u_b) % N
    if q[1] & 1:
        d = N - d
    d_q = (d + tweak) % N
    assert d_q != 0 and point_mul(G, d_q)[0] == out[0]
    # Negotiation proofs (Section 8.6).
    pok_ctx = t16 + network_id + program_id + alice_salt + bob_salt + U_a + U_b + bob_refund_xonly
    pok_a_msg, pok_b_msg = secp_pok_msg(1, pok_ctx), secp_pok_msg(2, pok_ctx)
    pok_a, pok_b = bip340_sign(u_a, pok_a_msg, b"\x00" * 32), bip340_sign(u_b, pok_b_msg, b"\x00" * 32)
    assert bip340_verify(U_a[1:], pok_a_msg, pok_a) and bip340_verify(U_b[1:], pok_b_msg, pok_b)
    # On-chain history: set_ready at t0 + 100 (not for the secretless case), then the outcome.
    if outcome == "claimed":
        tcd = t0 + 100 + cw
        event_at, status, revealed = tcd - 900, 2, b32(u_b)
        cp_u, rec_salt, sweeper = U_b, alice_salt, "alice"
    elif outcome == "refunded":
        tcd = t0 + 100 + cw
        event_at, status, revealed = tcd + 60, 3, b32(u_a)
        cp_u, rec_salt, sweeper = U_a, bob_salt, "bob"
    else:
        tcd = 0
        event_at, status, revealed = t_ref + 3_600, 3, b"\x00" * 32
        cp_u, rec_salt, sweeper = U_a, bob_salt, "bob"
    settled_at = event_at + 120
    full_after = secp_full_state(terms, th, state_bump, vault_bump, status, 0, revealed, 0, tcd, 0)
    settled = secp_settled_state(terms, th, status, 0x02, settled_at, cp_u, rec_salt, revealed)
    # Synthetic lock transaction (unsigned funding input; only its txid is referenced).
    lock = {"version": 2, "vin": [{"txid_le": label32(f"parnote-secp-recovery-vector-funding-{i}"), "vout": 1, "script_sig": b"",
            "sequence": 0xFFFFFFFD}], "vout": [{"value": terms["target"], "spk": spk}], "locktime": 0}
    lock_txid = txid_le(lock)
    # Destination.
    if dest_kind == "p2tr":
        dx = b32(point_mul(G, i32(label32(f"parnote-secp-recovery-vector-dest-{i}")) % N)[0])
        dest_spk, dest_addr, dust = b"\x51\x20" + dx, segwit_encode(hrp, 1, dx), DUST_P2TR
    else:
        h20 = label32(f"parnote-secp-recovery-vector-dest-{i}")[:20]
        dest_spk, dest_addr, dust = b"\x00\x14" + h20, segwit_encode(hrp, 0, h20), DUST_P2WPKH
    assert segwit_decode(hrp, dest_addr) is not None
    keypath = outcome != "secretless"
    tx = {"version": 2, "vin": [{"txid_le": lock_txid, "vout": 0, "script_sig": b"",
          "sequence": 0xFFFFFFFD if keypath else 0xFFFFFFFE}], "vout": [{"value": 0, "spk": dest_spk}],
          "locktime": 0 if keypath else t_ref}
    # Exact vsize with a 64-byte BIP340 signature (SIGHASH_DEFAULT).
    tx["vin"][0]["witness"] = [b"\x00" * 64] if keypath else [b"\x00" * 64, script, control]
    weight = tx_weight(tx)
    vsize = (weight + 3) // 4
    fee = SWEEP_FEE_RATE * vsize
    tx["vout"][0]["value"] = terms["target"] - fee
    assert tx["vout"][0]["value"] >= dust
    spent = [(terms["target"], spk)]
    if keypath:
        sighash = taproot_sighash(tx, 0, spent, 0)
        sig = bip340_sign(d_q, sighash, b"\x00" * 32)
        assert bip340_verify(b32(out[0]), sighash, sig)
        tx["vin"][0]["witness"] = [sig]
    else:
        sighash = taproot_sighash(tx, 0, spent, 0, leaf)
        sig = bip340_sign(r_sk, sighash, b"\x00" * 32)
        assert bip340_verify(bob_refund_xonly, sighash, sig)
        tx["vin"][0]["witness"] = [sig, script, control]
    assert tx_weight(tx) == weight
    raw = ser_tx(tx, True)
    return {
        "name": name,
        "salt_variant": variant,
        "asset_chain_tag": tag,
        "network": network,
        "hrp": hrp,
        "enabled_in_sdk": enabled,
        "outcome": outcome,
        "sweeper": sweeper,
        "program_id_hex": program_id.hex(),
        "alice": {
            "root_hex": alice_root.hex(), "seed_x_hex": alice_seed_x.hex(), "auth_index": alice_index,
            "auth_path": f"m/44'/501'/20558'/5'/{alice_index}'", "auth_seed_hex": alice_auth_seed.hex(), "auth_pubkey_hex": alice.hex(),
            "u_a": {"role": 5, "label": "u_a", "ctr": ctr_a, "ctx_hex": ctx_a.hex(), "secret_hex": b32(u_a).hex(), "public_hex": U_a.hex()},
        },
        "bob": {
            "root_hex": bob_root.hex(), "seed_x_hex": bob_seed_x.hex(), "auth_index": bob_index,
            "auth_path": f"m/44'/501'/20558'/6'/{bob_index}'", "auth_seed_hex": bob_auth_seed.hex(), "auth_pubkey_hex": bob.hex(),
            "u_b": {"role": 6, "label": "u_b", "ctr": ctr_b, "ctx_hex": ctx_b.hex(), "secret_hex": b32(u_b).hex(), "public_hex": U_b.hex()},
            "bob_refund": {"role": 6, "label": "bob_refund", "ctr": ctr_r, "ctx_hex": ctx_r.hex(), "secret_hex": b32(r_sk).hex(),
                           "public_xonly_hex": bob_refund_xonly.hex()},
        },
        "terms_hex": tb.hex(),
        "terms_hash_hex": th.hex(),
        "state_pda_hex": state_pda.hex(), "state_bump": state_bump,
        "vault_pda_hex": vault_pda.hex(), "vault_bump": vault_bump,
        "pok": {"ctx_hex": pok_ctx.hex(), "alice_msg_hex": pok_a_msg.hex(), "alice_sig_hex": pok_a.hex(),
                "bob_msg_hex": pok_b_msg.hex(), "bob_sig_hex": pok_b.hex()},
        "taproot": {
            "keyagg_coeff_a_hex": b32(coeffs[0]).hex(), "keyagg_coeff_b_hex": b32(coeffs[1]).hex(),
            "internal_key_xonly_hex": b32(q[0]).hex(), "internal_key_y_odd": bool(q[1] & 1),
            "tapleaf_script_hex": script.hex(), "tapleaf_hash_hex": leaf.hex(), "taptweak_hex": b32(tweak).hex(),
            "output_key_xonly_hex": b32(out[0]).hex(), "output_key_y_odd": bool(out[1] & 1),
            "script_pubkey_hex": spk.hex(), "address": segwit_encode(hrp, 1, b32(out[0])),
            "control_block_hex": control.hex(), "d_q_hex": b32(d_q).hex(),
        },
        "chain": {"t_claim_deadline": tcd, "event_at": event_at, "settled_at": settled_at},
        "escrow_state_full_after_outcome_hex": full_after.hex(),
        "escrow_state_settled_hex": settled.hex(),
        "lock_tx_hex": ser_tx(lock, False).hex(),
        "lock_txid_hex": lock_txid[::-1].hex(),
        "sweep": {
            "path": "key" if keypath else "script",
            "signing_key_hex": b32(d_q if keypath else r_sk).hex(),
            "destination_address": dest_addr,
            "destination_spk_hex": dest_spk.hex(),
            "fee_rate_sat_per_vb": SWEEP_FEE_RATE,
            "weight": weight, "vsize": vsize, "fee": fee, "output_value": terms["target"] - fee,
            "sequence": tx["vin"][0]["sequence"], "locktime": tx["locktime"],
            "sighash_hex": sighash.hex(), "sig_hex": sig.hex(),
            "tx_hex": raw.hex(), "txid_hex": txid_le(tx)[::-1].hex(),
        },
    }


def recovery_document(cases):
    # Every network row encodes the first case's output key.
    xq = bytes.fromhex(cases[0]["taproot"]["output_key_xonly_hex"])
    addresses = [{"asset_chain_tag": t, "network": n, "target_network_id_hex": gh, "hrp": h, "enabled_in_sdk": e,
                  "address": segwit_encode(h, 1, xq)} for (t, n, gh, h, e) in SECP_NETWORKS]
    negatives = [
        {"hrp": "bc", "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", "reason": "witness v0 with a Bech32m checksum"},
        {"hrp": "tb", "address": "tb1pw508d6qejxtdg4y5r3zarqfsj6c3", "reason": "witness v1 with a Bech32 checksum"},
        {"hrp": "bc", "address": "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1", "reason": "bad checksum"},
        {"hrp": "tb", "address": cases[0]["taproot"]["address"], "reason": "HRP of another network"},
        {"hrp": "ltc", "address": "ltc1" + cases[3]["sweep"]["destination_address"][4:].upper(), "reason": "mixed case"},
    ]
    for neg in negatives:
        assert segwit_decode(neg["hrp"], neg["address"]) is None, neg
    positives = [
        {"hrp": "bc", "address": "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "version": 1,
         "program_hex": b32(GX).hex()},
        {"hrp": "bc", "address": "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "version": 0,
         "program_hex": "751e76e8199196d454941c45d1b3a323f1433bd6"},
    ]
    return {
        "description": "Seed-only Taproot recovery vectors for spec/ESCROW_SECP256K1.md Sections 8.2 to 8.7 (generated by vectors/gen/gen_pex_vectors.py; independent Python provenance)",
        "spec": "ESCROW_SECP256K1.md v2.3 draft, Sections 8.2 to 8.7",
        "constants": {
            "SECP_KEY_TAG": SECP_KEY_TAG.decode(), "ADAPTER_ID": ADAPTER_ID.decode(), "ROLE_ALICE": 5, "ROLE_BOB": 6,
            "SECP_POK_TAG": SECP_POK_TAG, "SWAP_SEED_TAG": "parnote-swap-seed-v3",
            "SEQUENCE_KEY_PATH": 0xFFFFFFFD, "SEQUENCE_SCRIPT_PATH": 0xFFFFFFFE, "DUST_P2TR": DUST_P2TR, "DUST_P2WPKH": DUST_P2WPKH,
            "SDK_TARGET_REFUND_GAP_POLICY_S": 172_800, "SDK_MTP_FUTURE_MARGIN_S": 7_200, "SECRETLESS_REFUND_MARGIN_S": 3_600,
            "RETENTION_S": 2_592_000,
        },
        "networks": addresses,
        "segwit_address_positive": positives,
        "segwit_address_negative": negatives,
        "cases": cases,
    }


def main():
    self_check()
    here = os.path.dirname(os.path.abspath(__file__))
    out = {
        os.path.join(here, "..", "bond_v1_vectors.json"): bond_vectors(),
        os.path.join(here, "..", "escrow_secp256k1_v2_vectors.json"): escrow_vectors(),
        os.path.join(here, "..", "escrow_secp256k1_recovery_v1.json"): recovery_vectors(),
    }
    check = "--check" in sys.argv[1:]
    bad = 0
    for path, doc in out.items():
        text = json.dumps(doc, indent=1, sort_keys=False) + "\n"
        if check:
            with open(path, encoding="utf-8") as f:
                if f.read() != text:
                    print(f"MISMATCH {path}")
                    bad = 1
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"wrote {os.path.normpath(path)}")
    sys.exit(bad)


if __name__ == "__main__":
    main()
