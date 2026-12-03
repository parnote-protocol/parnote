# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent cross-check of the Parnote 89 B note encryption (ND-25) and of
the Read-Only Origin Receipt v1 (layout, binding hash, ciphertext
disclosures, the origin rule and the negative vectors).

CPython standard library only: X25519 (RFC 7748), HKDF-SHA256 (RFC 5869) and
ChaCha20-Poly1305 (RFC 8439) are implemented below from the RFCs, with no
code shared with the Rust SDK.

Usage: python3 -I note_xcheck.py spec/vectors/note_encryption_v1.json spec/vectors/origin_receipt_v1.json
Prints PASS on success, raises on any mismatch.
"""

import hashlib
import hmac
import json
import struct
import sys

P = 2**255 - 19
A24 = 121665
R_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617
KDF_TAG = b"parnote-note-v3"


# --- X25519 (RFC 7748 Section 5) -------------------------------------------
def clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    scalar = clamp(k)
    ub = bytearray(u)
    ub[31] &= 127
    x1 = int.from_bytes(ub, "little") % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


# --- HKDF-SHA256 (RFC 5869) --------------------------------------------------
def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# --- ChaCha20-Poly1305 (RFC 8439) ---------------------------------------------
def _rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    const = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st = const + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"\x00" * ((16 - len(b) % 16) % 16)


def aead_encrypt(key, nonce, pt, aad):
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, pt)
    mac = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(otk, mac)


def aead_decrypt(key, nonce, ct_tag, aad):
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    mac = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(poly1305(otk, mac), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)


# --- Parnote note encryption ---------------------------------------------------
def derive(shared: bytes, epk: bytes, view_pub: bytes):
    okm = hkdf(KDF_TAG, shared, epk + view_pub, 45)
    return okm[:32], okm[32:44], okm[44]


def encrypt(esk: bytes, view_pub: bytes, amount: int, blind: bytes) -> bytes:
    epk = x25519(esk, BASE)
    shared = x25519(esk, view_pub)
    assert shared != b"\x00" * 32
    key, nonce, tag = derive(shared, epk, view_pub)
    pt = struct.pack("<Q", amount) + blind
    return epk + bytes([tag]) + aead_encrypt(key, nonce, pt, KDF_TAG + epk + bytes([tag]))


def decrypt_with_shared(shared: bytes, view_pub: bytes, ct: bytes):
    epk, tag = ct[:32], ct[32]
    key, nonce, vt = derive(shared, epk, view_pub)
    if vt != tag:
        return None
    pt = aead_decrypt(key, nonce, ct[33:], KDF_TAG + epk + bytes([tag]))
    if pt is None:
        return None
    amount, blind = struct.unpack("<Q", pt[:8])[0], pt[8:]
    if int.from_bytes(blind, "big") >= R_BN254:
        return None
    return amount, blind


def check_notes(path: str) -> int:
    doc = json.load(open(path))
    assert doc["scheme"] == "parnote-note-v3"
    n = 0
    for v in doc["vectors"]:
        i, e = v["input"], v["expected"]
        view_secret = bytes.fromhex(i["view_secret_hex"])
        view_pub = x25519(view_secret, BASE)
        assert view_pub.hex() == i["view_pub_hex"], v["id"]
        esk = bytes.fromhex(i["esk_hex"])
        ct = encrypt(esk, view_pub, int(i["amount"]), bytes.fromhex(i["blind_hex"]))
        assert len(ct) == 89
        assert ct.hex() == e["ct_hex"], v["id"]
        epk = x25519(esk, BASE)
        shared = x25519(esk, view_pub)
        assert shared == x25519(view_secret, epk), "ECDH symmetry"
        assert shared.hex() == e["shared_hex"], v["id"]
        key, nonce, tag = derive(shared, epk, view_pub)
        assert (key.hex(), nonce.hex(), tag) == (e["key_hex"], e["nonce_hex"], e["view_tag"]), v["id"]
        got = decrypt_with_shared(x25519(view_secret, bytes.fromhex(e["ct_hex"])[:32]), view_pub, bytes.fromhex(e["ct_hex"]))
        assert got == (int(i["amount"]), bytes.fromhex(i["blind_hex"])), v["id"]
        bad = bytearray(bytes.fromhex(e["ct_hex"]))
        bad[60] ^= 1
        assert decrypt_with_shared(shared, view_pub, bytes(bad)) is None, "tamper detected"
        n += 1
    for v in doc["negative"]:
        view_secret = bytes.fromhex(v["input"]["view_secret_hex"])
        ct = bytes.fromhex(v["input"]["ct_hex"])
        assert len(ct) == 89 and v["expected"]["result"] == "reject"
        view_pub = x25519(view_secret, BASE)
        shared = x25519(view_secret, ct[:32])
        if shared != b"\x00" * 32:
            assert decrypt_with_shared(shared, view_pub, ct) is None, v["id"]
        n += 1
    return n


def parse_receipt(body: bytes):
    """Independent parse of the canonical layout: MAGIC || pool[32] ||
    target[64] || u32 target_event || challenge[32] || notes || dummies ||
    attestation option. Returns (end_of_body, notes, dummies, target, event)."""
    assert body[:8] == b"PNRCPT01"
    o = 8 + 32
    target = body[o:o + 64]
    o += 64
    (event,) = struct.unpack_from("<I", body, o)
    o += 4 + 32
    (count,) = struct.unpack_from("<I", body, o)
    o += 4
    notes = []
    for _ in range(count):
        created_in = body[o:o + 64]; o += 64
        leaf, amount = struct.unpack_from("<QQ", body, o); o += 16
        blind = body[o:o + 32]; o += 32
        sk = body[o:o + 32]; o += 32
        flag = body[o]; o += 1
        disc = None
        if flag == 1:
            disc = (body[o:o + 32], body[o + 32:o + 64]); o += 64
        notes.append((created_in, leaf, amount, blind, sk, disc))
    (dcount,) = struct.unpack_from("<I", body, o)
    o += 4
    dummies = [(body[o + 96 * i:o + 96 * i + 64], body[o + 96 * i + 64:o + 96 * (i + 1)]) for i in range(dcount)]
    o += 96 * dcount
    flag = body[o]
    assert flag in (0, 1)
    assert len(body) == o + 1 + (96 if flag == 1 else 0), "trailing bytes"
    return o, notes, dummies, target, event


def disclosures_ok(notes, events) -> int:
    checked = 0
    for created_in, leaf, amount, blind, sk, disc in notes:
        ev = events[created_in.hex()]
        if disc is None:
            continue
        view_pub, shared = disc
        if shared == b"\x00" * 32:
            return -1
        slot = 0 if int(ev["leaf_idx"]) == leaf else 1
        if decrypt_with_shared(shared, view_pub, bytes.fromhex(ev["ct_hex"][slot])) != (amount, blind):
            return -1
        checked += 1
    return checked


def check_receipt(path: str) -> int:
    doc = json.load(open(path))
    assert doc["scheme"] == "parnote-receipt-v1"
    total = 0
    receipts = {}
    for rc in doc["receipts"]:
        body = bytes.fromhex(rc["receipt_hex"])
        end_body, notes, dummies, target, event = parse_receipt(body)
        binding = hashlib.sha256(b"parnote-receipt-v1" + body[:end_body]).hexdigest()
        assert binding == rc["binding_hex"], rc["id"] + " binding hash"
        assert event == rc["target_event"]
        events = {e["signature_hex"]: e for e in rc["events"]}
        assert target.hex() in events
        n = disclosures_ok(notes, events)
        assert n == len(notes), rc["id"] + " disclosed ciphertexts decrypt to the openings"
        # Origin rule: every traced event with public_in > 0 is an origin.
        origins = sorted((e["signature_hex"], e["depositor_hex"], e["public_in"]) for e in rc["events"] if int(e["public_in"]) > 0)
        expect = sorted((o["deposit_hex"], o["depositor_hex"], o["public_in"]) for o in rc["expected"]["origins"])
        assert origins == expect, rc["id"] + " origins"
        assert sum(int(o[2]) for o in origins) == int(rc["expected"]["origins_public_in"])
        assert sum(int(e["fee"]) for e in rc["events"]) == int(rc["expected"]["traced_fees"])
        receipts[rc["id"]] = events
        total += n
    for neg in doc["negative"]:
        body = bytes.fromhex(neg["receipt_hex"])
        _, notes, _, _, event = parse_receipt(body)
        events = receipts[neg["base"]]
        if neg["check"] == "disclosure":
            assert disclosures_ok(notes, events) == -1, neg["id"]
        elif neg["check"] == "structure" and neg["id"] == "target_event_out_of_range":
            target = body[40:104].hex()
            assert sum(1 for e in events.values() if e["signature_hex"] == target) <= event, neg["id"]
        elif neg["check"] == "structure" and neg["id"] == "unattested_nonzero_challenge":
            challenge = body[108:140]
            assert body[-1] == 0 and challenge != b"\x00" * 32, neg["id"]
    return total


if __name__ == "__main__":
    n = check_notes(sys.argv[1])
    r = check_receipt(sys.argv[2])
    print(f"notes {n} receipt-disclosures {r}")
    print("PASS")
