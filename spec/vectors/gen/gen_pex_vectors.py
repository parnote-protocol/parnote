# SPDX-License-Identifier: CC0-1.0
"""Deterministic generator of the Phase 5 PEX draft vectors.

Writes, next to this directory:

* ``../bond_v1_vectors.json`` (``spec/BOND.md``)
* ``../escrow_secp256k1_v2_vectors.json`` (``spec/ESCROW_SECP256K1.md``)

Independent provenance: plain Python big integers, ``hashlib`` and nothing
else (no Rust code and no third-party curve library). secp256k1, BIP340,
BIP327 ``KeyAgg`` and the BIP341 tweak are implemented from the BIP texts and
self-checked against published BIP test vectors before anything is written;
Solana PDAs are derived with the Ed25519 on-curve test of the runtime.

Usage: ``python3 -I gen_pex_vectors.py [--check]`` (``--check`` regenerates in
memory and fails if a committed file differs).
"""

import hashlib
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
# rent_min(0) of the KS1 mainnet-parity runtime (SIMD-0194 and SIMD-0437-2).
RENT_MIN_0_MAINNET_PARITY = 650_240
SYSTEM_ID = b"\x00" * 32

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
            "supported_assets_bitmask": assets,
            "bond_state_active_hex": state.hex(),
            "bond_state_active_fields": {"version": 1, "state": 1, "descriptor_rev": 3, "funded_slot": 1_000 + i, "unlock_requested_slot": 0, "descriptor_updated_slot": 1_000 + i},
            "create_bond_ix_hex": create_ix.hex(),
            "update_descriptor_ix_hex": update_ix.hex(),
        })
    fees = []
    for bonded in (MIN, 2 * MIN, 1_000_000_000, 5_000_000_000, 10_000_000_000, 250_000_000_000, 123 * MIN):
        for bps in (0, 1, 5, 50, 200):
            fee = bonded * bps // 10_000
            fees.append({
                "bonded_lamports": bonded, "bps": bps, "fee": fee, "public_in_to_pool": bonded - fee,
                "fee_payable_to_unfunded_0_data_recipient": fee > 0 and fee >= RENT_MIN_0_MAINNET_PARITY,
            })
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
        "spec": "BOND.md v2.3 draft (flexible bond sizing, forward-compatible bitmask, assets == 0 soft-pause)",
        "constants": {
            "BOND_STATE_LEN": 168, "ADAPTER_HASH_PREIMAGE_LEN": 220, "ADAPTER_HASH_TAG": "parnote-bond-fund-v1",
            "CREATE_BOND_DATA_LEN": 65, "BOND_SEED": "parnote-bond-v1", "VAULT_SEED": "parnote-bond-vault-v1",
            "IX_ACCOUNTS": [5, 11, 5, 2, 3, 2, 2, 7, 14], "MAX_IX_ACCOUNTS": 14, "ENTRYPOINT_MAX_ACCOUNTS": 15,
            "MIN_BOND_LAMPORTS": MIN, "MAX_DEPLOYER_FEE_BPS": 200, "ASSETS_DEFINED_MASK": 0x7F,
            "RENT_MIN_0_MAINNET_PARITY": RENT_MIN_0_MAINNET_PARITY,
            "devnet": {"ACTIVATION_DELAY_SLOTS": 150, "UNBONDING_DELAY_SLOTS": 600},
            "mainnet": {"ACTIVATION_DELAY_SLOTS": 216_000, "UNBONDING_DELAY_SLOTS": 1_512_000},
            "errors": {n: 0x1000 + i for i, n in enumerate([
                "InvalidInstructionData", "WrongAccountCount", "MissingSigner", "AccountNotWritable", "InvalidSystemProgram",
                "InvalidPoolProgram", "InvalidPda", "InvalidOwner", "AccountAlreadyInitialized", "InvalidState", "InvalidBondAmount",
                "InvalidAuthority", "InvalidOnionPubkey", "InvalidAssetsBitmask", "AliasedRecipient", "InvalidTransactArgs",
                "VaultBalanceMismatch", "UnbondingNotElapsed", "ArithmeticOverflow"])},
        },
        "bonds": cases,
        "deployer_fee": fees,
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
    )
    assert len(b) == 312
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
            "SWAP_TERMS_LEN": 312, "ESCROW_STATE_FULL_LEN": 448, "ESCROW_STATE_SETTLED_LEN": 312,
            "IX_ACCOUNTS": [4, 5, 2, 2, 0, 3, 7, 13, 3, 3, 11, 4], "MAX_IX_ACCOUNTS": 13, "ENTRYPOINT_MAX_ACCOUNTS": 14,
            "MIN_CLAIM_WINDOW_S": 1_200, "MIN_TARGET_REFUND_GAP_S": 86_400, "SECRETLESS_REFUND_MARGIN_S": 3_600, "RETENTION_S": 2_592_000,
            "SDK_TARGET_REFUND_GAP_POLICY_S": 172_800, "STATE_VERSION": 1,
            "ESCROW_STATE_FULL_RESERVED_OFFSET": 408, "ESCROW_STATE_FULL_RESERVED_LEN": 40,
            "status": {"Open": 0, "Ready": 1, "Claimed": 2, "Refunded": 3, "Cancelled": 5, "Unfunded": 7},
        },
        "mul_base_eq": mb,
        "mul_base_eq_negative": neg,
        "mul_mod_n": general,
        "cscriptnum": csn,
        "asset_chain_tag": tags,
        "swaps": swaps,
    }


def main():
    self_check()
    here = os.path.dirname(os.path.abspath(__file__))
    out = {
        os.path.join(here, "..", "bond_v1_vectors.json"): bond_vectors(),
        os.path.join(here, "..", "escrow_secp256k1_v2_vectors.json"): escrow_vectors(),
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
