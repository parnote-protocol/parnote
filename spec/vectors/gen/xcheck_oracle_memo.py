#!/usr/bin/env python3
"""Independent Python cross-checker (stdlib-only) for spec/ORACLE_AND_MEMO.md
and spec/vectors/oracle_memo_v1.json.

Verifies:
- Integer-only 50 bps logarithmic tick grid (size, anchor, monotonicity, snap_bid, snap_ask, prev/next)
- Integer-only realized PRICE_E8 formula across 0, 5, 50, 200 bps deployer fees and ties-to-even rounding
- Canonical PNQ1 encoding and strict parsing (<= 90 B, zero leading zeros, spread <= 500 bps, on-tick)
- SwapTermsV3 realized-ratio cross-check ([prev_tick(bid), next_tick(ask)])
- Complete negative parser corpus
- Canonical claims_root_sha256 and integer-only JCS snapshot preimage

Usage:
  python3 -I spec/vectors/gen/xcheck_oracle_memo.py
  python3 -I spec/vectors/gen/xcheck_oracle_memo.py --generate
"""

import bisect
import copy
import hashlib
import json
import os
import re
import sys

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}

MIN_PRICE_E8 = 1
MAX_PRICE_E8 = 999_999_999_999_999
ANCHOR_TICK_E8 = 100_000_000
MAX_SPREAD_BPS = 500
MAX_MEMO_BYTES = 90
MAX_DEPLOYER_FEE_BPS = 200

ASSET_MAP = {
    "zephyr:ZPH": ("ZPH", 12),
    "zephyr:ZSD": ("ZSD", 12),
    "zephyr:ZRS": ("ZRS", 12),
    "zephyr:ZYS": ("ZYS", 12),
    "monero:XMR": ("XMR", 12),
}


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    for b in data:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))


def b58_decode_32(s: str) -> bytes:
    if not s or len(s) > 44:
        raise ValueError("invalid base58 length")
    n = 0
    for ch in s:
        if ch not in B58_MAP:
            raise ValueError(f"invalid base58 char {ch!r}")
        n = n * 58 + B58_MAP[ch]
    leading_zeros = 0
    for ch in s:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    out = (b"\x00" * leading_zeros) + raw
    if len(out) != 32:
        raise ValueError(f"decoded base58 is {len(out)} bytes, expected 32")
    if b58_encode(out) != s:
        raise ValueError("non-canonical base58")
    return out


def build_tick_grid() -> list[int]:
    down = []
    t = ANCHOR_TICK_E8
    while t > MIN_PRICE_E8:
        nxt = min(t - 1, (t * 200 + 100) // 201)
        if nxt < MIN_PRICE_E8:
            break
        down.append(nxt)
        t = nxt
    down.reverse()

    up = [ANCHOR_TICK_E8]
    t = ANCHOR_TICK_E8
    while True:
        nxt = (t * 201 + 100) // 200
        if nxt > MAX_PRICE_E8:
            break
        assert nxt > t
        up.append(nxt)
        t = nxt

    grid = down + up
    for i in range(1, len(grid)):
        assert grid[i] > grid[i - 1]
    return grid


TICK_GRID = build_tick_grid()


def is_on_tick(val: int) -> bool:
    idx = bisect.bisect_left(TICK_GRID, val)
    return idx < len(TICK_GRID) and TICK_GRID[idx] == val


def snap_bid(raw: int) -> int:
    if raw < MIN_PRICE_E8 or raw > MAX_PRICE_E8:
        raise ValueError("price out of bounds")
    idx = bisect.bisect_right(TICK_GRID, raw) - 1
    assert idx >= 0
    return TICK_GRID[idx]


def snap_ask(raw: int) -> int:
    if raw < MIN_PRICE_E8 or raw > MAX_PRICE_E8:
        raise ValueError("price out of bounds")
    idx = bisect.bisect_left(TICK_GRID, raw)
    if idx >= len(TICK_GRID):
        raise ValueError("price exceeds top tick")
    return TICK_GRID[idx]


def prev_tick(val: int) -> int:
    idx = bisect.bisect_left(TICK_GRID, val)
    if idx >= len(TICK_GRID) or TICK_GRID[idx] != val:
        raise ValueError("not on tick grid")
    return TICK_GRID[max(0, idx - 1)]


def next_tick(val: int) -> int:
    idx = bisect.bisect_left(TICK_GRID, val)
    if idx >= len(TICK_GRID) or TICK_GRID[idx] != val:
        raise ValueError("not on tick grid")
    return TICK_GRID[min(len(TICK_GRID) - 1, idx + 1)]


def round_half_even(num: int, den: int) -> int:
    assert den > 0
    q, r = divmod(num, den)
    twice_r = 2 * r
    if twice_r > den:
        return q + 1
    if twice_r < den:
        return q
    return q + (q & 1)


def realized_price_e8(
    target_amount: int,
    payout_amount: int,
    target_decimals: int,
    deployer_fee_bps: int,
) -> int:
    if target_amount <= 0 or payout_amount <= 0:
        raise ValueError("amounts must be positive")
    if deployer_fee_bps < 0 or deployer_fee_bps > MAX_DEPLOYER_FEE_BPS:
        raise ValueError("invalid deployer_fee_bps")
    deployer_fee = (payout_amount * deployer_fee_bps) // 10_000
    sol_twice = 2 * payout_amount + deployer_fee
    if target_decimals <= 17:
        num = target_amount * 2 * (10 ** (17 - target_decimals))
        den = sol_twice
    else:
        num = target_amount * 2
        den = sol_twice * (10 ** (target_decimals - 17))
    price = round_half_even(num, den)
    if price < MIN_PRICE_E8 or price > MAX_PRICE_E8:
        raise ValueError("realized price out of bounds")
    return price


def parse_canonical_uint(s: str) -> int:
    if not s or len(s) > 15:
        raise ValueError("integer length out of range")
    if s[0] == "0":
        raise ValueError("leading zero forbidden")
    if not all("0" <= c <= "9" for c in s):
        raise ValueError("non-digit character")
    val = int(s)
    if val < MIN_PRICE_E8 or val > MAX_PRICE_E8:
        raise ValueError("price out of bounds")
    return val


def parse_pnq1(raw: bytes) -> dict:
    if len(raw) == 0 or len(raw) > MAX_MEMO_BYTES:
        raise ValueError("memo length invalid")
    for b in raw:
        if b < 0x21 or b > 0x7E:
            raise ValueError("non-printable or whitespace ASCII byte")
    text = raw.decode("ascii")
    parts = text.split(":")
    if len(parts) != 5:
        raise ValueError("expected exactly 5 colon-separated fields")
    prefix, asset, pda_b58, bid_s, ask_s = parts
    if prefix != "PNQ1":
        raise ValueError("invalid prefix")
    if not (1 <= len(asset) <= 8) or not all(("A" <= c <= "Z") or ("0" <= c <= "9") for c in asset):
        raise ValueError("invalid asset token")
    pda_bytes = b58_decode_32(pda_b58)
    bid_e8 = parse_canonical_uint(bid_s)
    ask_e8 = parse_canonical_uint(ask_s)
    if bid_e8 > ask_e8:
        raise ValueError("bid exceeds ask")
    if not is_on_tick(bid_e8) or not is_on_tick(ask_e8):
        raise ValueError("bid or ask not on 50 bps tick grid")
    if (ask_e8 - bid_e8) * 10_000 > bid_e8 * MAX_SPREAD_BPS:
        raise ValueError("spread exceeds 500 bps")
    return {
        "asset": asset,
        "state_pda_b58": pda_b58,
        "state_pda_hex": pda_bytes.hex(),
        "bid_e8": bid_e8,
        "ask_e8": ask_e8,
    }


def encode_pnq1(asset: str, state_pda_b58: str, bid_e8: int, ask_e8: int) -> str:
    s = f"PNQ1:{asset}:{state_pda_b58}:{bid_e8}:{ask_e8}"
    parsed = parse_pnq1(s.encode("ascii"))
    assert parsed["bid_e8"] == bid_e8 and parsed["ask_e8"] == ask_e8
    return s


def check_terms_ratio(
    memo_str: str,
    asset_chain_tag: str,
    expected_state_pda_b58: str,
    target_amount: int,
    payout_amount: int,
    deployer_fee_bps: int,
) -> tuple[bool, int]:
    parsed = parse_pnq1(memo_str.encode("ascii"))
    if asset_chain_tag not in ASSET_MAP:
        raise ValueError("unknown asset_chain_tag")
    expected_asset, decimals = ASSET_MAP[asset_chain_tag]
    if parsed["asset"] != expected_asset:
        return (False, 0)
    if parsed["state_pda_b58"] != expected_state_pda_b58:
        return (False, 0)
    realized = realized_price_e8(target_amount, payout_amount, decimals, deployer_fee_bps)
    lo = prev_tick(parsed["bid_e8"])
    hi = next_tick(parsed["ask_e8"])
    return (lo <= realized <= hi, realized)


def jcs_canonical(obj) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        raise ValueError("floats are forbidden in JCS")
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, list):
        return "[" + ",".join(jcs_canonical(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = []
        for k in sorted(obj.keys(), key=lambda s: s.encode("utf-8")):
            items.append(jcs_canonical(k) + ":" + jcs_canonical(obj[k]))
        return "{" + ",".join(items) + "}"
    raise TypeError(f"unsupported type: {type(obj)}")


def compute_claims_root(records: list[dict]) -> str:
    formatted = []
    for r in records:
        mid_e8 = (r["bid_e8"] + r["ask_e8"]) // 2
        key = (r["claim_slot"], r["state_pda_b58"], r["adapter_program_id_b58"])
        line = (
            f"{r['claim_slot']}:{r['init_slot']}:{r['adapter_program_id_b58']}:"
            f"{r['state_pda_b58']}:{r['asset']}:{r['payout_lamports']}:"
            f"{r['target_amount']}:{r['bid_e8']}:{r['ask_e8']}:{mid_e8}"
        )
        formatted.append((key, line))
    formatted.sort(key=lambda x: x[0])
    h = hashlib.sha256(b"parnote-oracle-claims-v1\x00").digest()
    for _, line in formatted:
        b = line.encode("utf-8")
        h = hashlib.sha256(h + len(b).to_bytes(4, "big") + b).digest()
    return h.hex()


def generate_vectors() -> dict:
    pda1 = b58_encode(bytes([0x42] * 32))
    pda2 = b58_encode(bytes(range(1, 33)))
    pda_max_b58 = b58_encode(bytes([0xFF] * 32))  # 44 chars
    assert len(pda_max_b58) == 44

    # 1. Tick grid anchors and snapping
    grid_meta = {
        "anchor_e8": ANCHOR_TICK_E8,
        "grid_len": len(TICK_GRID),
        "first_tick_e8": TICK_GRID[0],
        "last_tick_e8": TICK_GRID[-1],
        "anchor_prev_e8": prev_tick(ANCHOR_TICK_E8),
        "anchor_next_e8": next_tick(ANCHOR_TICK_E8),
        "snap_samples": [
            {
                "raw_e8": raw,
                "snap_bid_e8": snap_bid(raw),
                "snap_ask_e8": snap_ask(raw),
            }
            for raw in [1, 50, 100, 101, 99_750_000, 100_000_000, 5_000_000_000, 12_345_678_901, TICK_GRID[-1]]
        ],
    }

    # 2. Realized PRICE_E8 vectors across 0, 5, 50, 200 bps and ties-to-even rounding
    price_vectors = []
    cases = [
        ("exact_0bps_50zph_per_sol", "zephyr:ZPH", 50_000_000_000_000, 1_000_000_000, 0),
        ("fee_5bps_50zph_per_sol", "zephyr:ZPH", 50_000_000_000_000, 1_000_000_000, 5),
        ("fee_50bps_50zph_per_sol", "zephyr:ZPH", 50_000_000_000_000, 1_000_000_000, 50),
        ("fee_200bps_100zph_per_sol", "zephyr:ZPH", 100_000_000_000_000, 1_000_000_000, 200),
        ("ties_to_even_down", "zephyr:ZPH", 25, 1_000_000, 0),  # 25 * 1e5 / 1e6 = 2.5 -> 2 (even)
        ("ties_to_even_up", "zephyr:ZPH", 35, 1_000_000, 0),    # 35 * 1e5 / 1e6 = 3.5 -> 4 (even)
        ("half_sol_min_payout", "zephyr:ZPH", 25_125_000_000_000, 500_000_000, 50),
    ]
    for name, tag, target_amt, payout_amt, bps in cases:
        asset, dec = ASSET_MAP[tag]
        p = realized_price_e8(target_amt, payout_amt, dec, bps)
        price_vectors.append({
            "name": name,
            "asset_chain_tag": tag,
            "memo_asset": asset,
            "target_decimals": dec,
            "target_amount": str(target_amt),
            "payout_amount": str(payout_amt),
            "deployer_fee_bps": bps,
            "expected_price_e8": str(p),
        })

    # 3. Positive PNQ1 + SwapTermsV3 cross-check vectors
    bid_50 = snap_bid(5_000_000_000)
    ask_50 = next_tick(next_tick(bid_50))  # ~100 bps spread
    max_tick = TICK_GRID[-1]
    memo_max_len = encode_pnq1("ABCDEFGH", pda_max_b58, max_tick, max_tick)
    assert len(memo_max_len.encode("ascii")) == 90

    valid_memos = [
        {
            "name": "zph_standard_50bps_adapter",
            "memo": encode_pnq1("ZPH", pda1, bid_50, ask_50),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda1,
            "target_amount": str(50_000_000_000_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 50,
            "bid_e8": str(bid_50),
            "ask_e8": str(ask_50),
            "expected_realized_e8": str(realized_price_e8(50_000_000_000_000, 1_000_000_000, 12, 50)),
            "ratio_in_band": True,
        },
        {
            "name": "zph_zero_spread_at_anchor",
            "memo": encode_pnq1("ZPH", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str(1_000_000_000_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "bid_e8": str(ANCHOR_TICK_E8),
            "ask_e8": str(ANCHOR_TICK_E8),
            "expected_realized_e8": str(ANCHOR_TICK_E8),
            "ratio_in_band": True,
        },
        {
            "name": "zph_exact_lower_bound_bid_minus_1_tick",
            "memo": encode_pnq1("ZPH", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str(prev_tick(ANCHOR_TICK_E8) * 10_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "bid_e8": str(ANCHOR_TICK_E8),
            "ask_e8": str(ANCHOR_TICK_E8),
            "expected_realized_e8": str(prev_tick(ANCHOR_TICK_E8)),
            "ratio_in_band": True,
        },
        {
            "name": "zph_exact_upper_bound_ask_plus_1_tick",
            "memo": encode_pnq1("ZPH", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str(next_tick(ANCHOR_TICK_E8) * 10_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "bid_e8": str(ANCHOR_TICK_E8),
            "ask_e8": str(ANCHOR_TICK_E8),
            "expected_realized_e8": str(next_tick(ANCHOR_TICK_E8)),
            "ratio_in_band": True,
        },
        {
            "name": "max_90_byte_boundary",
            "memo": memo_max_len,
            "asset_chain_tag": None,
            "state_pda_b58": pda_max_b58,
            "target_amount": None,
            "payout_amount": None,
            "deployer_fee_bps": None,
            "bid_e8": str(max_tick),
            "ask_e8": str(max_tick),
            "expected_realized_e8": None,
            "ratio_in_band": None,
        },
    ]

    # 4. Out-of-band ratio rejections (valid PNQ1 syntax, rejected by SwapTermsV3 cross-check)
    ratio_rejects = [
        {
            "name": "one_unit_below_bid_minus_1_tick",
            "memo": encode_pnq1("ZPH", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str((prev_tick(ANCHOR_TICK_E8) - 1) * 10_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "reason": "realized_ratio_out_of_band",
        },
        {
            "name": "one_unit_above_ask_plus_1_tick",
            "memo": encode_pnq1("ZPH", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str((next_tick(ANCHOR_TICK_E8) + 1) * 10_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "reason": "realized_ratio_out_of_band",
        },
        {
            "name": "wrong_state_pda",
            "memo": encode_pnq1("ZPH", pda1, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str(1_000_000_000_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "reason": "state_pda_mismatch",
        },
        {
            "name": "wrong_asset_token",
            "memo": encode_pnq1("ZSD", pda2, ANCHOR_TICK_E8, ANCHOR_TICK_E8),
            "asset_chain_tag": "zephyr:ZPH",
            "state_pda_b58": pda2,
            "target_amount": str(1_000_000_000_000),
            "payout_amount": str(1_000_000_000),
            "deployer_fee_bps": 0,
            "reason": "asset_mismatch",
        },
    ]

    # 5. Negative PNQ1 parser corpus
    # Spread > 500 bps: 10 ticks above anchor (1.005^10 = 1.05114 > 1.05)
    t_over_spread = ANCHOR_TICK_E8
    for _ in range(10):
        t_over_spread = next_tick(t_over_spread)
    assert (t_over_spread - ANCHOR_TICK_E8) * 10_000 > ANCHOR_TICK_E8 * MAX_SPREAD_BPS

    invalid_memos = [
        {"name": "empty", "raw_hex": b"".hex(), "reason": "length"},
        {"name": "len_91_bytes", "raw_hex": (memo_max_len + "0").encode("ascii").hex(), "reason": "length_exceeds_90"},
        {"name": "non_ascii_utf8", "raw_hex": f"PNQ1:ZPH:{pda1}:100000000:100000000\xc3\xa9".encode("latin1").hex(), "reason": "non_ascii"},
        {"name": "trailing_newline", "raw_hex": f"PNQ1:ZPH:{pda1}:100000000:100000000\n".encode("ascii").hex(), "reason": "whitespace"},
        {"name": "wrong_prefix", "raw_hex": f"PNQ2:ZPH:{pda1}:100000000:100000000".encode("ascii").hex(), "reason": "prefix"},
        {"name": "lowercase_asset", "raw_hex": f"PNQ1:zph:{pda1}:100000000:100000000".encode("ascii").hex(), "reason": "asset"},
        {"name": "leading_zero_bid", "raw_hex": f"PNQ1:ZPH:{pda1}:0100000000:100000000".encode("ascii").hex(), "reason": "leading_zero"},
        {"name": "zero_bid", "raw_hex": f"PNQ1:ZPH:{pda1}:0:100000000".encode("ascii").hex(), "reason": "zero_price"},
        {"name": "bid_gt_ask", "raw_hex": f"PNQ1:ZPH:{pda1}:{next_tick(ANCHOR_TICK_E8)}:{ANCHOR_TICK_E8}".encode("ascii").hex(), "reason": "bid_gt_ask"},
        {"name": "spread_gt_500bps", "raw_hex": f"PNQ1:ZPH:{pda1}:{ANCHOR_TICK_E8}:{t_over_spread}".encode("ascii").hex(), "reason": "spread_gt_500bps"},
        {"name": "off_tick_bid", "raw_hex": f"PNQ1:ZPH:{pda1}:100000001:100500000".encode("ascii").hex(), "reason": "off_tick"},
        {"name": "off_tick_ask", "raw_hex": f"PNQ1:ZPH:{pda1}:100000000:100000001".encode("ascii").hex(), "reason": "off_tick"},
        {"name": "bad_base58_pda", "raw_hex": "PNQ1:ZPH:0OIlInvalidBase58:100000000:100000000".encode("ascii").hex(), "reason": "bad_pda"},
        {"name": "extra_colon_field", "raw_hex": f"PNQ1:ZPH:{pda1}:100000000:100000000:extra".encode("ascii").hex(), "reason": "field_count"},
    ]

    # 6. Claims root + snapshot JCS signing preimage vector
    adapter_pid = b58_encode(bytes([0x11] * 32))
    claims_input = [
        {
            "claim_slot": 200500,
            "init_slot": 200200,
            "adapter_program_id_b58": adapter_pid,
            "state_pda_b58": pda2,
            "asset": "ZPH",
            "payout_lamports": 1_000_000_000,
            "target_amount": 50_000_000_000_000,
            "bid_e8": bid_50,
            "ask_e8": ask_50,
        },
        {
            "claim_slot": 200300,
            "init_slot": 200100,
            "adapter_program_id_b58": adapter_pid,
            "state_pda_b58": pda1,
            "asset": "ZPH",
            "payout_lamports": 2_000_000_000,
            "target_amount": 100_000_000_000_000,
            "bid_e8": bid_50,
            "ask_e8": ask_50,
        },
    ]
    claims_root = compute_claims_root(claims_input)
    sample_payload = {
        "version": 1,
        "domain": "parnote-oracle-v1",
        "env": "dev",
        "sequence": 1,
        "claims_root_sha256": claims_root,
    }
    payload_jcs = jcs_canonical(sample_payload)
    preimage_sha256 = hashlib.sha256(b"parnote-oracle-v1\x00" + payload_jcs.encode("utf-8")).hexdigest()

    return {
        "version": 1,
        "spec": "ORACLE_AND_MEMO.md",
        "tick_grid": grid_meta,
        "price_e8_vectors": price_vectors,
        "valid_memos": valid_memos,
        "ratio_rejects": ratio_rejects,
        "invalid_memos": invalid_memos,
        "claims_root_vector": {
            "claims": claims_input,
            "expected_claims_root_sha256": claims_root,
            "sample_payload": sample_payload,
            "expected_payload_jcs": payload_jcs,
            "expected_preimage_sha256": preimage_sha256,
        },
    }


def verify_vectors(vec: dict) -> None:
    tg = vec["tick_grid"]
    assert tg["anchor_e8"] == ANCHOR_TICK_E8
    assert tg["grid_len"] == len(TICK_GRID)
    assert tg["first_tick_e8"] == TICK_GRID[0]
    assert tg["last_tick_e8"] == TICK_GRID[-1]
    assert tg["anchor_prev_e8"] == prev_tick(ANCHOR_TICK_E8)
    assert tg["anchor_next_e8"] == next_tick(ANCHOR_TICK_E8)
    for s in tg["snap_samples"]:
        assert snap_bid(s["raw_e8"]) == s["snap_bid_e8"]
        assert snap_ask(s["raw_e8"]) == s["snap_ask_e8"]

    for pv in vec["price_e8_vectors"]:
        asset, dec = ASSET_MAP[pv["asset_chain_tag"]]
        assert asset == pv["memo_asset"] and dec == pv["target_decimals"]
        got = realized_price_e8(
            int(pv["target_amount"]),
            int(pv["payout_amount"]),
            dec,
            pv["deployer_fee_bps"],
        )
        assert str(got) == pv["expected_price_e8"], f"price mismatch on {pv['name']}: {got} != {pv['expected_price_e8']}"

    for vm in vec["valid_memos"]:
        parsed = parse_pnq1(vm["memo"].encode("ascii"))
        assert len(vm["memo"].encode("ascii")) <= MAX_MEMO_BYTES
        assert parsed["state_pda_b58"] == vm["state_pda_b58"]
        assert str(parsed["bid_e8"]) == vm["bid_e8"]
        assert str(parsed["ask_e8"]) == vm["ask_e8"]
        if vm["asset_chain_tag"] is not None:
            ok, realized = check_terms_ratio(
                vm["memo"],
                vm["asset_chain_tag"],
                vm["state_pda_b58"],
                int(vm["target_amount"]),
                int(vm["payout_amount"]),
                vm["deployer_fee_bps"],
            )
            assert ok == vm["ratio_in_band"], f"ratio check failed on {vm['name']}"
            assert str(realized) == vm["expected_realized_e8"]

    for rr in vec["ratio_rejects"]:
        ok, _ = check_terms_ratio(
            rr["memo"],
            rr["asset_chain_tag"],
            rr["state_pda_b58"],
            int(rr["target_amount"]),
            int(rr["payout_amount"]),
            rr["deployer_fee_bps"],
        )
        assert not ok, f"expected ratio rejection on {rr['name']}"

    for im in vec["invalid_memos"]:
        raw = bytes.fromhex(im["raw_hex"])
        try:
            parse_pnq1(raw)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid memo {im['name']} unexpectedly parsed")

    cr = vec["claims_root_vector"]
    assert compute_claims_root(cr["claims"]) == cr["expected_claims_root_sha256"]
    got_jcs = jcs_canonical(cr["sample_payload"])
    assert got_jcs == cr["expected_payload_jcs"]
    got_pre = hashlib.sha256(b"parnote-oracle-v1\x00" + got_jcs.encode("utf-8")).hexdigest()
    assert got_pre == cr["expected_preimage_sha256"]


def verify_maker_api_examples(maker_api_path: str) -> int:
    """Verifies every JSON example in spec/MAKER_API.md:
    - All bid_e8 / ask_e8 values are strictly on the 50 bps tick grid with spread <= 500 bps.
    - All PNQ1 memo examples carry matching on-tick bid_e8 / ask_e8 values.
    - Any quote example with payout_amount, target_amount, and deployer_fee_bps passes
      the SwapTermsV3 realized-ratio band check.
    - The Section 5.1 request_hash + PoW digest test vector matches byte-for-byte.
    """
    with open(maker_api_path, "r", encoding="utf-8") as f:
        md = f.read()

    blocks = re.findall(r"```json\s*\n(.*?)\n[ \t]*```", md, flags=re.DOTALL)
    checked_quotes = 0
    checked_pow_vec = False

    def check_obj(obj: dict) -> None:
        nonlocal checked_quotes, checked_pow_vec
        if "bid_e8" in obj and "ask_e8" in obj:
            bid = parse_canonical_uint(str(obj["bid_e8"]))
            ask = parse_canonical_uint(str(obj["ask_e8"]))
            assert bid <= ask, f"MAKER_API.md example bid {bid} > ask {ask}"
            assert is_on_tick(bid), f"MAKER_API.md example bid_e8 {bid} not on 50 bps tick grid"
            assert is_on_tick(ask), f"MAKER_API.md example ask_e8 {ask} not on 50 bps tick grid"
            assert (ask - bid) * 10_000 <= bid * MAX_SPREAD_BPS, "MAKER_API.md example spread > 500 bps"
            if "price_e8" in obj:
                p = parse_canonical_uint(str(obj["price_e8"]))
                assert is_on_tick(p), f"MAKER_API.md example price_e8 {p} not on tick grid"
            if "oracle_memo" in obj and isinstance(obj["oracle_memo"], str):
                parts = obj["oracle_memo"].split(":")
                assert len(parts) == 5 and parts[0] == "PNQ1", f"bad memo example {obj['oracle_memo']}"
                assert int(parts[3]) == bid and int(parts[4]) == ask, "memo example bid/ask mismatch"
            if all(k in obj for k in ("asset", "payout_amount", "target_amount", "deployer_fee_bps")):
                _, dec = ASSET_MAP[obj["asset"]]
                realized = realized_price_e8(
                    int(obj["target_amount"]),
                    int(obj["payout_amount"]),
                    dec,
                    int(obj["deployer_fee_bps"]),
                )
                assert prev_tick(bid) <= realized <= next_tick(ask), (
                    f"MAKER_API.md quote realized {realized} outside [{prev_tick(bid)}, {next_tick(ask)}]"
                )
            checked_quotes += 1

        if "expected_request_hash_hex" in obj and "request_body" in obj:
            req_copy = copy.deepcopy(obj["request_body"])
            assert "pow" in req_copy and "solution_hex" in req_copy["pow"]
            sol_hex = req_copy["pow"].pop("solution_hex")
            assert "nonce_hex" in req_copy["pow"], "pow.nonce_hex must remain intact when hashing"
            jcs = jcs_canonical(req_copy)
            req_hash = hashlib.sha256(jcs.encode("utf-8")).digest()
            assert req_hash.hex() == obj["expected_request_hash_hex"], (
                f"request_hash mismatch: {req_hash.hex()} != {obj['expected_request_hash_hex']}"
            )
            mk = b58_decode_32(obj["maker_key_b58"])
            nonce = bytes.fromhex(req_copy["pow"]["nonce_hex"])
            sol = bytes.fromhex(sol_hex)
            digest = hashlib.sha256(b"parnote-pow-v1" + mk + nonce + req_hash + sol).digest()
            assert digest.hex() == obj["expected_pow_digest_hex"], (
                f"pow digest mismatch: {digest.hex()} != {obj['expected_pow_digest_hex']}"
            )
            # Check leading zero bits >= pow_bits
            lz = 0
            for b in digest:
                if b == 0:
                    lz += 8
                else:
                    lz += 8 - b.bit_length()
                    break
            assert lz >= int(obj["pow_bits"]), f"pow digest leading zero bits {lz} < {obj['pow_bits']}"
            checked_pow_vec = True

        for v in obj.values():
            if isinstance(v, dict):
                check_obj(v)

    for raw in blocks:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            check_obj(parsed)

    assert checked_quotes >= 3, f"expected >= 3 quote examples in MAKER_API.md, found {checked_quotes}"
    assert checked_pow_vec, "missing request_hash PoW test vector in MAKER_API.md"
    return checked_quotes


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    vec_path = os.path.normpath(os.path.join(here, "..", "oracle_memo_v1.json"))

    if "--generate" in sys.argv:
        vec = generate_vectors()
        verify_vectors(vec)
        with open(vec_path, "w", encoding="utf-8") as f:
            json.dump(vec, f, indent=2, sort_keys=False)
            f.write("\n")
        print(f"Generated and verified {vec_path} (tick_grid_len={vec['tick_grid']['grid_len']})")
        return 0

    with open(vec_path, "r", encoding="utf-8") as f:
        vec = json.load(f)
    verify_vectors(vec)
    maker_api_path = os.path.normpath(os.path.join(here, "..", "..", "MAKER_API.md"))
    maker_quotes = verify_maker_api_examples(maker_api_path)
    print(
        f"OK: oracle_memo_v1.json verified ("
        f"grid_len={vec['tick_grid']['grid_len']}, "
        f"price_vectors={len(vec['price_e8_vectors'])}, "
        f"valid_memos={len(vec['valid_memos'])}, "
        f"ratio_rejects={len(vec['ratio_rejects'])}, "
        f"invalid_memos={len(vec['invalid_memos'])}, "
        f"maker_api_examples={maker_quotes}, pow_vector=OK)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
