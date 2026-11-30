#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deploy-tooling half of the DEVNET_TEST_ONLY blocklist.

Scans a compiled program (for example `target/deploy/parnote_pool_program.so`
or an adapter ELF) for:

* the alt_bn128 encoding of the DEVNET_TEST_ONLY key's `vk_delta_2` (128 B);
* the full 960-byte canonical encoding of the DEVNET_TEST_ONLY key
  (`alpha || beta || gamma || delta || IC[0..8]`, the exact `repr(C)` layout
  of `parnote_pool::vk::VerifyingKey`);
* the placeholder program ID `parnote-pool-UNSET-PHASE5-DEPLOY`
  (`parnote_cpi::PLACEHOLDER_POOL_PROGRAM_ID`).

The `IC` points alone are deliberately not searched for: a mainnet key derived
from the same Phase 1 powers of tau and circuit shares them, which would be a
false positive.

Exit status:

* 0: none of them occur (the ELF may be deployed to mainnet as far as this check goes);
* 1: devnet material is embedded (NEVER deploy this ELF to mainnet);
* 2: usage or input error.

`--expect-devnet` instead requires the devnet key (delta and canonical bytes),
for checking a `devnet-test-vk` pool build. Standard library only:

    python3 -I scripts/check_elf_no_devnet_vk.py target/deploy/parnote_pool_program.so
"""

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VK_JSON = ROOT / "../../circuits/keys/devnet_test_only/verification_key.json"
VK_JSON_SHA256 = "cc4863c2657524e7be32e412c33565bf336ff185c36b0998e1269d7d1d428f58"
CANONICAL_SHA256 = "7af6dfd8df92c86e90214759290486dafa0b74d67aae6290eca0f3cfb401c791"
PLACEHOLDER_ID = b"parnote-pool-UNSET-PHASE5-DEPLOY"


def fq(dec: str) -> bytes:
    return int(dec).to_bytes(32, "big")


def g1(p) -> bytes:
    return fq(p[0]) + fq(p[1])


def g2(p) -> bytes:
    (x0, x1), (y0, y1) = p[0], p[1]
    return fq(x1) + fq(x0) + fq(y1) + fq(y0)


def main(argv) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    expect_devnet = "--expect-devnet" in argv[1:]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    raw = VK_JSON.read_bytes()
    if hashlib.sha256(raw).hexdigest() != VK_JSON_SHA256:
        print("verification_key.json SHA-256 mismatch", file=sys.stderr)
        return 2
    vk = json.loads(raw)
    delta = g2(vk["vk_delta_2"])
    canonical = (
        g1(vk["vk_alpha_1"]) + g2(vk["vk_beta_2"]) + g2(vk["vk_gamma_2"]) + delta + b"".join(g1(p) for p in vk["IC"])
    )
    if len(canonical) != 960 or hashlib.sha256(canonical).hexdigest() != CANONICAL_SHA256:
        print("canonical DEVNET_TEST_ONLY key encoding mismatch", file=sys.stderr)
        return 2

    elf = pathlib.Path(args[0]).read_bytes()
    found = {
        "DEVNET_TEST_ONLY vk_delta_2": delta in elf,
        "DEVNET_TEST_ONLY canonical key (960 B)": canonical in elf,
        "placeholder POOL_PROGRAM_ID": PLACEHOLDER_ID in elf,
    }
    for name, hit in found.items():
        print(f"{args[0]}: {name}: {'EMBEDDED' if hit else 'absent'}")
    if expect_devnet:
        ok = found["DEVNET_TEST_ONLY vk_delta_2"] and found["DEVNET_TEST_ONLY canonical key (960 B)"]
        print("devnet build recognised" if ok else "FAIL: devnet key not found in a devnet build")
        return 0 if ok else 1
    if any(found.values()):
        print("FAIL: devnet or placeholder material embedded; NEVER deploy this ELF to mainnet")
        return 1
    print("no devnet or placeholder material found")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
