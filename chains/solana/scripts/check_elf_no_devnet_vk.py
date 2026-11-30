#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deploy-tooling half of the DEVNET_TEST_ONLY verifying-key blocklist.

Scans a compiled program (for example `target/deploy/parnote_pool_program.so`)
for the alt_bn128 encodings of the DEVNET_TEST_ONLY key's `vk_delta_2` and its
eight `IC` points. Exit status:

* 0: none of them occur (the ELF may be deployed to mainnet as far as this check goes);
* 1: the devnet key is embedded (NEVER deploy this ELF to mainnet);
* 2: usage or input error.

`--expect-devnet` inverts the verdict, for checking a devnet build.
Standard library only:

    python3 -I scripts/check_elf_no_devnet_vk.py target/deploy/parnote_pool_program.so
"""

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VK_JSON = ROOT / "../../circuits/keys/devnet_test_only/verification_key.json"
VK_JSON_SHA256 = "cc4863c2657524e7be32e412c33565bf336ff185c36b0998e1269d7d1d428f58"


def fq(dec: str) -> bytes:
    return int(dec).to_bytes(32, "big")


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
    (x0, x1), (y0, y1) = vk["vk_delta_2"][0], vk["vk_delta_2"][1]
    needles = {"vk_delta_2": fq(x1) + fq(x0) + fq(y1) + fq(y0)}
    for j, p in enumerate(vk["IC"]):
        needles[f"IC[{j}]"] = fq(p[0]) + fq(p[1])

    elf = pathlib.Path(args[0]).read_bytes()
    found = [name for name, b in needles.items() if b in elf]
    if found:
        print(f"{args[0]}: DEVNET_TEST_ONLY verifying key EMBEDDED ({', '.join(found)})")
    else:
        print(f"{args[0]}: no DEVNET_TEST_ONLY verifying-key material found")
    devnet = bool(found)
    if expect_devnet:
        return 0 if devnet else 1
    return 1 if devnet else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
