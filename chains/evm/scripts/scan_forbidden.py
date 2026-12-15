#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Forbidden keyword and opcode scan for chains/evm/src (01-SPEC Section 4 item 5).

1. Source: strips comments and string literals from every .sol file under src/
   and rejects tx.origin, block.number, blockhash, block.coinbase,
   block.prevrandao, block.difficulty, delegatecall, callcode, selfdestruct,
   suicide, create, create2 and contract creation with `new` (memory arrays
   such as `new uint256[](n)` and `new bytes(n)` are allowed).
2. Bytecode: disassembles the deployed runtime code of every production
   contract (skipping PUSH data) and rejects ORIGIN, NUMBER, BLOCKHASH,
   COINBASE, PREVRANDAO, CREATE, CREATE2, CALLCODE, DELEGATECALL, SELFDESTRUCT.
   The code region ends after as many instructions as the compiler source
   map has entries; the bytes after it are the optimizer's constant data
   (read with CODECOPY), which is not executable and is not scanned.
3. Ed25519 comb table: the runtime code of ParnoteEd25519Table is the data
   returned by its constructor, rebuilt here from the hex literals of its
   source. It must be exactly 12_289 bytes and start with 0x00 (STOP), so
   execution at any call halts at byte 0 and no table byte is reachable.
Usage (from chains/evm, after forge build): python3 -I scripts/scan_forbidden.py
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
OUT = ROOT / "out"
CONTRACTS = {
    "ParnotePool.sol": "ParnotePool",
    "ParnotePoolLUSD.sol": "ParnotePoolLUSD",
    "ParnoteEscrowSecp256k1.sol": "ParnoteEscrowSecp256k1",
    "ParnoteEscrowSecp256k1LUSD.sol": "ParnoteEscrowSecp256k1LUSD",
    "ParnoteBond.sol": "ParnoteBond",
    "ParnoteRedeemAdapter.sol": "ParnoteRedeemAdapter",
    "ParnoteEscrowEd25519.sol": "ParnoteEscrowEd25519",
    "ParnoteEscrowEd25519LUSD.sol": "ParnoteEscrowEd25519LUSD",
    "ParnoteRfqRouter.sol": "ParnoteRfqRouter",
    "ParnoteEd25519Table.sol": "ParnoteEd25519Table",
}
TABLE_SOL = SRC / "ed25519" / "ParnoteEd25519Table.sol"
WORDS = [
    r"\btx\s*\.\s*origin\b",
    r"\bblock\s*\.\s*number\b",
    r"\bblockhash\b",
    r"\bblock\s*\.\s*coinbase\b",
    r"\bblock\s*\.\s*prevrandao\b",
    r"\bblock\s*\.\s*difficulty\b",
    r"\bdelegatecall\b",
    r"\bcallcode\b",
    r"\bselfdestruct\b",
    r"\bsuicide\b",
    r"\bcreate2?\b",
    r"\bnew\s+(?!bytes\s*\(|string\s*\(|[A-Za-z_][A-Za-z0-9_]*\s*\[)[A-Za-z_]",
]
OPCODES = {
    0x32: "ORIGIN",
    0x40: "BLOCKHASH",
    0x41: "COINBASE",
    0x43: "NUMBER",
    0x44: "PREVRANDAO",
    0xF0: "CREATE",
    0xF2: "CALLCODE",
    0xF4: "DELEGATECALL",
    0xF5: "CREATE2",
    0xFF: "SELFDESTRUCT",
}


def strip(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append('""')
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def scan_sources() -> list:
    bad = []
    for p in sorted(SRC.rglob("*.sol")):
        code = strip(p.read_text(encoding="ascii"))
        for w in WORDS:
            for m in re.finditer(w, code):
                line = code[: m.start()].count("\n") + 1
                bad.append(f"{p.relative_to(ROOT)}:{line}: {m.group(0)!r}")
    return bad


def scan_bytecode() -> list:
    bad = []
    for sol, name in CONTRACTS.items():
        art = json.loads((OUT / sol / f"{name}.json").read_text())
        code = bytes.fromhex(art["deployedBytecode"]["object"][2:])
        n_instr = len(art["deployedBytecode"]["sourceMap"].split(";"))
        i = 0
        k = 0
        while i < len(code) and k < n_instr:
            k += 1
            op = code[i]
            if 0x60 <= op <= 0x7F:
                i += 1 + (op - 0x5F)
                continue
            if op in OPCODES:
                bad.append(f"{name}: {OPCODES[op]} at offset {i}")
            i += 1
    return bad


def scan_table() -> list:
    text = TABLE_SOL.read_text(encoding="ascii")
    data = bytes.fromhex("".join(re.findall(r'hex"([0-9a-f]*)"', text)))
    bad = []
    if len(data) != 12_289:
        bad.append(f"ParnoteEd25519Table: runtime is {len(data)} bytes, expected 12289")
    if not data or data[0] != 0x00:
        bad.append("ParnoteEd25519Table: runtime does not start with 0x00 (STOP)")
    return bad


def main() -> int:
    bad = scan_sources() + scan_bytecode() + scan_table()
    if bad:
        print("forbidden keywords or opcodes:\n  " + "\n  ".join(bad))
        return 1
    print(
        f"forbidden scan: 0 findings in src/ sources and in the code regions of {len(CONTRACTS)} runtime "
        "bytecodes; the Ed25519 table runtime is 12289 bytes behind a leading STOP"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
