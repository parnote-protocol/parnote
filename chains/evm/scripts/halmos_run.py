# SPDX-License-Identifier: MIT OR Apache-2.0
"""Runs halmos with one in-memory fix of its SHA-256 and RIPEMD-160 precompile models.

halmos 0.3.0 to 0.3.3 model the SHA-256 (0x02) and RIPEMD-160 (0x03) precompiles as
uninterpreted functions whose argument sort is declared as `BitVecSorts[arg_size]`, but
`arg_size` counts bytes. The first SHA-256 call of any test then aborts with a z3 sort
mismatch (`f_sha256_195 ((_ BitVec 195))` applied to a 1,560-bit argument). Every Parnote
contract hashes with SHA-256 (ext_hash, sync accumulator, terms_hash, bond ids), so
`halmos --contract HalmosInvariants` cannot run on an unpatched install.

This launcher loads `halmos.sevm` from the installed package, replaces exactly those two
sort declarations with `BitVecSorts[arg_size * 8]`, and then calls the unchanged halmos
entry point with the same arguments. Nothing on disk is modified. It refuses to run if the
installed source does not contain exactly the two expected declarations, so a fixed or
restructured halmos release fails loudly here instead of being patched blindly.

It also builds into out-halmos/ and cache-halmos/ (FOUNDRY_OUT, FOUNDRY_CACHE_PATH) with
test/formal as the only test tree (FOUNDRY_TEST), so the AST-enabled halmos build and the
plain `forge build` / `forge test` artifacts never shadow each other. Explicit environment
values and an explicit --forge-build-out win.

Usage (from chains/evm): <venv>/bin/python -I scripts/halmos_run.py --contract HalmosInvariants
"""

import importlib.util
import os
import sys

BUGGY = ("BitVecSorts[arg_size], BitVecSort256", "BitVecSorts[arg_size], BitVecSort160")
FIXED = ("BitVecSorts[arg_size * 8], BitVecSort256", "BitVecSorts[arg_size * 8], BitVecSort160")


def _load_patched_sevm() -> None:
    spec = importlib.util.find_spec("halmos.sevm")
    if spec is None or spec.origin is None:
        sys.exit("halmos_run: halmos is not installed in this interpreter")
    with open(spec.origin, encoding="utf-8") as fh:
        src = fh.read()
    for bad, good in zip(BUGGY, FIXED):
        if src.count(bad) != 1:
            sys.exit(f"halmos_run: expected exactly one '{bad}' in {spec.origin}; refusing to patch")
        src = src.replace(bad, good)
    module = importlib.util.module_from_spec(spec)
    sys.modules["halmos.sevm"] = module
    exec(compile(src, spec.origin, "exec"), module.__dict__)


def main() -> int:
    os.environ.setdefault("FOUNDRY_OUT", "out-halmos")
    os.environ.setdefault("FOUNDRY_CACHE_PATH", "cache-halmos")
    os.environ.setdefault("FOUNDRY_TEST", "test/formal")
    if not any(a == "--forge-build-out" or a.startswith("--forge-build-out=") for a in sys.argv[1:]):
        sys.argv[1:1] = ["--forge-build-out", os.environ["FOUNDRY_OUT"]]
    _load_patched_sevm()
    from halmos.__main__ import main as halmos_main  # noqa: E402 (after the patch)

    sys.argv[0] = "halmos"
    return halmos_main()


if __name__ == "__main__":
    sys.exit(main())
