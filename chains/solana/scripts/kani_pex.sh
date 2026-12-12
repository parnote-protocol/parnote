#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 5 PEX: runs the 8 bounded AWS Kani harnesses of parnote-bond and
# parnote-escrow-secp256k1 (run from anywhere). scripts/kani.sh is untouched.
#
#   parnote-bond (src/kani_proofs.rs)
#     1. kani_bond_transitions_and_monotonicity
#     2. kani_bond_withdraw_check_iff
#     3. kani_bond_withdraw_conservation_and_zero_dust
#     4. kani_bond_layout_and_adapter_preimage
#   parnote-escrow-secp256k1 (src/kani_proofs.rs)
#     5. kani_secp_disjoint_windows_and_monotonicity
#     6. kani_secp_settlement_zero_dust_and_fee
#     7. kani_secp_mul_mod_n_compositional
#     8. kani_secp_layouts_shrink_and_low_s
#
# Pass criteria are those of scripts/kani.sh (VERIFICATION:- SUCCESSFUL,
# `0 of N failed`, every kani::cover! SATISFIED, no unreachable harness
# assertion). Every cargo kani run is confined by the mandatory OOM guard
#
#   systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 timeout 600s cargo kani ...
#
# (fallback without systemd-run: `ulimit -v 16777216`). A timeout or an OOM is
# a FAIL, never a silent pass, and the remaining harnesses still run. The
# exhaustive companions tests/bond_fee_exhaustive.rs and
# tests/secp_fee_exhaustive.rs (the deployer_fee stub) run first.
#
# Usage: scripts/kani_pex.sh [name filter...]   Logs: target/kani-logs-pex/.

set -euo pipefail
cd "$(dirname "$0")/.."

KANI_VERSION=0.68.0
LOGS="${KANI_LOGS:-target/kani-logs-pex}"
mkdir -p "${LOGS}"
MEM_MAX="${KANI_MEM_MAX:-16G}"
TIME_MAX="${KANI_TIME_MAX:-600s}"

HARNESSES=(
    "parnote-bond devnet kani_bond_transitions_and_monotonicity"
    "parnote-bond devnet kani_bond_withdraw_check_iff"
    "parnote-bond devnet kani_bond_withdraw_conservation_and_zero_dust"
    "parnote-bond devnet kani_bond_layout_and_adapter_preimage"
    "parnote-escrow-secp256k1 devnet kani_secp_disjoint_windows_and_monotonicity"
    "parnote-escrow-secp256k1 devnet kani_secp_settlement_zero_dust_and_fee"
    "parnote-escrow-secp256k1 devnet kani_secp_mul_mod_n_compositional"
    "parnote-escrow-secp256k1 devnet kani_secp_layouts_shrink_and_low_s"
)

found="$(cargo kani --version 2>&1 || true)"
if ! grep -q "Kani Rust Verifier ${KANI_VERSION}" <<<"${found}"; then
    echo "FAIL: kani-verifier ${KANI_VERSION} is required (found: ${found%%$'\n'*})"
    exit 1
fi

# The mandatory OOM guard, as a command prefix.
if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -q true >/dev/null 2>&1; then
    GUARD=(systemd-run --user --scope -q -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 timeout "${TIME_MAX}")
else
    GUARD=(bash -c 'ulimit -v 16777216; exec timeout "$0" "$@"' "${TIME_MAX}")
fi
echo "OOM guard: ${GUARD[*]}"

# Runs a command and appends `WALL=<s> MAXRSS_MIB=<n>` (peak RSS of the
# largest child process, i.e. CBMC) to the log.
measure() { # <log> <cmd...>
    local log="$1"
    shift
    python3 -I -c '
import resource, subprocess, sys, time
t = time.monotonic()
rc = subprocess.call(sys.argv[2:], stdout=open(sys.argv[1], "w"), stderr=subprocess.STDOUT)
dt = time.monotonic() - t
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
with open(sys.argv[1], "a") as f:
    f.write(f"\nPARNOTE_KANI_RUN rc={rc} WALL={dt:.1f}s MAXRSS_MIB={rss}\n")
sys.exit(rc)
' "${log}" "$@"
}

# Checks a harness log; prints one summary line or fails.
check_log() { # <name> <log> <rc>
    local name="$1" log="$2" rc="$3"
    local fail=0
    if [[ "${rc}" -ne 0 ]] || ! grep -q '^VERIFICATION:- SUCCESSFUL' "${log}"; then
        echo "FAIL: ${name}: verification did not succeed (rc=${rc})"
        grep -E 'Failed Checks:|^error' "${log}" | head -20 || true
        fail=1
    fi
    if ! grep -qE '\*\* 0 of [1-9][0-9]* failed' "${log}"; then
        echo "FAIL: ${name}: failed checks reported"
        fail=1
    fi
    if grep -qE 'unwinding assertion.*FAILURE|FAILURE.*unwinding' "${log}"; then
        echo "FAIL: ${name}: unwinding assertion failure"
        fail=1
    fi
    local covers
    covers="$(grep -oE '\*\* [0-9]+ of [0-9]+ cover properties satisfied' "${log}" || true)"
    if [[ -n "${covers}" ]]; then
        local sat tot
        sat="$(sed -E 's/\*\* ([0-9]+) of ([0-9]+).*/\1/' <<<"${covers}")"
        tot="$(sed -E 's/\*\* ([0-9]+) of ([0-9]+).*/\2/' <<<"${covers}")"
        if [[ "${sat}" != "${tot}" ]]; then
            echo "FAIL: ${name}: only ${sat} of ${tot} cover properties satisfied"
            fail=1
        fi
    fi
    # Unreachable assertions inside the harness file (vacuity), excluding the
    # explicit `unreachable!()` / non-terminal `panic!` sentinels.
    local unreachable
    unreachable="$(python3 -I - "${log}" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
allowed = {
    "internal error: entered unreachable code",
    "non-terminal status after a terminal transition",
}
compiler_checks = (
    "index out of bounds",
    "attempt to ",
    "misaligned pointer dereference",
    "dereference failure",
    "pointer arithmetic",
)
bad = []
for block in re.split(r"\n(?=Check \d+: )", text):
    if "Status: UNREACHABLE" not in block or "kani_proofs.rs" not in block:
        continue
    desc = re.search(r"Description: \"([^\"]*)\"", block)
    desc = desc.group(1) if desc else ""
    if desc in allowed or desc.startswith(compiler_checks):
        continue
    loc = re.search(r"Location: (\S+)", block)
    bad.append(f"{loc.group(1) if loc else '?'}: {desc}")
print("\n".join(bad))
PY
)"
    if [[ -n "${unreachable}" ]]; then
        echo "FAIL: ${name}: unreachable harness assertions (vacuous):"
        echo "${unreachable}"
        fail=1
    fi
    if [[ "${fail}" -ne 0 ]]; then
        echo "log: ${log}"
        return 1
    fi
    local checks run
    checks="$(grep -oE '\*\* 0 of [1-9][0-9]* failed( \([0-9]+ unreachable\))?' "${log}" | head -1)"
    run="$(grep -oE 'WALL=[0-9.]+s MAXRSS_MIB=[0-9]+' "${log}" | tail -1)"
    printf 'PASS  %-56s %-36s covers: %-10s %s\n' "${name}" "${checks#\*\* }" "${covers:+${covers#\*\* }}" "${run}"
}


if [[ $# -eq 0 ]]; then
    for t in "parnote-bond devnet bond_fee_exhaustive" "parnote-escrow-secp256k1 devnet secp_fee_exhaustive"; do
        read -r pkg feat name <<<"${t}"
        printf '\n== %s (%s, exhaustive test)\n' "${name}" "${pkg}"
        if ! cargo test --release -p "${pkg}" --features "${feat}" --test "${name}" >"${LOGS}/${name}.log" 2>&1 \
            || ! grep -qE '^test result: ok\. [1-9][0-9]* passed; 0 failed' "${LOGS}/${name}.log"; then
            echo "FAIL: ${name} (log: ${LOGS}/${name}.log)"
            exit 1
        fi
        printf 'PASS  %-56s %s\n' "${name}" "$(grep -E '^test result' "${LOGS}/${name}.log" | head -1)"
    done
fi

selected=0
failed=0
for entry in "${HARNESSES[@]}"; do
    read -r pkg feat name <<<"${entry}"
    if [[ $# -gt 0 ]]; then
        match=0
        for f in "$@"; do
            [[ "${name}" == *"${f}"* ]] && match=1
        done
        [[ "${match}" -eq 1 ]] || continue
    fi
    selected=$((selected + 1))
    log="${LOGS}/${name}.log"
    printf '\n== %s (%s)\n' "${name}" "${pkg}"
    set +e
    measure "${log}" "${GUARD[@]}" cargo kani -p "${pkg}" --features "${feat}" \
        --harness "kani_proofs::${name}" --exact -Z stubbing
    rc=$?
    set -e
    if [[ "${rc}" -eq 124 ]]; then
        echo "FAIL: ${name}: TIMEOUT (${TIME_MAX})"
        failed=$((failed + 1))
        continue
    fi
    if [[ "${rc}" -eq 137 ]] || grep -qE 'Killed|out of memory|std::bad_alloc' "${log}"; then
        echo "FAIL: ${name}: OOM (MemoryMax=${MEM_MAX}, rc=${rc})"
        failed=$((failed + 1))
        continue
    fi
    check_log "${name}" "${log}" "${rc}" || failed=$((failed + 1))
done

if [[ "${selected}" -eq 0 ]]; then
    echo "FAIL: no harness matches: $*"
    exit 1
fi
if [[ "${failed}" -ne 0 ]]; then
    printf '\n%d of %d harnesses FAILED\n' "${failed}" "${selected}"
    exit 1
fi
printf '\nALL %d PEX KANI HARNESSES PASSED\n' "${selected}"
