#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 2.3: runs the 11 bounded AWS Kani proof harnesses (run from anywhere).
#
#   parnote-pool (src/kani_proofs.rs)
#     1. kani_pool_solvency_and_rent_floor
#     2. kani_bn254_scalar_and_packing_bijection
#     3. kani_tvl_ramp_unix_timestamp
#     4. kani_root_history_4096
#     5. kani_terminal_exit_boundary
#     6. kani_aliasing_flags_and_adapter_signer
#   parnote-escrow-ed25519 (src/kani_proofs.rs)
#     7. kani_escrow_disjoint_windows_and_monotonicity
#     8. kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep
#     9. kani_ed25519_scalar_and_canonical_point_checks
#    10. kani_escrow_state_layouts_and_shrink
#    11. kani_escrow_post_restart_anti_deadlock_and_safety
#
# Each harness passes only if:
#   - cargo kani exits 0 and reports `VERIFICATION:- SUCCESSFUL`;
#   - `0 of N failed` (this includes every unwinding assertion);
#   - every `kani::cover!` is SATISFIED (none UNSATISFIABLE or UNREACHABLE),
#     so the explored state space is not empty;
#   - no assertion of the harness file itself is UNREACHABLE, except the two
#     sentinels whose exact descriptions are allowed below (`unreachable!()`
#     after `kani::assume(r.is_ok())`, and the non-terminal-status `panic!`).
#     Runtime checks the compiler inserts into helper code (bounds, overflow,
#     pointer checks) are not harness assertions and are not counted.
#
# The two exhaustive companion tests run first (tests/tvl_cap_exhaustive.rs
# for harness 3, tests/deployer_fee_exhaustive.rs for the deployer_fee stub
# of harness 8); the script fails if either fails.
#
# Usage:
#   scripts/kani.sh                 all 11 harnesses, sequentially
#   scripts/kani.sh tvl root        only harnesses whose name contains a filter
#
# Harnesses run one at a time (the host has 24 GiB of RAM; see the Phase 2.3
# report for the measured peak per harness). Logs: target/kani-logs/.
# Requires kani-verifier 0.68.0 (`cargo install --locked kani-verifier
# --version 0.68.0 && cargo kani setup`).

set -euo pipefail
cd "$(dirname "$0")/.."

KANI_VERSION=0.68.0
LOGS="${KANI_LOGS:-target/kani-logs}"
mkdir -p "${LOGS}"

HARNESSES=(
    "parnote-pool devnet-test-vk,devnet-test-id kani_pool_solvency_and_rent_floor"
    "parnote-pool devnet-test-vk,devnet-test-id kani_bn254_scalar_and_packing_bijection"
    "parnote-pool devnet-test-vk,devnet-test-id kani_tvl_ramp_unix_timestamp"
    "parnote-pool devnet-test-vk,devnet-test-id kani_root_history_4096"
    "parnote-pool devnet-test-vk,devnet-test-id kani_terminal_exit_boundary"
    "parnote-pool devnet-test-vk,devnet-test-id kani_aliasing_flags_and_adapter_signer"
    "parnote-escrow-ed25519 devnet-test-id kani_escrow_disjoint_windows_and_monotonicity"
    "parnote-escrow-ed25519 devnet-test-id kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep"
    "parnote-escrow-ed25519 devnet-test-id kani_ed25519_scalar_and_canonical_point_checks"
    "parnote-escrow-ed25519 devnet-test-id kani_escrow_state_layouts_and_shrink"
    "parnote-escrow-ed25519 devnet-test-id kani_escrow_post_restart_anti_deadlock_and_safety"
)

MEM_MAX="${KANI_MEM_MAX:-16G}"
TIME_MAX="${KANI_TIME_MAX:-600s}"
if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -q true >/dev/null 2>&1; then
    GUARD=(systemd-run --user --scope -q -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 timeout "${TIME_MAX}")
else
    GUARD=(bash -c 'ulimit -v 16777216; exec timeout "$0" "$@"' "${TIME_MAX}")
fi

# Captured first: `grep -q` closing the pipe early would fail it under pipefail.
found="$(cargo kani --version 2>&1 || true)"
if ! grep -q "Kani Rust Verifier ${KANI_VERSION}" <<<"${found}"; then
    echo "FAIL: kani-verifier ${KANI_VERSION} is required (found: ${found%%$'\n'*})"
    exit 1
fi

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

# Exhaustive companion tests.
if [[ $# -eq 0 ]]; then
    for t in "parnote-pool devnet-test-vk,devnet-test-id tvl_cap_exhaustive" "parnote-escrow-ed25519 devnet-test-id deployer_fee_exhaustive"; do
        read -r pkg feat name <<<"${t}"
        printf '\n== %s (%s, exhaustive test)\n' "${name}" "${pkg}"
        if ! cargo test -p "${pkg}" --features "${feat}" --test "${name}" >"${LOGS}/${name}.log" 2>&1 \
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
printf '\nALL %d KANI HARNESSES PASSED\n' "${selected}"
