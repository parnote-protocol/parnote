#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Runs the differential fuzzing campaign (tests/fuzz/README.md).
#
#   scripts/run_campaign.sh [--jobs N] [--asan-jobs M] [--seconds S] [--rss-mb R] [--out DIR] [--no-build]
#
#   --jobs N        libFuzzer workers without a sanitizer (default: nproc - asan jobs)
#   --asan-jobs M   AddressSanitizer workers (default: 0)
#   --seconds S     wall-clock seconds per worker (default: 3600)
#   --rss-mb R      per-worker RSS limit in MiB (default: 2048)
#   --out DIR       campaign directory (default: campaign-<UTC timestamp>)
#   --no-build      reuse the binaries built by a previous run
#
# All workers share corpus/differential (seeded from seeds/differential). The
# summary at the end lists executions, exec/s and every crash, timeout or OOM
# artifact; any artifact is a Gate 2 failure. Requires the devnet ELFs built by
# chains/solana/scripts/check.sh and a nightly toolchain with cargo-fuzz.

set -euo pipefail
cd "$(dirname "$0")/.."
FUZZ_DIR="$(pwd)"
JOBS=""
ASAN_JOBS=0
SECS=3600
RSS=2048
OUT="campaign-$(date -u +%Y%m%dT%H%M%SZ)"
BUILD=1
while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs) JOBS="$2"; shift 2 ;;
        --asan-jobs) ASAN_JOBS="$2"; shift 2 ;;
        --seconds) SECS="$2"; shift 2 ;;
        --rss-mb) RSS="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
if [[ -z "${JOBS}" ]]; then JOBS=$(( $(nproc) - ASAN_JOBS )); fi
BIN="${FUZZ_DIR}/target/x86_64-unknown-linux-gnu/release"

if [[ ${BUILD} -eq 1 ]]; then
    (cd .. && cargo +nightly fuzz build --fuzz-dir fuzz --sanitizer none differential)
    cp "${BIN}/differential" "${BIN}/differential-nosan"
    if [[ ${ASAN_JOBS} -gt 0 ]]; then
        (cd .. && cargo +nightly fuzz build --fuzz-dir fuzz --sanitizer address differential)
        cp "${BIN}/differential" "${BIN}/differential-asan"
    fi
fi

mkdir -p corpus/differential artifacts/differential "${OUT}/nosan" "${OUT}/asan"
OUT="$(cd "${OUT}" && pwd)"
COMMON=(-max_total_time="${SECS}" -rss_limit_mb="${RSS}" -max_len=1024 -timeout=300 -detect_leaks=0
        -print_final_stats=1 -artifact_prefix="${FUZZ_DIR}/artifacts/differential/"
        "${FUZZ_DIR}/corpus/differential" "${FUZZ_DIR}/seeds/differential")
echo "campaign ${OUT}: ${JOBS} plain + ${ASAN_JOBS} ASan workers x ${SECS} s, RSS limit ${RSS} MiB"
START=$(date -u +%s)
pids=()
if [[ ${JOBS} -gt 0 ]]; then
    (cd "${OUT}/nosan" && "${BIN}/differential-nosan" -jobs="${JOBS}" -workers="${JOBS}" "${COMMON[@]}" > libfuzzer.log 2>&1) &
    pids+=($!)
fi
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    # LeakSanitizer needs ptrace (kernel.yama.ptrace_scope <= 1); leaks are not a finding here.
    (cd "${OUT}/asan" && ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
        "${BIN}/differential-asan" -jobs="${ASAN_JOBS}" -workers="${ASAN_JOBS}" "${COMMON[@]}" > libfuzzer.log 2>&1) &
    pids+=($!)
fi
for p in "${pids[@]}"; do wait "${p}" || true; done
END=$(date -u +%s)

summary() { # <dir> <label>
    local execs=0 n=0 e
    for f in "$1"/fuzz-*.log; do
        [[ -f "${f}" ]] || continue
        e=$(grep -h 'stat::number_of_executed_units' "${f}" | tail -1 | awk '{print $2}')
        execs=$(( execs + ${e:-0} )); n=$(( n + 1 ))
    done
    local div
    div=$(cat "$1"/fuzz-*.log 2>/dev/null | grep -c 'DIVERGENCE' || true)
    printf '%-6s workers %3d  executions %12d  exec/s %8.1f  divergences %d\n' "$2" "${n}" "${execs}" \
        "$(echo "${execs} / (${END} - ${START})" | bc -l)" "${div}"
}
echo "== summary ($(( END - START )) s wall clock)"
summary "${OUT}/nosan" plain
summary "${OUT}/asan" asan
echo "corpus entries: $(find corpus/differential -type f | wc -l)"
ARTS=$(find artifacts/differential -type f | wc -l)
echo "artifacts (crash / timeout / oom): ${ARTS}"
find artifacts/differential -type f -printf '  %p\n'
[[ ${ARTS} -eq 0 ]]
