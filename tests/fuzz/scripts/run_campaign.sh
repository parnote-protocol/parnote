#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Runs the differential fuzzing campaign (tests/fuzz/README.md). Fails closed.
#
#   scripts/run_campaign.sh [--jobs N] [--asan-jobs M] [--seconds S] [--rss-mb R] [--out DIR]
#                           [--no-build] [--fork] [--detect-leaks]
#
#   --jobs N         libFuzzer workers without a sanitizer (default: nproc - asan jobs)
#   --asan-jobs M    AddressSanitizer workers (default: 0)
#   --seconds S      wall-clock seconds per worker (default: 3600)
#   --rss-mb R       per-worker RSS limit in MiB (default: 2048)
#   --out DIR        campaign directory, which must be new or empty
#                    (default: campaign-<UTC timestamp>)
#   --no-build       reuse the binaries built by a previous run
#   --fork           one libFuzzer -fork=N supervisor per build instead of -jobs=N
#                    (multi-hour campaigns: crashes, timeouts and OOMs do not stop
#                    the run, but every artifact still fails the campaign)
#   --detect-leaks   enable LeakSanitizer (needs kernel.yama.ptrace_scope <= 1;
#                    default off)
#
# The plain workers share corpus/differential (plus seeds/differential, read
# only). The ASan workers grow their own corpus in DIR/corpus-asan (seeded from
# both), so ASan's larger feature space does not bloat the plain corpus; after
# the campaign, a -merge=1 pass of the plain binary folds the new ASan coverage
# back into corpus/differential. Artifacts go to DIR/artifacts only.
#
# Exit status 0 requires all of: every supervisor exited 0, the merge exited 0,
# every expected worker log exists and reports its executions, the total is
# non-zero, no log mentions DIVERGENCE, and no artifact (crash, timeout, OOM,
# leak) was written. Requires the devnet ELFs built by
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
FORK=0
LEAKS=0
die() { echo "run_campaign.sh: $*" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs) JOBS="${2:-}"; shift 2 ;;
        --asan-jobs) ASAN_JOBS="${2:-}"; shift 2 ;;
        --seconds) SECS="${2:-}"; shift 2 ;;
        --rss-mb) RSS="${2:-}"; shift 2 ;;
        --out) OUT="${2:-}"; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        --fork) FORK=1; shift ;;
        --detect-leaks) LEAKS=1; shift ;;
        *) die "unknown argument: $1" ;;
    esac
done
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
is_uint "${ASAN_JOBS}" || die "--asan-jobs must be a non-negative integer"
if [[ -z "${JOBS}" ]]; then JOBS=$(( $(nproc) - ASAN_JOBS )); fi
is_uint "${JOBS}" || die "--jobs must be a non-negative integer (got ${JOBS})"
is_uint "${SECS}" && [[ "${SECS}" -gt 0 ]] || die "--seconds must be a positive integer"
is_uint "${RSS}" && [[ "${RSS}" -gt 0 ]] || die "--rss-mb must be a positive integer"
[[ $(( JOBS + ASAN_JOBS )) -gt 0 ]] || die "--jobs plus --asan-jobs must be at least 1"
[[ -n "${OUT}" ]] || die "--out must not be empty"
if [[ ${LEAKS} -eq 1 ]]; then
    scope="$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)"
    [[ "${scope}" -le 1 ]] || die "--detect-leaks needs kernel.yama.ptrace_scope <= 1 (this host: ${scope})"
fi

HOST="$(rustc +nightly -vV | awk '/^host:/ {print $2}')"
[[ -n "${HOST}" ]] || die "cannot determine the nightly host target triple"
BIN="${FUZZ_DIR}/target/${HOST}/release"
NOSAN="${BIN}/differential-nosan"
ASAN="${BIN}/differential-asan"

if [[ ${BUILD} -eq 1 ]]; then
    # The plain binary is always built: it also runs the post-campaign merge.
    (cd .. && cargo +nightly fuzz build --fuzz-dir fuzz --sanitizer none differential)
    cp "${BIN}/differential" "${NOSAN}"
    if [[ ${ASAN_JOBS} -gt 0 ]]; then
        (cd .. && cargo +nightly fuzz build --fuzz-dir fuzz --sanitizer address differential)
        cp "${BIN}/differential" "${ASAN}"
    fi
fi
[[ -x "${NOSAN}" ]] || die "missing ${NOSAN} (build without --no-build first)"
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    [[ -x "${ASAN}" ]] || die "missing ${ASAN} (build without --no-build first)"
fi

mkdir -p corpus/differential "${OUT}"
if [[ -n "$(ls -A "${OUT}")" ]]; then
    die "${OUT} is not empty: use a fresh --out directory for every campaign"
fi
OUT="$(cd "${OUT}" && pwd)"
mkdir -p "${OUT}/nosan" "${OUT}/asan" "${OUT}/artifacts/nosan" "${OUT}/artifacts/asan" "${OUT}/corpus-asan"
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    find corpus/differential seeds/differential -maxdepth 1 -type f -exec cp -t "${OUT}/corpus-asan" {} +
fi

COMMON=(-max_total_time="${SECS}" -rss_limit_mb="${RSS}" -max_len=1024 -timeout=300 -detect_leaks="${LEAKS}"
        -print_final_stats=1)
mode_args() { # <workers>
    if [[ ${FORK} -eq 1 ]]; then
        echo "-fork=$1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1"
    else
        echo "-jobs=$1 -workers=$1"
    fi
}
echo "campaign ${OUT}: ${JOBS} plain + ${ASAN_JOBS} ASan workers x ${SECS} s, RSS limit ${RSS} MiB," \
     "$( [[ ${FORK} -eq 1 ]] && echo fork mode || echo jobs mode ), detect_leaks=${LEAKS}, host ${HOST}"
START=$(date -u +%s)
pids=()
if [[ ${JOBS} -gt 0 ]]; then
    # shellcheck disable=SC2046
    (cd "${OUT}/nosan" && "${NOSAN}" $(mode_args "${JOBS}") "${COMMON[@]}" \
        -artifact_prefix="${OUT}/artifacts/nosan/" \
        "${FUZZ_DIR}/corpus/differential" "${FUZZ_DIR}/seeds/differential" > supervisor.log 2>&1) &
    pids+=($!)
fi
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    # shellcheck disable=SC2046
    (cd "${OUT}/asan" && ASAN_OPTIONS="detect_leaks=${LEAKS}:abort_on_error=1" \
        "${ASAN}" $(mode_args "${ASAN_JOBS}") "${COMMON[@]}" \
        -artifact_prefix="${OUT}/artifacts/asan/" "${OUT}/corpus-asan" > supervisor.log 2>&1) &
    pids+=($!)
fi
rc=0
for p in "${pids[@]}"; do wait "${p}" || rc=1; done
END=$(date -u +%s)

merge_rc=0
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    before=$(find corpus/differential -type f | wc -l)
    (cd "${OUT}" && "${NOSAN}" -merge=1 -rss_limit_mb="${RSS}" -max_len=1024 -timeout=300 \
        -artifact_prefix="${OUT}/artifacts/nosan/merge-" \
        "${FUZZ_DIR}/corpus/differential" "${OUT}/corpus-asan" > merge.log 2>&1) || merge_rc=1
    echo "merge of the ASan corpus: $(( $(find corpus/differential -type f | wc -l) - before )) new plain corpus entries (exit ${merge_rc})"
fi

FAIL=()
TOTAL=0
summary() { # <dir> <label> <expected workers>
    local dir="$1" label="$2" want="$3" logs=() n=0 execs=0 missing=0 e div
    [[ "${want}" -gt 0 ]] || return 0
    if [[ ${FORK} -eq 1 ]]; then
        logs=("${dir}/supervisor.log")
        want=1
    else
        shopt -s nullglob
        logs=("${dir}"/fuzz-*.log)
        shopt -u nullglob
    fi
    for f in "${logs[@]}"; do
        [[ -f "${f}" ]] || continue
        n=$(( n + 1 ))
        if [[ ${FORK} -eq 1 ]]; then
            e=$(awk '/^#[0-9]+:/ {v = substr($1, 2); sub(/:$/, "", v)} END {if (v != "") print v}' "${f}")
        else
            e=$(awk '/stat::number_of_executed_units/ {v = $2} END {if (v != "") print v}' "${f}")
        fi
        if [[ -z "${e}" ]]; then
            missing=$(( missing + 1 ))
        else
            execs=$(( execs + e ))
        fi
    done
    local scan=()
    for f in "${logs[@]}" "${dir}/supervisor.log"; do
        if [[ -f "${f}" ]] && [[ ! " ${scan[*]} " == *" ${f} "* ]]; then scan+=("${f}"); fi
    done
    div=0
    if [[ ${#scan[@]} -gt 0 ]]; then
        div=$(awk '/DIVERGENCE/ {d++} END {print d + 0}' "${scan[@]}")
    fi
    printf '%-6s logs %3d/%-3d executions %12d  exec/s %9s  divergences %d\n' "${label}" "${n}" "${want}" "${execs}" \
        "$(awk -v e="${execs}" -v dt=$(( END > START ? END - START : 1 )) 'BEGIN {printf "%.1f", e / dt}')" "${div}"
    [[ ${n} -ge ${want} ]] || FAIL+=("${label}: ${n} worker logs, expected ${want}")
    [[ ${missing} -eq 0 ]] || FAIL+=("${label}: ${missing} worker logs without an execution count")
    [[ ${div} -eq 0 ]] || FAIL+=("${label}: ${div} DIVERGENCE lines")
    TOTAL=$(( TOTAL + execs ))
}
echo "== summary ($(( END - START )) s wall clock)"
summary "${OUT}/nosan" plain "${JOBS}"
summary "${OUT}/asan" asan "${ASAN_JOBS}"
echo "plain corpus entries: $(find corpus/differential -type f | wc -l)"
if [[ ${ASAN_JOBS} -gt 0 ]]; then echo "ASan corpus entries: $(find "${OUT}/corpus-asan" -type f | wc -l)"; fi
ARTS=$(find "${OUT}/artifacts" -type f | wc -l)
echo "artifacts (crash / timeout / oom / leak): ${ARTS}"
find "${OUT}/artifacts" -type f -printf '  %p\n'
[[ ${rc} -eq 0 ]] || FAIL+=("a libFuzzer supervisor exited non-zero (see ${OUT}/*/supervisor.log)")
[[ ${merge_rc} -eq 0 ]] || FAIL+=("the corpus merge exited non-zero (see ${OUT}/merge.log)")
[[ ${TOTAL} -gt 0 ]] || FAIL+=("no executions were recorded")
[[ ${ARTS} -eq 0 ]] || FAIL+=("${ARTS} artifacts")
if [[ ${#FAIL[@]} -gt 0 ]]; then
    printf 'CAMPAIGN FAILED:\n'
    printf '  %s\n' "${FAIL[@]}"
    exit 1
fi
echo "CAMPAIGN PASSED: ${TOTAL} executions, 0 divergences, 0 artifacts"
