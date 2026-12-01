#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Runs the differential fuzzing campaign (tests/fuzz/README.md). Fails closed.
#
#   scripts/run_campaign.sh [--jobs N] [--asan-jobs M] [--seconds S] [--rss-mb R] [--out DIR]
#                           [--no-build] [--fork] [--detect-leaks] [--allow-existing-artifacts]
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
#                    the run, but every one of them still fails the campaign)
#   --detect-leaks   enable LeakSanitizer (needs kernel.yama.ptrace_scope <= 1;
#                    default off)
#   --allow-existing-artifacts
#                    start even if a sibling campaign-* directory of DIR still
#                    holds artifacts (by default the runner refuses, so an old
#                    finding is never left untriaged)
#
# The plain workers share corpus/differential (plus seeds/differential, read
# only). The ASan workers grow their own corpus in DIR/corpus-asan (seeded from
# both), so ASan's larger feature space does not bloat the plain corpus; after
# the campaign, a -merge=1 pass of the plain binary folds the new ASan coverage
# back into corpus/differential. Artifacts go to DIR/artifacts only.
#
# DIR/manifest.txt records the git commit, the SHA-256 of the four ELFs under
# test and of both fuzz binaries, and the command line. DIR/STATUS is RUNNING
# while the campaign runs and PASSED or FAILED at the end; SIGINT and SIGTERM
# stop every supervisor (and its workers), then the summary still runs and
# STATUS becomes FAILED.
#
# Exit status 0 requires all of: no interruption, every supervisor exited 0,
# the merge exited 0, every expected worker log exists and reports its
# executions, the total is non-zero, no log mentions DIVERGENCE, no artifact
# (crash, timeout, OOM, leak) was written, and in fork mode no supervisor log
# reports a failed job or a non-zero oom/timeout/crash count. Requires the
# devnet ELFs built by chains/solana/scripts/check.sh and a nightly toolchain
# with cargo-fuzz.

set -euo pipefail
cd "$(dirname "$0")/.."
FUZZ_DIR="$(pwd)"
ARGS=("$@")
JOBS=""
ASAN_JOBS=0
SECS=3600
RSS=2048
OUT="campaign-$(date -u +%Y%m%dT%H%M%SZ)"
BUILD=1
FORK=0
LEAKS=0
ALLOW_ARTS=0
die() { echo "run_campaign.sh: $*" >&2; exit 2; }
need() { [[ $# -ge 2 ]] || die "$1 needs a value"; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs) need "$@"; JOBS="$2"; shift 2 ;;
        --asan-jobs) need "$@"; ASAN_JOBS="$2"; shift 2 ;;
        --seconds) need "$@"; SECS="$2"; shift 2 ;;
        --rss-mb) need "$@"; RSS="$2"; shift 2 ;;
        --out) need "$@"; OUT="$2"; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        --fork) FORK=1; shift ;;
        --detect-leaks) LEAKS=1; shift ;;
        --allow-existing-artifacts) ALLOW_ARTS=1; shift ;;
        *) die "unknown argument: $1" ;;
    esac
done
# Decimal without leading zeros (bash arithmetic would read 010 as octal).
is_uint() { [[ "$1" =~ ^(0|[1-9][0-9]*)$ ]]; }
is_uint "${ASAN_JOBS}" || die "--asan-jobs must be a non-negative decimal integer"
if [[ -z "${JOBS}" ]]; then JOBS=$(( $(nproc) - ASAN_JOBS )); fi
is_uint "${JOBS}" || die "--jobs must be a non-negative decimal integer (got ${JOBS})"
is_uint "${SECS}" && [[ "${SECS}" -gt 0 ]] || die "--seconds must be a positive decimal integer"
is_uint "${RSS}" && [[ "${RSS}" -gt 0 ]] || die "--rss-mb must be a positive decimal integer"
[[ $(( JOBS + ASAN_JOBS )) -gt 0 ]] || die "--jobs plus --asan-jobs must be at least 1"
[[ -n "${OUT}" ]] || die "--out must not be empty"
if [[ ${LEAKS} -eq 1 ]]; then
    scope="$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)"
    [[ "${scope}" -le 1 ]] || die "--detect-leaks needs kernel.yama.ptrace_scope <= 1 (this host: ${scope})"
fi

# Leftover findings of earlier campaigns next to DIR must be triaged first.
if [[ ${ALLOW_ARTS} -eq 0 ]]; then
    for d in "$(dirname "${OUT}")"/campaign-*/artifacts; do
        [[ -d "${d}" ]] || continue
        if [[ -n "$(find "${d}" -type f -print -quit)" ]]; then
            die "${d} holds artifacts from an earlier campaign: triage them, or pass --allow-existing-artifacts"
        fi
    done
fi

# The ELFs under test (the same paths the harness loads).
SOLANA_TARGET="${PARNOTE_SOLANA_TARGET:-${FUZZ_DIR}/../../chains/solana/target}"
ELFS=("${SOLANA_TARGET}/deploy/parnote_pool_program.so"
      "${SOLANA_TARGET}/deploy/parnote_escrow_ed25519_program.so"
      "${SOLANA_TARGET}/escrow-fee-selftest/deploy-5bps/parnote_escrow_ed25519_program.so"
      "${SOLANA_TARGET}/escrow-fee-selftest/deploy-200bps/parnote_escrow_ed25519_program.so")
for e in "${ELFS[@]}"; do
    [[ -f "${e}" ]] || die "missing ELF ${e} (run chains/solana/scripts/check.sh, or set PARNOTE_SOLANA_TARGET)"
done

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
echo RUNNING > "${OUT}/STATUS"
# Any exit before the verdict (an error under set -e included) leaves FAILED.
trap '[[ "$(cat "${OUT}/STATUS" 2>/dev/null)" == RUNNING ]] && echo FAILED > "${OUT}/STATUS"' EXIT
{
    echo "started_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "command: scripts/run_campaign.sh ${ARGS[*]}"
    echo "git_head: $(git -C "${FUZZ_DIR}" rev-parse HEAD)"
    echo "git_worktree_changes: $(git -C "${FUZZ_DIR}/../.." status --porcelain -- tests chains spec | wc -l)"
    echo "nightly: $(rustc +nightly -V)"
    echo "host_triple: ${HOST}"
    echo "mode: $( [[ ${FORK} -eq 1 ]] && echo fork || echo jobs ), jobs ${JOBS}, asan_jobs ${ASAN_JOBS}, seconds ${SECS}, rss_mb ${RSS}, detect_leaks ${LEAKS}"
    echo "elf_sha256:"
    for e in "${ELFS[@]}"; do echo "  $(sha256sum "${e}" | cut -d' ' -f1)  ${e#"${SOLANA_TARGET}/"}"; done
    echo "fuzz_binary_sha256:"
    echo "  $(sha256sum "${NOSAN}" | cut -d' ' -f1)  differential-nosan"
    if [[ ${ASAN_JOBS} -gt 0 ]]; then echo "  $(sha256sum "${ASAN}" | cut -d' ' -f1)  differential-asan"; fi
} > "${OUT}/manifest.txt"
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

# Each supervisor runs in its own session (setsid), so a signal can stop it
# together with every worker it spawned.
pids=()
INTERRUPTED=0
on_signal() {
    INTERRUPTED=1
    echo "run_campaign.sh: interrupted, stopping the supervisors" >&2
    for p in "${pids[@]}"; do kill -TERM -- "-${p}" 2>/dev/null || true; done
}
trap on_signal INT TERM
START=$(date -u +%s)
if [[ ${JOBS} -gt 0 ]]; then
    # shellcheck disable=SC2046
    (cd "${OUT}/nosan" && exec setsid "${NOSAN}" $(mode_args "${JOBS}") "${COMMON[@]}" \
        -artifact_prefix="${OUT}/artifacts/nosan/" \
        "${FUZZ_DIR}/corpus/differential" "${FUZZ_DIR}/seeds/differential" > supervisor.log 2>&1) &
    pids+=($!)
fi
if [[ ${ASAN_JOBS} -gt 0 ]]; then
    # shellcheck disable=SC2046
    (cd "${OUT}/asan" && ASAN_OPTIONS="detect_leaks=${LEAKS}:abort_on_error=1" \
        exec setsid "${ASAN}" $(mode_args "${ASAN_JOBS}") "${COMMON[@]}" \
        -artifact_prefix="${OUT}/artifacts/asan/" "${OUT}/corpus-asan" > supervisor.log 2>&1) &
    pids+=($!)
fi
rc=0
for p in "${pids[@]}"; do
    # A trapped signal interrupts `wait`; wait again until the process is gone.
    while :; do
        set +e
        wait "${p}"
        st=$?
        set -e
        if [[ ${st} -le 128 ]] || ! kill -0 "${p}" 2>/dev/null; then break; fi
    done
    [[ ${st} -eq 0 ]] || rc=1
done
END=$(date -u +%s)

merge_rc=0
if [[ ${ASAN_JOBS} -gt 0 && ${INTERRUPTED} -eq 0 ]]; then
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
    local extra=""
    if [[ ${FORK} -eq 1 && -f "${dir}/supervisor.log" ]]; then
        # -ignore_crashes, -ignore_timeouts and -ignore_ooms keep the run going;
        # the supervisor still reports every failed job and the final counts.
        local triple failed
        triple=$(awk '{for (i = 1; i < NF; i++) if ($i == "oom/timeout/crash:") t = $(i + 1)} END {print t}' \
            "${dir}/supervisor.log")
        failed=$(awk '/exited with exit code/ {d++} END {print d + 0}' "${dir}/supervisor.log")
        extra="  oom/timeout/crash ${triple:-missing}"
        [[ "${triple}" == "0/0/0" ]] || FAIL+=("${label}: final oom/timeout/crash is ${triple:-missing}, not 0/0/0")
        [[ ${failed} -eq 0 ]] || FAIL+=("${label}: ${failed} 'exited with exit code' lines in supervisor.log")
    fi
    printf '%-6s logs %3d/%-3d executions %12d  exec/s %9s  divergences %d%s\n' "${label}" "${n}" "${want}" "${execs}" \
        "$(awk -v e="${execs}" -v dt=$(( END > START ? END - START : 1 )) 'BEGIN {printf "%.1f", e / dt}')" "${div}" \
        "${extra}"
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
[[ ${INTERRUPTED} -eq 0 ]] || FAIL+=("interrupted by a signal")
[[ ${rc} -eq 0 ]] || FAIL+=("a libFuzzer supervisor exited non-zero (see ${OUT}/*/supervisor.log)")
[[ ${merge_rc} -eq 0 ]] || FAIL+=("the corpus merge exited non-zero (see ${OUT}/merge.log)")
[[ ${TOTAL} -gt 0 ]] || FAIL+=("no executions were recorded")
[[ ${ARTS} -eq 0 ]] || FAIL+=("${ARTS} artifacts")
if [[ ${#FAIL[@]} -gt 0 ]]; then
    echo FAILED > "${OUT}/STATUS"
    printf 'CAMPAIGN FAILED:\n'
    printf '  %s\n' "${FAIL[@]}"
    exit 1
fi
echo PASSED > "${OUT}/STATUS"
echo "CAMPAIGN PASSED: ${TOTAL} executions, 0 divergences, 0 artifacts"
