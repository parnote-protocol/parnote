#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Reproducible formal gate for the transact circuit (Prompt 1.2):
#
#   1. compile every picus/harness/*.circom target and transact.circom with
#      circom --O0 --r1cs --sym into build/picus/r1cs (Picus runs on these
#      exact files, so wire indices in preconditions are well defined);
#   2. generate and run the direct SMT obligations (picus/smt): every goal
#      UNSAT and every sanity twin SAT, on cvc5 and, where the theory allows,
#      z3;
#   3. run Picus on every target with both cvc5 and z3 and require "safe"
#      (exit code 8) for every gating run.
#
# Usage: bash picus/run_picus.sh [--quick] [--smt-only] [--picus-only] [--jobs N]
#   --jobs N  parallel Picus / solver jobs (default 4); transact_io Picus runs
#             always run alone (memory safeguard)
#   --quick   skip the four transact_io Picus runs and the 256 Transact(32)
#             Merkle inductive SMT steps (the same per-level argument is still
#             checked on InputNoteAndNullifier(32))
#
# Environment (all optional):
#   PICUS_HOME  Picus checkout (default /opt/dev/picus/Picus)
#   CVC5_BIN    cvc5 with finite-field support (default: cvc5 on PATH, then
#               ${PICUS_HOME}/../cvc5/bin/cvc5)
#   Z3_BIN      z3 (default: z3 on PATH, then the z3 bundled with Rosette)
#   SOLVER_MEM_MAX   memory cap for every single Picus run and SMT solver call
#               (for example 8G), enforced with
#               `systemd-run --user --scope -p MemoryMax=... -p MemorySwapMax=...`
#               so a runaway solver only kills that one invocation; unset
#               means no cap, and so does a host without a working
#               `systemd-run --user` (for example CI), which is reported
#   SOLVER_SWAP_MAX  swap cap for the same scopes (default 2G)
#   PICUS_WALL_TIMEOUT  wall-clock limit in seconds for one Picus run
#               (default 600; 0 disables). A run that hits it is recorded as
#               "timeout", which is never "safe"; a run that ignores the
#               TERM signal is killed 10 s later. The slowest gating run
#               (transact_io) takes about 135 s.
# The Picus solver wrappers (${PICUS_HOME}/solvers/cvc5, .../z3) call `cvc5`
# and `z3` from PATH, so both directories are prepended to PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

quick=0
do_smt=1
do_picus=1
jobs=4
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) quick=1 ;;
        --smt-only) do_picus=0 ;;
        --picus-only) do_smt=0 ;;
        --jobs) jobs="$2"; shift ;;
        *) echo "usage: $0 [--quick] [--smt-only] [--picus-only] [--jobs N]" >&2; exit 2 ;;
    esac
    shift
done

PICUS_HOME="${PICUS_HOME:-/opt/dev/picus/Picus}"
RUN_PICUS="${PICUS_HOME}/run-picus"
first_exe() {
    for c in "$@"; do
        if [ -n "${c}" ] && [ -x "${c}" ]; then
            echo "${c}"
            return 0
        fi
    done
    return 1
}
CVC5_BIN="${CVC5_BIN:-$(first_exe "$(command -v cvc5 || true)" "${PICUS_HOME}/../cvc5/bin/cvc5" || true)}"
Z3_BIN="${Z3_BIN:-$(first_exe "$(command -v z3 || true)" "${HOME}"/.local/share/racket/*/pkgs/rosette/bin/z3 || true)}"
[ -x "${RUN_PICUS}" ] || { echo "FAIL: Picus not found at ${RUN_PICUS}" >&2; exit 1; }
[ -n "${CVC5_BIN}" ] && [ -x "${CVC5_BIN}" ] || { echo "FAIL: cvc5 not found (set CVC5_BIN)" >&2; exit 1; }
[ -n "${Z3_BIN}" ] && [ -x "${Z3_BIN}" ] || { echo "FAIL: z3 not found (set Z3_BIN)" >&2; exit 1; }
CVC5_BIN="$(cd "$(dirname "${CVC5_BIN}")" && pwd)/$(basename "${CVC5_BIN}")"
Z3_BIN="$(cd "$(dirname "${Z3_BIN}")" && pwd)/$(basename "${Z3_BIN}")"
export PATH="$(dirname "${CVC5_BIN}"):$(dirname "${Z3_BIN}"):${PATH}"
export CVC5_BIN Z3_BIN

# Optional per-invocation memory cap (see SOLVER_MEM_MAX above).
SOLVER_SCOPE_OK=0
if [ -n "${SOLVER_MEM_MAX:-}" ]; then
    SOLVER_SWAP_MAX="${SOLVER_SWAP_MAX:-2G}"
    if command -v systemd-run > /dev/null 2>&1 \
        && systemd-run --user --scope --quiet -p MemoryMax=64M -p MemorySwapMax=0 -- true > /dev/null 2>&1; then
        SOLVER_SCOPE_OK=1
        echo "solver memory cap: MemoryMax=${SOLVER_MEM_MAX} MemorySwapMax=${SOLVER_SWAP_MAX} per invocation (systemd-run --user --scope)"
    else
        echo "solver memory cap: requested ${SOLVER_MEM_MAX}, but systemd-run --user is unavailable; running uncapped"
    fi
fi
export SOLVER_SCOPE_OK SOLVER_MEM_MAX SOLVER_SWAP_MAX
PICUS_WALL_TIMEOUT="${PICUS_WALL_TIMEOUT:-600}"
capped() {
    if [ "${PICUS_WALL_TIMEOUT}" != 0 ]; then
        set -- timeout --kill-after=10s "${PICUS_WALL_TIMEOUT}" "$@"
    fi
    if [ "${SOLVER_SCOPE_OK}" = 1 ]; then
        systemd-run --user --scope --quiet -p "MemoryMax=${SOLVER_MEM_MAX}" -p "MemorySwapMax=${SOLVER_SWAP_MAX}" -- "$@"
    else
        "$@"
    fi
}

OUT=build/picus
rm -rf "${OUT}"
mkdir -p "${OUT}/r1cs" "${OUT}/logs"

{
    echo "circom: $(circom --version)"
    echo "cvc5: $("${CVC5_BIN}" --version | head -1)"
    echo "z3: $("${Z3_BIN}" --version)"
    echo "racket: $(racket --version)"
    echo "picus: $(git -C "${PICUS_HOME}" log -1 --format='%H %cs' 2>/dev/null || echo unknown)"
    echo "node: $(node --version)"
} | tee "${OUT}/versions.txt"

echo "== Compile Picus targets (circom --O0)"
for src in picus/harness/*.circom transact.circom; do
    if ! circom "${src}" --r1cs --sym --O0 --prime bn128 -o "${OUT}/r1cs" > "${OUT}/logs/compile.$(basename "${src}" .circom).log" 2>&1; then
        cat "${OUT}/logs/compile.$(basename "${src}" .circom).log" >&2
        echo "FAIL: could not compile ${src}" >&2
        exit 1
    fi
done
echo "OK: $(ls "${OUT}"/r1cs/*.r1cs | wc -l | tr -d ' ') R1CS files"

status=0

if [ "${do_smt}" -eq 1 ]; then
    echo "== SMT obligations (picus/smt)"
    # A failed structural self-check is recorded per obligation in the
    # manifest (run_smt.mjs reports it); the remaining obligations still run.
    node picus/smt/gen_smt.mjs "${OUT}/r1cs" "${OUT}/smt" $( [ "${quick}" -eq 1 ] && echo --quick ) || status=1
    if [ -f "${OUT}/smt/manifest.json" ]; then
        node picus/smt/run_smt.mjs "${OUT}/smt" $( [ "${quick}" -eq 1 ] && echo --quick ) --jobs "${jobs}" --timeout 600 || status=1
    else
        echo "FAIL: SMT generation produced no manifest"
        status=1
    fi
fi

if [ "${do_picus}" -eq 1 ]; then
    echo "== Picus"
    # Compositional precondition for Transact(32) strong mode: inv_nf_diff is
    # internal to DistinctNullifiers, whose inputs (nf_0, nf_1) are Picus
    # inputs of transact_io; DistinctNullifiers is strongly safe on its own
    # (target distinct_nullifiers below and SMT obligation s4), so the signal
    # is unique in the composition. Picus alone cannot redo that one
    # field-inverse query inside the full 2 x 19,467-row system in time.
    inv="$(awk -F, '$4 == "main.t.distinct.inv_nf_diff" {print $2}' "${OUT}/r1cs/transact_io.sym")"
    # Exactly one positive decimal wire index, or the precondition file would
    # be malformed (or name wire 0, the constant).
    [[ "${inv}" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: inv_nf_diff wire not found (or not unique) in transact_io.sym: '${inv}'" >&2; exit 1; }
    printf '[["unique", %s]]\n' "${inv}" > "${OUT}/transact_io.precondition.json"

    # name | r1cs | mode | solver | gating | extra Picus flags
    targets=(
        "poseidon2|poseidon2|strong|cvc5|gate|"
        "poseidon2|poseidon2|strong|z3|gate|"
        "poseidon4|poseidon4|strong|cvc5|gate|"
        "poseidon4|poseidon4|strong|z3|gate|"
        "num2bits64|num2bits64|strong|cvc5|gate|"
        "num2bits64|num2bits64|strong|z3|gate|"
        "num2bits32|num2bits32|strong|cvc5|gate|"
        "num2bits32|num2bits32|strong|z3|gate|"
        "merkle32|merkle32|strong|cvc5|gate|"
        "merkle32|merkle32|strong|z3|gate|"
        "ext_hash_quadratic_pin|ext_hash_quadratic_pin|strong|cvc5|gate|"
        "ext_hash_quadratic_pin|ext_hash_quadratic_pin|strong|z3|gate|"
        "distinct_nullifiers|distinct_nullifiers|strong|cvc5|gate|"
        "distinct_nullifiers|distinct_nullifiers|strong|z3|info|"
        "outputs_or_terminal_exit|outputs_or_terminal_exit|strong|cvc5|gate|"
        "outputs_or_terminal_exit|outputs_or_terminal_exit|strong|z3|gate|"
        "input_note_and_nullifier|input_note_and_nullifier|strong|cvc5|gate|"
        "input_note_and_nullifier|input_note_and_nullifier|strong|z3|gate|"
        "amounts_and_conservation_io|amounts_and_conservation_io|weak|cvc5|gate|"
        "amounts_and_conservation_io|amounts_and_conservation_io|weak|z3|gate|"
        "amounts_and_conservation_io|amounts_and_conservation_io|strong|cvc5|gate|"
        "amounts_and_conservation_io|amounts_and_conservation_io|strong|z3|gate|"
        "amounts_unpack_io|amounts_unpack_io|weak|cvc5|gate|"
        "amounts_unpack_io|amounts_unpack_io|weak|z3|gate|"
    )
    if [ "${quick}" -eq 0 ]; then
        targets+=(
            "transact_io|transact_io|weak|cvc5|gate|"
            "transact_io|transact_io|weak|z3|gate|"
            "transact_io|transact_io|strong|cvc5|gate|--precondition ${OUT}/transact_io.precondition.json"
            "transact_io|transact_io|strong|z3|gate|--precondition ${OUT}/transact_io.precondition.json"
        )
    fi

    picus_one() {
        local name="$1" r1cs="$2" mode="$3" solver="$4" gating="$5" extra="$6" log start code secs verdict
        log="${OUT}/logs/picus.${name}.${mode}.${solver}.log"
        start="$(date +%s)"
        set +e
        # shellcheck disable=SC2086
        capped "${RUN_PICUS}" --solver "${solver}" $( [ "${mode}" = strong ] && echo --strong ) ${extra} \
            "${OUT}/r1cs/${r1cs}.r1cs" > "${log}" 2>&1
        code=$?
        set -e
        secs=$(( $(date +%s) - start ))
        case "${code}" in
            8) verdict="safe" ;;
            9) verdict="UNSAFE" ;;
            0) verdict="unknown" ;;
            124) verdict="timeout(${PICUS_WALL_TIMEOUT}s)" ;;
            137 | 143) verdict="killed(signal $((code - 128)); memory cap, or wall-clock limit after the 10 s grace)" ;;
            *) verdict="error(${code})" ;;
        esac
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${name}" "${mode}" "${solver}" "${gating}" "${verdict}" "${secs}" \
            >> "${OUT}/picus_results.rows"
    }

    # Rows are collected without the header, which is added after the sort.
    : > "${OUT}/picus_results.rows"
    # Memory safeguard: a transact_io Picus run can peak near 14 GiB, so each
    # one runs alone (after draining the pool), whatever --jobs is.
    running=0
    for t in "${targets[@]}"; do
        IFS='|' read -r name r1cs mode solver gating extra <<< "${t}"
        if [ "${name}" = "transact_io" ]; then
            wait
            running=0
            picus_one "${name}" "${r1cs}" "${mode}" "${solver}" "${gating}" "${extra}"
            continue
        fi
        picus_one "${name}" "${r1cs}" "${mode}" "${solver}" "${gating}" "${extra}" &
        running=$((running + 1))
        if [ "${running}" -ge "${jobs}" ]; then
            wait -n
            running=$((running - 1))
        fi
    done
    wait

    {
        printf 'target\tmode\tsolver\tgating\tresult\tseconds\n'
        LC_ALL=C sort "${OUT}/picus_results.rows"
    } > "${OUT}/picus_results.tsv"
    rm -f "${OUT}/picus_results.rows"
    # Fail closed on a missing or duplicated row: exactly one result row per
    # target (24 with --quick, 28 otherwise, 27 of them gating).
    rows="$(tail -n +2 "${OUT}/picus_results.tsv" | wc -l | tr -d ' ')"
    if [ "${rows}" -ne "${#targets[@]}" ]; then
        echo "FAIL: picus_results.tsv has ${rows} result rows, expected exactly ${#targets[@]}"
        status=1
    fi
    for t in "${targets[@]}"; do
        IFS='|' read -r name r1cs mode solver gating extra <<< "${t}"
        n="$(awk -F'\t' -v n="${name}" -v m="${mode}" -v s="${solver}" -v g="${gating}" \
            'NR > 1 && $1 == n && $2 == m && $3 == s && $4 == g {c++} END {print c + 0}' "${OUT}/picus_results.tsv")"
        if [ "${n}" -ne 1 ]; then
            echo "FAIL: picus_results.tsv has ${n} rows for ${name} ${mode} ${solver} (expected 1)"
            status=1
        fi
    done
    while IFS=$'\t' read -r name mode solver gating verdict secs; do
        [ "${name}" = "target" ] && continue
        if [ "${gating}" = "gate" ] && [ "${verdict}" != "safe" ]; then
            echo "FAIL picus ${name} ${mode} ${solver}: ${verdict} (${secs}s)"
            status=1
        else
            echo "$( [ "${gating}" = gate ] && echo PASS || echo INFO ) picus ${name} ${mode} ${solver}: ${verdict} (${secs}s)"
        fi
    done < "${OUT}/picus_results.tsv"
fi

if [ "${status}" -ne 0 ]; then
    echo "FAIL: formal gate failed (logs in ${OUT}/logs)"
    exit 1
fi
echo "OK: formal gate passed (Picus + SMT)"
