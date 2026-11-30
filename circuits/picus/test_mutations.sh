#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Anti-vacuity gate for the formal checks (Prompt 1.2, Task 4). Each mutation
# injects one known circuit bug into a throwaway copy of circuits/ and runs
# the detection layers there:
#
#   compile     circom --O2 build of transact.circom (a compile error kills)
#   vk-check    committed DEVNET_TEST_ONLY key against the mutated R1CS
#               (constraint count, Groth16 domain, R1CS SHA-256 pin); the
#               extra tag vk-check-public-usage marks a failed R1CS-level
#               non-degeneracy check (a public input in no constraint, or no
#               exact quadratic-pin constraint on ext_hash)
#   vk-regen    for mutations marked "regen": a fresh Groth16 key for the
#               mutated R1CS (cached 2^15 PTAU); tagged vk-regen-ic-zero if
#               some vk.ic[j] == 0. Informational: snarkjs setup appends one
#               padding row per public input, so vk.ic[j] stays non-zero even
#               for an unused input (see the Phase 1.2 report, T07)
#   circomspect picus/circomspect_gate.mjs (reviewed-warning allowlist)
#   picus, smt  picus/run_picus.sh --quick (all Picus targets except the four
#               transact_io runs; all SMT obligations except the Transact(32)
#               Merkle inductive steps)
#
# A mutation counts as detected only if the gate fails AND every expected
# primary detector listed for it fires. Only genuine counterexamples can be
# expected detectors: a Picus run counts as picus:... only if it reports
# UNSAFE and an SMT goal as smt:... only if it answers sat; timeouts, memory
# cap kills and tool errors still fail the gate but are tagged
# picus-nonsafe:... and smt-nonanswer:... instead. An unmutated control run must pass
# every layer first. Exits non-zero if any mutation survives, a mutation
# does not apply, or an expected detector stays silent.
#
# Every individual Picus run and SMT solver call is memory-capped through
# run_picus.sh (SOLVER_MEM_MAX, default 8G here, MemorySwapMax 2G, via
# systemd-run --user --scope; uncapped if that is unavailable). The control
# run uses exactly the same cap. Results are written incrementally to
# build/mutations/ (summary.log plus one directory of logs per mutation).
# A full run starts from an empty build/mutations/. With --only ID, only
# build/mutations/ID is cleared: every other saved log is kept and the rerun
# is appended to summary.log.
#
# Usage: bash picus/test_mutations.sh [--jobs N] [--only ID]
# Needs: circom 2.2.3, node, cargo, circomspect, Picus + cvc5 + z3 (see
# run_picus.sh), and snarkjs + ${PTAU} for the "regen" layer.
set -uo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
PTAU="${PTAU:-${SRC}/../../.cache/ptau/pot15_final_DEVNET_TEST_ONLY.ptau}"
jobs=1
only=""
export SOLVER_MEM_MAX="${SOLVER_MEM_MAX:-8G}"
export SOLVER_SWAP_MAX="${SOLVER_SWAP_MAX:-2G}"
RESULTS="${SRC}/build/mutations"
SUMMARY="${RESULTS}/summary.log"
note() {
    printf '%s\n' "$*" | tee -a "${SUMMARY}"
}
usage() {
    echo "usage: $0 [--jobs N] [--only ID]" >&2
    exit 2
}
while [ $# -gt 0 ]; do
    case "$1" in
        --jobs) [ $# -ge 2 ] || usage; jobs="$2"; shift ;;
        --only) [ $# -ge 2 ] || usage; only="$2"; shift ;;
        *) usage ;;
    esac
    shift
done
[[ "${jobs}" =~ ^[1-9][0-9]*$ ]] || usage
# Nothing is deleted before the arguments are known to be valid.
if [ -n "${only}" ]; then
    [[ "${only}" =~ ^T[0-9][0-9]$ ]] || usage
    rm -rf "${RESULTS:?}/${only}"
else
    rm -rf "${RESULTS}"
fi
mkdir -p "${RESULTS}"

echo "== Build vk-check"
cargo build --locked --release --quiet --manifest-path "${SRC}/vk-check/Cargo.toml" || exit 1
VKCHECK="${SRC}/vk-check/target/release/parnote-vk-check"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/spec/vectors"
cp "${SRC}/../spec/vectors/v3_test_vectors.json" "${WORK}/spec/vectors/"

note "started $(date -u +%Y-%m-%dT%H:%M:%SZ), jobs ${jobs}, solver cap ${SOLVER_MEM_MAX} (swap ${SOLVER_SWAP_MAX})"

FLAGS=(--r1cs --sym --O2 --prime bn128)
failures=0
ran=0

# Runs every layer on ${WORK}/circuits and prints one "DETECTED <tag>" line
# per failing check.
layers() {
    local regen="$1" dir="${WORK}/circuits" out
    cd "${dir}" || exit 1
    mkdir -p build
    if ! circom transact.circom "${FLAGS[@]}" -o build > build/compile.log 2>&1; then
        echo "DETECTED compile"
        return
    fi
    if ! "${VKCHECK}" --vk keys/devnet_test_only/verification_key.json --r1cs build/transact.r1cs \
        > build/vkcheck.log 2>&1; then
        echo "DETECTED vk-check"
        grep '^FAIL: ' build/vkcheck.log | grep -v 'vk-check gate failed' | sed 's/^FAIL: /  vk-check: /'
        if grep -Eq '^FAIL: (public input .* occurs in the circuit constraints|ext_hash has an exact quadratic-pin constraint)' \
            build/vkcheck.log; then
            echo "DETECTED vk-check-public-usage"
        fi
    fi
    if [ "${regen}" = "regen" ]; then
        if [ -f "${PTAU}" ] && command -v snarkjs > /dev/null 2>&1; then
            snarkjs groth16 setup build/transact.r1cs "${PTAU}" build/regen.zkey > /dev/null 2>&1 \
                && snarkjs zkey export verificationkey build/regen.zkey build/regen_vk.json > /dev/null 2>&1
            if "${VKCHECK}" --vk build/regen_vk.json --r1cs build/transact.r1cs --no-hash-pin \
                > build/vkregen.log 2>&1; then
                :
            fi
            if grep -q '^FAIL: vk.ic\[[0-9]\] .*== G1::zero()' build/vkregen.log; then
                echo "DETECTED vk-regen-ic-zero"
                grep '^FAIL: vk.ic' build/vkregen.log | sed 's/^FAIL: /  vk-regen: /'
            fi
        else
            echo "SKIP vk-regen (no PTAU at ${PTAU} or no snarkjs)"
        fi
    fi
    if ! node picus/circomspect_gate.mjs > build/circomspect.log 2>&1; then
        echo "DETECTED circomspect"
        grep '^FAIL: ' build/circomspect.log | sed 's/^FAIL: /  circomspect: /'
    fi
    out="$(bash picus/run_picus.sh --quick --jobs "${jobs}" 2>&1)"
    printf '%s\n' "${out}" > build/formal.log
    printf '%s\n' "${out}" | grep -E '^solver memory cap:' >&2
    printf '%s\n' "${out}" | awk '
        /^FAIL picus / {
            sub(/:$/, "", $5)
            tag = ($6 == "UNSAFE") ? "picus:" : "picus-nonsafe:"
            print "DETECTED " tag $3 "/" $4 "/" $5
        }
        /^FAIL (cvc5|z3) / {
            sub(/:$/, "", $4)
            want = ($3 == "goal") ? "sat" : "unsat"
            tag = ($5 == want) ? "smt:" : "smt-nonanswer:"
            print "DETECTED " tag $4 "/" $2 "/" $3
        }
        /^FAIL gen / { sub(/:$/, "", $3); print "DETECTED smt-gen:" $3 }'
}

# Copies one run's logs out of the throwaway tree into build/mutations/ID.
save_logs() {
    local id="$1" det="$2" d="${RESULTS}/$1"
    mkdir -p "${d}"
    printf '%s\n' "${det}" > "${d}/detections.txt"
    for f in compile.log vkcheck.log vkregen.log circomspect.log formal.log; do
        [ -f "${WORK}/circuits/build/${f}" ] && cp "${WORK}/circuits/build/${f}" "${d}/"
    done
    [ -f "${WORK}/circuits/build/picus/picus_results.tsv" ] && cp "${WORK}/circuits/build/picus/picus_results.tsv" "${d}/"
    [ -f "${WORK}/circuits/build/picus/smt/results.tsv" ] && cp "${WORK}/circuits/build/picus/smt/results.tsv" "${d}/smt_results.tsv"
    return 0
}

prepare() {
    rm -rf "${WORK}/circuits"
    mkdir -p "${WORK}/circuits"
    (cd "${SRC}" && tar cf - --exclude=./build --exclude=./node_modules --exclude=./vk-check/target .) \
        | (cd "${WORK}/circuits" && tar xf -)
}

# mutate ID FILE PERL-EXPR REGEN "EXPECTED-TAG-REGEX ..." DESCRIPTION
mutate() {
    local id="$1" file="$2" expr="$3" regen="$4" expected="$5" desc="$6" before after det missing=""
    if [ -n "${only}" ] && [ "${only}" != "${id}" ]; then
        return
    fi
    ran=$((ran + 1))
    prepare
    before="$(sha256sum "${WORK}/circuits/${file}")"
    perl -0pi -e "${expr}" "${WORK}/circuits/${file}"
    after="$(sha256sum "${WORK}/circuits/${file}")"
    if [ "${before}" = "${after}" ]; then
        note "FAIL ${id}: mutation did not apply (${desc})"
        failures=$((failures + 1))
        return
    fi
    note "== ${id} started $(date -u +%H:%M:%SZ): ${desc}"
    det="$(layers "${regen}" 2>> "${SUMMARY}")"
    save_logs "${id}" "${det}"
    for pat in ${expected}; do
        if ! printf '%s\n' "${det}" | grep -Eq "^DETECTED ${pat}\$"; then
            missing="${missing} ${pat}"
        fi
    done
    local n
    n="$(printf '%s\n' "${det}" | grep -c '^DETECTED ')"
    if [ "${n}" -eq 0 ]; then
        note "FAIL ${id}: SURVIVED (${desc})"
        failures=$((failures + 1))
    elif [ -n "${missing}" ]; then
        note "FAIL ${id}: detected by ${n} check(s) but expected detector(s) silent:${missing} (${desc})"
        failures=$((failures + 1))
    else
        note "KILLED ${id}: ${n} failing check(s) (${desc})"
    fi
    printf '%s\n' "${det}" | grep '^DETECTED ' | sed 's/^DETECTED /    /' | tee -a "${SUMMARY}"
}

if [ -z "${only}" ]; then
    note "== Control (unmutated copy must pass every layer) started $(date -u +%H:%M:%SZ)"
    prepare
    det="$(layers regen 2>> "${SUMMARY}")"
    save_logs control "${det}"
    if printf '%s\n' "${det}" | grep -q '^DETECTED '; then
        printf '%s\n' "${det}" | tee -a "${SUMMARY}"
        note "FAIL: control run is not clean; mutation results would be meaningless"
        exit 1
    fi
    note "OK: control run clean"
fi

echo "== Mutations"
mutate T01 src/bits.circom \
    's/\n        out\[i\] \* \(out\[i\] - 1\) === 0;//' noregen \
    "vk-check picus:num2bits64/strong/cvc5 picus:num2bits32/strong/cvc5 smt-gen:s2_amounts" \
    "Num2Bits booleanity out[i] * (out[i] - 1) === 0 removed"
mutate T02 src/amounts_and_conservation.circom \
    's/        range\[i\]\.in <== amounts\[i\];/        if (i == 3) {\n            range[i].in <== 0;\n        } else {\n            range[i].in <== amounts[i];\n        }/' noregen \
    "vk-check smt:s2a_amounts_range_u64/cvc5/goal smt:s2c_conservation_over_z/cvc5/goal" \
    "Num2Bits(64) range check on out_1 removed"
mutate T03 src/amounts_and_conservation.circom \
    's/\n    packed === packed_amounts;//' noregen \
    "vk-check smt:s2b_packing_exact_over_z/cvc5/goal smt:s2b_packing_exact_over_z/z3/goal" \
    "packed_amounts constraint removed"
mutate T04 src/distinct_nullifiers.circom \
    's/\n    \(nf_0 - nf_1\) \* inv_nf_diff === 1;//' noregen \
    "vk-check picus:distinct_nullifiers/strong/cvc5 smt:s4_distinct_nullifiers/cvc5/goal circomspect" \
    "nf_0 != nf_1 constraint removed"
mutate T05 src/outputs_or_terminal_exit.circom \
    's/\n    is_terminal_exit \* out_1 === 0;//' noregen \
    "vk-check smt:s6a_terminal_exit_zeroes_outputs/cvc5/goal smt:s5a_outputs_reverse_terminal1/cvc5/goal smt:s6e_transact_terminal_exit/cvc5/goal" \
    "terminal exit zero-output is_terminal_exit * out_1 === 0 removed"
mutate T06 src/outputs_or_terminal_exit.circom \
    's/cm_1 <== \(1 - is_terminal_exit\) \* raw1\.out;/cm_1 <== raw1.out;/' noregen \
    "vk-check smt:s6a_terminal_exit_zeroes_outputs/cvc5/goal smt:s6e_transact_terminal_exit/cvc5/goal" \
    "terminal exit cm_1 commitment mux removed"
mutate T07 src/ext_hash_quadratic_pin.circom \
    's/extHashSquare <== ext_hash \* ext_hash;/extHashSquare <== ext_hash;/' regen \
    "vk-check vk-check-public-usage" \
    "extHashSquare quadratic pin removed"
mutate T08 src/input_note_and_nullifier.circom \
    's/\n    is_dummy \* \(is_dummy - 1\) === 0;//' noregen \
    "vk-check smt:s7a_is_dummy_0_boolean/cvc5/goal smt:s7b_is_dummy_1_boolean/cvc5/goal" \
    "is_dummy boolean check removed"
mutate T09 src/input_note_and_nullifier.circom \
    's/\n    is_dummy \* amount === 0;//' noregen \
    "vk-check smt:s6c_dummy_input_zero_amount_dummy_nf/cvc5/goal" \
    "is_dummy * amount === 0 removed (non-zero dummy amount)"
mutate T10 src/input_note_and_nullifier.circom \
    's/nfDummy\.inputs\[1\] <== dummy_nonce;/nfDummy.inputs[1] <== 0;/' noregen \
    "vk-check smt:s6c_dummy_input_zero_amount_dummy_nf/cvc5/goal smt:s5b_input_note_reverse_dummy1/cvc5/goal" \
    "dummy_nonce zeroed in the dummy nullifier"
mutate T11 src/input_note_and_nullifier.circom \
    's/nfReal\.inputs\[1\] <== sk;/nfReal.inputs[1] <== 0;/' noregen \
    "vk-check smt:s6d_real_input_membership_real_nf/cvc5/goal" \
    "sk zeroed in the real nullifier"
mutate T12 src/merkle.circom \
    's/left\[k\] <== node\[k\] \+ path_bits\[k\] \* \(path_elements\[k\] - node\[k\]\);/left[k] <== node[k];/' noregen \
    "vk-check smt:s8_merkle_child_order/cvc5/goal" \
    "Merkle selector bit broken (path bit ignored)"
mutate T13 src/input_note_and_nullifier.circom \
    's/\n    \(1 - is_dummy\) \* \(merkle\.root - root\) === 0;//' noregen \
    "vk-check smt:s6d_real_input_membership_real_nf/cvc5/goal smt:s5b_input_note_reverse_dummy0/cvc5/goal" \
    "Merkle root check removed"
mutate T14 src/input_note_and_nullifier.circom \
    's/component pathBits = Num2Bits\(depth\);/component pathBits = Num2Bits(depth + 1);/' noregen \
    "vk-check smt:s3b_input_note_leaf_index_range_u32/cvc5/goal smt:s3c_transact_leaf_index_range_u32/cvc5/goal" \
    "leaf index widened to 33 bits (2^32 nullifier aliasing)"
mutate T15 src/input_note_and_nullifier.circom \
    's/ownerPk\.inputs\[1\] <== sk;/ownerPk.inputs[1] <== blind_in;/' noregen \
    "vk-check smt:s9a_input_note_opening/cvc5/goal smt:s9a_input_note_opening/z3/goal smt:s9f_transact_openings_and_domains/cvc5/goal" \
    "owner_pk derived from blind_in instead of sk"
mutate T16 src/transact.circom \
    's/note1\.amount <== in_1;/note1.amount <== in_0;/' noregen \
    "vk-check smt:s9e_transact_composition_wiring/cvc5/goal smt:s9e_transact_composition_wiring/z3/goal" \
    "second input note opened with in_0 instead of in_1"

if [ -n "${only}" ] && [ "${ran}" -eq 0 ]; then
    note "FAIL: no mutation named ${only}"
    exit 1
fi
if [ "${failures}" -ne 0 ]; then
    note "FAIL: ${failures} mutation(s) survived, did not apply, or missed an expected detector"
    exit 1
fi
note "OK: every mutation was detected by its expected checks ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
