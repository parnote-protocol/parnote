#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Test-suite mutation smoke check. Each mutation removes or weakens one rule of
# the circuit in a throwaway copy; the constraint budget gate plus the test
# suite must then report at least one failure. Exits non-zero if any mutation
# survives or fails to apply. Requires circom 2.2.3 and node; does not modify
# the working tree. Prompt 1.2 adds the Picus / Circomspect / VK mutation gate
# on top of this.
set -uo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/spec/vectors"
cp "${SRC}/../spec/vectors/v3_test_vectors.json" "${WORK}/spec/vectors/"

FLAGS=(--r1cs --wasm --sym --O2 --prime bn128)
survivors=0

mutate() {
    local name="$1" file="$2" expr="$3" before after budget out failed
    rm -rf "${WORK}/circuits"
    mkdir -p "${WORK}/circuits"
    (cd "${SRC}" && tar cf - --exclude=./build --exclude=./node_modules .) | (cd "${WORK}/circuits" && tar xf -)
    cd "${WORK}/circuits" || exit 1
    before="$(sha256sum "${file}")"
    perl -0pi -e "${expr}" "${file}"
    after="$(sha256sum "${file}")"
    if [ "${before}" = "${after}" ]; then
        echo "FAIL ${name}: mutation did not apply"
        survivors=$((survivors + 1))
        return
    fi
    mkdir -p build/harness
    if ! circom transact.circom "${FLAGS[@]}" -o build >/dev/null 2>&1; then
        echo "KILLED ${name}: does not compile"
        return
    fi
    for h in test/harness/*.circom; do
        circom "${h}" "${FLAGS[@]}" -o build/harness >/dev/null 2>&1
    done
    budget="pass"
    node scripts/check_constraints.mjs >/dev/null 2>&1 || budget="fail"
    # Gate on the exit status of node --test (stable across Node 20+); the
    # failure count is parsed only for the log line and may be absent.
    tests="pass"
    out="$(node --test test/*.test.mjs 2>&1)" || tests="fail"
    failed="$(printf '%s\n' "${out}" | awk '/^(ℹ|#) fail/ {print $3}' | tail -1)"
    if [ "${budget}" = "fail" ] || [ "${tests}" = "fail" ]; then
        echo "KILLED ${name}: budget gate ${budget}, tests ${tests} (${failed:-?} failing)"
    else
        echo "FAIL ${name}: survived (budget gate passed, 0 failing tests)"
        survivors=$((survivors + 1))
    fi
}

mutate M01-no-conservation src/amounts_and_conservation.circom \
    's/\n    in_0 \+ in_1 \+ public_in === out_0 \+ out_1 \+ public_out \+ fee;//'
mutate M02-range-128-bits src/amounts_and_conservation.circom \
    's/range\[i\] = Num2Bits\(64\);/range[i] = Num2Bits(128);/'
mutate M03-packing-limbs-swapped src/amounts_and_conservation.circom \
    's/packed \+= range\[4 \+ k\]\.out\[b\]/packed += range[4 + (k == 0 ? 0 : 3 - k)].out[b]/'
mutate M04-no-distinct-nullifiers src/distinct_nullifiers.circom \
    's/\n    \(nf_0 - nf_1\) \* inv_nf_diff === 1;//'
mutate M05-no-root-check src/input_note_and_nullifier.circom \
    's/\n    \(1 - is_dummy\) \* \(merkle.root - root\) === 0;//'
mutate M06-no-dummy-zero-amount src/input_note_and_nullifier.circom \
    's/\n    is_dummy \* amount === 0;//'
mutate M07-no-dummy-boolean src/input_note_and_nullifier.circom \
    's/\n    is_dummy \* \(is_dummy - 1\) === 0;//'
mutate M08-leaf-index-33-bits src/input_note_and_nullifier.circom \
    's/component pathBits = Num2Bits\(depth\);/component pathBits = Num2Bits(depth + 1);/'
mutate M09-real-nf-without-leaf-index src/input_note_and_nullifier.circom \
    's/nfReal.inputs\[3\] <== leaf_index;/nfReal.inputs[3] <== 0;/'
mutate M10-merkle-selector-broken src/merkle.circom \
    's/left\[k\] <== node\[k\] \+ path_bits\[k\] \* \(path_elements\[k\] - node\[k\]\);/left[k] <== node[k];/'
mutate M11-no-exit-boolean src/outputs_or_terminal_exit.circom \
    's/\n    is_terminal_exit \* \(is_terminal_exit - 1\) === 0;//'
mutate M12-no-exit-zero-out0 src/outputs_or_terminal_exit.circom \
    's/\n    is_terminal_exit \* out_0 === 0;//'
mutate M13-no-exit-zero-out1 src/outputs_or_terminal_exit.circom \
    's/\n    is_terminal_exit \* out_1 === 0;//'
mutate M14-no-exit-commitment-mux src/outputs_or_terminal_exit.circom \
    's/cm_0 <== \(1 - is_terminal_exit\) \* raw0.out;/cm_0 <== raw0.out;/'
mutate M15-no-ext-hash-pin src/ext_hash_quadratic_pin.circom \
    's/extHashSquare <== ext_hash \* ext_hash;/extHashSquare <== ext_hash;/'

if [ "${survivors}" -ne 0 ]; then
    echo "FAIL: ${survivors} mutation(s) survived or did not apply"
    exit 1
fi
echo "OK: every mutation was killed"
