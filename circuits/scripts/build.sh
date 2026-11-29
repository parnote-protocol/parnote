#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Compile transact.circom and the test harnesses with the pinned circom
# version. Any compiler warning (including --inspect findings) fails the build.
set -euo pipefail
cd "$(dirname "$0")/.."

REQUIRED_CIRCOM="2.2.3"
FLAGS=(--r1cs --wasm --sym --O2 --prime bn128 --inspect)

if ! command -v circom >/dev/null 2>&1; then
    echo "FAIL: circom ${REQUIRED_CIRCOM} not found on PATH" >&2
    exit 1
fi
found="$(circom --version | awk '{print $NF}')"
if [ "${found}" != "${REQUIRED_CIRCOM}" ]; then
    echo "FAIL: circom ${REQUIRED_CIRCOM} required, found ${found}" >&2
    exit 1
fi

compile() {
    local src="$1" out="$2" log
    mkdir -p "${out}"
    if ! log="$(circom "${src}" "${FLAGS[@]}" -o "${out}" 2>&1)"; then
        printf '%s\n' "${log}" >&2
        echo "FAIL: circom could not compile ${src}" >&2
        exit 1
    fi
    if printf '%s\n' "${log}" | grep -qiE '(^|[^a-z])warning'; then
        printf '%s\n' "${log}" >&2
        echo "FAIL: circom reported warnings for ${src}" >&2
        exit 1
    fi
    printf '%s\n' "${log}" | sed 's/\x1b\[[0-9;]*m//g' | grep -E '^(non-linear|linear) constraints' \
        | tr '\n' ' ' | sed "s|^|compiled ${src}: |"
    echo
}

compile transact.circom build
for h in test/harness/*.circom; do
    compile "${h}" build/harness
done
echo "OK: build complete (circom ${found}, ${FLAGS[*]})"
