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

# Remove ANSI escape sequences (SGR colors and any other CSI sequence) so a
# colored "warning" can never hide behind an escape code from the grep below.
# The ESC byte comes from printf: `\x1b` inside a sed expression is a GNU
# extension and is not portable.
ESC="$(printf '\033')"
strip_ansi() {
    LC_ALL=C sed -e "s/${ESC}\\[[0-9;?]*[A-Za-z]//g" -e "s/${ESC}//g"
}

compile() {
    local src="$1" out="$2" log clean_log
    mkdir -p "${out}"
    if ! log="$(circom "${src}" "${FLAGS[@]}" -o "${out}" 2>&1)"; then
        printf '%s\n' "${log}" >&2
        echo "FAIL: circom could not compile ${src}" >&2
        exit 1
    fi
    clean_log="$(printf '%s\n' "${log}" | strip_ansi)"
    if printf '%s\n' "${clean_log}" | grep -qiE '(^|[^a-z])warning'; then
        printf '%s\n' "${clean_log}" >&2
        echo "FAIL: circom reported warnings for ${src}" >&2
        exit 1
    fi
    printf '%s\n' "${clean_log}" | grep -E '^(non-linear|linear) constraints' \
        | tr '\n' ' ' | sed "s|^|compiled ${src}: |"
    echo
}

compile transact.circom build
for h in test/harness/*.circom; do
    compile "${h}" build/harness
done
echo "OK: build complete (circom ${found}, ${FLAGS[*]})"
