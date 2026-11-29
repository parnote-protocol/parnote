#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Full circuits gate: constants regeneration check, warning-free build, hard
# constraint budget (< 2^15), differential vectors, positive and negative
# witness tests, and source hygiene.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== Poseidon constants regeneration check"
node scripts/gen_poseidon_constants.mjs --check

echo "== Build (circom, warnings are errors)"
bash scripts/build.sh

echo "== Constraint budget gate"
node scripts/check_constraints.mjs

echo "== Tests"
node --test test/*.test.mjs

echo "== Hygiene"
fail=0
if grep -rnP '\x{2014}' --include='*.circom' --include='*.mjs' --include='*.sh' --include='*.md' --include='*.json' . \
    --exclude-dir=node_modules --exclude-dir=build; then
    echo "FAIL: em-dash found" >&2
    fail=1
fi
for f in $(find . -name '*.circom' -o -name '*.mjs' -o -name '*.sh' | grep -vE '^\./(build|node_modules)/'); do
    if ! head -3 "${f}" | grep -q 'SPDX-License-Identifier: MIT OR Apache-2.0'; then
        echo "FAIL: missing SPDX header in ${f}" >&2
        fail=1
    fi
done
[ "${fail}" -eq 0 ] || exit 1
echo "OK: hygiene"

echo "OK: circuits CI gate passed"
