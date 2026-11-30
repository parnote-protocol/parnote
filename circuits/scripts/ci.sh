#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Full circuits gate: constants regeneration check, warning-free build, hard
# constraint budget (< 2^15), differential vectors, positive and negative
# witness tests, Circomspect (reviewed warnings only), verifying-key
# non-degeneracy (vk-check), and source hygiene. The Picus / SMT formal gate
# (picus/run_picus.sh) needs Racket, Picus and a finite-field cvc5 and is run
# by the maintainer; its results are recorded in the Phase 1.2 report.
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

echo "== Circomspect"
node picus/circomspect_gate.mjs

echo "== Verifying-key non-degeneracy and constraint budget (vk-check)"
cargo test --locked --release --quiet --manifest-path vk-check/Cargo.toml
cargo run --locked --release --quiet --manifest-path vk-check/Cargo.toml

echo "== Hygiene"
fail=0
# U+2014 as raw UTF-8 bytes with a fixed-string grep (no GNU-only grep -P).
EM_DASH="$(printf '\342\200\224')"
if LC_ALL=C grep -rnF "${EM_DASH}" --include='*.circom' --include='*.mjs' --include='*.sh' --include='*.md' \
    --include='*.json' --include='*.rs' --include='*.toml' . --exclude-dir=node_modules --exclude-dir=build \
    --exclude-dir=target; then
    echo "FAIL: em-dash found" >&2
    fail=1
fi
# NUL-delimited so that a file name with spaces or glob characters is handled
# as one path; build outputs and dependencies are pruned.
checked=0
while IFS= read -r -d '' f; do
    checked=$((checked + 1))
    if ! head -3 "${f}" | grep -q 'SPDX-License-Identifier: MIT OR Apache-2.0'; then
        echo "FAIL: missing SPDX header in ${f}" >&2
        fail=1
    fi
done < <(find . \( -path ./build -o -path ./node_modules -o -path ./vk-check/target \) -prune -o \
    -type f \( -name '*.circom' -o -name '*.mjs' -o -name '*.sh' -o -name '*.rs' \) -print0)
if [ "${checked}" -eq 0 ]; then
    echo "FAIL: SPDX check found no source files" >&2
    fail=1
fi
[ "${fail}" -eq 0 ] || exit 1
echo "OK: hygiene"

echo "OK: circuits CI gate passed"
