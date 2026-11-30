#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Proves the compile-time DEVNET_TEST_ONLY verifying-key blocklist of
# parnote-pool (PICUS_VERIFICATION_REPORT.md Section 7 item 11).
#
# Every case builds parnote-pool WITHOUT the `devnet-test-vk` feature (the
# mainnet configuration) and MUST fail to compile with the expected message:
#
#   unprovisioned  the real mainnet slot (no Phase 5 key yet): compile_error!
#   exact          the DEVNET_TEST_ONLY key in the mainnet slot: delta + digest
#   delta          the devnet key with one IC byte changed: delta match
#   generator      an uncontributed key (delta == G2 generator): structural
#
# Finally the devnet build (`--features devnet-test-vk`) MUST succeed.
# Run from chains/solana/. A separate target directory keeps the main build cache.

set -euo pipefail
cd "$(dirname "$0")/.."

TARGET_DIR="${CARGO_TARGET_DIR:-target}/vk-blocklist-selftest"
fail=0

expect_failure() {
    local name="$1" cfg="$2" pattern="$3" log
    log="$(mktemp)"
    if RUSTFLAGS="${cfg}" cargo check -q -p parnote-pool --target-dir "${TARGET_DIR}" >"${log}" 2>&1; then
        echo "FAIL  ${name}: the mainnet build compiled"
        fail=1
    elif grep -q "${pattern}" "${log}"; then
        echo "PASS  ${name}: rejected at compile time (${pattern})"
    else
        echo "FAIL  ${name}: failed for another reason:"
        sed -n '1,30p' "${log}"
        fail=1
    fi
    rm -f "${log}"
}

expect_failure unprovisioned "" "no mainnet Groth16 verifying key is provisioned yet"
expect_failure exact '--cfg parnote_vk_blocklist_selftest="exact"' "BLOCKLIST: the embedded verifying key has the DEVNET_TEST_ONLY vk_delta_2"
expect_failure exact-digest '--cfg parnote_vk_blocklist_selftest="exact"' "BLOCKLIST: the embedded verifying key is the DEVNET_TEST_ONLY key (canonical digest match)"
expect_failure delta '--cfg parnote_vk_blocklist_selftest="delta"' "BLOCKLIST: the embedded verifying key has the DEVNET_TEST_ONLY vk_delta_2"
expect_failure generator '--cfg parnote_vk_blocklist_selftest="generator"' "delta is the G2 generator (uncontributed phase-2 key)"

if cargo check -q -p parnote-pool --features devnet-test-vk --target-dir "${TARGET_DIR}"; then
    echo "PASS  devnet-test-vk: the devnet build compiles"
else
    echo "FAIL  devnet-test-vk: the devnet build does not compile"
    fail=1
fi

exit "${fail}"
