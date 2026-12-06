#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Proves the compile-time mainnet guards of the Solana workspace:
#
# A. parnote-pool DEVNET_TEST_ONLY verifying-key blocklist
#    (PICUS_VERIFICATION_REPORT.md Section 7 item 11). Every case builds
#    parnote-pool WITHOUT `devnet-test-vk` (the mainnet key slot; the program-ID
#    slot is opened with parnote-cpi/devnet-test-id so the pool itself compiles)
#    and MUST fail with the expected message:
#
#      unprovisioned  the real mainnet slot (no Phase 5 key yet): compile_error!
#      exact          the DEVNET_TEST_ONLY key in the mainnet slot: delta + digest
#      delta          the devnet key with one IC byte changed: delta match
#      generator      an uncontributed key (delta == G2 generator): structural
#
# B. parnote-cpi POOL_PROGRAM_ID slot: a default build (and therefore a default
#    parnote-pool build) MUST fail until Phase 5; `devnet-test-id` MUST honour
#    PARNOTE_POOL_PROGRAM_ID in base58 and hex and reject a malformed value.
#
# Finally the devnet builds MUST succeed.
# Run from chains/solana/. A separate target directory keeps the main build cache.

set -euo pipefail
cd "$(dirname "$0")/.."

TARGET_DIR="${CARGO_TARGET_DIR:-target}/vk-blocklist-selftest"
fail=0

# expect_failure <name> <RUSTFLAGS> <pattern> [cargo check arguments...]
expect_failure() {
    local name="$1" cfg="$2" pattern="$3" log
    shift 3
    local args=("$@")
    if [[ ${#args[@]} -eq 0 ]]; then args=(-p parnote-pool --features parnote-cpi/devnet-test-id); fi
    log="$(mktemp)"
    if RUSTFLAGS="${cfg}" cargo check -q "${args[@]}" --target-dir "${TARGET_DIR}" >"${log}" 2>&1; then
        echo "FAIL  ${name}: the build compiled"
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

# B. POOL_PROGRAM_ID slot.
ID_MSG="the mainnet parnote-pool program ID is not provisioned yet"
expect_failure cpi-default "" "${ID_MSG}" -p parnote-cpi
expect_failure pool-default "" "${ID_MSG}" -p parnote-pool
expect_failure pool-vk-decoupled "" "${ID_MSG}" -p parnote-pool --features devnet-test-vk
PARNOTE_POOL_PROGRAM_ID="not-a-program-id" expect_failure cpi-bad-override "" "PARNOTE_POOL_PROGRAM_ID" \
    -p parnote-cpi --features devnet-test-id

# Overrides (KS1 spike program ID from spec/vectors pda.ks1_nullifiers, two spellings).
KS1_B58=AYp17WttCZX6SKiXuY5DH91653Mt41WDNL9mmXz7xTCg
KS1_HEX=8ddf552a6098139ea10dc7a43aaa20d54a80e475e909ef144964d4bfbea72f65
for spelling in "${KS1_B58}" "${KS1_HEX}"; do
    if PARNOTE_POOL_PROGRAM_ID="${spelling}" PARNOTE_EXPECT_POOL_ID_HEX="${KS1_HEX}" \
        cargo test -q -p parnote-cpi --features devnet-test-id --target-dir "${TARGET_DIR}" \
        --test vectors pool_program_id_for_this_build >/dev/null 2>&1; then
        echo "PASS  override ${spelling:0:12}...: POOL_PROGRAM_ID taken from PARNOTE_POOL_PROGRAM_ID"
    else
        echo "FAIL  override ${spelling:0:12}...: not honoured"
        fail=1
    fi
done

for build in "-p parnote-pool --features devnet-test-vk,parnote-cpi/devnet-test-id" "-p parnote-cpi --features devnet-test-id"; do
    # shellcheck disable=SC2086
    if cargo check -q ${build} --target-dir "${TARGET_DIR}"; then
        echo "PASS  ${build}: the devnet build compiles"
    else
        echo "FAIL  ${build}: the devnet build does not compile"
        fail=1
    fi
done

exit "${fail}"
