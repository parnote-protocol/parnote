#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Proves the compile-time guards of parnote-escrow-ed25519 (ADR-003 and the
# POOL_PROGRAM_ID slot):
#
# A. builds that MUST fail at compile time:
#      escrow-default     no `devnet-test-id`: the mainnet pool program ID is not provisioned (Phase 5)
#      bps-201            PARNOTE_DEPLOYER_FEE_BPS=201 (above the 200 bps cap)
#      bps-65535          PARNOTE_DEPLOYER_FEE_BPS=65535
#      bps-no-recipient   PARNOTE_DEPLOYER_FEE_BPS=5 without PARNOTE_DEPLOYER_FEE_RECIPIENT
#      recipient-no-bps   PARNOTE_DEPLOYER_FEE_RECIPIENT set while DEPLOYER_FEE_BPS = 0
#      bps-malformed      PARNOTE_DEPLOYER_FEE_BPS=5%
#      recipient-bad      PARNOTE_DEPLOYER_FEE_RECIPIENT that is neither hex nor base58
#
# B. builds that MUST compile and pass tests/fee_config.rs with the expected
#    constant: the reference build (0 bps, System program recipient), 5 bps and
#    200 bps (with a test recipient, hex and base58 spellings), plus a clean
#    cargo-build-sbf of the 5 and 200 bps programs (zero warnings).
#
# C. Devnet sentinel (Gate 2.2 audit P1-2): a `devnet-test-id` program built
#    with a real PARNOTE_POOL_PROGRAM_ID MUST still be refused by
#    check_elf_no_devnet_vk.py (the placeholder bytes stay in .rodata).
#
# Run from chains/solana/. A separate target directory keeps the main build cache.

set -euo pipefail
cd "$(dirname "$0")/.."

TARGET_DIR="${CARGO_TARGET_DIR:-target}/escrow-fee-selftest"
FEAT=(-p parnote-escrow-ed25519 --features devnet-test-id)
# Test-only recipient: SHA256("parnote-gate0-test-deployer-fee-recipient-v3").
RCPT_HEX="$(printf '%s' 'parnote-gate0-test-deployer-fee-recipient-v3' | sha256sum | cut -d' ' -f1)"
RCPT_B58="$(python3 -I -c '
import sys
n = int(sys.argv[1], 16)
a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
s = ""
while n:
    n, r = divmod(n, 58)
    s = a[r] + s
print(s)' "${RCPT_HEX}")"
fail=0

# expect_failure <name> <pattern> <env assignments...> -- <cargo check arguments...>
expect_failure() {
    local name="$1" pattern="$2" log
    shift 2
    local envs=()
    while [[ "$1" != "--" ]]; do envs+=("$1"); shift; done
    shift
    log="$(mktemp)"
    if env "${envs[@]}" cargo check -q "$@" --target-dir "${TARGET_DIR}" >"${log}" 2>&1; then
        echo "FAIL  ${name}: the build compiled"
        fail=1
    elif grep -q -- "${pattern}" "${log}"; then
        echo "PASS  ${name}: rejected at compile time (${pattern})"
    else
        echo "FAIL  ${name}: failed for another reason:"
        sed -n '1,30p' "${log}"
        fail=1
    fi
    rm -f "${log}"
}

expect_failure escrow-default "the mainnet parnote-pool program ID is not provisioned yet" \
    X=1 -- -p parnote-escrow-ed25519
expect_failure bps-201 "DEPLOYER_FEE_BPS must be in 0..=200" \
    PARNOTE_DEPLOYER_FEE_BPS=201 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" -- "${FEAT[@]}"
expect_failure bps-65535 "DEPLOYER_FEE_BPS must be in 0..=200" \
    PARNOTE_DEPLOYER_FEE_BPS=65535 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" -- "${FEAT[@]}"
expect_failure bps-no-recipient "set a recipient (other than the System program) iff DEPLOYER_FEE_BPS is non-zero" \
    PARNOTE_DEPLOYER_FEE_BPS=5 -- "${FEAT[@]}"
expect_failure recipient-no-bps "set a recipient (other than the System program) iff DEPLOYER_FEE_BPS is non-zero" \
    PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" -- "${FEAT[@]}"
expect_failure bps-malformed "PARNOTE_DEPLOYER_FEE_BPS: expected a decimal integer" \
    PARNOTE_DEPLOYER_FEE_BPS=5% PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" -- "${FEAT[@]}"
expect_failure recipient-bad "PARNOTE_DEPLOYER_FEE_RECIPIENT" \
    PARNOTE_DEPLOYER_FEE_BPS=5 PARNOTE_DEPLOYER_FEE_RECIPIENT="0OIl-not-a-key" -- "${FEAT[@]}"

# expect_config <name> <expected bps> <env assignments...>
expect_config() {
    local name="$1" want="$2" log
    shift 2
    log="$(mktemp)"
    if env "$@" PARNOTE_EXPECT_DEPLOYER_FEE_BPS="${want}" cargo test -q "${FEAT[@]}" --target-dir "${TARGET_DIR}" \
        --test fee_config >"${log}" 2>&1; then
        echo "PASS  ${name}: compiles, DEPLOYER_FEE_BPS = ${want}, fee_config tests pass"
    else
        echo "FAIL  ${name}:"
        sed -n '1,40p' "${log}"
        fail=1
    fi
    rm -f "${log}"
}

expect_config reference-0bps 0 X=1
expect_config bps-5-hex 5 PARNOTE_DEPLOYER_FEE_BPS=5 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}"
expect_config bps-5-base58 5 PARNOTE_DEPLOYER_FEE_BPS=5 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_B58}"
expect_config bps-200 200 PARNOTE_DEPLOYER_FEE_BPS=200 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}"

if [[ "${SKIP_SBF:-0}" != "1" ]]; then
    for bps in 5 200; do
        log="$(mktemp)"
        out="${TARGET_DIR}/deploy-${bps}bps"
        if PARNOTE_DEPLOYER_FEE_BPS="${bps}" PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" cargo-build-sbf \
            --manifest-path parnote-escrow-ed25519/program/Cargo.toml --features devnet-test-id \
            --sbf-out-dir "${out}" -- --target-dir "${TARGET_DIR}/sbf" >"${log}" 2>&1 \
            && ! grep -nEi '^(warning|error)(\[|:)|WARN|stack offset|exceeded max offset' "${log}"; then
            echo "PASS  sbf-${bps}bps: $(stat -c %s "${out}/parnote_escrow_ed25519_program.so") bytes, zero warnings"
        else
            echo "FAIL  sbf-${bps}bps:"
            tail -n 30 "${log}"
            fail=1
        fi
        rm -f "${log}"
    done

    # C. A Devnet build with a real pool program ID (the KS1 spike ID) is still refused.
    log="$(mktemp)"
    out="${TARGET_DIR}/deploy-devnet-real-id"
    if PARNOTE_POOL_PROGRAM_ID=AYp17WttCZX6SKiXuY5DH91653Mt41WDNL9mmXz7xTCg cargo-build-sbf \
        --manifest-path parnote-escrow-ed25519/program/Cargo.toml --features devnet-test-id \
        --sbf-out-dir "${out}" -- --target-dir "${TARGET_DIR}/sbf" >"${log}" 2>&1; then
        set +e
        python3 -I scripts/check_elf_no_devnet_vk.py "${out}/parnote_escrow_ed25519_program.so" >"${log}" 2>&1
        rc=$?
        set -e
        if [[ ${rc} -eq 1 ]] && grep -q 'placeholder POOL_PROGRAM_ID: EMBEDDED' "${log}"; then
            echo "PASS  devnet-sentinel: devnet-test-id build with PARNOTE_POOL_PROGRAM_ID set is refused for mainnet"
        else
            echo "FAIL  devnet-sentinel: the scan accepted a devnet-test-id build (exit ${rc}):"
            cat "${log}"
            fail=1
        fi
    else
        echo "FAIL  devnet-sentinel: build failed:"
        tail -n 30 "${log}"
        fail=1
    fi
    rm -f "${log}"
fi

exit "${fail}"
