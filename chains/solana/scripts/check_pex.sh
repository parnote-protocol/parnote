#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 5 PEX gate for parnote-bond and parnote-escrow-secp256k1 (run from
# anywhere). Leaves scripts/check.sh and the frozen programs untouched.
#
#   scripts/check_pex.sh            both adapters
#   scripts/check_pex.sh bond       parnote-bond only
#   scripts/check_pex.sh secp       parnote-escrow-secp256k1 only
#
# Per adapter:
#   1. rustfmt --check and clippy -D warnings (explicit -p, --features devnet)
#   2. host tests (zero warnings)
#   3. cargo-build-sbf --features devnet: secp at DEPLOYER_FEE_BPS 0, 5 and 200,
#      each into its own --sbf-out-dir (target/deploy-secp-<bps>); bond once,
#      zero-fee (BOND.md BOND-D12), into target/deploy-bond. Every ELF: zero
#      warnings, zero `Stack offset` / `exceeded max offset` lines (exit code 0
#      is not sufficient), SBPFv3, SECURITY.TXT V1, and the deploy-tooling scan
#      recognises the devnet ELF (placeholder POOL_PROGRAM_ID embedded)
#   4. compile-time guards that MUST fail: `--features mainnet` (parnote-cpi's
#      unprovisioned-mainnet compile_error!), both cluster features, no cluster
#      feature; secp only: PARNOTE_DEPLOYER_FEE_BPS=201, fee without recipient,
#      and the recipient denylist
#   5. `cargo tree -e features` of the mainnet feature graph has no devnet-test-id
#   6. secp: tests/fee_config.rs at 0, 5 and 200 bps (PARNOTE_EXPECT_DEPLOYER_FEE_BPS);
#      bond: the sources carry no deployer fee code or build variable at all
#
# NEVER run `cargo fmt --all` or unscoped `--workspace` commands here.

set -euo pipefail
cd "$(dirname "$0")/.."

TC=()
if [[ -n "${CARGO_TOOLCHAIN:-}" ]]; then TC=("+${CARGO_TOOLCHAIN}"); fi
LOGS=target/gate-logs-pex
SELF="${CARGO_TARGET_DIR:-target}/pex-selftest"
mkdir -p "${LOGS}"
RCPT_HEX="$(printf '%s' 'parnote-gate0-test-deployer-fee-recipient-v3' | sha256sum | cut -d' ' -f1)"
fail=0

step() { printf '\n== %s\n' "$*"; }
no_warnings() {
    if grep -nE '^(warning|error)(\[|:)' "$1"; then
        echo "FAIL: warnings or errors in $1"
        fail=1
        return 1
    fi
}

# expect_failure <name> <pattern> <env assignments...> -- <cargo check arguments...>
expect_failure() {
    local name="$1" pattern="$2" log
    shift 2
    local envs=()
    while [[ "$1" != "--" ]]; do envs+=("$1"); shift; done
    shift
    log="$(mktemp)"
    if env "${envs[@]}" cargo "${TC[@]}" check -q "$@" --target-dir "${SELF}" >"${log}" 2>&1; then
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

check_adapter() { # <short name> <lib package> <program package> <program manifest> <ELF stem> <fees|zero-fee>
    local name="$1" lib="$2" prog="$3" manifest="$4" stem="$5" fees="$6"
    local builds=(0 5 200)
    if [[ "${fees}" == zero-fee ]]; then builds=(zero-fee); fi

    step "${name}: rustfmt and clippy"
    cargo "${TC[@]}" fmt -p "${lib}" -p "${prog}" --check
    cargo "${TC[@]}" clippy -p "${lib}" -p "${prog}" --all-targets --features "${lib}/devnet" -- -D warnings \
        2>&1 | tee "${LOGS}/${name}-clippy.log"

    step "${name}: host tests"
    cargo "${TC[@]}" test -p "${lib}" --features devnet 2>&1 | tee "${LOGS}/${name}-test.log"
    no_warnings "${LOGS}/${name}-test.log" || true
    grep -E '^test result' "${LOGS}/${name}-test.log"
    if grep -qE '^test result: FAILED|panicked' "${LOGS}/${name}-test.log"; then
        echo "FAIL: ${name} host tests"
        fail=1
    fi

    step "${name}: cargo-build-sbf (${builds[*]})"
    for bps in "${builds[@]}"; do
        local out="target/deploy-${name}-${bps}" log="${LOGS}/sbf-${name}-${bps}.log" envs=()
        if [[ "${bps}" == zero-fee ]]; then
            out="target/deploy-${name}"
            # The former per-bps outputs must not be picked up by stale harnesses.
            rm -rf "target/deploy-${name}-0" "target/deploy-${name}-5" "target/deploy-${name}-200"
        elif [[ "${bps}" != 0 ]]; then
            envs=(PARNOTE_DEPLOYER_FEE_BPS="${bps}" PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}")
        fi
        rm -rf "${out}"
        if ! env "${envs[@]}" cargo-build-sbf --manifest-path "${manifest}" --features devnet --sbf-out-dir "${out}" \
            >"${log}" 2>&1; then
            echo "FAIL  sbf-${name}-${bps}: build failed"
            tail -n 30 "${log}"
            fail=1
            continue
        fi
        local elf="${out}/${stem}.so"
        if grep -nEi '^(warning|error)(\[|:)|WARN|stack offset|exceeded max offset' "${log}"; then
            echo "FAIL  sbf-${name}-${bps}: warning or stack-frame overflow in the build log"
            fail=1
            continue
        fi
        if ! readelf -h "${elf}" | grep -qE 'Flags:\s+0x3'; then
            echo "FAIL  sbf-${name}-${bps}: not SBPFv3"
            fail=1
        fi
        if ! python3 -I - "${elf}" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
i = data.find(b"=======BEGIN SECURITY.TXT V1=======\x00")
j = data.find(b"=======END SECURITY.TXT V1=======\x00", i + 1) if i != -1 else -1
sys.exit(0 if i != -1 and j != -1 else 1)
PY
        then
            echo "FAIL  sbf-${name}-${bps}: SECURITY.TXT V1 missing"
            fail=1
        fi
        set +e
        python3 -I scripts/check_elf_no_devnet_vk.py "${elf}" >"${LOGS}/scan-${name}-${bps}.log" 2>&1
        local rc=$?
        set -e
        if [[ ${rc} -ne 1 ]] || ! grep -q 'placeholder POOL_PROGRAM_ID: EMBEDDED' "${LOGS}/scan-${name}-${bps}.log"; then
            echo "FAIL  sbf-${name}-${bps}: the deploy-tooling scan did not recognise the devnet ELF (exit ${rc})"
            fail=1
        fi
        echo "PASS  sbf-${name}-${bps}: $(stat -c %s "${elf}") bytes, SBPFv3, SECURITY.TXT V1, zero warnings and stack-frame lines, devnet scan refused for mainnet, sha256 $(sha256sum "${elf}" | cut -d' ' -f1)"
    done

    step "${name}: compile-time guards"
    expect_failure "${name}-mainnet" "the mainnet parnote-pool program ID is not provisioned yet" X=1 -- -p "${lib}" --features mainnet
    expect_failure "${name}-both-clusters" "select only one cluster feature" X=1 -- -p "${lib}" --features devnet,mainnet
    expect_failure "${name}-no-cluster" "select either feature" X=1 -- -p "${lib}" --features parnote-cpi/devnet-test-id
    if [[ "${fees}" == fees ]]; then
    expect_failure "${name}-bps-201" "DEPLOYER_FEE_BPS must be in 0..=200" \
        PARNOTE_DEPLOYER_FEE_BPS=201 PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}" -- -p "${lib}" --features devnet
    expect_failure "${name}-bps-no-recipient" "set a recipient (other than the System program) iff DEPLOYER_FEE_BPS is non-zero" \
        PARNOTE_DEPLOYER_FEE_BPS=5 -- -p "${lib}" --features devnet
    local deny="PARNOTE_DEPLOYER_FEE_RECIPIENT: denylisted recipient"
    local placeholder_hex
    placeholder_hex="$(printf '%s' 'parnote-pool-UNSET-PHASE5-DEPLOY' | od -An -v -tx1 | tr -d ' \n')"
    expect_failure "${name}-deny-placeholder" "${deny}: the placeholder pool program ID" \
        PARNOTE_DEPLOYER_FEE_BPS=5 PARNOTE_DEPLOYER_FEE_RECIPIENT="${placeholder_hex}" -- -p "${lib}" --features devnet
    expect_failure "${name}-deny-clock" "${deny}: the Clock sysvar" \
        PARNOTE_DEPLOYER_FEE_BPS=200 PARNOTE_DEPLOYER_FEE_RECIPIENT=SysvarC1ock11111111111111111111111111111111 \
        -- -p "${lib}" --features devnet
    expect_failure "${name}-deny-loader-v4" "${deny}: the loader v4" \
        PARNOTE_DEPLOYER_FEE_BPS=200 PARNOTE_DEPLOYER_FEE_RECIPIENT=LoaderV411111111111111111111111111111111111 \
        -- -p "${lib}" --features devnet
    fi

    step "${name}: mainnet feature graph has no devnet-test-id"
    cargo "${TC[@]}" tree -e features -f '{p} [{f}]' -p "${prog}" --features mainnet >"${LOGS}/${name}-tree-mainnet.log" 2>&1
    if grep -q 'devnet-test-id' "${LOGS}/${name}-tree-mainnet.log"; then
        echo "FAIL  ${name}-tree-mainnet: devnet-test-id leaked into the mainnet feature graph"
        fail=1
    else
        echo "PASS  ${name}-tree-mainnet: devnet-test-id absent"
    fi
    cargo "${TC[@]}" tree -e features -f '{p} [{f}]' -p "${prog}" --features devnet >"${LOGS}/${name}-tree-devnet.log" 2>&1
    if ! grep -q 'devnet-test-id' "${LOGS}/${name}-tree-devnet.log"; then
        echo "FAIL  ${name}-tree-devnet: devnet does not enable parnote-cpi/devnet-test-id"
        fail=1
    else
        echo "PASS  ${name}-tree-devnet: devnet enables parnote-cpi/devnet-test-id"
    fi

    if [[ "${fees}" == zero-fee ]]; then
        step "${name}: zero-fee sources (no deployer fee code or build variable)"
        if grep -rniE 'deployer_fee|DEPLOYER_FEE|is_unpayable|option_env!' \
            "${lib}/src" "${lib}/tests" "${lib}/Cargo.toml" "${prog}/src" "${prog}/Cargo.toml"; then
            echo "FAIL  ${name}-zero-fee: deployer fee code found"
            fail=1
        else
            echo "PASS  ${name}-zero-fee: no deployer fee code, no compile-time fee variable"
        fi
        return 0
    fi

    step "${name}: fee_config at 0, 5 and 200 bps"
    for bps in 0 5 200; do
        local envs=(X=1)
        if [[ "${bps}" != 0 ]]; then
            envs=(PARNOTE_DEPLOYER_FEE_BPS="${bps}" PARNOTE_DEPLOYER_FEE_RECIPIENT="${RCPT_HEX}")
        fi
        local log
        log="$(mktemp)"
        if env "${envs[@]}" PARNOTE_EXPECT_DEPLOYER_FEE_BPS="${bps}" cargo "${TC[@]}" test -q -p "${lib}" --features devnet \
            --target-dir "${SELF}" --test fee_config >"${log}" 2>&1; then
            echo "PASS  ${name}-fee-config-${bps}: DEPLOYER_FEE_BPS = ${bps}"
        else
            echo "FAIL  ${name}-fee-config-${bps}:"
            sed -n '1,40p' "${log}"
            fail=1
        fi
        rm -f "${log}"
    done
}

want="${1:-all}"
if [[ "${want}" == all || "${want}" == bond ]]; then
    check_adapter bond parnote-bond parnote-bond-program parnote-bond-program/Cargo.toml parnote_bond_program zero-fee
fi
if [[ "${want}" == all || "${want}" == secp ]]; then
    check_adapter secp parnote-escrow-secp256k1 parnote-escrow-secp256k1-program \
        parnote-escrow-secp256k1-program/Cargo.toml parnote_escrow_secp256k1_program fees
fi

if [[ "${fail}" -ne 0 ]]; then
    printf '\nPEX CHECKS FAILED\n'
    exit 1
fi
printf '\nALL PEX CHECKS PASSED\n'
