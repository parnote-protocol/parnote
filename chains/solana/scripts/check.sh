#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 2.1 gate for the Solana workspace (run from anywhere):
#
#   1. spec/ is untouched (SHA256SUMS and git)
#   2. rustfmt and clippy (-D warnings), per package
#   3. host tests (vectors, devnet key, differential, state machine), zero warnings
#   4. clean cargo-build-sbf: zero warnings, zero stack-frame errors, SBPFv3 ELF
#   5. the devnet ELF is recognised by the deploy-tooling blocklist scan
#   6. the compile-time mainnet guards (verifying key and program ID)
#
# Set CARGO_TOOLCHAIN (for example `1.97.1`) to run cargo through a rustup
# toolchain that has clippy and rustfmt installed.
#
# NEVER run `cargo fmt --all` here: it also formats the frozen path
# dependency spec/ref-state-machine. Always pass explicit packages.

set -euo pipefail
cd "$(dirname "$0")/.."

TC=()
if [[ -n "${CARGO_TOOLCHAIN:-}" ]]; then TC=("+${CARGO_TOOLCHAIN}"); fi
PKGS=(-p parnote-cpi -p parnote-pool -p parnote-pool-program)
FEATURES=(--features parnote-pool/devnet-test-vk,parnote-cpi/devnet-test-id)
LOGS=target/gate-logs
mkdir -p "${LOGS}"

step() { printf '\n== %s\n' "$*"; }
no_warnings() {
    if grep -nE '^(warning|error)(\[|:)' "$1"; then
        echo "FAIL: warnings or errors in $1"
        exit 1
    fi
}

step "1. spec/ untouched"
(cd ../../spec && sha256sum -c --strict --quiet SHA256SUMS)
if [[ -n "$(git status --porcelain -- ../../spec)" ]]; then
    echo "FAIL: spec/ has local changes"
    git status --short -- ../../spec
    exit 1
fi
echo "spec/ matches SHA256SUMS and git HEAD"

step "2a. rustfmt"
cargo "${TC[@]}" fmt "${PKGS[@]}" --check

step "2b. clippy"
cargo "${TC[@]}" clippy "${PKGS[@]}" --all-targets "${FEATURES[@]}" -- -D warnings 2>&1 | tee "${LOGS}/clippy.log"

step "3. host tests"
cargo "${TC[@]}" test "${PKGS[@]}" "${FEATURES[@]}" 2>&1 | tee "${LOGS}/test.log"
no_warnings "${LOGS}/test.log"
grep -E '^test result' "${LOGS}/test.log"

step "4. cargo-build-sbf (clean)"
rm -rf target/sbpfv3-solana-solana target/deploy
cargo-build-sbf --manifest-path parnote-pool/program/Cargo.toml --features devnet-test-vk 2>&1 | tee "${LOGS}/cargo-build-sbf.log"
no_warnings "${LOGS}/cargo-build-sbf.log"
if grep -nEi 'WARN|stack offset|exceeded max offset' "${LOGS}/cargo-build-sbf.log"; then
    echo "FAIL: cargo-build-sbf reported a warning or a stack-frame overflow"
    exit 1
fi
ELF=target/deploy/parnote_pool_program.so
readelf -h "${ELF}" | grep -E 'Flags:\s+0x3' >/dev/null || { echo "FAIL: ${ELF} is not SBPFv3"; exit 1; }
echo "${ELF}: $(stat -c %s "${ELF}") bytes, SBPFv3, sha256 $(sha256sum "${ELF}" | cut -d' ' -f1)"

step "5. deploy-tooling scan (the devnet ELF must be recognised)"
python3 -I scripts/check_elf_no_devnet_vk.py --expect-devnet "${ELF}"

step "6. compile-time mainnet guards"
scripts/check_vk_blocklist.sh

printf '\nALL CHECKS PASSED\n'
