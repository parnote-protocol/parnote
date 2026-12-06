#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 2 gate for the Solana workspace (run from anywhere):
#
#   1. spec/ is untouched (SHA256SUMS and git)
#   2. rustfmt and clippy (-D warnings), per package
#   3. host tests (vectors, devnet key, differential, state machine), zero warnings
#   4. clean cargo-build-sbf of parnote-pool and parnote-escrow-ed25519: zero
#      warnings, zero stack-frame errors, SBPFv3 ELFs
#   5. the devnet ELFs are recognised by the deploy-tooling blocklist scan
#   6. the compile-time mainnet guards (verifying key and program ID)
#   7. the compile-time escrow guards (DEPLOYER_FEE_BPS in 0..=200, recipient,
#      program ID), the 0, 5 and 200 bps builds, and the Devnet sentinel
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
PKGS=(-p parnote-cpi -p parnote-pool -p parnote-pool-program -p parnote-escrow-ed25519 -p parnote-escrow-ed25519-program)
FEATURES=(--features parnote-pool/devnet-test-vk,parnote-cpi/devnet-test-id,parnote-escrow-ed25519/devnet-test-id)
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
sbf_build() { # <program manifest> <features> <log name> <ELF>
    cargo-build-sbf --manifest-path "$1" --features "$2" 2>&1 | tee "${LOGS}/$3"
    no_warnings "${LOGS}/$3"
    if grep -nEi 'WARN|stack offset|exceeded max offset' "${LOGS}/$3"; then
        echo "FAIL: cargo-build-sbf reported a warning or a stack-frame overflow"
        exit 1
    fi
    readelf -h "$4" | grep -E 'Flags:\s+0x3' >/dev/null || { echo "FAIL: $4 is not SBPFv3"; exit 1; }
    python3 -I - "$4" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
begin = b"=======BEGIN SECURITY.TXT V1=======\x00"
end = b"=======END SECURITY.TXT V1=======\x00"
i = data.find(begin)
j = data.find(end, i + len(begin)) if i != -1 else -1
if i == -1 or j == -1:
    sys.exit(f"FAIL: {sys.argv[1]} missing SECURITY.TXT V1 markers")
PY
    echo "$4: $(stat -c %s "$4") bytes, SBPFv3, SECURITY.TXT V1 OK, sha256 $(sha256sum "$4" | cut -d' ' -f1)"
}
ELF=target/deploy/parnote_pool_program.so
ESCROW_ELF=target/deploy/parnote_escrow_ed25519_program.so
sbf_build parnote-pool/program/Cargo.toml devnet-test-vk,parnote-cpi/devnet-test-id cargo-build-sbf.log "${ELF}"
sbf_build parnote-escrow-ed25519/program/Cargo.toml devnet-test-id cargo-build-sbf-escrow.log "${ESCROW_ELF}"

step "4b. feature-graph isolation (parnote-escrow-ed25519-program default features)"
cargo "${TC[@]}" tree -e features -f '{p} [{f}]' -p parnote-escrow-ed25519-program >"${LOGS}/feature-tree-escrow.log"
if grep -q 'devnet-test-id' "${LOGS}/feature-tree-escrow.log"; then
    echo "FAIL: devnet-test-id leaked into parnote-escrow-ed25519-program default feature graph"
    cat "${LOGS}/feature-tree-escrow.log"
    exit 1
fi
cargo "${TC[@]}" tree -e features -f '{p} [{f}]' -p parnote-pool-program --features devnet-test-vk >"${LOGS}/feature-tree-pool-vk.log"
if grep -q 'devnet-test-id' "${LOGS}/feature-tree-pool-vk.log"; then
    echo "FAIL: parnote-pool/devnet-test-vk silently activated parnote-cpi/devnet-test-id"
    cat "${LOGS}/feature-tree-pool-vk.log"
    exit 1
fi
echo "feature graph clean: devnet-test-id absent from default escrow and decoupled from parnote-pool/devnet-test-vk"

step "5. deploy-tooling scan (the devnet ELFs must be recognised)"
python3 -I scripts/check_elf_no_devnet_vk.py --expect-devnet "${ELF}"
# The devnet escrow build embeds the placeholder POOL_PROGRAM_ID and MUST be refused for mainnet.
set +e
python3 -I scripts/check_elf_no_devnet_vk.py "${ESCROW_ELF}" | tee "${LOGS}/escrow-elf-scan.log"
scan_rc=${PIPESTATUS[0]}
set -e
if [[ ${scan_rc} -ne 1 ]] || ! grep -q 'placeholder POOL_PROGRAM_ID: EMBEDDED' "${LOGS}/escrow-elf-scan.log"; then
    echo "FAIL: the devnet escrow ELF was not recognised as a placeholder (non-mainnet) build"
    exit 1
fi
echo "devnet escrow build recognised (placeholder POOL_PROGRAM_ID embedded, refused for mainnet)"

step "6. compile-time mainnet guards"
scripts/check_vk_blocklist.sh

step "7. compile-time escrow guards and fee builds"
scripts/check_escrow_fee_config.sh

printf '\nALL CHECKS PASSED\n'
