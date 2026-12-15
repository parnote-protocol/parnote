#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# chains/evm CI gate. Usage (from anywhere): bash chains/evm/scripts/check_evm.sh [BASE_REF]
#   0. with BASE_REF: the preserved paths are byte-identical to BASE_REF
#   1. generated sources, the Ed25519 comb table (cross-checked against
#      curve25519-dalek) and the ABI vectors have not drifted
#   2. forbidden keyword and opcode scan of src/
#   3. forge fmt --check
#   4. forge build --sizes (EIP-170 runtime and EIP-3860 initcode limits)
#   5. forge test (unit, fuzz, invariant, real Groth16 proofs, CREATE2 identity)
#   6. forge snapshot --check over unit and integration tests (gas regression gate);
#      the gas suite also records every measured function in snapshots/evm.json
#   7. hygiene: ASCII only (0x09, 0x0A, 0x20..0x7E), no local paths or hostnames
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
cd "$HERE"
BASE="${1:-}"

step() { printf '\n== %s\n' "$1"; }

if [ -n "$BASE" ]; then
  step "0. preservation gate against $BASE"
  # Frozen EVM paths are added when they exist at BASE (Task 30 contracts from 092e535 on).
  paths=(chains/solana/ circuits/ sdk/ maker/ walletd/ tests/)
  for p in chains/evm/src/pool/ chains/evm/src/bond/ chains/evm/src/adapters/ \
    chains/evm/src/escrow/EscrowCoreSecp256k1.sol chains/evm/src/escrow/ParnoteEscrowSecp256k1.sol \
    chains/evm/src/escrow/ParnoteEscrowSecp256k1LUSD.sol; do
    if git -C "$REPO" cat-file -e "$BASE:${p%/}" 2>/dev/null; then paths+=("$p"); fi
  done
  bytes=$(git -C "$REPO" diff "$BASE" -- "${paths[@]}" | wc -c)
  [ "$bytes" -eq 0 ] || { echo "preserved paths changed ($bytes bytes)"; exit 1; }
  echo "0 bytes"
fi

step "dependencies"
bash scripts/install_deps.sh

step "1. generated sources, Ed25519 table and ABI vectors"
node tools/gen_sources.mjs >/dev/null
git -C "$REPO" diff --exit-code -- chains/evm/src/crypto chains/evm/test/utils/PoseidonRef.sol
cargo build --release --locked --quiet --manifest-path tools/ed25519-ref/Cargo.toml
python3 -I tools/gen_ed25519_table.py --check
bash tools/gen_abi_vectors.sh --check

step "2. forbidden keyword and opcode scan"
forge build >/dev/null
python3 -I scripts/scan_forbidden.py

step "3. forge fmt --check"
forge fmt --check

step "4. forge build --sizes"
forge build --sizes

step "5. forge test"
forge test

step "6. forge snapshot --check"
# Unit and integration tests only: fuzz and invariant rows carry run statistics, not a gas pin.
forge snapshot --check --no-match-test 'testFuzz_|invariant_'

step "7. hygiene"
files=$(git -C "$REPO" ls-files --others --cached --exclude-standard -- chains/evm spec/evm 'spec/vectors/evm_*')
bad=0
hostpat='/(home|Users|root)/|\.loc''al\b|local''host|127\.0''\.0\.1'
for f in $files; do
  if LC_ALL=C grep -q -P '[^\x09\x0A\x20-\x7E]' "$REPO/$f"; then echo "non-ASCII: $f"; bad=1; fi
  if grep -q -E "$hostpat" "$REPO/$f"; then echo "local path or host: $f"; bad=1; fi
done
[ "$bad" -eq 0 ] || exit 1
echo "$(echo "$files" | wc -l) files: ASCII only, no local paths or hostnames"
echo
echo "check_evm: all gates passed"
