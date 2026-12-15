#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Installs the single test-only dependency, forge-std, at a pinned commit into
# lib/ (gitignored). Production contracts under src/ have no dependency.
# Usage (from anywhere): bash chains/evm/scripts/install_deps.sh
set -euo pipefail
cd "$(dirname "$0")/.."
REV=429be6ed31a005436cf769b5919680a53d3cefac # forge-std v1.18.0
DIR=lib/forge-std
if [ -d "$DIR/.git" ] && [ "$(git -C "$DIR" rev-parse HEAD 2>/dev/null)" = "$REV" ]; then
  echo "forge-std $REV present"
  exit 0
fi
rm -rf "$DIR"
mkdir -p lib
git clone --quiet https://github.com/foundry-rs/forge-std "$DIR"
git -C "$DIR" -c advice.detachedHead=false checkout --quiet "$REV"
[ "$(git -C "$DIR" rev-parse HEAD)" = "$REV" ] || {
  echo "forge-std revision mismatch"
  exit 1
}
echo "forge-std $REV installed"
