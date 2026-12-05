#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds sdk/parnote-sdk-wasm for wasm32-unknown-unknown and runs the pinned
# wasm-bindgen CLI. Path prefixes are remapped so the .wasm carries no local
# paths and builds reproduce across machines with the same toolchain.
#
#   scripts/build-wasm.sh [--features e2e-local] [--out DIR]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
sdk="$(cd "$here/../sdk" && pwd)"
crate="$sdk/parnote-sdk-wasm"
features=""
out="$here/build/pkg"
while [ $# -gt 0 ]; do
  case "$1" in
    --features) features="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
want_bindgen="0.2.130"
have_bindgen="$(wasm-bindgen --version | awk '{print $2}')"
if [ "$have_bindgen" != "$want_bindgen" ]; then
  echo "wasm-bindgen CLI $have_bindgen found, $want_bindgen required (cargo install wasm-bindgen-cli --version $want_bindgen --locked)" >&2
  exit 1
fi
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
target_dir="$crate/target/web-${features:-default}"
export RUSTFLAGS="--remap-path-prefix=$sdk=/parnote/sdk --remap-path-prefix=$(cd "$sdk/.." && pwd)=/parnote --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"
args=(build --locked --release --target wasm32-unknown-unknown --target-dir "$target_dir")
if [ -n "$features" ]; then args+=(--features "$features"); fi
(cd "$crate" && cargo "${args[@]}")
rm -rf "$out"
mkdir -p "$out"
wasm-bindgen --target web --no-typescript --out-dir "$out" "$target_dir/wasm32-unknown-unknown/release/parnote_sdk_wasm.wasm"
echo "$features" > "$out/FEATURES"
if grep -a -q "$HOME" "$out/parnote_sdk_wasm_bg.wasm"; then
  echo "refusing: the .wasm still contains a local home path" >&2
  exit 1
fi
sha256sum "$out"/*
