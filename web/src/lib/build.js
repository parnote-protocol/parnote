// SPDX-License-Identifier: AGPL-3.0-or-later
// Build feature verification (wallet Worker only; pure, unit-tested).
//
// The Worker's JS bundle carries `BUILD.features` stamped at build time,
// while the SRI-pinned `.wasm` compiles `profile.build_features` directly
// into Rust. Both must match before boot completes or any E2E hook attaches.

export function verifyBuildFeatures(jsFeatures, wasmFeatures) {
  if (typeof jsFeatures !== "string" || !jsFeatures || jsFeatures.startsWith("__")) {
    throw new Error(`FATAL_BUILD_MISMATCH: missing js build features (${String(jsFeatures)})`);
  }
  if (typeof wasmFeatures !== "string" || !wasmFeatures) {
    throw new Error(`FATAL_BUILD_MISMATCH: missing wasm build features (${String(wasmFeatures)})`);
  }
  if (jsFeatures !== wasmFeatures) {
    throw new Error(`FATAL_BUILD_MISMATCH: js=${jsFeatures} wasm=${wasmFeatures}`);
  }
  return wasmFeatures === "e2e-local";
}
