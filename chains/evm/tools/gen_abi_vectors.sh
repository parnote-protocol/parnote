#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Generates spec/vectors/evm_abi_v1.json from `forge inspect` (selectors,
# event topics, error selectors) for every production contract, and checks
# the canonical signatures written in spec/evm/ against the compiled ABI.
# Usage (from chains/evm): bash tools/gen_abi_vectors.sh [--check]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=../../spec/vectors/evm_abi_v1.json
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CONTRACTS=(ParnotePool ParnotePoolLUSD ParnoteEscrowSecp256k1 ParnoteEscrowSecp256k1LUSD ParnoteBond ParnoteRedeemAdapter ParnoteEscrowEd25519 ParnoteEscrowEd25519LUSD ParnoteRfqRouter)
for c in "${CONTRACTS[@]}"; do
  forge inspect "$c" methodIdentifiers --json >"$TMP/$c.methods.json"
  forge inspect "$c" events --json >"$TMP/$c.events.json"
  forge inspect "$c" errors --json >"$TMP/$c.errors.json"
done
node --input-type=module - "$TMP" "$OUT" "${1:-}" "${CONTRACTS[@]}" <<'JS'
import { readFileSync, writeFileSync, existsSync } from "node:fs";
const [, , tmp, out, mode, ...names] = process.argv;
const read = (p) => JSON.parse(readFileSync(p, "utf8"));
const sortObj = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1)));
const contracts = {};
for (const n of names) {
  contracts[n] = {
    functions: sortObj(Object.fromEntries(Object.entries(read(`${tmp}/${n}.methods.json`)).map(([k, v]) => [k, "0x" + v]))),
    events: sortObj(read(`${tmp}/${n}.events.json`)),
    errors: sortObj(Object.fromEntries(Object.entries(read(`${tmp}/${n}.errors.json`)).map(([k, v]) => [k, "0x" + v]))),
  };
}
const T = "(uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes)";
const O = "(address,address,address,address,uint256,uint64,bytes32,uint64,uint256,uint32)";
const Q = "(address,address,address,uint256,uint64,uint64,uint256,uint32)";
const ED = ["openSwapPublic(bytes,uint256[8])", `fundSwapFromPool(bytes,uint256[8],${T})`, "setReady(bytes)", "claim(bytes,bytes32)", "refund(bytes,bytes32)", "punish(bytes)", "cancelMutual(bytes)", "settlePublic(bytes,address)", `settleToPool(bytes,${T})`, "closeSettled(bytes)", "sweepDeployerFee()", "getSwap(bytes32)", "termsHashOf(bytes)", "quote(bytes)", "mulBaseEq(bytes32,uint256,uint256)", "pointCheck(uint256,uint256,uint256,uint256)", "combTableSha256()", "accruedDeployerFeeWei()", "POOL()", "DEPLOYER_FEE_BPS()", "DEPLOYER_FEE_RECIPIENT()"];
// Canonical signatures from spec/evm (01 Section 6.1, 02 Section 6, 03 Section 7, 04 Section 7, 05 Section 4, 06 Section 4).
const canonical = {
  ParnotePool: [`transact(${T})`, `computeExtHash(${T},address)`, "currentRoot()", "roots(uint256)", "rootHead()", "lastRootTs()", "nextLeafIndex()", "trackedTvlGwei()", "deployTs()", "tvlCapGwei()", "nullifierSpent(uint256)", "filledSubtrees(uint256)", "syncAccumulator()", "poseidon2(uint256,uint256)", "vkSha256()"],
  ParnotePoolLUSD: [`transact(${T})`, `transactWithPermit(${T},uint256,uint8,bytes32,bytes32)`],
  ParnoteEscrowSecp256k1: ["openSwapPublic(bytes)", `fundSwapFromPool(bytes,${T})`, "setReady(bytes)", "claim(bytes,bytes32)", "refund(bytes,bytes32)", "refundSecretless(bytes)", "cancelMutual(bytes)", "settlePublic(bytes,address)", `settleToPool(bytes,${T})`, "closeSettled(bytes)", "sweepDeployerFee()", "getSwap(bytes32)", "termsHashOf(bytes)", "quote(bytes)", "mulBaseEq(bytes32,address)", "accruedDeployerFeeWei()", "POOL()", "DEPLOYER_FEE_BPS()", "DEPLOYER_FEE_RECIPIENT()"],
  ParnoteBond: ["createBond(uint64,bytes16,bytes32,bytes32,uint64)", `fundBondFromPool(bytes32,${T})`, "closeUnfunded(bytes32)", "updateDescriptor(bytes32,bytes32,uint64)", "rotateHotKey(bytes32,bytes32)", "requestUnlock(bytes32)", "cancelUnlock(bytes32)", "withdrawPublic(bytes32,address)", `withdrawToPool(bytes32,${T})`, "getBond(bytes32)", "bondIdOf(address,bytes16)", "adapterDataHashOf(bytes32)", "unbondingDelayS()", "withdrawableAt(bytes32)", "totalBondedGwei()", "POOL()", "MIN_BOND_GWEI()"],
  ParnoteEscrowEd25519: ED,
  ParnoteEscrowEd25519LUSD: ED,
  ParnoteRfqRouter: [`fillTokenToNative(${O},bytes,bytes)`, `fillTokenToPool(${O},bytes,bytes,${T})`, `fillNativeToToken(${Q},bytes,address)`, `fillPoolToToken(${Q},bytes,address,${T})`, "cancelNonce(uint256)", "sweepDeployerFee()", "isNonceUsed(address,uint256)", "domainSeparator()", "nonceBitmap(address,uint256)", "accruedDeployerFeeWei()", "POOL()", "DEPLOYER_FEE_BPS()", "DEPLOYER_FEE_RECIPIENT()"],
  ParnoteRedeemAdapter: [`redeemToPool((address,address,uint256,uint256,bytes32,uint256,uint256),(uint8,bytes32,bytes32),(uint8,bytes32,bytes32),(address,address,address,uint256,uint256),${T})`, "eip712Domain()"],
};
const missing = [];
for (const [c, sigs] of Object.entries(canonical)) for (const s of sigs) if (!(s in contracts[c].functions)) missing.push(`${c}.${s}`);
const edEvents = ["SwapOpened(bytes32,address,address,bool,bytes)", "SwapReady(bytes32,uint40,bool)", "SwapClaimed(bytes32,bytes32)", "SwapRefunded(bytes32,bytes32)", "SwapPunished(bytes32)", "SwapCancelConsent(bytes32,address)", "SwapCancelled(bytes32)", "SwapSettled(bytes32,uint8,address,uint64,uint64)", "SwapClosed(bytes32)", "DeployerFeeSwept(uint256)"];
const events = {
  ParnotePool: ["Transact(uint64,bool,uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,bytes32,bytes)"],
  ParnoteEscrowEd25519: edEvents,
  ParnoteEscrowEd25519LUSD: edEvents,
  ParnoteRfqRouter: ["RfqFilled(bytes32,address,address,address,uint256,uint64,uint64,bool,bool,uint32)", "NonceCancelled(address,uint256)", "DeployerFeeSwept(uint256)"],
};
for (const [c, sigs] of Object.entries(events)) for (const s of sigs) if (!(s in contracts[c].events)) missing.push(`${c}.event ${s}`);
const errs = { ParnotePool: "PoolError(uint16)", ParnoteEscrowSecp256k1: "EscrowError(uint16)", ParnoteBond: "BondError(uint16)", ParnoteRedeemAdapter: "RedeemError(uint16)", ParnoteEscrowEd25519: "EscrowError(uint16)", ParnoteEscrowEd25519LUSD: "EscrowError(uint16)", ParnoteRfqRouter: "RfqError(uint16)" };
for (const [c, s] of Object.entries(errs)) if (!(s in contracts[c].errors)) missing.push(`${c}.error ${s}`);
if (missing.length) {
  console.error("canonical signatures missing from the compiled ABI:\n  " + missing.join("\n  "));
  process.exit(1);
}
const doc = {
  name: "evm_abi_v1",
  spec: "spec/evm/01-SPEC-EVM-POOL.md Section 6.1, 02 Section 6, 03 Section 7, 04 Section 7, 05 Section 4, 06 Section 4",
  license: "CC0-1.0",
  generated_by: "chains/evm/tools/gen_abi_vectors.sh (forge inspect, solc 0.8.28)",
  note: "Selectors are bytes4(keccak256(signature)); event topics are keccak256(signature). CI regenerates this file and fails on drift.",
  transact_args_tuple: T,
  rfq_order_tuple: O,
  rfq_quote_tuple: Q,
  contracts,
};
const text = JSON.stringify(doc, null, 2) + "\n";
if (mode === "--check") {
  if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
    console.error(`${out} drifted from the compiled ABI`);
    process.exit(1);
  }
  console.log("evm_abi_v1.json matches the compiled ABI");
} else {
  writeFileSync(out, text);
  console.log(`wrote ${out}`);
}
JS
