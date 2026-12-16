#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Task 33 L2 negative-control gate for the stateful differential fuzzer
# (test/invariant/ParnoteInvariants.t.sol over ParnoteInvariantHandler + ReferenceModel).
#
# Proves the fuzzer is not blind: five realistic one-line bugs (L2-1..L2-5) are injected
# one at a time into chains/evm/src/, the Foundry StdInvariant campaign runs with bounded
# runs and depth (and Medusa too, when installed and L2_MEDUSA=1), and every mutant must be
# CAUGHT. Before any mutant the clean tree must PASS the same campaign (BASE), otherwise
# a failure under a mutant would prove nothing.
#
# Safety: the script refuses to start unless chains/evm/src/ is clean against HEAD. Each
# mutant edits src/ in place; src/ is restored to HEAD after every mutant and again by an
# EXIT trap (which also fires on errors, INT, TERM and HUP). Persisted invariant failures
# go to a temporary directory, never to cache/invariant.
#
# Verdicts: CAUGHT (an invariant failed), SURVIVED (the campaign passed), BUILD-ERR (the
# mutation text is not found exactly once, or the mutant does not compile).
# Gate: 5 / 5 CAUGHT, 0 SURVIVED, 0 BUILD-ERR and BASE PASS (exit 0); anything else exits 1.
#
# Usage (from anywhere): bash chains/evm/scripts/fuzz_l2_negative_control.sh [IDS...]
#   L2_RUNS            invariant runs per campaign (default 128)
#   L2_DEPTH           calls per run (default 50)
#   L2_MEDUSA          1 runs Medusa as well when the medusa binary is on PATH (default 0)
#   L2_MEDUSA_TIMEOUT  Medusa seconds per mutant (default 300)
#   L2_MEDUSA_CONFIG   Medusa config file (default medusa.json)
#   IDS                optional subset, e.g. L2-2 L2-4
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
SRC_REL="chains/evm/src"
RUNS="${L2_RUNS:-128}"
DEPTH="${L2_DEPTH:-50}"
USE_MEDUSA="${L2_MEDUSA:-0}"
MEDUSA_TIMEOUT="${L2_MEDUSA_TIMEOUT:-300}"
MEDUSA_CONFIG="${L2_MEDUSA_CONFIG:-medusa.json}"

command -v forge >/dev/null || {
  echo "fuzz_l2: forge not on PATH"
  exit 2
}
command -v python3 >/dev/null || {
  echo "fuzz_l2: python3 not on PATH"
  exit 2
}
if [ "$USE_MEDUSA" = 1 ] && ! command -v medusa >/dev/null; then
  echo "fuzz_l2: L2_MEDUSA=1 but medusa is not on PATH; running Foundry only"
  USE_MEDUSA=0
fi
if ! git -C "$REPO" diff --quiet HEAD -- "$SRC_REL" || [ -n "$(git -C "$REPO" status --porcelain -- "$SRC_REL")" ]; then
  echo "fuzz_l2: $SRC_REL is not clean against HEAD; refusing to mutate it"
  exit 2
fi

WORK="$(mktemp -d)"
restore_src() {
  git -C "$REPO" checkout -q HEAD -- "$SRC_REL"
  git -C "$REPO" clean -q -f -- "$SRC_REL"
}
cleanup() {
  restore_src || true
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# id|file (under src/)|description
MUTANTS=(
  "L2-1|escrow/EscrowCoreSecp256k1.sol|fee conservation: claimed-settlement fee accrual short by 1 wei"
  "L2-2|escrow/EscrowCoreSecp256k1.sol|cancel consent: F_CANCEL_BOB guard dropped from setReady"
  "L2-3|pool/PoolCore.sol|TVL cap: deposit cap relaxed by one pool unit (newTvl > cap + 1)"
  "L2-4|bond/ParnoteBond.sol|bond timelock: withdrawal allowed one second before the unbonding delay"
  "L2-5|rfq/ParnoteRfqRouter.sol|RFQ reentrancy: lock dropped from fillTokenToNative"
)

# Applies mutant $1 to file $2 (exact text, exactly one occurrence), no regex.
mutate() {
  python3 -I - "$1" "$2" <<'PYEOF'
import sys
mid, path = sys.argv[1], sys.argv[2]
M = {
    "L2-1": ("        if (feeGwei != 0) accruedDeployerFeeWei += feeGwei * GWEI;\n",
             "        if (feeGwei != 0) accruedDeployerFeeWei += feeGwei * GWEI - 1;\n"),
    "L2-2": ("        if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);\n",
             "        if (w & 0xff != S_OPEN || (w >> 8) & F_CANCEL_ALICE != 0) revert EscrowError(E_STATE);\n"),
    "L2-3": ("            if (newTvl > tracked && newTvl > _capAt(s)) revert PoolError(E_TVL_CAP);\n",
             "            if (newTvl > tracked && newTvl > _capAt(s) + 1) revert PoolError(E_TVL_CAP);\n"),
    "L2-4": ("        if (block.timestamp < uint256(uint40(w1 >> 40)) + _delay()) revert BondError(E_UNBONDING);\n",
             "        if (block.timestamp + 1 < uint256(uint40(w1 >> 40)) + _delay()) revert BondError(E_UNBONDING);\n"),
    "L2-5": ("        _lock();\n        _checkOrder(order);\n        if (order.poolArgsHash != bytes32(0)) revert RfqError(E_MODE);\n",
             "        _checkOrder(order);\n        if (order.poolArgsHash != bytes32(0)) revert RfqError(E_MODE);\n"),
}
old, new = M[mid]
with open(path, encoding="ascii") as fh:
    src = fh.read()
if src.count(old) != 1:
    sys.exit(f"{mid}: mutation text found {src.count(old)} times in {path}")
with open(path, "w", encoding="ascii") as fh:
    fh.write(src.replace(old, new))
PYEOF
}

# Runs the Foundry campaign; writes "<verdict>|<seconds>|<invariants>|<reason>" to $WORK/$1.fy.
run_forge() {
  local tag="$1" log="$WORK/$1.forge.log" start end rc=0 first inv reason
  start="$(date +%s)"
  (cd "$HERE" && FOUNDRY_INVARIANT_RUNS="$RUNS" FOUNDRY_INVARIANT_DEPTH="$DEPTH" \
    FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR="$WORK/$tag.failures" \
    forge test --match-contract ParnoteInvariants --match-test invariant -vv >"$log" 2>&1) || rc=$?
  end="$(date +%s)"
  if grep -q '"event":"failure"' "$log"; then
    first="$(grep -m1 -o '"timestamp":[0-9]*' "$log" | cut -d: -f2)"
    # The handler prefixes its first divergence with the invariant that owns it; the other
    # invariants that fail later in the same campaign are cascades of that divergence.
    reason="$(grep -m1 -o '"reason":"[^"]*"' "$log" | cut -d'"' -f4)"
    inv="${reason%%:*}"
    reason="$(printf '%s' "${reason#*: }" | sed -E 's/: [0-9]+ != 0$//')"
    inv="$inv (+$(($(grep -o '"invariant":"[a-z_]*"' "$log" | sort -u | wc -l) - 1)))"
    echo "CAUGHT|$((first - start))|$inv|$reason" >"$WORK/$tag.fy"
  elif [ "$rc" -eq 0 ] && grep -q '\[PASS\] invariant_' "$log"; then
    echo "PASS|$((end - start))|-|-" >"$WORK/$tag.fy"
  else
    echo "ERROR|$((end - start))|-|forge exited $rc without an invariant verdict" >"$WORK/$tag.fy"
  fi
}

# Optional Medusa campaign; writes "<verdict>|<seconds>" to $WORK/$1.md.
run_medusa() {
  local tag="$1" log="$WORK/$1.medusa.log" start end
  start="$(date +%s)"
  (cd "$HERE" && medusa fuzz --config "$MEDUSA_CONFIG" --workers 4 --timeout "$MEDUSA_TIMEOUT" \
    --corpus-dir "$WORK/$tag.corpus" --fail-fast --no-color >"$log" 2>&1) || true
  end="$(date +%s)"
  if grep -q '\[FAILED\]' "$log"; then
    echo "CAUGHT|$((end - start))" >"$WORK/$tag.md"
  elif grep -q '\[PASSED\]' "$log"; then
    echo "PASS|$((end - start))" >"$WORK/$tag.md"
  else
    echo "ERROR|$((end - start))" >"$WORK/$tag.md"
  fi
}

SELECTED=("$@")
echo "fuzz_l2: Foundry StdInvariant runs=$RUNS depth=$DEPTH; Medusa: $([ "$USE_MEDUSA" = 1 ] && echo "on, ${MEDUSA_TIMEOUT}s" || echo off)"

echo "fuzz_l2: BASE (clean src)"
(cd "$HERE" && forge build >/dev/null 2>&1) || {
  echo "fuzz_l2: clean tree does not build"
  exit 1
}
run_forge BASE
[ "$USE_MEDUSA" = 1 ] && run_medusa BASE

for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id file _ <<<"$m"
  if [ "${#SELECTED[@]}" -gt 0 ] && [[ ! " ${SELECTED[*]} " =~ " $id " ]]; then continue; fi
  echo "fuzz_l2: $id"
  if ! mutate "$id" "$HERE/src/$file" >"$WORK/$id.mutate.log" 2>&1; then
    echo "BUILD-ERR|0|-|$(tail -n 1 "$WORK/$id.mutate.log")" >"$WORK/$id.fy"
  elif ! (cd "$HERE" && forge build >"$WORK/$id.build.log" 2>&1); then
    echo "BUILD-ERR|0|-|mutant does not compile" >"$WORK/$id.fy"
  else
    run_forge "$id"
    [ "$USE_MEDUSA" = 1 ] && run_medusa "$id"
  fi
  restore_src
  git -C "$REPO" diff --quiet HEAD -- "$SRC_REL" || {
    echo "fuzz_l2: $SRC_REL not restored after $id"
    exit 1
  }
done

caught=0
survived=0
builderr=0
total=0
base="$(cut -d'|' -f1 "$WORK/BASE.fy")"
printf '\n%-5s  %-9s  %-8s  %-46s  %s\n' ID VERDICT TIME 'FIRST INVARIANT (+CASCADE)' MUTANT
printf '%-5s  %-9s  %-8s  %-46s  %s\n' BASE "$base" "$(cut -d'|' -f2 "$WORK/BASE.fy")s" "-" "clean src (must PASS)"
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id _ desc <<<"$m"
  [ -f "$WORK/$id.fy" ] || continue
  IFS='|' read -r v secs inv reason <"$WORK/$id.fy"
  case "$v" in
    CAUGHT) verdict=CAUGHT ;;
    PASS) verdict=SURVIVED ;;
    *) verdict=BUILD-ERR ;;
  esac
  printf '%-5s  %-9s  %-8s  %-46s  %s\n' "$id" "$verdict" "${secs}s" "$inv" "$desc"
  [ "$reason" != "-" ] && printf '%-5s  %-9s  %-8s  first divergence: %s\n' "" "" "" "$reason"
  if [ "$USE_MEDUSA" = 1 ] && [ -f "$WORK/$id.md" ]; then
    IFS='|' read -r mv ms <"$WORK/$id.md"
    printf '%-5s  %-9s  %-8s  medusa: %s\n' "" "" "${ms}s" "$mv"
  fi
  total=$((total + 1))
  case "$verdict" in
    CAUGHT) caught=$((caught + 1)) ;;
    SURVIVED) survived=$((survived + 1)) ;;
    *) builderr=$((builderr + 1)) ;;
  esac
done
echo
echo "fuzz_l2: BASE $base; $caught / $total CAUGHT, $survived SURVIVED, $builderr BUILD-ERR"
restore_src
git -C "$REPO" diff --stat -- "$SRC_REL"
[ "$base" = PASS ] || exit 1
[ "$total" -eq "${#MUTANTS[@]}" ] || [ "${#SELECTED[@]}" -gt 0 ] || exit 1
[ "$caught" -eq "$total" ] && [ "$survived" -eq 0 ] && [ "$builderr" -eq 0 ]
