#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Task 33 L2 negative-control gate for the stateful differential fuzzer
# (test/invariant/ParnoteInvariants.t.sol and MedusaHarness over ParnoteInvariantHandler +
# ReferenceModel).
#
# Proves the fuzzer is not blind: five realistic one-line bugs (L2-1..L2-5) are injected one
# at a time into src/, the Foundry StdInvariant campaign runs with bounded runs and depth
# (and Medusa too with L2_MEDUSA=1), and every mutant must be CAUGHT by every engine that
# runs. Before any mutant the clean tree must PASS the same campaigns (BASE), otherwise a
# failure under a mutant would prove nothing.
#
# Isolation: the primary checkout is never written. The script refuses to start unless
# chains/evm/src/ is clean against HEAD, then creates disposable detached git worktrees of
# HEAD in a temporary directory (one for Foundry and, with L2_MEDUSA=1, one for Medusa, so
# the two build caches never invalidate each other). The primary chains/evm working tree
# minus src/ (tests, scripts and configs, uncommitted changes included) is copied over each
# worktree, lib/ is linked, and mutations touch the worktree src/ only. Every restore error
# is fatal. The worktrees are removed on exit; after a SIGKILL they stay in the temporary
# directory (delete it, then `git worktree prune` drops their metadata). The gate also fails unless
# chains/evm/src/ of the primary checkout is still clean at the end.
#
# Verdicts: CAUGHT (an invariant or property failed), PASS / SURVIVED (the campaign passed),
# BUILD-ERR (the mutation text is not found exactly once, or the mutant does not compile),
# ERROR (the engine gave no verdict).
# Gate (exit 0) only if: at least one mutant ran, Foundry BASE PASS, every selected mutant
# CAUGHT by Foundry, and with L2_MEDUSA=1 also Medusa BASE PASS and every selected mutant
# CAUGHT by Medusa. Anything else exits 1. Usage and environment errors (an unknown mutant
# id, L2_MEDUSA=1 without medusa, a dirty src/) exit 2 before anything runs.
#
# Usage (from anywhere): bash chains/evm/scripts/fuzz_l2_negative_control.sh [IDS...]
#   L2_RUNS            invariant runs per Foundry campaign (default 128)
#   L2_DEPTH           calls per run (default 50)
#   L2_MEDUSA          1 also runs Medusa; medusa is then required (default 0)
#   L2_MEDUSA_TIMEOUT  Medusa fuzzing seconds per campaign, compilation excluded (default 300)
#   L2_MEDUSA_WORKERS  Medusa workers (default 4)
#   L2_MEDUSA_CONFIG   Medusa config file, relative to chains/evm (default medusa.json)
#   IDS                optional subset, e.g. L2-2 L2-4
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
EVM_REL="chains/evm"
SRC_REL="$EVM_REL/src"
RUNS="${L2_RUNS:-128}"
DEPTH="${L2_DEPTH:-50}"
USE_MEDUSA="${L2_MEDUSA:-0}"
MEDUSA_TIMEOUT="${L2_MEDUSA_TIMEOUT:-300}"
MEDUSA_WORKERS="${L2_MEDUSA_WORKERS:-4}"
MEDUSA_CONFIG="${L2_MEDUSA_CONFIG:-medusa.json}"

usage_error() {
  echo "fuzz_l2: $*" >&2
  exit 2
}

# id|file (under src/)|description
MUTANTS=(
  "L2-1|escrow/EscrowCoreSecp256k1.sol|fee conservation: claimed-settlement fee accrual short by 1 wei"
  "L2-2|escrow/EscrowCoreSecp256k1.sol|cancel consent: F_CANCEL_BOB guard dropped from setReady"
  "L2-3|pool/PoolCore.sol|TVL cap: deposit cap relaxed by one pool unit (newTvl > cap + 1)"
  "L2-4|bond/ParnoteBond.sol|bond timelock: withdrawal allowed one second before the unbonding delay"
  "L2-5|rfq/ParnoteRfqRouter.sol|RFQ reentrancy: lock dropped from fillTokenToNative"
)

# Every argument must name a known mutant; no argument selects all five.
SELECTED=()
for arg in "$@"; do
  known=0
  for m in "${MUTANTS[@]}"; do
    if [ "${m%%|*}" = "$arg" ]; then known=1; fi
  done
  [ "$known" = 1 ] || usage_error "unknown mutant id '$arg' (known: L2-1 L2-2 L2-3 L2-4 L2-5)"
  SELECTED+=("$arg")
done
RUN_IDS=()
for m in "${MUTANTS[@]}"; do
  id="${m%%|*}"
  if [ "${#SELECTED[@]}" -eq 0 ] || [[ " ${SELECTED[*]} " == *" $id "* ]]; then RUN_IDS+=("$id"); fi
done
[ "${#RUN_IDS[@]}" -gt 0 ] || usage_error "no mutant selected"

command -v forge >/dev/null || usage_error "forge not on PATH"
command -v python3 >/dev/null || usage_error "python3 not on PATH"
case "$USE_MEDUSA" in
  0) ;;
  1)
    command -v medusa >/dev/null || usage_error "L2_MEDUSA=1 but medusa is not on PATH"
    [ -f "$HERE/$MEDUSA_CONFIG" ] || usage_error "Medusa config $MEDUSA_CONFIG not found"
    if grep -q '"crytic-compile"' "$HERE/$MEDUSA_CONFIG"; then
      command -v crytic-compile >/dev/null || usage_error "$MEDUSA_CONFIG uses crytic-compile, which is not on PATH"
    fi
    ;;
  *) usage_error "L2_MEDUSA must be 0 or 1" ;;
esac
src_clean() {
  git -C "$REPO" diff --quiet HEAD -- "$SRC_REL" && [ -z "$(git -C "$REPO" status --porcelain -- "$SRC_REL")" ]
}
src_clean || usage_error "$SRC_REL is not clean against HEAD; refusing to run"

WORK="$(mktemp -d)"
WTS=()
cleanup() {
  local rc=$?
  for wt in "${WTS[@]}"; do
    git -C "$REPO" worktree remove --force "$wt" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
  if ! src_clean; then
    echo "fuzz_l2: $SRC_REL of the primary checkout is not clean" >&2
    rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Detached worktree of HEAD at $1, the primary chains/evm tree (minus src/, build outputs
# and corpora) copied over it, lib/ linked.
make_worktree() {
  local wt="$1"
  git -C "$REPO" worktree add -q --detach "$wt" HEAD
  WTS+=("$wt")
  (cd "$HERE" && tar --exclude=./src --exclude=./lib --exclude=./out --exclude=./cache \
    --exclude=./out-halmos --exclude=./cache-halmos --exclude=./medusa-corpus --exclude=./crytic-export \
    -cf - .) | (cd "$wt/$EVM_REL" && tar -xf -)
  ln -s "$HERE/lib" "$wt/$EVM_REL/lib"
}

# Restores src/ of worktree $1 to HEAD; any error is fatal.
restore_src() {
  local wt="$1"
  git -C "$wt" checkout -q HEAD -- "$SRC_REL"
  git -C "$wt" clean -q -f -- "$SRC_REL"
  if ! git -C "$wt" diff --quiet HEAD -- "$SRC_REL"; then
    echo "fuzz_l2: $SRC_REL of worktree $wt not restored" >&2
    exit 1
  fi
}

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

# Foundry campaign in $WT_F; writes "<verdict>|<seconds>|<invariants>|<reason>" to $WORK/$1.fy.
run_forge() {
  local tag="$1" log="$WORK/$1.forge.log" start end rc=0 first inv reason
  start="$(date +%s)"
  (cd "$WT_F/$EVM_REL" && FOUNDRY_INVARIANT_RUNS="$RUNS" FOUNDRY_INVARIANT_DEPTH="$DEPTH" \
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
  elif [ "$rc" -eq 0 ] && [ "$(grep -c '\[PASS\] invariant_' "$log")" -eq 6 ]; then
    echo "PASS|$((end - start))|-|-" >"$WORK/$tag.fy"
  else
    echo "ERROR|$((end - start))|-|forge exited $rc without an invariant verdict" >"$WORK/$tag.fy"
  fi
}

# Medusa campaign in $WT_M (fail-fast); writes "<verdict>|<seconds>|<summary>" to $WORK/$1.md.
# The verdict is Medusa's own "Test summary: P test(s) passed, F test(s) failed" line.
run_medusa() {
  local tag="$1" log="$WORK/$1.medusa.log" start end summary passed failed
  start="$(date +%s)"
  (cd "$WT_M/$EVM_REL" && medusa fuzz --config "$MEDUSA_CONFIG" --workers "$MEDUSA_WORKERS" \
    --timeout "$MEDUSA_TIMEOUT" --corpus-dir "$WORK/$tag.corpus" --fail-fast --no-color >"$log" 2>&1) || true
  end="$(date +%s)"
  summary="$(grep -o 'Test summary: [0-9]* test(s) passed, [0-9]* test(s) failed' "$log" | tail -n 1 || true)"
  if [ -z "$summary" ]; then
    echo "ERROR|$((end - start))|no Medusa test summary" >"$WORK/$tag.md"
    return 0
  fi
  passed="$(printf '%s' "$summary" | sed -E 's/^Test summary: ([0-9]+) .*/\1/')"
  failed="$(printf '%s' "$summary" | sed -E 's/.*, ([0-9]+) test\(s\) failed$/\1/')"
  if [ "$failed" -gt 0 ]; then
    echo "CAUGHT|$((end - start))|$summary" >"$WORK/$tag.md"
  elif [ "$passed" -gt 0 ]; then
    echo "PASS|$((end - start))|$summary" >"$WORK/$tag.md"
  else
    echo "ERROR|$((end - start))|$summary" >"$WORK/$tag.md"
  fi
}

MEDUSA_DESC="off"
if [ "$USE_MEDUSA" = 1 ]; then MEDUSA_DESC="on, $MEDUSA_WORKERS workers, ${MEDUSA_TIMEOUT}s, $MEDUSA_CONFIG"; fi
echo "fuzz_l2: Foundry StdInvariant runs=$RUNS depth=$DEPTH; Medusa: $MEDUSA_DESC"
echo "fuzz_l2: mutants: ${RUN_IDS[*]}"
WT_F="$WORK/wt-forge"
make_worktree "$WT_F"
WT_M=""
if [ "$USE_MEDUSA" = 1 ]; then
  WT_M="$WORK/wt-medusa"
  make_worktree "$WT_M"
fi

echo "fuzz_l2: BASE (clean src)"
if ! (cd "$WT_F/$EVM_REL" && forge build >"$WORK/BASE.build.log" 2>&1); then
  echo "fuzz_l2: clean tree does not build" >&2
  tail -n 20 "$WORK/BASE.build.log" >&2
  exit 1
fi
run_forge BASE
if [ "$USE_MEDUSA" = 1 ]; then run_medusa BASE; fi

for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id file _ <<<"$m"
  [[ " ${RUN_IDS[*]} " == *" $id "* ]] || continue
  echo "fuzz_l2: $id"
  if ! mutate "$id" "$WT_F/$SRC_REL/$file" >"$WORK/$id.mutate.log" 2>&1; then
    echo "BUILD-ERR|0|-|$(tail -n 1 "$WORK/$id.mutate.log")" >"$WORK/$id.fy"
  elif ! (cd "$WT_F/$EVM_REL" && forge build >"$WORK/$id.build.log" 2>&1); then
    echo "BUILD-ERR|0|-|mutant does not compile" >"$WORK/$id.fy"
  else
    run_forge "$id"
  fi
  if [ "$USE_MEDUSA" = 1 ]; then
    if mutate "$id" "$WT_M/$SRC_REL/$file" >>"$WORK/$id.mutate.log" 2>&1; then
      run_medusa "$id"
    else
      echo "ERROR|0|mutation not applied" >"$WORK/$id.md"
    fi
    restore_src "$WT_M"
  fi
  restore_src "$WT_F"
done

ok=1
caught=0
mcaught=0
total=0
base="$(cut -d'|' -f1 "$WORK/BASE.fy")"
[ "$base" = PASS ] || ok=0
mbase="-"
if [ "$USE_MEDUSA" = 1 ]; then
  mbase="$(cut -d'|' -f1 "$WORK/BASE.md")"
  [ "$mbase" = PASS ] || ok=0
fi
printf '\n%-5s  %-9s  %-8s  %-46s  %s\n' ID VERDICT TIME 'FIRST INVARIANT (+CASCADE)' MUTANT
printf '%-5s  %-9s  %-8s  %-46s  %s\n' BASE "$base" "$(cut -d'|' -f2 "$WORK/BASE.fy")s" "-" "clean src (must PASS)"
if [ "$USE_MEDUSA" = 1 ]; then
  IFS='|' read -r mv ms msum <"$WORK/BASE.md"
  printf '%-5s  %-9s  %-8s  medusa: %s (%s)\n' "" "" "${ms}s" "$mv" "$msum"
fi
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id _ desc <<<"$m"
  [[ " ${RUN_IDS[*]} " == *" $id "* ]] || continue
  total=$((total + 1))
  IFS='|' read -r v secs inv reason <"$WORK/$id.fy"
  case "$v" in
    CAUGHT) verdict=CAUGHT ;;
    PASS) verdict=SURVIVED ;;
    BUILD-ERR) verdict=BUILD-ERR ;;
    *) verdict=ERROR ;;
  esac
  printf '%-5s  %-9s  %-8s  %-46s  %s\n' "$id" "$verdict" "${secs}s" "$inv" "$desc"
  if [ "$reason" != "-" ]; then printf '%-5s  %-9s  %-8s  first divergence: %s\n' "" "" "" "$reason"; fi
  if [ "$verdict" = CAUGHT ]; then caught=$((caught + 1)); else ok=0; fi
  if [ "$USE_MEDUSA" = 1 ]; then
    IFS='|' read -r mv ms msum <"$WORK/$id.md"
    printf '%-5s  %-9s  %-8s  medusa: %s (%s)\n' "" "" "${ms}s" "$mv" "$msum"
    if [ "$mv" = CAUGHT ]; then mcaught=$((mcaught + 1)); else ok=0; fi
  fi
done
echo
echo "fuzz_l2: Foundry BASE $base; $caught / $total CAUGHT"
if [ "$USE_MEDUSA" = 1 ]; then echo "fuzz_l2: Medusa  BASE $mbase; $mcaught / $total CAUGHT"; fi
if src_clean; then
  echo "fuzz_l2: primary $SRC_REL clean (git diff empty)"
else
  echo "fuzz_l2: $SRC_REL of the primary checkout is not clean" >&2
  ok=0
fi
[ "$total" -gt 0 ] || ok=0
if [ "$ok" = 1 ]; then
  echo "fuzz_l2: GATE PASS"
  exit 0
fi
echo "fuzz_l2: GATE FAIL"
exit 1
