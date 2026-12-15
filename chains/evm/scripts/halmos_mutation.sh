#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Anti-vacuity gate for test/formal/HalmosInvariants.t.sol: applies 18 targeted mutants
# (H01..H18) of the production contracts, one at a time, each in its own temporary copy of
# chains/evm (the working tree is never modified), and runs the halmos check that the
# mutant targets. A mutant is CAUGHT when that check reports a counterexample ([FAIL]),
# SURVIVED when it passes, and BUILD-ERR when the mutation text is not found exactly once,
# the build fails, or halmos ends without a verdict (error or timeout).
#
# Gate: 18 / 18 CAUGHT, 0 SURVIVED, 0 BUILD-ERR (exit 0); anything else exits 1.
#
# Usage (from anywhere): HALMOS_PYTHON=<venv>/bin/python bash chains/evm/scripts/halmos_mutation.sh [-j N] [IDS...]
#   HALMOS_PYTHON  interpreter with halmos 0.3.x installed (default: python3)
#   -j N           mutants run in parallel (default 3; each runs its own via_ir build)
#   IDS            optional subset, e.g. H01 H07
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PY="${HALMOS_PYTHON:-python3}"
JOBS=3
if [ "${1:-}" = "-j" ]; then
  JOBS="$2"
  shift 2
fi
"$PY" -I -c 'import halmos' 2>/dev/null || {
  echo "halmos_mutation: $PY cannot import halmos (set HALMOS_PYTHON)"
  exit 2
}
command -v forge >/dev/null || {
  echo "halmos_mutation: forge not on PATH"
  exit 2
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# id|file (under src/)|check|description
MUTANTS=(
  "H01|pool/PoolCore.sol|check_pool_root_ring_same_second_and_tvl_cap|EVM-P2-1 reverted: same-second insert overwrites the ring slot"
  "H02|pool/PoolCore.sol|check_pool_root_ring_same_second_and_tvl_cap|TVL cap applied to withdrawals (new_tvl > tracked guard dropped)"
  "H03|pool/PoolCore.sol|check_pool_root_ring_same_second_and_tvl_cap|TVL ramp off by one: uncapped only after 7_776_000 s"
  "H04|escrow/EscrowCoreSecp256k1.sol|check_escrow_secp_timelocks_cancel_and_fee|EVM-P2-2 F_CANCEL_BOB guard dropped from claim"
  "H05|escrow/EscrowCoreSecp256k1.sol|check_escrow_secp_timelocks_cancel_and_fee|MIN_CLAIM_WINDOW_S off by one (1_199)"
  "H06|escrow/EscrowCoreSecp256k1.sol|check_escrow_secp_timelocks_cancel_and_fee|deployer fee accrued on Refunded and Cancelled"
  "H07|escrow/EscrowCoreEd25519.sol|check_escrow_ed25519_timelocks_cancel_and_fee|MIN_REFUND_WINDOW_S off by one (86_399)"
  "H08|escrow/EscrowCoreEd25519.sol|check_escrow_ed25519_timelocks_cancel_and_fee|EVM-P2-2 F_CANCEL_ALICE guard dropped from setReady"
  "H09|escrow/EscrowCoreEd25519.sol|check_escrow_ed25519_timelocks_cancel_and_fee|punish window opens one second before t2"
  "H10|bond/ParnoteBond.sol|check_bond_unbonding_and_conservation|unbonding delay off by one (withdraw one second early)"
  "H11|rfq/ParnoteRfqRouter.sol|check_rfq_fee_and_nonce_bitmap|nonceBitmap bit mask collision (nonce & 0x7f)"
  "H12|rfq/ParnoteRfqRouter.sol|check_rfq_fee_and_nonce_bitmap|deployer fee rounded up instead of floor"
  "H13|escrow/EscrowCoreSecp256k1.sol|check_escrow_secp_timelocks_cancel_and_fee|T32-P2-1 F_CANCEL_BOB guard dropped from setReady"
  "H14|escrow/EscrowCoreEd25519.sol|check_escrow_ed25519_timelocks_cancel_and_fee|T32-P2-1 F_CANCEL_BOB guard dropped from setReady"
  "H15|pool/PoolCore.sol|check_pool_root_ring_same_second_and_tvl_cap|deposit E_TVL_CAP guard removed"
  "H16|escrow/EscrowCoreEd25519.sol|check_escrow_ed25519_timelocks_cancel_and_fee|S_left ignores STIPEND_DISBURSED (stipend paid twice)"
  "H17|rfq/ParnoteRfqRouter.sol|check_rfq_fee_and_nonce_bitmap|_feeMath reverts unconditionally (non-vacuity)"
  "H18|bond/ParnoteBond.sol|check_bond_unbonding_and_conservation|unbonding delay testnet on every chain id but 1 (Base 8453)"
)

# Applies mutant $1 to file $2 (exact text, exactly one occurrence) with Python, no regex.
mutate() {
  "$PY" -I - "$1" "$2" <<'PYEOF'
import sys
mid, path = sys.argv[1], sys.argv[2]
M = {
    "H01": ("            head = (head + 1) & (ROOT_HISTORY_LEN - 1);\n            lastTs = block.timestamp;\n",
            "            if (block.timestamp != lastTs) {\n                head = (head + 1) & (ROOT_HISTORY_LEN - 1);\n                lastTs = block.timestamp;\n            }\n"),
    "H02": ("if (newTvl > tracked && newTvl > _capAt(s)) revert PoolError(E_TVL_CAP);",
            "if (newTvl > _capAt(s)) revert PoolError(E_TVL_CAP);"),
    "H03": ("if (elapsed >= TVL_RAMP_S) return TVL_UNCAPPED;",
            "if (elapsed > TVL_RAMP_S) return TVL_UNCAPPED;"),
    "H04": ("if (w & 0xff != S_READY || (w >> 8) & F_CANCEL_BOB != 0) revert EscrowError(E_STATE);",
            "if (w & 0xff != S_READY) revert EscrowError(E_STATE);"),
    "H05": ("uint256 internal constant MIN_CLAIM_WINDOW_S = 1200;",
            "uint256 internal constant MIN_CLAIM_WINDOW_S = 1199;"),
    "H06": ("            winnerGwei = _payout(terms) + fee + sLeft;\n",
            "            winnerGwei = _payout(terms) + sLeft;\n            feeGwei = fee;\n"),
    "H07": ("uint256 internal constant MIN_REFUND_WINDOW_S = 86_400;",
            "uint256 internal constant MIN_REFUND_WINDOW_S = 86_399;"),
    "H08": ("if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);",
            "if (w & 0xff != S_OPEN || (w >> 8) & F_CANCEL_BOB != 0) revert EscrowError(E_STATE);"),
    "H09": ("if (block.timestamp < _t2(terms)) revert EscrowError(E_TOO_EARLY);",
            "if (block.timestamp + 1 < _t2(terms)) revert EscrowError(E_TOO_EARLY);"),
    "H10": ("if (block.timestamp < uint256(uint40(w1 >> 40)) + _delay()) revert BondError(E_UNBONDING);",
            "if (block.timestamp + 1 < uint256(uint40(w1 >> 40)) + _delay()) revert BondError(E_UNBONDING);"),
    "H11": ("uint256 mask = 1 << (nonce & 0xff);",
            "uint256 mask = 1 << (nonce & 0x7f);"),
    "H12": ("feeGwei = (uint256(nativeNetGwei) * DEPLOYER_FEE_BPS) / 10_000;",
            "feeGwei = (uint256(nativeNetGwei) * DEPLOYER_FEE_BPS + 9_999) / 10_000;"),
    "H13": ("if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);",
            "if (w & 0xff != S_OPEN || (w >> 8) & F_CANCEL_ALICE != 0) revert EscrowError(E_STATE);"),
    "H14": ("if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);",
            "if (w & 0xff != S_OPEN || (w >> 8) & F_CANCEL_ALICE != 0) revert EscrowError(E_STATE);"),
    "H15": ("            if (newTvl > tracked && newTvl > _capAt(s)) revert PoolError(E_TVL_CAP);\n",
            ""),
    "H16": ("uint256 sLeft = (w >> 8) & F_STIPEND_DISBURSED != 0 ? 0 : _stipend(terms);",
            "uint256 sLeft = st == S_CLAIMED ? 0 : _stipend(terms);"),
    "H17": ("        if (nativeNetGwei == 0) revert RfqError(E_BAD_AMOUNT);\n        feeGwei =",
            "        revert RfqError(E_BAD_AMOUNT);\n        feeGwei ="),
    "H18": ("        return (block.chainid == 11_155_111 || block.chainid == 84_532)\n            ? UNBONDING_DELAY_TESTNET_S\n            : UNBONDING_DELAY_MAINNET_S;\n",
            "        return block.chainid == 1 ? UNBONDING_DELAY_MAINNET_S : UNBONDING_DELAY_TESTNET_S;\n"),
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

# Runs one mutant in its own copy; writes "<id> <verdict>" to $WORK/<id>.verdict.
run_one() {
  local id="$1" file="$2" check="$3" dir="$WORK/$1" verdict
  mkdir -p "$dir/test"
  cp -R "$HERE/src" "$HERE/script" "$HERE/scripts" "$dir/"
  cp -R "$HERE/test/formal" "$HERE/test/harness" "$dir/test/"
  cp "$HERE/foundry.toml" "$HERE/halmos.toml" "$dir/"
  ln -s "$HERE/lib" "$dir/lib"
  if ! mutate "$id" "$dir/src/$file" >"$dir/mutate.log" 2>&1; then
    echo "$id BUILD-ERR" >"$WORK/$id.verdict"
    return
  fi
  if (cd "$dir" && "$PY" -I scripts/halmos_run.py --contract HalmosInvariants --function "$check" \
    --no-status --early-exit >"$dir/halmos.log" 2>&1); then :; fi
  if grep -q '\[FAIL\]' "$dir/halmos.log"; then
    verdict=CAUGHT
  elif grep -q '\[PASS\]' "$dir/halmos.log"; then
    verdict=SURVIVED
  else
    verdict=BUILD-ERR
  fi
  echo "$id $verdict" >"$WORK/$id.verdict"
  if [ "$verdict" = BUILD-ERR ]; then tail -n 20 "$dir/halmos.log" >"$WORK/$id.err" || true; fi
}

SELECTED=("$@")
running=0
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id file check _ <<<"$m"
  if [ "${#SELECTED[@]}" -gt 0 ] && [[ ! " ${SELECTED[*]} " =~ " $id " ]]; then continue; fi
  run_one "$id" "$file" "$check" &
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then
    wait -n
    running=$((running - 1))
  fi
done
wait

caught=0
survived=0
builderr=0
total=0
printf '\n%-4s  %-9s  %-46s  %s\n' ID VERDICT CHECK MUTANT
for m in "${MUTANTS[@]}"; do
  IFS='|' read -r id _ check desc <<<"$m"
  [ -f "$WORK/$id.verdict" ] || continue
  v="$(cut -d' ' -f2 "$WORK/$id.verdict")"
  printf '%-4s  %-9s  %-46s  %s\n' "$id" "$v" "$check" "$desc"
  total=$((total + 1))
  case "$v" in
    CAUGHT) caught=$((caught + 1)) ;;
    SURVIVED) survived=$((survived + 1)) ;;
    *)
      builderr=$((builderr + 1))
      sed 's/^/      /' "$WORK/$id.err" 2>/dev/null || true
      ;;
  esac
done
echo
echo "halmos_mutation: $caught / $total CAUGHT, $survived SURVIVED, $builderr BUILD-ERR"
[ "$total" -eq "${#MUTANTS[@]}" ] || [ "${#SELECTED[@]}" -gt 0 ] || exit 1
[ "$caught" -eq "$total" ] && [ "$survived" -eq 0 ] && [ "$builderr" -eq 0 ]
