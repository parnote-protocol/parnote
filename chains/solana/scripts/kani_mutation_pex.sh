#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 5 PEX anti-vacuity gate: proof mutation testing of the 8 PEX Kani
# harnesses (scripts/kani_pex.sh). The ed25519 mutants live in
# scripts/kani_mutation.sh.
#
# Each mutant injects one known invariant violation into a private copy of the
# sources (the working tree is never modified), runs the Kani harness (or, for
# `test:<name>`, the exhaustive host test) that owns the invariant, and passes
# only if that check FAILS on the intended property (one of Kani's `Failed
# Checks` contains the mutant's expected substring). SURVIVED, WRONG-KILL,
# UNWIND, BUILD-ERR, OOM and TIMEOUT all fail the gate. Every run first asks
# for a concrete counterexample (`--concrete-playback=print`) and falls back
# to a run without playback if the playback trace processing hits the cap.
#
# Every cargo kani / cargo test run is confined by the mandatory OOM guard:
#   systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 timeout 600s ...
# (fallback without systemd-run: ulimit -v 16777216; timeout 600s ...).
#
# Usage: scripts/kani_mutation_pex.sh [P01 P07 ...]
# Logs: target/kani-logs-pex/mutants/<ID>.log and summary.txt.
# Requires kani-verifier 0.68.0.

set -euo pipefail
cd "$(dirname "$0")/.."
WS="$(pwd)"

LOGS="${KANI_LOGS:-target/kani-logs-pex}/mutants"
mkdir -p "${LOGS}"
LOGS="$(cd "${LOGS}" && pwd)"
TARGET_DIR="${WS}/target/kani-mutants-pex"
MEM_MAX="${KANI_MEM_MAX:-16G}"
NO_PLAYBACK="${KANI_NO_PLAYBACK-kani_bond_layout_and_adapter_preimage kani_secp_layouts_shrink_and_low_s}"
TIME_MAX="${KANI_TIME_MAX:-600s}"

# Runs a command inside a memory-capped user scope when possible.
capped() {
    if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -q true >/dev/null 2>&1; then
        systemd-run --user --scope -q -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 timeout "${TIME_MAX}" "$@"
    else
        (ulimit -v 16777216; timeout "${TIME_MAX}" "$@")
    fi
}

BOND="parnote-bond devnet"
SECP="parnote-escrow-secp256k1 devnet"

# ID | package features | harness or test:<name> | file | original fragment | mutated fragment | expected failed-check substring | injected bug
# Fragments may span lines with a literal \n; `\|` and `\&` escape `|` and `&`.
MUTANTS=(
    "P01|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|if self.state != BondStatus::Active {|if false \&\& self.state != BondStatus::Active {|before.state == BondStatus::Active|request_unlock outside Active"
    "P02|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs| \|\| new_hot == \&self.hot_pubkey {| {|rotate to the same hot key|rotate to the same hot key"
    "P03|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|        if self.state == BondStatus::Unlocking {\n            return Err(BondError::InvalidState);\n        }\n        if authority|        if false \&\& self.state == BondStatus::Unlocking {\n            return Err(BondError::InvalidState);\n        }\n        if authority|update_descriptor while Unlocking|allow update_descriptor while Unlocking"
    "P04|${BOND}|kani_bond_withdraw_check_iff|parnote-bond/src/state.rs|if slot < self.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS) {|if slot < self.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS - 1) {|withdraw_check iff|shorten the unbonding delay by 1 slot"
    "P05|${BOND}|kani_bond_withdraw_check_iff|parnote-bond/src/state.rs|if first_is_pda \|\| c.rent_recipient_is_bond_pda {|if first_is_pda {|withdraw_check iff|drop the rent_recipient alias check"
    "P07|${BOND}|kani_bond_withdraw_check_iff|parnote-bond/src/state.rs|                \|\| public_in != self.bonded_lamports\n||withdraw_check iff|drop public_in == bonded_lamports"
    "P08|${BOND}|kani_bond_withdraw_conservation_and_zero_dust|parnote-bond/src/state.rs|let swept = ledger.vault_lamports();|let swept = ledger.vault_lamports().saturating_sub(1);|the vault must end at 0 lamports|leave 1 lamport in vault_pda"
    "P10|${BOND}|kani_bond_layout_and_adapter_preimage|parnote-bond/src/layout.rs|    if d[RESERVED_0..BONDED_LAMPORTS].iter().any(\|\&b\| b != 0) {|    if false {|accepted a non-canonical layout|accept a non-zero _reserved0"
    "P12|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/state.rs|self.status == Status::Ready \&\& now < self.t_claim_deadline|self.status == Status::Ready \&\& now <= self.t_claim_deadline|claim and refund(u_a) overlap|allow claim at now == t_claim_deadline"
    "P13|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/state.rs|now >= self.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S)|now >= self.t_target_refund|before.t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S)|secretless refund without the 1 h margin"
    "P14|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/constants.rs|pub const MIN_TARGET_REFUND_GAP_S: i64 = 86_400;|pub const MIN_TARGET_REFUND_GAP_S: i64 = 86_399;|window guards|shorten the target refund gap to 86,399 s"
    "P15|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/state.rs|        if !window_open {|        if false \&\& !window_open {|before.status.is_live()|refund outside its window, terminal statuses included"
    "P16|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/state.rs|            \&\& !bob_unpayable\n            \&\& (bob_lamports|            \&\& true\n            \&\& (bob_lamports|stipend to an unpayable bob_claim_auth|disburse claim_stipend to an unpayable bob_claim_auth"
    "P17|${SECP}|kani_secp_settlement_zero_dust_and_fee|parnote-escrow-secp256k1/src/state.rs|let deployer_fee_paid = self.status == Status::Claimed|let deployer_fee_paid = self.status != Status::Open|out.deployer_fee_paid == paid|pay the deployer fee on Refunded and Cancelled"
    "P18|${SECP}|kani_secp_settlement_zero_dust_and_fee|parnote-escrow-secp256k1/src/state.rs|let swept = ledger.vault_lamports();|let swept = ledger.vault_lamports().saturating_sub(1);|zero-dust settlement|leave 1 lamport in escrow_vault"
    "P19|${SECP}|kani_secp_settlement_zero_dust_and_fee|parnote-escrow-secp256k1/src/state.rs|Status::Claimed => (self.u_b, self.alice_salt),|Status::Claimed => (self.u_a, self.alice_salt),|st.counterparty_u == e.u_b|wrong counterparty_U in the settled layout"
    "P20|${SECP}|kani_secp_mul_mod_n_compositional|parnote-escrow-secp256k1/src/curve.rs|if carry != 0 \|\| ge_256(lo, \&N_LIMBS) {|if ge_256(lo, \&N_LIMBS) {|r != lo|drop the 257th-bit carry before the conditional subtraction"
    "P21|${SECP}|kani_secp_layouts_shrink_and_low_s|parnote-escrow-secp256k1/src/curve.rs|if !lt_be(\&HALF_N_BE, sig_s) {|if lt_be(sig_s, \&HALF_N_BE) {|call_s in 1..=N/2|flip sig_s == N/2 to v = 1 (high-S at the boundary)"
    "P22|${SECP}|kani_secp_layouts_shrink_and_low_s|parnote-escrow-secp256k1/src/layout.rs|    if !zero(\&d[PAD0..TERMS_HASH]) \|\| !zero(\&d[PAD1..ALICE_SALT]) \|\| !zero(\&d[RESERVED..]) {|    if !zero(\&d[PAD0..TERMS_HASH]) \|\| !zero(\&d[PAD1..ALICE_SALT]) {|non-canonical full layout accepted|accept a non-zero full-layout _reserved"
    "P24|${BOND}|kani_bond_layout_and_adapter_preimage|parnote-bond/src/layout.rs|    if !bond_amount_ok(bonded_lamports) {\n        return None;|    if false {\n        return None;|decoded bond amount off the grid|accept an off-grid bonded_lamports in a stored layout"
    "P25|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|    if !bond_amount_ok(bonded_lamports) {\n        return Err(BondError::InvalidBondAmount);|    if false {\n        return Err(BondError::InvalidBondAmount);|create accepts an off-grid amount|create_bond accepts any bonded_lamports"
    "P23|${SECP}|test:secp_fee_exhaustive|parnote-escrow-secp256k1/src/state.rs|((payout_amount as u128 * bps as u128) / 10_000) as u64|((payout_amount as u128 * bps as u128) / 9_999) as u64|exhaustive fee mismatch|deployer_fee divides by 9,999"
    "P26|${SECP}|kani_secp_settlement_zero_dust_and_fee|parnote-escrow-secp256k1/src/state.rs|if acc.deployer_fee_recipient_is_escrow_pda {|if false \&\& acc.deployer_fee_recipient_is_escrow_pda {|deployer_fee_recipient aliases an escrow PDA|drop the deployer_fee_recipient escrow-PDA alias check"
    "P27|${SECP}|kani_secp_disjoint_windows_and_monotonicity|parnote-escrow-secp256k1/src/state.rs|        if !self.can_claim(now) {\n            return Err(if self.status == Status::Ready {|        if !self.can_claim(now) \|\| now >= self.t_ready_deadline {\n            return Err(if self.status == Status::Ready {|in-window claim rejected for a non-secret reason|re-introduce a non-window claim gate (the removed restart-gate pattern)"
    "P28|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|        check_onion(onion)?;\n        let rev|        check_onion(onion)?;\n        if assets == 0 {\n            return Err(BondError::InvalidAssetsBitmask);\n        }\n        let rev|update_descriptor rejected a valid descriptor|reject the assets == 0 soft-pause on update_descriptor"
    "P29|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|    check_onion(onion)\n}|    if _assets == 0 {\n        return Err(BondError::InvalidAssetsBitmask);\n    }\n    check_onion(onion)\n}|create rejected valid arguments|reject the assets == 0 soft-pause on create_bond"
    "P30|${BOND}|kani_bond_withdraw_check_iff|parnote-bond/src/state.rs|if first_is_pda \|\| c.rent_recipient_is_bond_pda {|if c.rent_recipient_is_bond_pda {|withdraw_check iff|drop the exit_recipient / pool fee_recipient alias check"
    "P31|${BOND}|kani_bond_withdraw_check_iff|parnote-bond/src/state.rs|                \|\| public_in != self.bonded_lamports\n|                \|\| public_in != self.bonded_lamports - 1\n|withdraw_check iff|re-introduce a 1-lamport fee deducted from public_in"
    "P32|${BOND}|kani_bond_withdraw_conservation_and_zero_dust|parnote-bond/src/state.rs|            ledger.deposit_to_pool(public_in)?;|            ledger.deposit_to_pool(public_in.saturating_sub(1))?;|withdraw_to_pool deposits exactly bonded_lamports|deposit 1 lamport less than bonded_lamports to the pool"
    "P33|${SECP}|kani_secp_settlement_zero_dust_and_fee|parnote-escrow-secp256k1/src/state.rs|            integrator_id: self.integrator_id,|            integrator_id: 0,|the shrink keeps integrator_id|drop integrator_id from the settled layout"
    "P34|${SECP}|kani_secp_layouts_shrink_and_low_s|parnote-escrow-secp256k1/src/state.rs|            integrator_id: t.integrator_id,|            integrator_id: 0,|integrator_id copied from the terms|create the state with integrator_id = 0 instead of the terms value"
    "P35|${SECP}|kani_secp_layouts_shrink_and_low_s|parnote-escrow-secp256k1/src/layout.rs|    if !zero(\&d[PAD0..TERMS_HASH]) \|\| !zero(\&d[PAD1..ALICE_SALT]) \|\| !zero(\&d[RESERVED..]) {|    if !zero(\&d[PAD0..TERMS_HASH]) \|\| !zero(\&d[PAD1..ALICE_SALT]) \|\| !zero(\&d[INTEGRATOR_ID..]) {|full round trip|zero-check integrator_id as reserved bytes (reject every non-zero integrator_id)"
    "P36|${BOND}|kani_bond_transitions_and_monotonicity|parnote-bond/src/state.rs|        self.unlock_requested_slot = 0;\n        self.funded_slot = slot;|        self.unlock_requested_slot = 0;\n        self.funded_slot = slot;\n        self.bonded_lamports = 0;|a transition changed bonded_lamports|cancel_unlock zeroes bonded_lamports"
)

# Captured first: `grep -q` closing the pipe early would fail it under pipefail.
found="$(cargo kani --version 2>&1 || true)"
if ! grep -q 'Kani Rust Verifier 0.68.0' <<<"${found}"; then
    echo "FAIL: kani-verifier 0.68.0 is required"
    exit 1
fi

# A private copy of the sources, laid out as in the repository (the workspace
# resolves ../../spec/ref-state-machine as a path dependency).
SANDBOX="$(mktemp -d)"
trap 'rm -rf "${SANDBOX}"' EXIT
tar -C ../.. --exclude=target -cf - chains/solana spec/ref-state-machine spec/ref-state-machine-pex | tar -C "${SANDBOX}" -xf -
COPY="${SANDBOX}/chains/solana"

# Replaces exactly one occurrence of a fragment (fails on zero or several).
mutate() { # <file> <old> <new>
    python3 -I - "$@" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].replace("\\n", "\n"), sys.argv[3].replace("\\n", "\n")
src = open(path, encoding="utf-8").read()
n = src.count(old)
if n != 1:
    sys.exit(f"mutation fragment occurs {n} times in {path}: {old!r}")
open(path, "w", encoding="utf-8").write(src.replace(old, new, 1))
PY
}

unescape() { sed -e 's/\\&/\&/g' -e 's/\\|/|/g' <<<"$1"; }

selected=0
caught=0
with_playback=0
# Always start a fresh summary so stale prior-run verdicts can never pollute
# the aggregate count.
SUMMARY_FILE="${LOGS}/summary.txt"
if [[ $# -gt 0 ]]; then
    SUMMARY_FILE="${LOGS}/summary-partial.txt"
fi
HEAD_REV="$(git -C "${WS}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
printf '# kani_mutation_pex run head=%s args=%s\n' "${HEAD_REV}" "${*:-ALL}" >"${SUMMARY_FILE}"
for entry in "${MUTANTS[@]}"; do
    # Split on unescaped `|` only.
    mapfile -t f < <(python3 -I -c '
import re, sys
for part in re.split(r"(?<!\\)\|", sys.argv[1]):
    print(part)
' "${entry}")
    id="${f[0]}"
    read -r pkg feat <<<"${f[1]}"
    harness="${f[2]}"
    file="${f[3]}"
    old="$(unescape "${f[4]}")"
    new="$(unescape "${f[5]}")"
    expected="$(unescape "${f[6]}")"
    bug="${f[7]}"
    if [[ $# -gt 0 ]] && [[ " $* " != *" ${id} "* ]]; then
        continue
    fi
    selected=$((selected + 1))
    log="${LOGS}/${id}.log"
    printf '\n== %s: %s (%s)\n' "${id}" "${bug}" "${harness}"
    cp "${WS}/${file}" "${COPY}/${file}"
    mutate "${COPY}/${file}" "${old}" "${new}"
    {
        echo "mutant: ${id}"
        echo "bug: ${bug}"
        echo "file: ${file}"
        echo "harness: ${harness}"
        echo "expected: ${expected}"
        echo "--- diff"
        diff -u "${WS}/${file}" "${COPY}/${file}" || true
        echo "--- run"
    } >"${log}"
    kani_run() { # <extra cargo kani args...>
        (cd "${COPY}" && export CARGO_TARGET_DIR="${TARGET_DIR}" && capped cargo kani -p "${pkg}" --features "${feat}" \
            --harness "kani_proofs::${harness}" --exact -Z stubbing "$@") >>"${log}" 2>&1
    }
    set +e
    if [[ "${harness}" == test:* ]]; then
        (cd "${COPY}" && export CARGO_TARGET_DIR="${TARGET_DIR}" && capped cargo test --release -p "${pkg}" --features "${feat}" \
            --test "${harness#test:}") >>"${log}" 2>&1
        rc=$?
        playback=test
    elif [[ " ${NO_PLAYBACK} " == *" ${harness} "* ]]; then
        echo "--- (no concrete playback attempt: ${harness} is in KANI_NO_PLAYBACK)" >>"${log}"
        kani_run
        rc=$?
        playback=no
    else
        kani_run -Z concrete-playback --concrete-playback=print
        rc=$?
        playback=yes
    fi
    if [[ "${playback}" == yes ]] && ! grep -qE '^VERIFICATION:- (FAILED|SUCCESSFUL)' "${log}" && ! grep -qE '^error(\[|:)' "${log}"; then
        # Killed by the memory cap while processing the playback traces.
        echo "--- cargo kani (no concrete playback: the playback run exceeded MemoryMax=${MEM_MAX}, rc=${rc})" >>"${log}"
        kani_run
        rc=$?
        playback=no
    fi
    set -e
    cp "${WS}/${file}" "${COPY}/${file}"

    failed_checks="$(grep -E '^Failed Checks:' "${log}" | sed -E 's/^Failed Checks: //' | sort -u | head -3 | tr '\n' ' ' || true)"
    if [[ "${playback}" == test ]]; then
        if [[ ${rc} -ne 0 ]] && grep -q '^test result: FAILED' "${log}" && grep -qF -- "${expected}" "${log}"; then
            caught=$((caught + 1))
            line="CAUGHT-TEST ${id}  ${harness}  ${bug}  [${expected}]"
        elif grep -qE '^error(\[|:)' "${log}"; then
            line="BUILD-ERR ${id}  ${harness}  ${bug}"
        elif [[ ${rc} -ne 0 ]]; then
            line="WRONG-KILL ${id}  ${harness}  ${bug}  (expected: ${expected})"
        else
            line="SURVIVED  ${id}  ${harness}  ${bug}"
        fi
    elif [[ ${rc} -eq 124 ]]; then
        line="TIMEOUT   ${id}  ${harness}  ${bug}  (no verdict within ${TIME_MAX})"
    elif ! grep -qE '^VERIFICATION:- (FAILED|SUCCESSFUL)' "${log}" && ! grep -qE '^error(\[|:)' "${log}"; then
        line="OOM       ${id}  ${harness}  ${bug}  (no verdict: killed at MemoryMax=${MEM_MAX}, rc=${rc})"
    elif grep -qE '^Failed Checks: unwinding assertion' "${log}"; then
        line="UNWIND    ${id}  ${harness}  ${bug}  [${failed_checks}]"
    elif [[ ${rc} -ne 0 ]] && grep -q '^VERIFICATION:- FAILED' "${log}"; then
        if grep -E '^Failed Checks:' "${log}" | grep -qF -- "${expected}"; then
            caught=$((caught + 1))
            if [[ "${playback}" == yes ]] && grep -q 'Concrete playback unit test' "${log}" && grep -q '#\[test\]' "${log}"; then
                with_playback=$((with_playback + 1))
                line="CAUGHT    ${id}  ${harness}  ${bug}  [${failed_checks}]"
            else
                line="CAUGHT-NP ${id}  ${harness}  ${bug}  [${failed_checks}]"
            fi
        else
            line="WRONG-KILL ${id}  ${harness}  ${bug}  [${failed_checks}] (expected: ${expected})"
        fi
    elif grep -qE '^error(\[|:)' "${log}"; then
        line="BUILD-ERR ${id}  ${harness}  ${bug}"
    else
        line="SURVIVED  ${id}  ${harness}  ${bug}"
    fi
    echo "${line}"
    echo "${line}" >>"${SUMMARY_FILE}"
done

if [[ "${selected}" -eq 0 ]]; then
    echo "FAIL: no mutant matches: $*"
    exit 1
fi
printf '\nthis run: %d of %d mutants caught (%d with a concrete playback test)\n' "${caught}" "${selected}" \
    "${with_playback}"

# Rewrite the summary strictly from this invocation's verdicts, with a
# recomputed footer (never merges stale prior-run verdicts).
python3 -I - "${SUMMARY_FILE}" "${HEAD_REV}" <<'PY'
import re, sys
path, head_rev = sys.argv[1], sys.argv[2]
records = {}
for line in open(path, encoding="utf-8"):
    m = re.match(r"^(CAUGHT-TEST|CAUGHT-NP|CAUGHT|SURVIVED|BUILD-ERR|UNWIND|WRONG-KILL|OOM|TIMEOUT)\s+(P\d+)\s", line)
    if m:
        records[m.group(2)] = (m.group(1), line.rstrip("\n"))
ids = sorted(records, key=lambda k: int(k[1:]))
caught = sum(1 for k in ids if records[k][0].startswith("CAUGHT"))
playback = sum(1 for k in ids if records[k][0] == "CAUGHT")
tests = sum(1 for k in ids if records[k][0] == "CAUGHT-TEST")
with open(path, "w", encoding="utf-8") as f:
    f.write(f"# kani_mutation_pex verified fresh against HEAD={head_rev}\n")
    for k in ids:
        f.write(records[k][1] + "\n")
    f.write(f"\n{caught} of {len(ids)} mutants caught ({playback} with a concrete playback test, "
            f"{tests} by an exhaustive test, {caught - playback - tests} without a printed playback test)\n")
print(open(path, encoding="utf-8").read().rstrip().splitlines()[-1])
PY
[[ "${caught}" -eq "${selected}" ]]
