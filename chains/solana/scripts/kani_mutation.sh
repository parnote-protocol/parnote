#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 2.3 anti-vacuity gate: proof mutation testing (run from anywhere).
#
# Each mutant injects one known invariant violation into a private copy of the
# sources (the working tree is never modified), runs the Kani harness (or, for
# `test:<name>`, the exhaustive host test) that owns the invariant, and passes
# only if that check FAILS on the intended property: one of Kani's
# `Failed Checks` (or the test output) must contain the mutant's expected
# substring. A mutant that still verifies (`SURVIVED`), that fails only on
# another property (`WRONG-KILL`), that fails an unwinding assertion
# (`UNWIND`, never counted as caught), that does not compile (`BUILD-ERR`),
# or whose run was killed by the memory cap before a verdict (`OOM`,
# inconclusive: rerun with a larger KANI_MEM_MAX) fails the gate.
#
# Every run first asks for a concrete counterexample
# (`--concrete-playback=print`). Each Kani run is confined to a memory-capped
# systemd user scope (KANI_MEM_MAX, default 16G) when systemd-run is
# available. If Kani's trace processing for playback exceeds the cap, the
# mutant is re-verified without playback and reported as caught without a
# playback test (`CAUGHT-NP`), so a memory limit can never hide a survivor.
# Harnesses listed in KANI_NO_PLAYBACK skip the playback attempt (default:
# the seven harnesses whose playback exceeded 16G on the 24 GiB Phase 2.3 host,
# measured with mutants M01, M02, M08 to M10, M16 to M18; set
# KANI_NO_PLAYBACK= to attempt playback everywhere, for example with
# KANI_MEM_MAX=64G on a larger machine).
#
# Usage:
#   scripts/kani_mutation.sh           all mutants, sequentially
#   scripts/kani_mutation.sh M03 M09   only the listed mutant IDs
#
# Logs: target/kani-logs/mutants/<ID>.log and target/kani-logs/mutants/summary.txt.
# The summary keeps the last record of every mutant ID (a run of selected
# mutants updates their records) and its footer is recomputed from those
# deduplicated records after every run.
# Requires kani-verifier 0.68.0 (see scripts/kani.sh).

set -euo pipefail
cd "$(dirname "$0")/.."
WS="$(pwd)"

LOGS="${KANI_LOGS:-target/kani-logs}/mutants"
mkdir -p "${LOGS}"
LOGS="$(cd "${LOGS}" && pwd)"
TARGET_DIR="${WS}/target/kani-mutants"
MEM_MAX="${KANI_MEM_MAX:-16G}"
NO_PLAYBACK="${KANI_NO_PLAYBACK-kani_pool_solvency_and_rent_floor kani_bn254_scalar_and_packing_bijection \
kani_root_history_4096 kani_terminal_exit_boundary kani_aliasing_flags_and_adapter_signer \
kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep kani_escrow_state_layouts_and_shrink}"

# Runs a command inside a memory-capped user scope when possible.
capped() {
    if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope -q true >/dev/null 2>&1; then
        systemd-run --user --scope -q -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 "$@"
    else
        "$@"
    fi
}

POOL="parnote-pool devnet-test-vk,devnet-test-id"
ESCROW="parnote-escrow-ed25519 devnet-test-id"

# ID | package features | harness or test:<name> | file | original fragment | mutated fragment | expected failed-check substring | injected bug
# Fragments may span lines with a literal \n.
MUTANTS=(
    "M01|${POOL}|kani_bn254_scalar_and_packing_bijection|parnote-pool/src/state.rs|if !all_canonical(&publics) {|if false \&\& !all_canonical(\&publics) {|Groth16 reached with a public input >= r|drop the canonical < r check (step 6)"
    "M02|${POOL}|kani_aliasing_flags_and_adapter_signer|parnote-pool/src/state.rs|if withdraw && input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 && !keys.recipient_is_signer {|if false \&\& withdraw {|keys.recipient_is_signer|drop the 0x02 recipient signer rule"
    "M03|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|self.status == Status::Ready && now < self.t_claim_deadline|self.status == Status::Ready \&\& now <= self.t_claim_deadline|!st.can_claim(tcd)|allow claim at now == t_claim_deadline"
    "M04|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/constants.rs|pub const MIN_REFUND_WINDOW_S: i64 = 86_400;|pub const MIN_REFUND_WINDOW_S: i64 = 86_399;|+ 86_400 <= st.t2|lower MIN_REFUND_WINDOW to 86,399 s"
    "M05|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/curve.rs|if !encoding_is_canonical(p) \|\| eq32(p, &IDENTITY) {|if !encoding_is_canonical(p) {|p != spec_identity()|remove P != O"
    "M06|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/curve.rs|y_is_canonical(p) && !is_negative_zero(p)|y_is_canonical(p)|!spec_negative_zero(\&p)|remove the -0 rule"
    "M07|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/state.rs|terms.s_a == g.neg(&terms.s_b) \|\| sum_is_identity {|terms.s_a == g.neg(\&terms.s_b) \|\| (sum_is_identity \&\& false) {|q != spec_identity()|remove S_a + S_b != O"
    "M08|${POOL}|kani_pool_solvency_and_rent_floor|parnote-pool/src/math.rs|if new_vault < new_tvl as u128 + vault_rent_floor as u128 {|if new_vault < new_tvl as u128 + (vault_rent_floor as u128) * 0 {|plan.new_tvl as u128 + floor|omit vault_rent_floor from the solvency check"
    "M09|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|let swept = ledger.vault_lamports();|let swept = ledger.vault_lamports().saturating_sub(1);|after[A_VAULT] == 0|leave 1 lamport in escrow_vault_pda"
    "M10|${POOL}|kani_aliasing_flags_and_adapter_signer|parnote-pool/src/state.rs|    if keys.is_own(keys.payer)|    if false \&\& keys.is_own(keys.payer)|Err(PoolError::ForbiddenAlias)|drop the pool ForbiddenAlias rule"
    "M11|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|                if pool_fee_recipient_is_escrow_pda {|                if false \&\& pool_fee_recipient_is_escrow_pda {|pool_fee_recipient_id >= 2|drop the settle_to_pool fee_recipient ForbiddenAlias"
    "M12|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|if req.pool_fee_recipient_is_escrow_pda {|if false \&\& req.pool_fee_recipient_is_escrow_pda {|fc.is_ok() ==|drop the fund_swap_from_pool fee_recipient ForbiddenAlias"
    "M13|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|if acc.fee_payer_is_escrow_pda {|if false \&\& acc.fee_payer_is_escrow_pda {|fee_payer_id >= 2|drop the settlement fee_payer ForbiddenAlias"
    "M14|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|                if destination_is_escrow_pda {|                if false \&\& destination_is_escrow_pda {|dest_id >= 2|drop the settle_public destination ForbiddenAlias"
    "M15|${POOL}|kani_tvl_ramp_unix_timestamp|parnote-pool/src/math.rs|new_tvl <= tracked_tvl \|\| new_tvl <= tvl_cap(deploy_ts, now_ts)|(new_tvl <= tracked_tvl \&\& false) \|\| new_tvl <= tvl_cap(deploy_ts, now_ts)|assertion failed: allows|enforce the TVL cap on withdrawals too"
    "M16|${POOL}|kani_root_history_4096|parnote-pool/src/state.rs|if idx >= ROOT_HISTORY_LEN \|\| *input.root == [0u8; 32] \|\||if idx >= ROOT_HISTORY_LEN \|\||*input.root != [0u8; 32]|accept a zero root"
    "M17|${POOL}|kani_terminal_exit_boundary|parnote-pool/src/math.rs|let terminal = next_leaf_index == crate::constants::TREE_CAPACITY;|let terminal = next_leaf_index >= crate::constants::TREE_CAPACITY - 2;|r == if !z0 \&\& !z1|terminal exit one pair early"
    "M18|${ESCROW}|kani_escrow_state_layouts_and_shrink|parnote-escrow-ed25519/src/state.rs|Status::Claimed => (self.alice_salt, self.u_b, self.s_b),|Status::Claimed => (self.alice_salt, self.u_b, self.s_a),|slice32(\&settled, 184) == cs|wrong counterparty_S in the settled layout"
    "M19|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/constants.rs|pub const RETENTION_S: i64 = 2_592_000;|pub const RETENTION_S: i64 = 2_591_999;|close.is_ok() ==|shorten the settled-state retention by 1 s"
    "M20|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|let deployer_fee_paid = self.status == Status::Claimed|let deployer_fee_paid = self.status != Status::Open|out.deployer_fee_paid == fee_due|pay the deployer fee on non-Claimed settlements"
    "M21|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/constants.rs|pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;|pub const MIN_CLAIM_WINDOW_S: i64 = 1_199;|claim_window as i64 >= 1_200|lower MIN_CLAIM_WINDOW to 1,199 s"
    "M22|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|vault_lamports: u64) -> Result<(), EscrowError> {\n        if self.status != Status::Unfunded {|vault_lamports: u64) -> Result<(), EscrowError> {\n        if false \&\& self.status != Status::Unfunded {|fund_finish outside Unfunded|drop the fund_finish status guard (O-1)"
    "M23|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|Some(p) if p == *big => Ok(()),|Some(_) => Ok(()),|mul_base(\&s) == Some(live.s_|accept a reveal without s * G == S_x"
    "M24|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|Self::check_reveal(g, s_a, \&self.s_a)?;|let _ = g;|g.mul_base(\&s) == Some(live.s_a)|refund without the reveal check"
    "M25|${POOL}|kani_aliasing_flags_and_adapter_signer|parnote-pool/src/state.rs|if input.nf_0 == input.nf_1 {|if false \&\& input.nf_0 == input.nf_1 {|duplicate nullifiers reached step 9|accept duplicate nullifiers (step 7)"
    "M26|${ESCROW}|test:deployer_fee_exhaustive|parnote-escrow-ed25519/src/state.rs|    ((payout_amount as u128 * bps as u128) / 10_000) as u64|    ((payout_amount as u128 * bps as u128) / 9_999) as u64|exhaustive fee mismatch|deployer_fee divides by 9,999"
    "M27|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|        if self.status == Status::Claimed\n            && self.deployer_fee > 0|        if true\n            \&\& self.deployer_fee > 0|dfr writability must not gate|require writable deployer_fee_recipient on non-Claimed settlements"
    "M28|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|            && !acc.deployer_fee_recipient_unpayable|            \&\& false|payable Claimed fee must reject read-only deployer_fee_recipient|allow fee dodging on payable deployer_fee_recipient via read-only meta"
    "M29|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|            && !ledger.deployer_fee_recipient_unpayable()|            \&\& true|attempted transfer to unpayable deployer_fee_recipient|attempt deployer fee transfer to unpayable deployer_fee_recipient"
    "M30|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|        self.stipend_disbursed = disburse;|        self.stipend_disbursed = true;|stipend_disbursed must match disburse predicate|set stipend_disbursed = true even when stipend was not disbursed"
    "M31|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|            && !bob_unpayable|            \&\& true|stipend must not be disbursed to unpayable bob_claim_auth|disburse claim_stipend to unpayable bob_claim_auth"
    "M32|${POOL}|kani_tvl_ramp_unix_timestamp|parnote-pool/src/state.rs|!state.reserved_is_zero()|!true|PoolState header must reject invalid kind, version, or non-zero reserved bytes|accept PoolState with non-zero reserved padding bytes"
    "M33|${ESCROW}|kani_escrow_post_restart_anti_deadlock_and_safety|parnote-escrow-ed25519/src/constants.rs|pub const RESTART_PUNISH_GRACE_SLOTS: u64 = 216_000;|pub const RESTART_PUNISH_GRACE_SLOTS: u64 = 215_999;|punish must be blocked during restart grace|shorten post-restart punish grace by 1 slot"
    "M34|${ESCROW}|kani_escrow_post_restart_anti_deadlock_and_safety|parnote-escrow-ed25519/src/state.rs|(self.status == Status::Ready && self.t_claim_deadline <= now)|(self.status == Status::Ready \&\& self.t_claim_deadline <= now \&\& now < self.t2)|refund must remain enabled during post-restart grace|re-introduce now < t2 upper bound on Ready refund"
    "M35|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|if acc.deployer_fee_recipient_is_escrow_pda {|if false \&\& acc.deployer_fee_recipient_is_escrow_pda {|deployer_fee_recipient aliases an escrow PDA|drop the deployer_fee_recipient escrow-PDA alias check"
    "M36|${ESCROW}|kani_escrow_state_layouts_and_shrink|parnote-escrow-ed25519/src/state.rs|            integrator_id: self.integrator_id,|            integrator_id: 0,|the shrink keeps integrator_id|drop integrator_id from the settled layout"
    "M37|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/state.rs|            integrator_id: terms.integrator_id,|            integrator_id: 0,|integrator_id copied from the terms|create the state with integrator_id = 0 instead of the terms value"
    "M38|${ESCROW}|kani_escrow_state_layouts_and_shrink|parnote-escrow-ed25519/src/layout.rs|    if d[RESERVED_0..TERMS_HASH].iter().any(\|b\| *b != 0) {|    if d[RESERVED_0..TERMS_HASH].iter().any(\|b\| *b != 0) \|\| d[INTEGRATOR_ID..T_CLAIM_DEADLINE].iter().any(\|b\| *b != 0) {|decode_full(\&full) == Some(st)|zero-check integrator_id as reserved bytes (reject every non-zero integrator_id)"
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
# A full run starts a new summary; a run of selected mutants appends to it.
if [[ $# -eq 0 ]]; then
    : >"${LOGS}/summary.txt"
fi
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
        (cd "${COPY}" && export CARGO_TARGET_DIR="${TARGET_DIR}" && capped cargo test -p "${pkg}" --features "${feat}" \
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
    echo "${line}" >>"${LOGS}/summary.txt"
done

if [[ "${selected}" -eq 0 ]]; then
    echo "FAIL: no mutant matches: $*"
    exit 1
fi
printf '\nthis run: %d of %d mutants caught (%d with a concrete playback test)\n' "${caught}" "${selected}" \
    "${with_playback}"

# Rewrite the summary from the last record of every mutant ID, with a
# recomputed footer.
python3 -I - "${LOGS}/summary.txt" <<'PY'
import re, sys
path = sys.argv[1]
records = {}
for line in open(path, encoding="utf-8"):
    m = re.match(r"^(CAUGHT-TEST|CAUGHT-NP|CAUGHT|SURVIVED|BUILD-ERR|UNWIND|WRONG-KILL|OOM)\s+(M\d+)\s", line)
    if m:
        records[m.group(2)] = (m.group(1), line.rstrip("\n"))
ids = sorted(records, key=lambda k: int(k[1:]))
caught = sum(1 for k in ids if records[k][0].startswith("CAUGHT"))
playback = sum(1 for k in ids if records[k][0] == "CAUGHT")
tests = sum(1 for k in ids if records[k][0] == "CAUGHT-TEST")
with open(path, "w", encoding="utf-8") as f:
    for k in ids:
        f.write(records[k][1] + "\n")
    f.write(f"\n{caught} of {len(ids)} mutants caught ({playback} with a concrete playback test, "
            f"{tests} by an exhaustive test, {caught - playback - tests} without a printed playback test)\n")
print(open(path, encoding="utf-8").read().rstrip().splitlines()[-1])
PY
[[ "${caught}" -eq "${selected}" ]]
