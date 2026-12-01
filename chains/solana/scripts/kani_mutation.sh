#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Phase 2.3 anti-vacuity gate: proof mutation testing (run from anywhere).
#
# Each mutant injects one known invariant violation into a private copy of the
# sources (the working tree is never modified), runs the Kani harness that
# owns the invariant, and passes only if that harness FAILS. A mutant that
# still verifies, or that does not compile, fails the gate.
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

POOL="parnote-pool devnet-test-vk"
ESCROW="parnote-escrow-ed25519 devnet-test-id"

# ID | package features | harness | file | original line fragment | mutated fragment | injected bug
MUTANTS=(
    "M01|${POOL}|kani_bn254_scalar_and_packing_bijection|parnote-pool/src/state.rs|if !all_canonical(&publics) {|if false \&\& !all_canonical(\&publics) {|drop the canonical < r check (step 6)"
    "M02|${POOL}|kani_aliasing_flags_and_adapter_signer|parnote-pool/src/state.rs|if withdraw && input.flags & FLAG_HAS_ADAPTER_DATA_HASH != 0 && !keys.recipient_is_signer {|if false \&\& withdraw {|drop the 0x02 recipient signer rule"
    "M03|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/state.rs|self.status == Status::Ready && now < self.t_claim_deadline|self.status == Status::Ready \&\& now <= self.t_claim_deadline|allow claim at now == t_claim_deadline"
    "M04|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/constants.rs|pub const MIN_REFUND_WINDOW_S: i64 = 7_200;|pub const MIN_REFUND_WINDOW_S: i64 = 7_199;|lower MIN_REFUND_WINDOW to 7,199 s"
    "M05|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/curve.rs|if !encoding_is_canonical(p) \|\| eq32(p, &IDENTITY) {|if !encoding_is_canonical(p) {|remove P != O"
    "M06|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/curve.rs|y_is_canonical(p) && !is_negative_zero(p)|y_is_canonical(p)|remove the -0 rule"
    "M07|${ESCROW}|kani_ed25519_scalar_and_canonical_point_checks|parnote-escrow-ed25519/src/state.rs|terms.s_a == g.neg(&terms.s_b) \|\| sum_is_identity {|terms.s_a == g.neg(\&terms.s_b) \|\| (sum_is_identity \&\& false) {|remove S_a + S_b != O"
    "M08|${POOL}|kani_pool_solvency_and_rent_floor|parnote-pool/src/math.rs|if new_vault < new_tvl as u128 + vault_rent_floor as u128 {|if new_vault < new_tvl as u128 + (vault_rent_floor as u128) * 0 {|omit vault_rent_floor from the solvency check"
    "M09|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|let swept = ledger.vault_lamports();|let swept = ledger.vault_lamports().saturating_sub(1);|leave 1 lamport in escrow_vault_pda"
    "M10|${POOL}|kani_aliasing_flags_and_adapter_signer|parnote-pool/src/state.rs|    if keys.is_own(keys.payer)|    if false \&\& keys.is_own(keys.payer)|drop the pool ForbiddenAlias rule"
    "M11|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|                if pool_fee_recipient_is_escrow_pda {|                if false \&\& pool_fee_recipient_is_escrow_pda {|drop the settle_to_pool fee_recipient ForbiddenAlias"
    "M12|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|if req.pool_fee_recipient_is_escrow_pda {|if false \&\& req.pool_fee_recipient_is_escrow_pda {|drop the fund_swap_from_pool fee_recipient ForbiddenAlias"
    "M13|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|if acc.fee_payer_is_escrow_pda {|if false \&\& acc.fee_payer_is_escrow_pda {|drop the settlement fee_payer ForbiddenAlias"
    "M14|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|                if destination_is_escrow_pda {|                if false \&\& destination_is_escrow_pda {|drop the settle_public destination ForbiddenAlias"
    "M15|${POOL}|kani_tvl_ramp_unix_timestamp|parnote-pool/src/math.rs|new_tvl <= tracked_tvl \|\| new_tvl <= tvl_cap(deploy_ts, now_ts)|(new_tvl <= tracked_tvl \&\& false) \|\| new_tvl <= tvl_cap(deploy_ts, now_ts)|enforce the TVL cap on withdrawals too"
    "M16|${POOL}|kani_root_history_4096|parnote-pool/src/state.rs|if idx >= ROOT_HISTORY_LEN \|\| *input.root == [0u8; 32] \|\||if idx >= ROOT_HISTORY_LEN \|\||accept a zero root"
    "M17|${POOL}|kani_terminal_exit_boundary|parnote-pool/src/math.rs|let terminal = next_leaf_index == crate::constants::TREE_CAPACITY;|let terminal = next_leaf_index >= crate::constants::TREE_CAPACITY - 2;|terminal exit one pair early"
    "M18|${ESCROW}|kani_escrow_state_layouts_and_shrink|parnote-escrow-ed25519/src/state.rs|Status::Claimed => (self.alice_salt, self.u_b, self.s_b),|Status::Claimed => (self.alice_salt, self.u_b, self.s_a),|wrong counterparty_S in the settled layout"
    "M19|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/constants.rs|pub const RETENTION_S: i64 = 2_592_000;|pub const RETENTION_S: i64 = 2_591_999;|shorten the settled-state retention by 1 s"
    "M20|${ESCROW}|kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep|parnote-escrow-ed25519/src/state.rs|let deployer_fee_paid = self.status == Status::Claimed|let deployer_fee_paid = self.status != Status::Open|pay the deployer fee on non-Claimed settlements"
    "M21|${ESCROW}|kani_escrow_disjoint_windows_and_monotonicity|parnote-escrow-ed25519/src/constants.rs|pub const MIN_CLAIM_WINDOW_S: i64 = 1_200;|pub const MIN_CLAIM_WINDOW_S: i64 = 1_199;|lower MIN_CLAIM_WINDOW to 1,199 s"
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
tar -C ../.. --exclude=target -cf - chains/solana spec/ref-state-machine | tar -C "${SANDBOX}" -xf -
COPY="${SANDBOX}/chains/solana"

# Replaces exactly one occurrence of a fragment (fails on zero or several).
mutate() { # <file> <old> <new>
    python3 -I - "$@" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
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
    bug="${f[6]}"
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
        echo "--- diff"
        diff -u "${WS}/${file}" "${COPY}/${file}" || true
        echo "--- cargo kani"
    } >"${log}"
    kani_run() { # <extra cargo kani args...>
        (cd "${COPY}" && export CARGO_TARGET_DIR="${TARGET_DIR}" && capped cargo kani -p "${pkg}" --features "${feat}" \
            --harness "kani_proofs::${harness}" --exact -Z stubbing "$@") >>"${log}" 2>&1
    }
    set +e
    if [[ " ${NO_PLAYBACK} " == *" ${harness} "* ]]; then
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

    failed_checks="$(grep -A1 -E '^Failed Checks:' "${log}" | grep -vE '^--$' | sed -E 's/^Failed Checks: //' | head -3 | tr '\n' ' ' || true)"
    if [[ ${rc} -ne 0 ]] && grep -q '^VERIFICATION:- FAILED' "${log}" && grep -q '^Failed Checks:' "${log}"; then
        caught=$((caught + 1))
        if [[ "${playback}" == yes ]] && grep -q 'Concrete playback unit test' "${log}" && grep -q '#\[test\]' "${log}"; then
            with_playback=$((with_playback + 1))
            line="CAUGHT    ${id}  ${harness}  ${bug}  [${failed_checks}]"
        else
            line="CAUGHT-NP ${id}  ${harness}  ${bug}  [${failed_checks}]"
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
printf '\n%d of %d mutants caught (%d with a concrete playback test)\n' "${caught}" "${selected}" "${with_playback}" \
    | tee -a "${LOGS}/summary.txt"
[[ "${caught}" -eq "${selected}" ]]
