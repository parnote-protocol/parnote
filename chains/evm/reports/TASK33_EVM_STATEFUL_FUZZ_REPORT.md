# Task 33: EVM Stateful Differential Invariant Fuzzer and L2 Negative-Control Gate

Branch `feat/evm-v1`, base `5ed2592`. Stage B stateful fuzzing of all ten EVM v1 contracts with two engines (Foundry `StdInvariant` and Medusa), backed by an automated 5-mutant negative-control gate.

## 1. Results

| Gate | Result |
| :--- | :--- |
| Production code | `git diff --stat 5ed2592 -- chains/evm/src/ chains/solana/ crates/ sdk/` empty (0 files) |
| `forge fmt --check` | clean |
| `forge test --no-match-path "test/fork/*"` | 234 / 234 PASS (232 existing + `ParnoteInvariants` campaign + `test_ActionCoverageSmoke`) |
| `ParnoteInvariants`, runs = 128, depth = 50 | PASS: 6 / 6 invariants, 128 runs, 6,400 calls, 0 reverts, 0 failures (33 s) |
| Action coverage | 62 / 62 actions reached in the smoke run and in the 128 x 50 campaign (tables in Section 4) |
| `forge build` (`MedusaHarness`) | 0 errors |
| Medusa 1.5.1, 4 workers, 60 s, clean tree | 48 / 48 PASS (6 properties + 42 assertion tests), about 7,200 calls, 0 failures |
| `scripts/fuzz_l2_negative_control.sh` | BASE PASS, **5 / 5 CAUGHT** by Foundry and by Medusa, 0 SURVIVED, 0 BUILD-ERR; `chains/evm/src/` restored (empty diff) |
| `forge snapshot --check` | clean (one added row: `test_ActionCoverageSmoke`) |
| Hygiene | all new and changed files ASCII only, no local paths, hostnames or attribution |

## 2. Files

| File | Purpose |
| :--- | :--- |
| `test/invariant/ReferenceModel.sol` | Independent shadow state machine; imports nothing from `src/` |
| `test/invariant/ParnoteInvariantHandler.sol` | Deploys the system, 42 bounded actions, step-by-step differential checks, action-hit counters |
| `test/invariant/ParnoteInvariants.t.sol` | Foundry `StdInvariant` suite (6 invariants), campaign hit summary, `test_ActionCoverageSmoke` |
| `test/invariant/MedusaHarness.sol` | Medusa entry point: 6 `property_*` checks over the inherited handler |
| `medusa.json` | Medusa 1.5.1 config (24 workers, `callSequenceLength` 100, shrinking, `medusa-corpus`) |
| `scripts/fuzz_l2_negative_control.sh` | L2 negative-control gate |
| `reports/TASK33_EVM_STATEFUL_FUZZ_REPORT.md` | This report |
| `.gitignore` | `medusa-corpus/`, `crytic-export/` |
| `README.md` | Commands and a pointer to the fuzzer |
| `.gas-snapshot` | One added row (`test_ActionCoverageSmoke`) |

## 3. Design

### 3.1 Reference model

`ReferenceModel` restates the spec rules it checks instead of calling production helpers:

- **Pools:** check order and error codes of 01-SPEC Section 7.3, tracked TVL, guarded-launch ramp (`10 ETH -> 1,000 ETH`, `25,000 -> 2,500,000 LUSD` over `7,776,000 s`, then `2^64 - 1`, enforced only when TVL rises), leaf index, 4096-slot root ring (head advanced modulo 4096 on every insert, observed roots recorded per slot), spent-nullifier set, and an independent SHA-256 sync accumulator.
- **Escrows (secp ETH, secp LUSD, Ed25519 ETH, Ed25519 LUSD):** `terms_hash` encoders, `floor(P * bps / 10_000)` fee (build parameter, 5 bps canonical, 0 bps supported), vault, the full state machine with both cancel flags, stipend disbursement, timelocks (`t0`, `t_ready`, `t_claim_deadline`, `t_target_refund + 3600`, `t2`, 30-day retention), winner amounts, fee accrual and sweeps.
- **Bond:** `bondId` encoder, tiers as bonded amounts (`0.01 ETH` steps), cold-only authority (hot key and strangers refused), descriptor revisions, unlock / cancel / withdraw with the chain-dependent unbonding delay.
- **RFQ router:** gwei-aligned 5 bps fee, nonce bitmap, router check order for all four fill modes.
- **Redeem adapter:** Liquity redemption arithmetic (0.5% fee floor), MIN_NET_DEBT truncation refund, relayer surplus.
- **Balance book:** exact ETH, LUSD and test-token balances of 33 tracked addresses (every contract, actor, sink and the deployer fee recipient), supply per asset, and griefer dust per address.

### 3.2 Handler

- Deploys the full system with `new`: stub-verifier pool harnesses (`test/harness/PoolHarness.sol`, `BAD_PROOF` for invalid proofs), both secp escrows, the `ParnoteEd25519Table` and both Ed25519 escrows, the bond, the redeem adapter with the Liquity mocks, and the RFQ router with `MockToken`. Ed25519 keys and cofactor witnesses are the `escrow_ed.json` fixture values, embedded as constants.
- Uses only `warp`, `deal`, `prank`, `sign`, `addr` and `chainId` through a minimal hevm interface, all supported by Foundry and Medusa.
- Every action: model prediction (exact success or exact typed revert data), low-level call, comparison, model update on success, then a step-level differential check of all 33 x 3 balances, conservation, pool scalars (TVL, cap, leaf index, head, current root, sync accumulator), escrow accrued fees, bond total, RFQ accrued fee and adapter residue, plus the touched swap or bond record and post-insert nullifier and ring checks.
- Unexpected revert, unexpected success, wrong revert data, state or balance drift are sticky failures (`failBits`, `firstFailure`, `Violation` event), each owned by one of the six invariants.
- Adversarial actions: duplicate and replayed nullifiers, unknown and rotated roots, invalid proofs, overdraws, adapter-binding violations, wrong `msg.value`, wrong signers and wrong secrets, duplicate opens, `setReady` after a partial or full cancel, premature refunds, punishes and unbonding (exact `t - 1`, `t`, `t + 1` edges), hot-key calls, forbidden settlement destinations, griefer force-sent ETH, direct LUSD and refused plain ETH transfers, expired or wrongly signed RFQ orders and redeem intents, reused nonces, and a malicious receiver that re-enters the pool, the ETH escrows, the bond, the RFQ router and the redeem adapter. Each re-entry must fail with the target's own lock error.
- Scenario actions (`escClaimFlow`, `escSetReadyAfterCancel`, `bondWithdrawEdge`, `poolDepositCapEdge`) build their preconditions when missing, so deep properties are reached at depth 50.

### 3.3 Invariants

| Invariant | Global re-derivation after every call |
| :--- | :--- |
| `invariant_solvency_and_conservation` | All balances equal the model; per-asset conservation; pool = TVL + dust, escrow = live vaults + accrued fee + dust, bond = total bonded + dust |
| `invariant_nullifier_monotonicity` | Every spent nullifier still spent; every written ring slot holds its root; leaf index, head, current root, sync accumulator |
| `invariant_tvl_cap_and_ramp` | TVL equals the model, cap equals the ramp formula, TVL never above the active cap, deploy timestamp |
| `invariant_escrow_state_machine` | Every swap word equals the model; closed swaps empty; Ready never entered with a cancel flag; claim secret; accrued + swept = total fees; swept fees equal the fee recipient balance |
| `invariant_bond_timelock_and_permissions` | Every bond equals the model; total bonded equals the sum over Active and Unlocking; `withdrawableAt` and the unbonding delay |
| `invariant_adapter_and_rfq_no_stuck_funds` | Redeem adapter holds only dust; RFQ router holds accrued fee + dust and no tokens; no re-entrant call ever landed |

The suite runs with `fail_on_revert = true` (inline config), so a revert inside the handler or the model also fails the campaign. Runs and depth are not set inline, because Foundry inline config overrides `FOUNDRY_INVARIANT_*`.

### 3.4 Medusa

`MedusaHarness` inherits the handler and exposes six `property_*` views mirroring the invariants. Medusa 1.5.1 runs on chain id 1, where the LUSD pool, the LUSD escrows and the redeem adapter pin the canonical Liquity addresses at construction, so the handler deploys under chain id 31337 (`chainId` cheatcode). Every later chain id read happens at call time on both sides. `etch` is not used: under Medusa 1.5.1 two etched contracts executed in one transaction fail with `invalid jump destination`.

## 4. Action Coverage

Hits are successful transitions (or, for `*.reject.*` and `*.reentryBlocked`, attempts rejected with exactly the expected error). Smoke: `test_ActionCoverageSmoke` (scripted pass + 400 pseudo-random actions). Campaign: `FOUNDRY_INVARIANT_RUNS=128 FOUNDRY_INVARIANT_DEPTH=50`, summed over runs by `afterInvariant`.

| Action | Smoke | Campaign 128 x 50 |
| :--- | ---: | ---: |
| `pool.deposit` | 13 | 289 |
| `pool.withdraw` | 13 | 227 |
| `pool.transfer` | 9 | 146 |
| `pool.historicRoot` | 7 | 135 |
| `pool.capEdgeAccepted` | 2 | 147 |
| `pool.capEdgeRejected` | 2 | 161 |
| `pool.reject.dupNullifier` | 2 | 187 |
| `pool.reject.replayNullifier` | 3 | 91 |
| `pool.reject.unknownRoot` | 5 | 34 |
| `pool.reject.badProof` | 4 | 134 |
| `pool.reject.overdraw` | 3 | 107 |
| `pool.reject.adapterCaller` | 4 | 21 |
| `pool.reject.wrongValue` | 1 | 5 |
| `pool.reentryBlocked` | 1 | 35 |
| `esc.openPublic` | 38 | 820 |
| `esc.fundFromPool` | 11 | 474 |
| `esc.setReady` | 21 | 609 |
| `esc.claim` | 16 | 601 |
| `esc.refund` | 7 | 63 |
| `esc.refundSecretless` | 3 | 93 |
| `esc.punish` | 6 | 12 |
| `esc.cancelConsent` | 24 | 402 |
| `esc.cancelled` | 12 | 134 |
| `esc.settlePublic` | 24 | 498 |
| `esc.settleToPool` | 9 | 91 |
| `esc.closeSettled` | 17 | 51 |
| `esc.sweep` | 8 | 148 |
| `esc.reject.setReadyAfterCancel` | 11 | 304 |
| `esc.reject.wrongSigner` | 20 | 144 |
| `esc.reject.wrongSecret` | 4 | 28 |
| `esc.reject.timelock` | 4 | 59 |
| `esc.reject.duplicateOpen` | 9 | 164 |
| `esc.reentryBlocked` | 2 | 18 |
| `bond.create` | 9 | 434 |
| `bond.fund` | 6 | 348 |
| `bond.updateDescriptor` | 5 | 29 |
| `bond.rotateHotKey` | 1 | 21 |
| `bond.requestUnlock` | 10 | 321 |
| `bond.cancelUnlock` | 4 | 32 |
| `bond.withdrawPublic` | 5 | 236 |
| `bond.withdrawToPool` | 1 | 14 |
| `bond.closeUnfunded` | 3 | 29 |
| `bond.reject.early` | 7 | 181 |
| `bond.reject.hotKey` | 5 | 424 |
| `bond.reentryBlocked` | 3 | 31 |
| `redeem.toPool` | 10 | 324 |
| `redeem.lusdRefund` | 3 | 165 |
| `redeem.reentryBlocked` | 5 | 151 |
| `rfq.tokenToNative` | 9 | 490 |
| `rfq.tokenToPool` | 8 | 109 |
| `rfq.nativeToToken` | 8 | 556 |
| `rfq.poolToToken` | 5 | 286 |
| `rfq.reentryBlocked` | 1 | 16 |
| `rfq.cancelNonce` | 11 | 307 |
| `rfq.sweep` | 9 | 187 |
| `rfq.zeroFeeRecipient` | 6 | 356 |
| `rfq.nonZeroFeeRecipient` | 7 | 39 |
| `grief.eth` | 23 | 225 |
| `grief.lusd` | 19 | 383 |
| `grief.directEthRejected` | 21 | 391 |
| `time.warpEdge` | 1 | 78 |
| `time.warpLong` | 14 | 361 |

## 5. L2 Negative-Control Gate

`bash scripts/fuzz_l2_negative_control.sh` with `L2_RUNS=128 L2_DEPTH=50`, plus Medusa (`L2_MEDUSA=1`, 4 workers, 120 s budget, fail-fast). Each mutant is one line in `src/`, applied in place and restored to `HEAD` afterwards (and by a `trap` on `EXIT`, `INT`, `TERM`, `HUP`). Foundry time is from campaign start to the first failure event; Medusa time is wall time including its own compilation (about 75 to 100 s).

| ID | Mutant | Verdict | First violated invariant (+ cascades) | First divergence | Foundry | Medusa |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: |
| L2-1 | fee conservation: claimed-settlement fee accrual short by 1 wei | CAUGHT | `invariant_escrow_state_machine` (+2) | `escrow: accrued deployer fee differs from the model` | 3 s | 119 s |
| L2-2 | cancel consent: F_CANCEL_BOB guard dropped from setReady | CAUGHT | `invariant_escrow_state_machine` (+2) | `escSetReady: unexpected success` | 3 s | 187 s |
| L2-3 | TVL cap: deposit cap relaxed by one pool unit (newTvl > cap + 1) | CAUGHT | `invariant_tvl_cap_and_ramp` (+5) | `poolDepositCapEdge: unexpected success` | 4 s | 129 s |
| L2-4 | bond timelock: withdrawal allowed one second before the unbonding delay | CAUGHT | `invariant_bond_timelock_and_permissions` (+2) | `bondWithdrawPublic: wrong revert data` | 4 s | 137 s |
| L2-5 | RFQ reentrancy: lock dropped from fillTokenToNative | CAUGHT | `invariant_adapter_and_rfq_no_stuck_funds` (+0) | `rfq.reentryBlocked: re-entry not stopped by the lock` | 5 s | 175 s |

L2-4 diverges as `wrong revert data` in this seeded run: one second before the delay the mutant passes the unbonding check, so the call proceeds to the next rule (a forbidden destination, `0x100E`) where the model expects `0x1011`. With a valid destination the same mutant surfaces as `unexpected success` (earlier runs).

BASE (clean `src/`): PASS in 34 s. Summary line: `fuzz_l2: BASE PASS; 5 / 5 CAUGHT, 0 SURVIVED, 0 BUILD-ERR` (exit 0), followed by an empty `git diff --stat -- chains/evm/src`.

## 6. GCP Spot Launch Commands

The repository is private and nothing is pushed: ship the branch as a bundle. Bundle, VMs and `scp` are run by the maintainer.

```sh
# Workstation: bundle the branch and create two Spot VMs.
git bundle create parnote-t33.bundle feat/evm-v1
ZONE=europe-west4-a
gcloud compute instances create parnote-t33-medusa --zone="$ZONE" \
  --machine-type=c3-highcpu-44 --provisioning-model=SPOT --instance-termination-action=STOP \
  --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=100GB
gcloud compute instances create parnote-t33-foundry --zone="$ZONE" \
  --machine-type=c3-highcpu-22 --provisioning-model=SPOT --instance-termination-action=STOP \
  --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=100GB
gcloud compute scp parnote-t33.bundle parnote-t33-medusa:~ --zone="$ZONE"
gcloud compute scp parnote-t33.bundle parnote-t33-foundry:~ --zone="$ZONE"
```

```sh
# Both VMs: toolchain and checkout.
sudo apt-get update && sudo apt-get install -y git curl build-essential pipx
curl -L https://foundry.paradigm.xyz | bash && ~/.foundry/bin/foundryup --install v1.10.1
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"
git clone -b feat/evm-v1 ~/parnote-t33.bundle parnote && cd parnote/chains/evm
bash scripts/install_deps.sh && forge build
```

```sh
# Medusa VM: 24 workers, 24 h, corpus in chains/evm/medusa-corpus (shrinking: shrinkLimit 5000).
pipx install crytic-compile
curl -L -o medusa.tgz https://github.com/crytic/medusa/releases/download/v1.5.1/medusa-linux-x64.tar.gz
echo "ddfe1517ae9028ef9fc331b00f5a6a9d5406f3fcd11a715d60c6b6fb3e4546d3  medusa.tgz" | sha256sum -c
tar -xzf medusa.tgz -C "$HOME/.local/bin"
nohup medusa fuzz --config medusa.json --workers 24 --timeout 86400 > medusa-t33.log 2>&1 &
```

```sh
# Foundry VM: 8 invariant workers, 12 h, depth 200, failures persisted next to the log.
FOUNDRY_INVARIANT_RUNS=100000000 FOUNDRY_INVARIANT_DEPTH=200 FOUNDRY_INVARIANT_TIMEOUT=43200 \
FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR=foundry-t33-failures \
nohup forge test --match-contract ParnoteInvariants --match-test invariant \
  --invariant-workers 8 --fuzz-seed 0x5441534b3333 -vv > foundry-t33.log 2>&1 &
```

Pass criteria: Medusa log `Test summary: 48 test(s) passed, 0 test(s) failed`; Foundry log `[PASS]` for all six invariants and no `"event":"failure"` line. Collect `medusa-corpus/` (including the coverage reports), `medusa-t33.log`, `foundry-t33.log` and `foundry-t33-failures/`. Local dry run of the exact Foundry command with `FOUNDRY_INVARIANT_TIMEOUT=30`: 8 workers, 207 runs, 41,400 calls, 0 failures, clean stop at the timeout.

## 7. Notes and Limits

- **Proofs:** the pools are stub-verifier harnesses (valid or `BAD_PROOF`), as for every existing invariant suite. Real Groth16 proofs stay covered by the real-proof suites and the mainnet fork tests.
- **Root ring wrap:** the model tracks the 4096-slot ring modulo 4096 and checks every written slot. A physical wrap needs more than 4096 inserts in one run, which the depth-200 GCP campaign reaches. Halmos `check_pool_root_ring_and_wrap` covers it symbolically.
- **Medusa compilation:** the local Medusa runs used Medusa's `solc` platform through a via-IR solc 0.8.28 wrapper, because installing crytic-compile locally was not possible here. The fuzzing section was byte-identical to `medusa.json`. The committed `crytic-compile --foundry-compile-all` compilation block is the standard Foundry path and is exercised on the GCP VM.
- **Campaign hit totals:** summed through process environment variables. They include one extra `afterInvariant` call, and with `--invariant-workers > 1` concurrent updates can undercount. They are informational only; failures never depend on them.
- **Mutation coverage elsewhere:** L2 targets the stateful fuzzer; the 18-mutant Halmos gate (`scripts/halmos_mutation.sh`) is unchanged.
