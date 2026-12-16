# Task 33: EVM Stateful Differential Invariant Fuzzer and L2 Negative-Control Gate

Branch `feat/evm-v1`, base `5ed2592`. Stage B stateful fuzzing of all ten EVM v1 contracts with two engines (Foundry `StdInvariant` and Medusa), backed by an automated 5-mutant negative-control gate. Task 33 landed in `dfb58a7`; Task 33B (this revision) closes the findings of the 5-family Track-B blind sign-off.

## 0. Task 33B Remediation

The Track-B sign-off on `dfb58a7` was 5 / 5 `Ready for GCP Fuzzing Campaign: NO` (0 P0, 2 P1, 8 P2 deduplicated). Every item is closed below; the verification numbers are in Section 1.

| # | Finding | Fix |
| :--- | :--- | :--- |
| 1.1 | Medusa `blockTimestampDelayMax = 604800` jumped past `t_ready` / `t_claim_deadline` in most multi-step sequences and saturated the 90-day ramp | `blockTimestampDelayMax = 300`; long jumps stay deliberate (`warpBy`, `warpLong`, `warpEdge`) |
| 1.2 | Compiler-inserted panics and reverts not reported | `failOnCompilerInsertedPanic` and every other panic class `true` (assertion, arithmetic, divide by zero, enum, storage, pop, out-of-bounds, allocation, uninitialized function); `revertReporterEnabled = true` |
| 1.3 | A reverting helper (`bondReg.bondIdOf`, `abi.decode` of return data) rolls back sticky `failBits` under Medusa | Every action runs its body in a guarded self-call (`action` modifier): any revert of the body becomes a sticky failure of the action's family and the top-level call never reverts. Return data is length-checked before decoding (`transact` 64 bytes, opening and `createBond` 32 bytes); `bondIdOf` is wrapped in `try` |
| 1.4 | Untested `crytic-compile` block | The exact committed `medusa.json` (`crytic-compile --foundry-compile-all`) now compiles and runs locally with crytic-compile 0.4.2; GCP pins the same version |
| 2.1 | L2 gate ignored Medusa verdicts | With `L2_MEDUSA=1`: missing `medusa` (or `crytic-compile`) exits 2; Medusa BASE must PASS and every mutant must be CAUGHT, from Medusa's own `Test summary` line; ERROR or PASS under a mutant fails the gate |
| 2.2 | Unknown mutant ids gave `0 / 0 CAUGHT` and exit 0 | Unknown ids exit 2 before anything runs; the gate requires at least one mutant |
| 2.3 | In-place `src/` mutation with `restore_src \|\| true` | Mutations run only in disposable detached `git worktree`s of HEAD (separate Foundry and Medusa trees); every restore error is fatal; the gate fails unless the primary `chains/evm/src/` is clean at the end (also checked in the `EXIT` trap) |
| 3.1 | Bob and pool recipients were always EOAs, so `F_STIPEND == 0` and payout failures were never exercised | `RejectingReceiver`; Bob is an EOA, the rejecting receiver or the re-entrant actor; a refused stipend push is modelled (`applySetReady(..., delivered)`) and settles as `s_left` from Claimed, Refunded, Punished and Cancelled; refused pushes on every value-out path (pool 0x5012 / 0x5013, escrow 0x7014 / 0x8014, bond 0x1014, RFQ 0xA00E) |
| 3.2 | `checkBonds`, `checkEscrows`, `checkAdapters` re-derived only a subset | `checkBonds` compares all ten bond fields; `checkEscrows` compares the five `getSwap` fields, the raw swap-core storage word (no stray bits), `termsHashOf`, `quote` and the stipend flag; `checkAdapters` re-checks the full RFQ nonce history against `isNonceUsed` |
| 3.3 | Missing negative and permit paths | `transactWithPermit` (valid, front-run, `publicIn == 0`, invalid permit without allowance), redeem truncation with `refundRecipient == 0` (0x9005), Liquity `SP_A` / `BO_A` as pool recipient, escrow destination and redeem refund recipient, tampered `poolArgsHash` / `adapterDataHash` / `ethTransactHash` under a valid signature, `nf0` replay, `msg.value` on `P[LUSD]` actually submitted |
| 4.1 | No root-ring wrap | `test_RootRingWrapDifferential`: 4,100 inserts, physical wrap, evicted roots refused, oldest in-window and current roots accepted; Section 7 corrected |
| 4.2 | `afterInvariant` `vm.setEnv` contention on multi-worker runs | Hit counting only with `PARNOTE_COUNT_HITS=1`; the GCP commands never set it |
| 4.3 | Timeout math, observed roots, property vs assertion counts | Measured campaign-level timeout semantics (Section 6), observed-root note (Section 7), 6 `property_*` checks reported apart from the 44 action assertion tests |

## 1. Results

| Gate | Result |
| :--- | :--- |
| Production code | `git diff --stat 5ed2592 -- chains/evm/src/ chains/solana/ crates/ sdk/` empty (0 files) |
| `forge fmt --check` | clean |
| `forge test --no-match-path "test/fork/*"` | 235 / 235 PASS (234 existing, including `test_ActionCoverageSmoke`, + `test_RootRingWrapDifferential`) |
| `test_ActionCoverageSmoke` | PASS: 86 / 86 actions reached (scripted pass + 400 pseudo-random actions), 0 failures |
| `test_RootRingWrapDifferential` | PASS: 4,100 inserts, head = 4,100 mod 4,096 = 4, 5 evicted roots refused with 0x500C, oldest in-window root and current root accepted |
| `ParnoteInvariants`, runs = 128, depth = 50, `PARNOTE_COUNT_HITS=1` | PASS: 6 / 6 invariants, 128 runs, 6,400 calls, 0 reverts, 0 failures (66 s); 86 / 86 actions above 0 hits (Section 4) |
| Medusa 1.5.1, exact committed `medusa.json`, 4 workers, 60 s | 50 / 50 PASS: 6 / 6 `property_*` and 44 / 44 action assertion tests; 7,084 calls, 0 reverts in all 44 functions (revert report); compilation through crytic-compile 0.4.2 in 7 min 11 s |
| `L2_MEDUSA=1 bash scripts/fuzz_l2_negative_control.sh` | exit 0 (`GATE PASS`): BASE PASS on both engines, **5 / 5 CAUGHT by Foundry and 5 / 5 CAUGHT by Medusa**, primary `chains/evm/src/` clean, worktrees removed (68 min wall) |
| `bash scripts/fuzz_l2_negative_control.sh L2-99` | exit 2: `unknown mutant id 'L2-99'` |
| `forge snapshot --check` | clean (`--no-match-test 'testFuzz_\|invariant_' --no-match-path "test/fork/*"`, 209 tests); rows changed: `test_ActionCoverageSmoke`, added: `test_RootRingWrapDifferential` |
| Hygiene | all new and changed files ASCII only, no local paths, hostnames or attribution |

## 2. Files

| File | Purpose |
| :--- | :--- |
| `test/invariant/ReferenceModel.sol` | Independent shadow state machine; imports nothing from `src/` |
| `test/invariant/ParnoteInvariantHandler.sol` | Deploys the system, 44 bounded actions in guarded self-calls, step-by-step differential checks, action-hit counters, `RejectingReceiver` and `ReentrantActor` |
| `test/invariant/ParnoteInvariants.t.sol` | Foundry `StdInvariant` suite (6 invariants), gated campaign hit summary, `test_ActionCoverageSmoke`, `test_RootRingWrapDifferential` |
| `test/invariant/MedusaHarness.sol` | Medusa entry point: 6 `property_*` checks over the inherited handler |
| `medusa.json` | Medusa 1.5.1 config (24 workers, `callSequenceLength` 100, `blockTimestampDelayMax` 300, every panic class, revert reporter, shrinking, `medusa-corpus`) |
| `scripts/fuzz_l2_negative_control.sh` | L2 negative-control gate (worktree isolation, Foundry and Medusa verdicts enforced) |
| `reports/TASK33_EVM_STATEFUL_FUZZ_REPORT.md` | This report |
| `.gitignore` | `medusa-corpus/`, `crytic-export/` |
| `README.md` | Commands and a pointer to the fuzzer |
| `.gas-snapshot` | Rows of `test_ActionCoverageSmoke` and `test_RootRingWrapDifferential` |

## 3. Design

### 3.1 Reference model

`ReferenceModel` restates the spec rules it checks instead of calling production helpers:

- **Pools:** check order and error codes of 01-SPEC Section 7.3, tracked TVL, guarded-launch ramp (`10 ETH -> 1,000 ETH`, `25,000 -> 2,500,000 LUSD` over `7,776,000 s`, then `2^64 - 1`, enforced only when TVL rises), leaf index, 4096-slot root ring (head advanced modulo 4096 on every insert, observed roots recorded per slot, every evicted root recorded with its slot), spent-nullifier set, an independent SHA-256 sync accumulator, and step 15: a refused `publicOut` push (0x5012) before a refused fee push (0x5013).
- **Escrows (secp ETH, secp LUSD, Ed25519 ETH, Ed25519 LUSD):** `terms_hash` encoders, `floor(P * bps / 10_000)` fee (build parameter, 5 bps canonical, 0 bps supported), vault, the full state machine with both cancel flags, stipend disbursement or a refused stipend push (F_STIPEND clear, stipend kept as `s_left`), timelocks (`t0`, `t_ready`, `t_claim_deadline`, `t_target_refund + 3600`, `t2`, 30-day retention), winner amounts, fee accrual and sweeps, refused settlement pushes (0x14), and the exact swap-core storage word.
- **Bond:** `bondId` encoder, tiers as bonded amounts (`0.01 ETH` steps), cold-only authority (hot key and strangers refused), descriptor revisions, unlock / cancel / withdraw with the chain-dependent unbonding delay, refused exit push (0x1014).
- **RFQ router:** gwei-aligned 5 bps fee, nonce bitmap and the full history of every probed (signer, nonce) pair, router check order for all four fill modes including the pool binding (0xA00B) and a refused native transfer (0xA00E).
- **Redeem adapter:** Liquity redemption arithmetic (0.5% fee floor), MIN_NET_DEBT truncation refund, relayer surplus, and the check order 0x9001, 0x9002, 0x9004, 0x9003, 0x9005, 0x9006.
- **Balance book:** exact ETH, LUSD and test-token balances of 34 tracked addresses (every contract, actor, sink, the rejecting receiver and the deployer fee recipient), supply per asset, griefer dust per address, and which address refuses which asset.

### 3.2 Handler

- Deploys the full system with `new`: stub-verifier pool harnesses (`test/harness/PoolHarness.sol`, `BAD_PROOF` for invalid proofs), both secp escrows, the `ParnoteEd25519Table` and both Ed25519 escrows, the bond, the redeem adapter with the Liquity mocks, and the RFQ router with `MockToken`. Ed25519 keys and cofactor witnesses are the `escrow_ed.json` fixture values, embedded as constants.
- Uses only `warp`, `deal`, `prank`, `sign`, `addr`, `chainId` and `load` through a minimal hevm interface, all supported by Foundry and Medusa.
- **Non-reverting by construction.** The `action` modifier re-dispatches the call data to the handler itself; the inner frame (recognised by `msg.sender == this` while a storage flag is set) runs `_begin`, the body and `_end` (the step check). If the inner frame reverts, the protocol and model effects of the action roll back together and the outer frame records `"<action>: handler body reverted, data 0x..."` as a sticky failure. The fuzzer's top-level call never reverts, so a violation can never be lost to a rolled-back transaction.
- Every action: model prediction (exact success or exact typed revert data), low-level call, comparison, model update on success, then a step-level differential check of all 34 x 3 balances, conservation, pool scalars (TVL, cap, leaf index, head, current root, sync accumulator), escrow accrued fees, bond total, RFQ accrued fee and adapter residue, plus the touched swap (five fields and the raw word) or bond record, the returned leaf index, and post-insert nullifier and ring checks.
- Unexpected revert, unexpected success, wrong revert data, state or balance drift are sticky failures (`failBits`, `firstFailure`, `Violation` event), each owned by one of the six invariants.
- **Receivers.** Bob is an EOA (6 of 8 seeds), the `RejectingReceiver` or the `ReentrantActor`. The rejecting receiver refuses native value; on the LUSD leaves its stipend receive is made to fail with `MockLUSD`'s gas-burner knob, scoped to that one `setReady` call (the push forwards a fixed 65,000 gas). An armed actor Bob re-enters the escrow from the stipend push; whether its receive fits the fixed push gas is observed from the actor itself (its attempt counter), never from the escrow, and a completed re-entry must have hit the lock. Pool recipients and fee recipients, settlement destinations, bond exit recipients and RFQ recipients can be the rejecting receiver; on `P[LUSD]` and the LUSD escrows the Liquity StabilityPool and BorrowerOperations play the refusing role.
- Adversarial actions: duplicate nullifiers, replayed `nf0` and `nf1`, unknown, rotated and evicted roots, invalid proofs, overdraws, adapter-binding violations, wrong `msg.value` on `P[ETH]` and any `msg.value` on the non-payable `P[LUSD]` (empty revert data), a zero-`publicIn` permit deposit and an invalid permit without allowance, wrong signers and wrong secrets, duplicate opens, `setReady` after a partial or full cancel, premature refunds, punishes and unbonding (exact `t - 1`, `t`, `t + 1` edges), hot-key calls, forbidden settlement destinations (escrow, pool, Liquity core), refused pushes, griefer force-sent ETH, direct LUSD and refused plain ETH transfers, expired or wrongly signed RFQ orders and redeem intents, reused nonces, tampered `poolArgsHash`, `adapterDataHash` and `ethTransactHash` under valid signatures, Liquity refund recipients, a truncated partial redemption without a refund recipient, and a malicious receiver that re-enters the pool, the ETH escrows, the bond, the RFQ router and the redeem adapter. Each re-entry must fail with the target's own lock error.
- Scenario actions (`escClaimFlow`, `escStipendFailFlow`, `escSetReadyAfterCancel`, `bondWithdrawEdge`, `poolDepositCapEdge`) build their preconditions when missing, so deep properties are reached at depth 50. `escStipendFailFlow` opens a swap whose Bob refuses the stipend, runs `setReady`, then one of claim, refund after `t_claim_deadline`, punish or secretless refund after the long timelock, or mutual cancel, and settles publicly.

### 3.3 Invariants

| Invariant | Global re-derivation after every call |
| :--- | :--- |
| `invariant_solvency_and_conservation` | All balances equal the model; per-asset conservation; pool = TVL + dust, escrow = live vaults + accrued fee + dust, bond = total bonded + dust |
| `invariant_nullifier_monotonicity` | Every spent nullifier still spent; every written ring slot holds its root; leaf index, head, current root, sync accumulator |
| `invariant_tvl_cap_and_ramp` | TVL equals the model, cap equals the ramp formula, TVL never above the active cap, deploy timestamp |
| `invariant_escrow_state_machine` | Every swap: five `getSwap` fields, the raw swap-core word, `termsHashOf`, `quote`; closed swaps empty; Ready never entered with a cancel flag; a refused stipend never marked disbursed; claim secret; accrued + swept = total fees; swept fees equal the fee recipient balance |
| `invariant_bond_timelock_and_permissions` | Every bond: all ten fields (state, bonded, cold, hot, onion, mask, revision, fundedAt, unlockAt, updatedAt); total bonded equals the sum over Active and Unlocking; `withdrawableAt` and the unbonding delay |
| `invariant_adapter_and_rfq_no_stuck_funds` | Redeem adapter holds only dust; RFQ router holds accrued fee + dust and no tokens; no re-entrant call ever landed; every probed (signer, nonce) pair matches `isNonceUsed` |

The suite runs with `fail_on_revert = true` (inline config) as a second net behind the guarded handler. Runs and depth are not set inline, because Foundry inline config overrides `FOUNDRY_INVARIANT_*`.

### 3.4 Medusa

`MedusaHarness` inherits the handler and exposes six `property_*` views mirroring the invariants. Medusa reports two kinds of tests, counted apart: the **6 `property_*` checks** (the invariants, evaluated after every call) and **44 assertion tests**, one per public handler action, which fail only on a compiler-inserted panic or assertion in the top-level call. Because every action body runs in a guarded self-call, a panic or revert inside an action surfaces through the `property_*` checks as a sticky failure; the assertion tests guard the outer frame.

Medusa 1.5.1 runs on chain id 1, where the LUSD pool, the LUSD escrows and the redeem adapter pin the canonical Liquity addresses at construction, so the handler deploys under chain id 31337 (`chainId` cheatcode). Every later chain id read happens at call time on both sides. `etch` is not used: under Medusa 1.5.1 two etched contracts executed in one transaction fail with `invalid jump destination`.

Compilation uses the committed `crytic-compile` platform with `--foundry-compile-all`. crytic-compile runs `forge build --build-info` with `FOUNDRY_DYNAMIC_TEST_LINKING=false`, which does not share the cache of a plain `forge build`; a cold via-IR build of the whole project takes about 5 to 7 minutes before fuzzing starts.

## 4. Action Coverage

Hits are successful transitions (or, for `*.reject.*`, `*.reentryBlocked` and `esc.stipendPushFailed`, attempts that ended exactly as the model predicted). Smoke: `test_ActionCoverageSmoke` (scripted pass + 400 pseudo-random actions). Campaign: `PARNOTE_COUNT_HITS=1 FOUNDRY_INVARIANT_RUNS=128 FOUNDRY_INVARIANT_DEPTH=50`, summed over runs by `afterInvariant`. Rows of Task 33B are the 24 keys added to the 62 of Task 33 (`pool.reject.replayNullifier` became `pool.reject.replayNf1` next to the new `pool.reject.replayNf0`).

| Action | Smoke | Campaign 128 x 50 |
| :--- | ---: | ---: |
| `pool.deposit` | 6 | 188 |
| `pool.withdraw` | 12 | 209 |
| `pool.transfer` | 5 | 129 |
| `pool.historicRoot` | 7 | 70 |
| `pool.capEdgeAccepted` | 2 | 187 |
| `pool.capEdgeRejected` | 2 | 37 |
| `pool.reject.dupNullifier` | 3 | 25 |
| `pool.reject.replayNf1` | 2 | 16 |
| `pool.reject.replayNf0` | 3 | 29 |
| `pool.reject.unknownRoot` | 6 | 139 |
| `pool.reject.badProof` | 2 | 27 |
| `pool.reject.overdraw` | 4 | 19 |
| `pool.reject.adapterCaller` | 3 | 11 |
| `pool.reject.wrongValue` | 1 | 31 |
| `pool.reentryBlocked` | 1 | 64 |
| `pool.reject.lusdValue` | 1 | 6 |
| `pool.reject.payoutFailed` | 1 | 14 |
| `pool.reject.feePayoutFailed` | 2 | 10 |
| `pool.reject.liquityRecipient` | 1 | 7 |
| `pool.permitDeposit` | 4 | 52 |
| `pool.permitFrontRun` | 1 | 30 |
| `pool.reject.permitZeroIn` | 4 | 34 |
| `pool.reject.permitNoAllowance` | 1 | 28 |
| `esc.openPublic` | 62 | 979 |
| `esc.fundFromPool` | 18 | 378 |
| `esc.setReady` | 50 | 757 |
| `esc.claim` | 30 | 506 |
| `esc.refund` | 14 | 95 |
| `esc.refundSecretless` | 7 | 99 |
| `esc.punish` | 6 | 38 |
| `esc.cancelConsent` | 24 | 492 |
| `esc.cancelled` | 16 | 240 |
| `esc.settlePublic` | 47 | 740 |
| `esc.settleToPool` | 8 | 45 |
| `esc.closeSettled` | 12 | 46 |
| `esc.sweep` | 9 | 72 |
| `esc.reject.setReadyAfterCancel` | 11 | 273 |
| `esc.reject.wrongSigner` | 18 | 260 |
| `esc.reject.wrongSecret` | 4 | 13 |
| `esc.reject.timelock` | 6 | 76 |
| `esc.reject.duplicateOpen` | 10 | 285 |
| `esc.reentryBlocked` | 9 | 70 |
| `esc.stipendPushFailed` | 19 | 334 |
| `esc.stipendReentrantBob` | 6 | 55 |
| `esc.sLeft.claimed` | 5 | 104 |
| `esc.sLeft.refunded` | 7 | 106 |
| `esc.sLeft.punished` | 3 | 27 |
| `esc.sLeft.cancelled` | 4 | 96 |
| `esc.reject.payoutFailed` | 4 | 8 |
| `esc.reject.liquityDest` | 2 | 4 |
| `bond.create` | 15 | 311 |
| `bond.fund` | 10 | 201 |
| `bond.updateDescriptor` | 3 | 35 |
| `bond.rotateHotKey` | 5 | 26 |
| `bond.requestUnlock` | 11 | 173 |
| `bond.cancelUnlock` | 4 | 29 |
| `bond.withdrawPublic` | 6 | 83 |
| `bond.withdrawToPool` | 1 | 17 |
| `bond.closeUnfunded` | 3 | 32 |
| `bond.reject.early` | 4 | 56 |
| `bond.reject.hotKey` | 17 | 163 |
| `bond.reentryBlocked` | 2 | 18 |
| `bond.reject.payoutFailed` | 2 | 46 |
| `redeem.toPool` | 6 | 61 |
| `redeem.lusdRefund` | 2 | 21 |
| `redeem.reentryBlocked` | 3 | 17 |
| `redeem.reject.forbiddenRefund` | 7 | 37 |
| `redeem.reject.incomplete` | 1 | 26 |
| `redeem.reject.txHashTampered` | 1 | 94 |
| `rfq.tokenToNative` | 7 | 321 |
| `rfq.tokenToPool` | 6 | 134 |
| `rfq.nativeToToken` | 4 | 253 |
| `rfq.poolToToken` | 7 | 131 |
| `rfq.reentryBlocked` | 1 | 11 |
| `rfq.cancelNonce` | 9 | 225 |
| `rfq.sweep` | 4 | 194 |
| `rfq.zeroFeeRecipient` | 9 | 194 |
| `rfq.nonZeroFeeRecipient` | 4 | 71 |
| `rfq.reject.poolArgsTampered` | 5 | 33 |
| `rfq.reject.adapterDataTampered` | 2 | 14 |
| `rfq.reject.nativeTransferFailed` | 3 | 20 |
| `grief.eth` | 16 | 195 |
| `grief.lusd` | 18 | 304 |
| `grief.directEthRejected` | 19 | 326 |
| `time.warpEdge` | 1 | 48 |
| `time.warpLong` | 27 | 282 |

`ring.evictedRootRejected` is not in the table: a ring eviction needs more than 4,095 inserts in one run, which no bounded campaign reaches. `test_RootRingWrapDifferential` asserts it (5 hits).

## 5. L2 Negative-Control Gate

`L2_MEDUSA=1 bash scripts/fuzz_l2_negative_control.sh` with `L2_RUNS=128 L2_DEPTH=50` for Foundry and Medusa with the committed `medusa.json` (4 workers, 300 s fuzzing budget per campaign, fail-fast). Each mutant is one line in `src/` of a disposable worktree; the primary checkout is never written. Foundry time is from campaign start to the first failure event; Medusa time is wall time including its own incremental compilation.

| ID | Mutant | First violated invariant (+ cascades), Foundry | First divergence | Foundry | Medusa verdict (Test summary) | Medusa |
| :--- | :--- | :--- | :--- | ---: | :--- | ---: |
| BASE | clean `src/` (must PASS) | - | - | PASS, 25 s | PASS (50 passed, 0 failed) | 660 s |
| L2-1 | fee conservation: claimed-settlement fee accrual short by 1 wei | `invariant_escrow_state_machine` (+2) | `escrow: accrued deployer fee differs from the model` | 2 s | CAUGHT (49 passed, 1 failed) | 482 s |
| L2-2 | cancel consent: F_CANCEL_BOB guard dropped from setReady | `invariant_escrow_state_machine` (+2) | `escSetReady: unexpected success` | 2 s | CAUGHT (48 passed, 2 failed) | 612 s |
| L2-3 | TVL cap: deposit cap relaxed by one pool unit (newTvl > cap + 1) | `invariant_tvl_cap_and_ramp` (+5) | `poolDepositCapEdge: unexpected success` | 3 s | CAUGHT (47 passed, 3 failed) | 512 s |
| L2-4 | bond timelock: withdrawal allowed one second before the unbonding delay | `invariant_bond_timelock_and_permissions` (+2) | `bondWithdrawPublic: unexpected success` | 5 s | CAUGHT (48 passed, 2 failed) | 520 s |
| L2-5 | RFQ reentrancy: lock dropped from fillTokenToNative | `invariant_adapter_and_rfq_no_stuck_funds` (+0) | `rfq.reentryBlocked: re-entry not stopped by the lock` | 8 s | CAUGHT (49 passed, 1 failed) | 467 s |

Summary lines: `fuzz_l2: Foundry BASE PASS; 5 / 5 CAUGHT`, `fuzz_l2: Medusa  BASE PASS; 5 / 5 CAUGHT`, `fuzz_l2: primary chains/evm/src clean (git diff empty)`, `fuzz_l2: GATE PASS` (exit 0). Medusa times are dominated by the crytic-compile rebuild of the mutated worktree (about 3 to 6 minutes); the BASE time includes a cold build and the full 300 s budget. Negative checks of the gate itself: `bash scripts/fuzz_l2_negative_control.sh L2-99` exits 2 (`unknown mutant id 'L2-99'`), and `L2_MEDUSA=1` without `medusa` on PATH exits 2.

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
# Medusa VM: the exact committed medusa.json (crytic-compile --foundry-compile-all, verified
# locally with crytic-compile 0.4.2), 24 workers, 24 h, corpus in chains/evm/medusa-corpus.
pipx install crytic-compile==0.4.2
curl -L -o medusa.tgz https://github.com/crytic/medusa/releases/download/v1.5.1/medusa-linux-x64.tar.gz
echo "ddfe1517ae9028ef9fc331b00f5a6a9d5406f3fcd11a715d60c6b6fb3e4546d3  medusa.tgz" | sha256sum -c
tar -xzf medusa.tgz -C "$HOME/.local/bin"
nohup medusa fuzz --config medusa.json --workers 24 --timeout 86400 > medusa-t33.log 2>&1 &
```

```sh
# Foundry VM: one shared 12 h campaign over all six invariants, 8 workers, depth 200,
# failures persisted next to the log. PARNOTE_COUNT_HITS stays unset (no setEnv).
FOUNDRY_INVARIANT_RUNS=100000000 FOUNDRY_INVARIANT_DEPTH=200 FOUNDRY_INVARIANT_TIMEOUT=43200 \
FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR=foundry-t33-failures \
nohup forge test --match-contract ParnoteInvariants --match-test invariant \
  --invariant-workers 8 --fuzz-seed 0x5441534b3333 -vv > foundry-t33.log 2>&1 &
```

**Timeout semantics (measured, forge 1.10.1).** The six `invariant_*` functions of `ParnoteInvariants` run as one shared campaign: every call is followed by all six checks, and forge prints one `ParnoteInvariants invariants (runs, calls, reverts)` line. `FOUNDRY_INVARIANT_TIMEOUT` therefore bounds that one campaign, not each function: with `FOUNDRY_INVARIANT_TIMEOUT=20` the whole command ended after 21 to 24 s. A 12 h wall-clock run is `FOUNDRY_INVARIANT_TIMEOUT=43200`, and each of the six invariants is checked after every one of the campaign's calls for the full 43,200 s (there is no per-function split to divide by six). Throughput at depth 200 over 60 s on a 14-thread workstation: 1 worker 50 runs (10,000 calls), 8 workers 343 runs (68,600 calls).

Pass criteria: Medusa log `Test summary: 50 test(s) passed, 0 test(s) failed` (6 `property_*` + 44 action assertion tests) and an empty revert section for `MedusaHarness` in `medusa-corpus/coverage/revert_report.json`; Foundry log `[PASS]` for all six invariants and no `"event":"failure"` line. Collect `medusa-corpus/` (including the coverage and revert reports), `medusa-t33.log`, `foundry-t33.log` and `foundry-t33-failures/`.

## 7. Notes and Limits

- **Proofs:** the pools are stub-verifier harnesses (valid or `BAD_PROOF`), as for every existing invariant suite. Real Groth16 proofs stay covered by the real-proof suites and the mainnet fork tests.
- **Merkle roots are observed, not recomputed.** Only the verifier is stubbed: the Poseidon2 frontier insert is production code. The model records the root each insert reports and checks its placement in the ring (head, slot, eviction), that it differs from the previous root, that the current root and every written slot match, and that roots are accepted or refused exactly as the ring says. It does not recompute Poseidon2; root values are covered by the Poseidon vector and real-proof suites.
- **Root ring wrap:** a physical wrap needs more than 4,095 inserts in one run. No bounded campaign gets there: an action makes at most a few inserts, so a depth-200 run makes at most a few hundred (Task 33 wrongly said the depth-200 GCP campaign reaches 4,096 inserts). `test_RootRingWrapDifferential` covers it deterministically through the handler and the model: 4,100 inserts, head 4, slots 0 to 4 overwritten, the 5 evicted roots (the initial root and the first four) refused with 0x500C at their former slots, the oldest in-window root (4,095 inserts back) and the current root accepted. Gas metering is paused for the plain-transfer loop only (about 8e9 gas, above the 2^30 per-test limit that forge 1.10.1 does not let inline config raise); that path pushes no value and has no gas-dependent branch. Halmos `check_pool_root_ring_and_wrap` covers the wrap symbolically.
- **Campaign hit totals** (`PARNOTE_COUNT_HITS=1` only): summed through process environment variables by `afterInvariant`. The 128-run campaign logs `after runs: 129`, so the totals include one extra `afterInvariant` call beyond the configured runs. With `--invariant-workers > 1`, concurrent updates can undercount. They are informational only; failures never depend on them, and the GCP commands leave the flag unset.
- **Gas-dependent receivers:** the armed actor Bob's stipend receive may or may not fit the fixed push gas; the model takes the outcome from the actor, not from the escrow, and the balance book then checks the escrow's flag, vault and settlement against it.
- **Mutation coverage elsewhere:** L2 targets the stateful fuzzer; the 18-mutant Halmos gate (`scripts/halmos_mutation.sh`) is unchanged.
