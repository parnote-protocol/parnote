// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {ParnoteInvariantHandler} from "./ParnoteInvariantHandler.sol";

/// @title ParnoteInvariants
/// @notice Task 33 Stage B: Foundry `StdInvariant` suite over `ParnoteInvariantHandler`
/// (all ten EVM v1 contracts behind one stateful differential handler). Each
/// `invariant_*` checks the sticky step-level failures of its family (unexpected revert,
/// unexpected success, wrong revert data, state or balance drift against
/// `ReferenceModel`) and then re-derives the family's global property from scratch.
/// @dev The handler never reverts by design, so every campaign runs with fail_on_revert
/// (inline config): a revert inside the handler or the model is itself a failure. Runs
/// and depth come from the profile (default 64 x 64) or from FOUNDRY_INVARIANT_RUNS and
/// FOUNDRY_INVARIANT_DEPTH (local smoke: 128 x 50; GCP Spot: see the Task 33 report).
/// Inline runs/depth are deliberately absent: inline config would override the env.
contract ParnoteInvariants is Test {
    ParnoteInvariantHandler internal h;

    function setUp() public {
        h = new ParnoteInvariantHandler();
        targetContract(address(h));
        bytes4[] memory s = new bytes4[](44);
        s[0] = h.poolDeposit.selector;
        s[1] = h.poolWithdraw.selector;
        s[2] = h.poolTransfer.selector;
        s[3] = h.poolDepositCapEdge.selector;
        s[4] = h.poolAdversarial.selector;
        s[5] = h.escOpenPublic.selector;
        s[6] = h.escFundFromPool.selector;
        s[7] = h.escDuplicateOpen.selector;
        s[8] = h.escSetReady.selector;
        s[9] = h.escSetReadyAfterCancel.selector;
        s[10] = h.escClaim.selector;
        s[11] = h.escRefund.selector;
        s[12] = h.escRefundSecretlessOrPunish.selector;
        s[13] = h.escCancel.selector;
        s[14] = h.escSettlePublic.selector;
        s[15] = h.escSettleToPool.selector;
        s[16] = h.escCloseSettled.selector;
        s[17] = h.escSweep.selector;
        s[18] = h.escClaimFlow.selector;
        s[19] = h.bondCreate.selector;
        s[20] = h.bondFund.selector;
        s[21] = h.bondUpdateDescriptor.selector;
        s[22] = h.bondRotateHotKey.selector;
        s[23] = h.bondRequestUnlock.selector;
        s[24] = h.bondCancelUnlock.selector;
        s[25] = h.bondWithdrawPublic.selector;
        s[26] = h.bondWithdrawToPool.selector;
        s[27] = h.bondCloseUnfunded.selector;
        s[28] = h.bondWithdrawEdge.selector;
        s[29] = h.rfqTokenToNative.selector;
        s[30] = h.rfqTokenToPool.selector;
        s[31] = h.rfqNativeToToken.selector;
        s[32] = h.rfqPoolToToken.selector;
        s[33] = h.rfqCancelNonce.selector;
        s[34] = h.rfqSweep.selector;
        s[35] = h.redeemToPool.selector;
        s[36] = h.griefEth.selector;
        s[37] = h.griefLusd.selector;
        s[38] = h.griefDirectEth.selector;
        s[39] = h.warpBy.selector;
        s[40] = h.warpLong.selector;
        s[41] = h.warpEdge.selector;
        s[42] = h.poolPermit.selector;
        s[43] = h.escStipendFailFlow.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }

    /// @notice Every run ends with zero sticky failures. With PARNOTE_COUNT_HITS=1 (local
    /// coverage runs only) the per-run action hits are also summed across runs in process
    /// environment variables and the cumulative table is logged (`forge test -vv` shows the
    /// table of the last call). Unset by default, so multi-worker GCP campaigns never touch
    /// the process-global environment. `afterInvariant` runs once per completed run of each
    /// invariant campaign, so with N invariant functions the totals cover N campaigns.
    function afterInvariant() public {
        assertEq(h.failBits(), 0, h.firstFailure());
        if (!vm.envOr("PARNOTE_COUNT_HITS", false)) return;
        uint256 runs = vm.envOr("PARNOTE_T33_RUNS", uint256(0)) + 1;
        vm.setEnv("PARNOTE_T33_RUNS", vm.toString(runs));
        uint256 n = h.actionCount();
        console2.log("campaign action-hit summary after runs:", runs);
        for (uint256 i; i < n; ++i) {
            string memory name = h.actionNameAt(i);
            string memory key = string.concat("PARNOTE_T33_HIT_", vm.toString(i));
            uint256 total = vm.envOr(key, uint256(0)) + h.hitsOf(name);
            vm.setEnv(key, vm.toString(total));
            console2.log(name, total);
        }
    }

    function _family(uint256 bit) internal view {
        assertEq(h.failBits() & bit, 0, h.firstFailure());
    }

    /// @notice 1. Exact balance conservation of ETH, LUSD and the RFQ token over every tracked
    /// address, and exact backing of every pool, escrow and the bond (tracked state + dust).
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_solvency_and_conservation() public view {
        _family(h.F_SOLVENCY());
        (bool ok, string memory why) = h.checkBalances();
        assertTrue(ok, why);
        (ok, why) = h.checkBacking();
        assertTrue(ok, why);
    }

    /// @notice 2. No nullifier is ever unspent or spent twice; the root ring, leaf index and
    /// sync accumulator follow the model.
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_nullifier_monotonicity() public view {
        _family(h.F_NULLIFIER());
        (bool ok, string memory why) = h.checkNullifiers();
        assertTrue(ok, why);
    }

    /// @notice 3. Deposits respect the active ramp cap (rejected exactly above it), withdrawals
    /// are always permitted, and the cap follows the 90-day ramp formula.
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_tvl_cap_and_ramp() public view {
        _family(h.F_TVL());
        (bool ok, string memory why) = h.checkTvl();
        assertTrue(ok, why);
    }

    /// @notice 4. Valid swap transitions only; setReady never lands after a cancel consent;
    /// exact fee accrual and sweep conservation; closed swaps hold nothing.
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_escrow_state_machine() public view {
        _family(h.F_ESCROW());
        (bool ok, string memory why) = h.checkEscrows();
        assertTrue(ok, why);
    }

    /// @notice 5. No withdrawal before the unbonding delay, no hot-key authority, exact
    /// per-bond records and total bonded.
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_bond_timelock_and_permissions() public view {
        _family(h.F_BOND());
        (bool ok, string memory why) = h.checkBonds();
        assertTrue(ok, why);
    }

    /// @notice 6. The redeem adapter and the RFQ router hold no residual user funds after any
    /// call, and no re-entrant callback ever lands.
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_adapter_and_rfq_no_stuck_funds() public view {
        _family(h.F_ADAPTER());
        (bool ok, string memory why) = h.checkAdapters();
        assertTrue(ok, why);
    }

    // ============================================================ action coverage smoke
    /// @notice Deterministic local smoke run: a scripted pass that reaches every action of the
    /// handler, then 400 pseudo-random actions; every registered action must have succeeded
    /// (or been correctly rejected, for the adversarial keys) at least once, with zero failures.
    function test_ActionCoverageSmoke() public {
        _scripted();
        uint256 r = uint256(keccak256("parnote-t33-smoke"));
        for (uint256 i; i < 400; ++i) {
            r = uint256(keccak256(abi.encode(r, i)));
            _random(r);
        }
        _report();
        assertEq(h.failBits(), 0, h.firstFailure());
        _allChecks();
        uint256 n = h.actionCount();
        for (uint256 i; i < n; ++i) {
            string memory name = h.actionNameAt(i);
            assertGt(h.hitsOf(name), 0, string.concat("action never reached: ", name));
        }
    }

    function _allChecks() internal view {
        (bool ok, string memory why) = h.checkBalances();
        assertTrue(ok, why);
        (ok, why) = h.checkBacking();
        assertTrue(ok, why);
        (ok, why) = h.checkNullifiers();
        assertTrue(ok, why);
        (ok, why) = h.checkTvl();
        assertTrue(ok, why);
        (ok, why) = h.checkEscrows();
        assertTrue(ok, why);
        (ok, why) = h.checkBonds();
        assertTrue(ok, why);
        (ok, why) = h.checkAdapters();
        assertTrue(ok, why);
    }

    function _report() internal view {
        uint256 n = h.actionCount();
        console2.log("action-hit summary (action, hits):");
        for (uint256 i; i < n; ++i) {
            string memory name = h.actionNameAt(i);
            console2.log(name, h.hitsOf(name));
        }
    }

    function _scripted() internal {
        // Pools: deposits, withdrawals (one to the re-entrant actor), transfers, a historic root.
        h.poolDeposit(0, 2e9, 1);
        h.poolDeposit(1, 3e12, 1);
        h.poolWithdraw(0, 5, 1, 0);
        h.poolWithdraw(1, 5, 1, 1);
        h.poolTransfer(0, 0);
        h.poolTransfer(0, 1 | (1 << 8));
        for (uint256 kind; kind < 9; ++kind) {
            h.poolAdversarial(0, kind, 77 + kind);
            h.poolAdversarial(1, kind, 177 + kind);
        }
        // Refusing recipients: the rejecting receiver (P[ETH]), the StabilityPool (P[LUSD]), a
        // refusing relayer-fee recipient; then the four transactWithPermit modes.
        h.poolWithdraw(0, 5, 1, 2);
        h.poolWithdraw(1, 5, 1, 2);
        h.poolWithdraw(0, 5, 1329, 1);
        for (uint256 mode; mode < 4; ++mode) {
            h.poolPermit(1e9 + mode, mode);
        }
        // Escrows: public and shielded openings, the full claim path (fee accrual), re-opening.
        for (uint256 k; k < 4; ++k) {
            h.escOpenPublic(k, 1e9 + k, 1);
            h.escFundFromPool(k, 2e9 + k, 3);
            h.escClaimFlow(k, 3e9 + k, 0);
            h.escDuplicateOpen(k, 0);
            h.escSetReady(k, 0, 4);
            h.escSetReadyAfterCancel(k, 4e9 + k, 0);
        }
        // A Ready swap claimed with a wrong secret, an early refund, a full mutual cancel.
        for (uint256 k; k < 4; ++k) {
            h.escClaimFlow(k, 5e9 + k, 2);
            h.escOpenPublic(k, 6e9 + k, 1);
            uint256 last = h.model().swapCount(k) - 1;
            h.escSetReady(k, last, 0);
            h.escClaim(k, last, 3);
            h.escOpenPublic(k, 7e9 + k, 1);
            last = h.model().swapCount(k) - 1;
            h.escRefund(k, last, 0);
            h.escCancel(k, last, 0);
            h.escCancel(k, last, 1);
        }
        // Stipend push refused at setReady (rejecting receiver, armed actor), then every terminal
        // path settles s_left; settlement to a refusing or Liquity destination is rejected.
        for (uint256 k; k < 4; ++k) {
            for (uint256 path; path < 4; ++path) {
                h.escStipendFailFlow(k, 9e9 + 16 * k + path, path);
            }
        }
        h.escStipendFailFlow(0, 9e9 + 100, 4);
        h.escStipendFailFlow(2, 9e9 + 101, 4);
        h.escClaimFlow(0, 9e9 + 200, 4 << 4);
        h.escClaimFlow(1, 9e9 + 201, 5 << 4);
        h.escClaimFlow(3, 9e9 + 202, 5 << 4);
        // Bonds: create, fund, descriptor and hot-key updates, unlock round trip, early and
        // on-time withdrawal (the second one to the re-entrant actor), withdraw to the pool.
        h.bondCreate(0, 1, 0, 0);
        h.bondFund(0, 0);
        h.bondUpdateDescriptor(0, 0, 1);
        h.bondRotateHotKey(0, 0, 1);
        h.bondRotateHotKey(0, 4, 1);
        h.bondRequestUnlock(0, 0);
        h.bondCancelUnlock(0, 0);
        h.bondRequestUnlock(0, 0);
        h.bondWithdrawEdge(0, 0, 0);
        h.bondWithdrawEdge(0, 1, 1);
        h.bondWithdrawEdge(3, 1, 4);
        h.bondCreate(1, 2, 1, 0);
        h.bondFund(1, 0);
        h.bondRequestUnlock(1, 0);
        h.bondCreate(0, 3, 2, 0);
        h.bondCloseUnfunded(2, 0);
        // RFQ: every fill mode, zero and non-zero pool fee recipients, a re-entrant recipient.
        h.rfqTokenToNative(1e18, 1e9, 0);
        h.rfqTokenToNative(2e18, 2e9, 1 << 40);
        h.rfqTokenToPool(3e18, 3e9, 0);
        h.rfqTokenToPool(4e18, 4e9, 1 << 40);
        h.rfqNativeToToken(5e18, 5e8, 0);
        h.rfqPoolToToken(6e18, 6e8, 0);
        h.rfqPoolToToken(7e18, 7e8, 1 << 44);
        h.rfqTokenToNative(8e18, 8e8, 3_298_534_883_329);
        h.rfqTokenToPool(9e18, 9e8, 1_125_899_906_842_625);
        h.rfqPoolToToken(1e19, 1e8, 1_125_899_906_842_625);
        h.rfqCancelNonce(0, 0);
        h.rfqSweep();
        // LUSD redemptions: a truncated partial (refund) relayed by the re-entrant actor, a plain one.
        h.redeemToPool((5 << 64) | 123e18, 1);
        h.redeemToPool((7 << 64) | 456e18, 2);
        h.redeemToPool((9 << 64) | 321e18, 4097);
        h.redeemToPool((9 << 64) | 322e18, 12_545);
        h.redeemToPool((9 << 64) | 323e18, 16_385);
        // Griefers: force-sent ETH, direct LUSD, refused plain ETH transfers.
        for (uint256 sel; sel < 9; ++sel) {
            h.griefEth(sel, 1e15 + sel);
            h.griefLusd(sel, 1e18 + sel);
            h.griefDirectEth(sel, 1e9 + sel);
        }
        // Time: refunds after t0, secretless refunds and punishes after the long timelock,
        // public and in-pool settlement, retention and close, sweeps, the unbonding delay.
        h.warpEdge(0, 0, 1);
        h.warpLong(2 days);
        for (uint256 k; k < 4; ++k) {
            h.escRefund(k, 2, 0);
        }
        h.bondWithdrawToPool(1, 0, 0);
        for (uint256 k; k < 4; ++k) {
            h.escOpenPublic(k, 8e9 + k, 1);
        }
        h.warpLong(10 days);
        for (uint256 k; k < 4; ++k) {
            h.escRefundSecretlessOrPunish(k, 3, 0);
            h.escSettleToPool(k, 4, 0);
            h.escSettlePublic(k, 5, 1 << 3);
        }
        h.warpLong(40 days);
        for (uint256 k; k < 4; ++k) {
            h.escCloseSettled(k, 6);
            h.escSweep(k);
        }
        // TVL ramp edges on both pools.
        h.poolDepositCapEdge(0, 2);
        h.poolDepositCapEdge(0, 1);
        h.poolDepositCapEdge(1, 2);
        h.poolDepositCapEdge(1, 1);
        h.warpEdge(6, 0, 2);
    }

    /// @dev One pseudo-random handler action (same entry points as the invariant campaign).
    function _random(uint256 r) internal {
        uint256 a = r % 44;
        uint256 x = uint256(keccak256(abi.encode(r, "x")));
        uint256 y = uint256(keccak256(abi.encode(r, "y")));
        uint256 z = uint256(keccak256(abi.encode(r, "z")));
        if (a == 0) h.poolDeposit(x, y, z);
        else if (a == 1) h.poolWithdraw(x, y, z, r);
        else if (a == 2) h.poolTransfer(x, y);
        else if (a == 3) h.poolDepositCapEdge(x, y);
        else if (a == 4) h.poolAdversarial(x, y, z);
        else if (a == 5) h.escOpenPublic(x, y, z);
        else if (a == 6) h.escFundFromPool(x, y, z);
        else if (a == 7) h.escDuplicateOpen(x, y);
        else if (a == 8) h.escSetReady(x, y, z);
        else if (a == 9) h.escSetReadyAfterCancel(x, y, z);
        else if (a == 10) h.escClaim(x, y, z);
        else if (a == 11) h.escRefund(x, y, z);
        else if (a == 12) h.escRefundSecretlessOrPunish(x, y, z);
        else if (a == 13) h.escCancel(x, y, z);
        else if (a == 14) h.escSettlePublic(x, y, z);
        else if (a == 15) h.escSettleToPool(x, y, z);
        else if (a == 16) h.escCloseSettled(x, y);
        else if (a == 17) h.escSweep(x);
        else if (a == 18) h.escClaimFlow(x, y, z);
        else if (a == 19) h.bondCreate(x, y, z, r);
        else if (a == 20) h.bondFund(x, y);
        else if (a == 21) h.bondUpdateDescriptor(x, y, z);
        else if (a == 22) h.bondRotateHotKey(x, y, z);
        else if (a == 23) h.bondRequestUnlock(x, y);
        else if (a == 24) h.bondCancelUnlock(x, y);
        else if (a == 25) h.bondWithdrawPublic(x, y, z);
        else if (a == 26) h.bondWithdrawToPool(x, y, z);
        else if (a == 27) h.bondCloseUnfunded(x, y);
        else if (a == 28) h.bondWithdrawEdge(x, y, z);
        else if (a == 29) h.rfqTokenToNative(x, y, z);
        else if (a == 30) h.rfqTokenToPool(x, y, z);
        else if (a == 31) h.rfqNativeToToken(x, y, z);
        else if (a == 32) h.rfqPoolToToken(x, y, z);
        else if (a == 33) h.rfqCancelNonce(x, y);
        else if (a == 34) h.rfqSweep();
        else if (a == 35) h.redeemToPool(x, y);
        else if (a == 36) h.griefEth(x, y);
        else if (a == 37) h.griefLusd(x, y);
        else if (a == 38) h.griefDirectEth(x, y);
        else if (a == 39) h.warpBy(x);
        else if (a == 40) h.warpLong(x);
        else if (a == 41) h.warpEdge(x, y, z);
        else if (a == 42) h.poolPermit(x, y);
        else h.escStipendFailFlow(x, y, z);
    }

    // ============================================================ root ring wrap
    /// @notice More than 4,096 inserts through the handler and the model: the 4096-slot ring
    /// physically wraps (head = inserts mod 4096), every root evicted from its slot is
    /// refused (0x500C, model and pool agree), and the oldest in-window root (4,095 inserts
    /// back) and the current root are still accepted.
    /// @dev 4,100 inserts with full step checks cost about 8e9 gas, far above the 2^30
    /// per-test limit (forge 1.10 ignores an inline gas_limit). Gas metering is paused for
    /// the plain-transfer loop only: those calls push no value, pay no stipend and touch no
    /// gas-burning receiver, so nothing on that path depends on gas. Metering is resumed for
    /// the eviction and in-window probes and the final global checks.
    function test_RootRingWrapDifferential() public {
        uint256 root0 = h.model().ring(0, 0);
        uint256 root1;
        vm.pauseGasMetering();
        for (uint256 i; i < 4100; ++i) {
            h.poolTransfer(0, 0);
            if (i == 0) root1 = h.model().ring(0, 1);
        }
        vm.resumeGasMetering();
        assertEq(h.failBits(), 0, h.firstFailure());
        uint256 inserts = h.model().pool(0).inserts;
        assertEq(inserts, 4100);
        assertEq(h.model().pool(0).head, inserts % 4096);
        assertEq(uint256(h.pEth().rootHead()), inserts % 4096);
        assertEq(h.pEth().nextLeafIndex(), 2 * inserts);
        // Slots 0..4 were overwritten by inserts 4096..4100.
        assertEq(h.model().evictedCount(0), 5);
        (uint256 slot, uint256 root) = h.model().evictedAt(0, 0);
        assertEq(slot, 0);
        assertEq(root, root0);
        (slot, root) = h.model().evictedAt(0, 1);
        assertEq(slot, 1);
        assertEq(root, root1);
        assertTrue(h.pEth().roots(0) != root0 && h.pEth().roots(1) != root1, "ring slots not overwritten");
        // Evicted roots at their former slots: refused with exactly 0x500C.
        for (uint256 j; j < 5; ++j) {
            h.poolTransfer(0, 3 | (j << 8));
        }
        assertEq(h.hitsOf("ring.evictedRootRejected"), 5);
        // The oldest in-window root (back = 4,095) and the current root: accepted.
        uint256 historic = h.hitsOf("pool.historicRoot");
        h.poolTransfer(0, 1 | (4094 << 8));
        assertEq(h.hitsOf("pool.historicRoot"), historic + 1);
        uint256 transfers = h.hitsOf("pool.transfer");
        h.poolTransfer(0, 0);
        assertEq(h.hitsOf("pool.transfer"), transfers + 1);
        assertEq(h.failBits(), 0, h.firstFailure());
        _allChecks();
    }
}
