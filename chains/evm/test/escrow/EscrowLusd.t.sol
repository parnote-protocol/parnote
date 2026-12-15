// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";

/// @notice LUSD escrow leaf (02-SPEC Section 14) over the stub-verifier P[LUSD].
contract EscrowLusdTest is EscrowBase {
    TF internal f;
    bytes internal terms;
    bytes32 internal h;
    uint256 internal vault;
    uint256 internal fee;
    IParnotePool internal lp;

    function setUp() public {
        _deployAll(true);
        lp = IParnotePool(P_LUSD_A);
        f = _defaults();
        f.tag = bytes16("ethereum:ETH");
        f.payout = 2000e9; // 2,000 LUSD
        f.stipend = 5e9; // 5 LUSD
        terms = _enc(f);
        (fee, vault) = _vault(f);
        lusd.mint(alice, 1_000_000e18);
        vm.prank(alice);
        lusd.approve(ESC_LUSD_A, type(uint256).max);
    }

    function _open() internal {
        vm.prank(alice);
        h = escLusd.openSwapPublic(terms);
    }

    function test_ImmutablesAndApproval() public view {
        assertEq(escLusd.LUSD(), LUSD_A);
        assertEq(escLusd.POOL(), P_LUSD_A);
        assertEq(escLusd.TROVE_MANAGER(), TM_A);
        assertEq(escLusd.STABILITY_POOL(), SP_A);
        assertEq(escLusd.BORROWER_OPERATIONS(), BO_A);
        assertEq(lusd.allowance(ESC_LUSD_A, P_LUSD_A), type(uint256).max);
    }

    function test_OpenPublicPullsExactAmount() public {
        uint256 before = lusd.balanceOf(alice);
        _open();
        assertEq(lusd.balanceOf(ESC_LUSD_A), vault * GWEI);
        assertEq(before - lusd.balanceOf(alice), vault * GWEI);
        // A caller without allowance cannot open.
        TF memory g = _defaults();
        g.tag = bytes16("ethereum:ETH");
        g.aliceSalt = bytes16(keccak256("other"));
        bytes memory t = _enc(g);
        vm.prank(bob);
        vm.expectRevert(_err(0x700F));
        escLusd.openSwapPublic(t);
    }

    function test_NoEtherAccepted() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = ESC_LUSD_A.call{value: 1}("");
        assertFalse(ok);
    }

    function test_ForbiddenLusdAuthorities() public {
        address[4] memory bad = [LUSD_A, TM_A, SP_A, BO_A];
        for (uint256 i; i < 4; ++i) {
            TF memory g = f;
            g.bob = bad[i];
            bytes memory t = _enc(g);
            vm.prank(alice);
            vm.expectRevert(_err(0x7003));
            escLusd.openSwapPublic(t);
        }
    }

    function _poolDeposit(uint64 units) internal {
        lusd.mint(DEPOSITOR, uint256(units) * GWEI);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        IParnotePool.TransactArgs memory d = _stub(lp, 1, units, 0, 0);
        vm.prank(DEPOSITOR);
        lp.transact(d);
    }

    function test_FundFromPoolExactNoGasDrop() public {
        _poolDeposit(uint64(vault) + 1e9);
        IParnotePool.TransactArgs memory a = _fundArgs(lp, ESC_LUSD_A, 2, uint64(vault) + 1);
        vm.expectRevert(_err(0x7010));
        escLusd.fundSwapFromPool(terms, a);
        a = _fundArgs(lp, ESC_LUSD_A, 2, uint64(vault));
        a.feeRecipient = TM_A;
        vm.expectRevert(_err(0x7011));
        escLusd.fundSwapFromPool(terms, a);
        a = _fundArgs(lp, ESC_LUSD_A, 2, uint64(vault));
        a.fee = 1;
        vm.expectRevert(_err(0x7011)); // address(0) fee recipient with a non-zero fee
        escLusd.fundSwapFromPool(terms, a);
        a = _fundArgs(lp, ESC_LUSD_A, 2, uint64(vault));
        h = escLusd.fundSwapFromPool(terms, a);
        assertEq(lusd.balanceOf(ESC_LUSD_A), vault * GWEI);
        (uint8 st,,,,) = escLusd.getSwap(h);
        assertEq(st, 1);
    }

    /// Cold LUSD stipend (0 -> non-zero balance) fits the 65_000 gas push; the 120_000 floor holds.
    function test_ColdStipendTransferAndGasFloor() public {
        _open();
        assertEq(lusd.balanceOf(bob), 0);
        vm.prank(alice);
        vm.expectRevert(_err(0x7018));
        escLusd.setReady{gas: 115_000}(terms);
        vm.prank(alice);
        escLusd.setReady{gas: 200_000}(terms);
        (, uint8 fl,,,) = escLusd.getSwap(h);
        assertEq(fl & 1, 1, "disbursed");
        assertEq(lusd.balanceOf(bob), uint256(f.stipend) * GWEI);
        // Measured cost of one cold LUSD transfer to a fresh account.
        address fresh = address(0xF4E5);
        vm.prank(alice);
        uint256 g0 = gasleft();
        lusd.transfer(fresh, 1);
        uint256 used = g0 - gasleft();
        assertLt(used, 65_000);
    }

    function test_StipendBurnerCannotBlockSetReady() public {
        _open();
        lusd.setGasBurner(bob);
        vm.prank(alice);
        escLusd.setReady{gas: 300_000}(terms);
        (uint8 st, uint8 fl,,,) = escLusd.getSwap(h);
        assertEq(st, 2);
        assertEq(fl & 1, 0);
        lusd.setGasBurner(address(0));
        vm.prank(bob);
        escLusd.claim(terms, bytes32(UB));
        vm.prank(bob);
        escLusd.settlePublic(terms, address(0xD3));
        assertEq(lusd.balanceOf(address(0xD3)), (uint256(f.payout) + f.stipend) * GWEI);
        assertEq(escLusd.accruedDeployerFeeWei(), fee * GWEI);
    }

    function test_SettlePublicForbiddenAndSweepInKind() public {
        _open();
        vm.prank(alice);
        escLusd.setReady(terms);
        vm.prank(bob);
        escLusd.claim(terms, bytes32(UB));
        address[4] memory bad = [LUSD_A, TM_A, SP_A, BO_A];
        for (uint256 i; i < 4; ++i) {
            vm.prank(bob);
            vm.expectRevert(_err(0x7011));
            escLusd.settlePublic(terms, bad[i]);
        }
        vm.prank(bob);
        escLusd.settlePublic(terms, bob);
        assertEq(lusd.balanceOf(bob), (uint256(f.payout) + f.stipend) * GWEI);
        escLusd.sweepDeployerFee();
        assertEq(lusd.balanceOf(escLusd.DEPLOYER_FEE_RECIPIENT()), fee * GWEI);
        assertEq(lusd.balanceOf(ESC_LUSD_A), 0, "zero dust");
    }

    function test_SettleToPoolPullsThroughAllowance() public {
        _open();
        vm.warp(f.t0);
        vm.prank(alice);
        escLusd.refund(terms, bytes32(UA));
        uint64 winner = f.payout + uint64(fee) + f.stipend;
        IParnotePool.TransactArgs memory a = _stub(lp, 5, winner, 0, 0);
        a.feeRecipient = SP_A;
        vm.prank(alice);
        vm.expectRevert(_err(0x7011));
        escLusd.settleToPool(terms, a);
        a = _stub(lp, 5, winner, 0, 0);
        vm.prank(alice);
        escLusd.settleToPool(terms, a);
        assertEq(lusd.balanceOf(P_LUSD_A), uint256(winner) * GWEI);
        assertEq(lusd.balanceOf(ESC_LUSD_A), 0);
        assertEq(pLusd.trackedTvlGwei(), winner);
    }

    function test_ConstructorPins() public {
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1LUSD(P_ETH_A, LUSD_A); // P[ETH] has no LUSD()
        vm.chainId(1);
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1LUSD(P_LUSD_A, LUSD_A); // non-canonical LUSD on chain id 1
    }
}
