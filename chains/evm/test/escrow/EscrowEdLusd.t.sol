// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ParnoteEscrowEd25519LUSD} from "../../src/escrow/ParnoteEscrowEd25519LUSD.sol";
import {LiquityMainnet} from "../../src/interfaces/ILiquity.sol";
import {EdBase} from "../utils/EdBase.sol";

/// @notice 04-SPEC Section 14.1 LUSD leaf of the Ed25519 escrow (02-SPEC Section 14.1 rules):
/// constructor pins, the 5 Liquity-forbidden recipients, exact pulls, in-kind stipend with the
/// 65_000 / 120_000 gas budget, in-kind fee, and the shielded P[LUSD] path with real proofs.
contract EscrowEdLusdTest is EdBase {
    string internal fx;
    Keys internal k;
    TE internal f;
    bytes internal terms;
    uint256 internal fee;
    uint256 internal vault;

    function setUp() public {
        _deployEd(false);
        fx = _fx("escrow_ed");
        k = _keys(fx, ".lusd");
        f = _defaultsE(k);
        f.tag = bytes16("monero:sXMR");
        f.payout = 2000e9; // 2,000 LUSD
        f.stipend = 5e9; // 5 LUSD
        terms = _encE(f);
        (fee, vault) = _vaultE(f);
        lusd.mint(ealice, 1_000_000e18);
        vm.prank(ealice);
        lusd.approve(ESC_ED_LUSD_A, type(uint256).max);
    }

    function _open() internal returns (bytes32 h) {
        vm.prank(ealice);
        h = escEdLusd.openSwapPublic(terms, k.q);
    }

    function test_ImmutablesApprovalAndNoEther() public {
        assertEq(escEdLusd.LUSD(), LUSD_A);
        assertEq(escEdLusd.POOL(), P_LUSD_A);
        assertEq(escEdLusd.TABLE(), ED_TABLE_A);
        assertEq(escEdLusd.TROVE_MANAGER(), TM_A);
        assertEq(escEdLusd.STABILITY_POOL(), SP_A);
        assertEq(escEdLusd.BORROWER_OPERATIONS(), BO_A);
        assertEq(lusd.allowance(ESC_ED_LUSD_A, P_LUSD_A), type(uint256).max);
        vm.deal(address(this), 1 ether);
        (bool ok,) = ESC_ED_LUSD_A.call{value: 1}("");
        assertFalse(ok, "non-payable leaf has no receive()");
    }

    /// @dev Constructor: P[LUSD] must pin the same LUSD; on chain id 1 the Liquity set must be canonical.
    function test_ConstructorPins() public {
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519LUSD(P_LUSD_A, TM_A, ED_TABLE_A);
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519LUSD(P_ETH_A, LUSD_A, ED_TABLE_A);
        vm.chainId(1);
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519LUSD(P_LUSD_A, LUSD_A, ED_TABLE_A);
        assertTrue(LiquityMainnet.LUSD != LUSD_A);
    }

    function test_OpenPublicPullsExactAmount() public {
        uint256 before = lusd.balanceOf(ealice);
        bytes32 h = _open();
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), vault * GWEI);
        assertEq(before - lusd.balanceOf(ealice), vault * GWEI);
        assertEq(h, _refHashE(ESC_ED_LUSD_A, terms));
        // A funder without approval reverts 0x800F.
        TE memory g = f;
        g.aliceSalt = bytes16(keccak256("other"));
        bytes memory t = _encE(g);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800F));
        escEdLusd.openSwapPublic(t, k.q);
    }

    /// @dev All 5 Liquity-forbidden recipients (0, LUSD, TroveManager, StabilityPool,
    /// BorrowerOperations) plus the escrow and P[LUSD] are refused as authorities and destinations.
    function test_ForbiddenLusdRecipients() public {
        address[7] memory bad = [address(0), LUSD_A, TM_A, SP_A, BO_A, ESC_ED_LUSD_A, P_LUSD_A];
        for (uint256 i; i < bad.length; ++i) {
            TE memory g = f;
            g.bob = bad[i];
            bytes memory t = _encE(g);
            vm.prank(ealice);
            vm.expectRevert(_errE(0x8003));
            escEdLusd.openSwapPublic(t, k.q);
        }
        _open();
        vm.prank(ealice);
        escEdLusd.setReady(terms);
        vm.prank(ebob);
        escEdLusd.claim(terms, k.sb);
        for (uint256 i; i < bad.length; ++i) {
            vm.prank(ebob);
            vm.expectRevert(_errE(0x8011));
            escEdLusd.settlePublic(terms, bad[i]);
        }
        vm.prank(ebob);
        escEdLusd.settlePublic(terms, address(0xD3));
        assertEq(lusd.balanceOf(address(0xD3)), uint256(f.payout) * GWEI);
        assertEq(escEdLusd.accruedDeployerFeeWei(), fee * GWEI);
        escEdLusd.sweepDeployerFee();
        assertEq(lusd.balanceOf(escEdLusd.DEPLOYER_FEE_RECIPIENT()), fee * GWEI, "fee swept in kind");
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), 0, "zero dust");
    }

    /// @dev Cold in-kind stipend inside the 65_000 budget; 0x8018 below the 120_000 floor.
    function test_ColdStipendAndGasFloor() public {
        bytes32 h = _open();
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8018));
        escEdLusd.setReady{gas: 115_000}(terms);
        vm.prank(ealice);
        escEdLusd.setReady{gas: 200_000}(terms);
        (, uint8 fl,,,) = escEdLusd.getSwap(h);
        assertEq(fl & 1, 1, "disbursed");
        assertEq(lusd.balanceOf(ebob), uint256(f.stipend) * GWEI);
    }

    /// @dev A gas-burning Bob cannot block setReady; the stipend is paid at settlement.
    function test_StipendBurnerCannotBlockSetReady() public {
        bytes32 h = _open();
        lusd.setGasBurner(ebob);
        vm.prank(ealice);
        escEdLusd.setReady{gas: 300_000}(terms);
        (uint8 st, uint8 fl,,,) = escEdLusd.getSwap(h);
        assertEq(st, 2);
        assertEq(fl & 1, 0);
        lusd.setGasBurner(address(0));
        vm.prank(ebob);
        escEdLusd.claim(terms, k.sb);
        vm.prank(ebob);
        escEdLusd.settlePublic(terms, address(0xD4));
        assertEq(lusd.balanceOf(address(0xD4)), (uint256(f.payout) + f.stipend) * GWEI);
    }

    /// @dev refund, punish and cancelMutual on the LUSD leaf, with in-kind payouts.
    function test_RefundPunishCancelInKind() public {
        bytes32 h = _open();
        vm.warp(f.t0);
        vm.prank(ealice);
        escEdLusd.refund(terms, k.sa);
        (uint8 st,,,, bytes32 s) = escEdLusd.getSwap(h);
        assertEq(st, 4);
        assertEq(s, k.sa);
        vm.prank(ealice);
        escEdLusd.settlePublic(terms, address(0xA1));
        assertEq(lusd.balanceOf(address(0xA1)), vault * GWEI);
        // Punish.
        vm.warp(T);
        TE memory g = f;
        g.aliceSalt = bytes16(keccak256("punish"));
        bytes memory t2 = _encE(g);
        vm.prank(ealice);
        h = escEdLusd.openSwapPublic(t2, k.q);
        vm.warp(g.t2);
        vm.prank(ebob);
        escEdLusd.punish(t2);
        vm.prank(ebob);
        escEdLusd.settlePublic(t2, address(0xB1));
        assertEq(lusd.balanceOf(address(0xB1)), vault * GWEI);
        // Cancel.
        vm.warp(T);
        g.aliceSalt = bytes16(keccak256("cancel"));
        bytes memory t3 = _encE(g);
        vm.prank(ealice);
        escEdLusd.openSwapPublic(t3, k.q);
        vm.prank(ebob);
        escEdLusd.cancelMutual(t3);
        vm.prank(ealice);
        escEdLusd.cancelMutual(t3);
        vm.prank(ealice);
        escEdLusd.settlePublic(t3, address(0xC1));
        assertEq(lusd.balanceOf(address(0xC1)), vault * GWEI);
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), 0);
        assertEq(escEdLusd.accruedDeployerFeeWei(), 0);
    }

    /// @dev Shielded P[LUSD] path with real proofs: exact publicOut == vault (0x8010 otherwise),
    /// forbidden fee recipients (0x8011), claim and settleToPool.
    function test_Shielded_Lusd_FundClaimSettleToPool() public {
        IParnotePool.TransactArgs memory d = _args(fx, ".lusd.deposit");
        lusd.mint(DEPOSITOR, uint256(d.publicIn) * GWEI);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".lusd.deposit.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(d);
        bytes memory t = vm.parseJsonBytes(fx, ".lusd.terms");
        vm.warp(_u(fx, ".lusd.fund.ts"));
        IParnotePool.TransactArgs memory a = _args(fx, ".lusd.fund");
        a.publicOut += 1;
        vm.expectRevert(_errE(0x8010));
        escEdLusd.fundSwapFromPool(t, k.q, a);
        address[4] memory badFr = [TM_A, LUSD_A, SP_A, BO_A];
        for (uint256 i; i < 4; ++i) {
            a = _args(fx, ".lusd.fund");
            a.feeRecipient = badFr[i];
            vm.expectRevert(_errE(0x8011));
            escEdLusd.fundSwapFromPool(t, k.q, a);
        }
        bytes32 h = escEdLusd.fundSwapFromPool(t, k.q, _args(fx, ".lusd.fund"));
        assertEq(h, vm.parseJsonBytes32(fx, ".lusd.termsHash"));
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), _u(fx, ".lusd.vault") * GWEI);
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEdLusd.setReady(t);
        assertEq(lusd.balanceOf(FOL_AUTH), _u(fx, ".lusd.stipend") * GWEI);
        vm.warp(T + 300);
        vm.prank(FOL_AUTH);
        escEdLusd.claim(t, k.sb);
        vm.warp(_u(fx, ".lusd.settleClaimed.ts"));
        vm.prank(FOL_AUTH);
        escEdLusd.settleToPool(t, _args(fx, ".lusd.settleClaimed"));
        assertEq(pLusd.trackedTvlGwei(), _u(fx, ".lusd.payout"));
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), _u(fx, ".lusd.fee") * GWEI, "zero dust");
    }
}
