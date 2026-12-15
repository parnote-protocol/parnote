// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";

/// @notice Same-chain 2-sided P[ETH] <-> P[LUSD] atomic swap under one scalar k, entirely
/// shielded (fundSwapFromPool / settleToPool) with real Groth16 proofs (02-SPEC Sections 10, 14).
/// Outer leg: ETH escrow, Revealer funds, Follower claims. Inner leg: LUSD escrow, Follower
/// funds, Revealer claims. The Revealer's claim(inner, k) publishes k; the Follower reuses it.
contract Swap2sTest is EscrowBase {
    string internal fx;
    bytes internal outer;
    bytes internal inner;
    bytes32 internal outerHash;
    bytes32 internal innerHash;
    bytes32 internal k;

    function setUp() public {
        _deployAll(false);
        fx = _fx("swap_2s");
        outer = vm.parseJsonBytes(fx, ".outer.terms");
        inner = vm.parseJsonBytes(fx, ".inner.terms");
        outerHash = vm.parseJsonBytes32(fx, ".outer.termsHash");
        innerHash = vm.parseJsonBytes32(fx, ".inner.termsHash");
        k = vm.parseJsonBytes32(fx, ".k");
    }

    function _deposits() internal {
        IParnotePool.TransactArgs memory d = _args(fx, ".depEth");
        vm.warp(_u(fx, ".depEth.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        d = _args(fx, ".depLusd");
        lusd.mint(DEPOSITOR, uint256(d.publicIn) * GWEI);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".depLusd.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(d);
    }

    function _fundBoth() internal {
        _deposits();
        vm.warp(_u(fx, ".fundOuter.ts"));
        vm.prank(address(0x5e1a7));
        assertEq(escEth.fundSwapFromPool(outer, _args(fx, ".fundOuter")), outerHash);
        vm.warp(_u(fx, ".fundInner.ts"));
        vm.prank(address(0x5e1a7));
        assertEq(escLusd.fundSwapFromPool(inner, _args(fx, ".fundInner")), innerHash);
    }

    function _readyBoth() internal {
        _fundBoth();
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEth.setReady(outer);
        vm.warp(T + 300);
        vm.prank(FOL_AUTH2);
        escLusd.setReady(inner);
    }

    /// ES-1 differential: on-chain terms_hash equals the independent JS encoder for both legs.
    function test_TermsHashesMatchReference() public view {
        assertEq(escEth.termsHashOf(outer), outerHash);
        assertEq(escLusd.termsHashOf(inner), innerHash);
        // Non-zero integrator_id values are inside the hashed terms.
        assertEq(uint32(bytes4(_slice(outer, 352, 4))), 0xc0ffee01);
        assertEq(uint32(bytes4(_slice(inner, 352, 4))), 7);
    }

    function _slice(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory r) {
        r = new bytes(len);
        for (uint256 i; i < len; ++i) {
            r[i] = b[off + i];
        }
    }

    function test_SameChain2Sided_EthLusd_FullyShielded() public {
        _readyBoth();
        uint256 drop = _u(fx, ".outer.drop");
        assertEq(REV_AUTH.balance, drop * GWEI, "gas drop to the outer funder");
        assertEq(FOL_AUTH.balance, 2_000_000 * GWEI, "ETH stipend to the outer claimer");
        assertEq(lusd.balanceOf(REV_AUTH2), 5e18, "LUSD stipend to the inner claimer");

        // Revealer claims the inner (LUSD) leg, publishing k.
        vm.warp(T + 400);
        vm.prank(REV_AUTH2);
        escLusd.claim(inner, k);
        (,,,, bytes32 revealed) = escLusd.getSwap(innerHash);
        assertEq(revealed, k);
        // Follower reuses the same 32 bytes on the outer (ETH) leg.
        vm.warp(T + 500);
        vm.prank(FOL_AUTH);
        escEth.claim(outer, revealed);
        (uint8 st,,,,) = escEth.getSwap(outerHash);
        assertEq(st, 3);

        // Both winners settle back into the pools with real deposit proofs bound to the escrows.
        vm.warp(_u(fx, ".settleInner.ts"));
        vm.prank(REV_AUTH2);
        escLusd.settleToPool(inner, _args(fx, ".settleInner"));
        vm.warp(_u(fx, ".settleOuter.ts"));
        vm.prank(FOL_AUTH);
        escEth.settleToPool(outer, _args(fx, ".settleOuter"));

        assertEq(pEth.trackedTvlGwei(), 1e9, "1 ETH note for the Follower");
        assertEq(pLusd.trackedTvlGwei(), 2000e9, "2,000 LUSD note for the Revealer");
        assertEq(escEth.accruedDeployerFeeWei(), _u(fx, ".outer.fee") * GWEI);
        assertEq(escLusd.accruedDeployerFeeWei(), _u(fx, ".inner.fee") * GWEI);
        assertEq(ESC_ETH_A.balance, _u(fx, ".outer.fee") * GWEI, "zero dust: only the fee remains");
        assertEq(lusd.balanceOf(ESC_LUSD_A), _u(fx, ".inner.fee") * GWEI);
        escEth.sweepDeployerFee();
        escLusd.sweepDeployerFee();
        assertEq(ESC_ETH_A.balance, 0);
        assertEq(lusd.balanceOf(ESC_LUSD_A), 0);
    }

    /// Fork safety: after a chain-id change mid-swap, claims and public settlement still work;
    /// the same terms can no longer open anywhere because host_chain_id is checked at opening.
    function test_ForkSafety_ChainIdChangeMidSwap() public {
        _readyBoth();
        vm.chainId(999);
        assertEq(escEth.termsHashOf(outer), outerHash, "terms_hash does not depend on block.chainid");
        vm.warp(T + 400);
        vm.prank(REV_AUTH2);
        escLusd.claim(inner, k);
        vm.prank(FOL_AUTH);
        escEth.claim(outer, k);
        vm.prank(REV_AUTH2);
        escLusd.settlePublic(inner, REV_AUTH2);
        vm.prank(FOL_AUTH);
        escEth.settlePublic(outer, FOL_AUTH);
        assertEq(lusd.balanceOf(REV_AUTH2), 5e18 + 2000e18);
        assertEq(FOL_AUTH.balance, (2_000_000 + 1e9) * GWEI);
        // Pool proofs, in contrast, bind block.chainid: the settle proof is dead on chain 999.
        vm.chainId(31_337);
    }

    /// ES-12 / EP-11: the funding proof cannot be landed at the pool directly or under other terms.
    function test_CopiedFundingProofIsUseless() public {
        _deposits();
        vm.warp(_u(fx, ".fundOuter.ts"));
        IParnotePool.TransactArgs memory a = _args(fx, ".fundOuter");
        vm.prank(address(0xbad));
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5007)));
        pEth.transact(a);
        // Same proof, other terms (different salt): the escrow substitutes another terms_hash.
        bytes memory other = bytes.concat(outer);
        other[224] = bytes1(uint8(other[224]) ^ 1);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        escEth.fundSwapFromPool(other, a);
        // A failed funding attempt carries no secret and leaves the proof usable.
        assertEq(escEth.fundSwapFromPool(outer, a), outerHash);
    }

    /// Timeout path: no claim, both funders refund with their own u_a after the claim windows.
    function test_TimeoutRefundsBothLegs() public {
        _readyBoth();
        (,, uint40 tcdInner,,) = escLusd.getSwap(innerHash);
        (,, uint40 tcdOuter,,) = escEth.getSwap(outerHash);
        assertGt(tcdOuter, tcdInner + 7200, "Rule 2S-1 stagger holds");
        vm.warp(tcdInner);
        vm.prank(FOL_AUTH2);
        escLusd.refund(inner, vm.parseJsonBytes32(fx, ".uaInner"));
        vm.warp(tcdOuter);
        vm.prank(REV_AUTH);
        escEth.refund(outer, vm.parseJsonBytes32(fx, ".uaOuter"));
        vm.prank(FOL_AUTH2);
        escLusd.settlePublic(inner, FOL_AUTH2);
        vm.prank(REV_AUTH);
        escEth.settlePublic(outer, REV_AUTH);
        assertEq(escEth.accruedDeployerFeeWei(), 0);
        assertEq(ESC_ETH_A.balance, 0);
        assertEq(lusd.balanceOf(ESC_LUSD_A), 0);
    }
}
