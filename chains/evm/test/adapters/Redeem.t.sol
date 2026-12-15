// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";
import {Base} from "../utils/Base.sol";

contract RejectingRelayer {
    function relay(ParnoteRedeemAdapter a, bytes calldata data) external {
        (bool ok, bytes memory e) = address(a).call(data);
        if (!ok) {
            assembly {
                revert(add(e, 32), mload(e))
            }
        }
    }

    receive() external payable {
        revert("no");
    }
}

contract ReentrantRelayer {
    bytes public lastRevert;
    bytes internal data;
    ParnoteRedeemAdapter internal a;

    function relay(ParnoteRedeemAdapter a_, bytes calldata data_) external {
        a = a_;
        data = data_;
        (bool ok,) = address(a_).call(data_);
        require(ok, "relay failed");
    }

    receive() external payable {
        (bool ok, bytes memory e) = address(a).call(data);
        if (!ok) lastRevert = e;
    }
}

/// @notice ParnoteRedeemAdapter (05-SPEC) RA-1..RA-10 against a Liquity v1 model and the real P[ETH]
/// with a real deposit proof that binds the adapter as depositor.
contract RedeemTest is Base {
    ParnoteRedeemAdapter.RedeemIntent internal intent;
    ParnoteRedeemAdapter.Sig internal noPermit;
    ParnoteRedeemAdapter.RedeemHints internal hints;
    IParnotePool.TransactArgs internal ethArgs;
    address internal owner;
    uint256 internal ownerPk;
    address internal relayer = address(0x7E1A7E);
    string internal fx;

    function setUp() public {
        _deployAll(false);
        fx = _fx("redeem");
        (owner, ownerPk) = makeAddrAndKey("redeem-owner");
        ethArgs = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        intent = ParnoteRedeemAdapter.RedeemIntent({
            owner: owner,
            refundRecipient: address(0),
            lusdIn: 1100e18,
            ethToPool: 0.5 ether,
            ethTransactHash: keccak256(abi.encode(ethArgs)),
            maxFeePct: 0.01e18,
            deadline: block.timestamp + 600
        });
        // One deep trove: a 1,100 LUSD partial redemption leaves net debt above MIN_NET_DEBT.
        tm.addTrove(5000e18, 10e18);
        vm.deal(AP_A, 100 ether);
        hints.partialRedemptionHintNICR = tm.nicrAfter(0, 1100e18);
        lusd.mint(owner, 10_000e18);
    }

    function _err(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ParnoteRedeemAdapter.RedeemError.selector, c);
    }

    function _digest(ParnoteRedeemAdapter.RedeemIntent memory i) internal view returns (bytes32) {
        bytes32 ds = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ParnoteRedeemAdapter"),
                keccak256("1"),
                block.chainid,
                REDEEM_A
            )
        );
        bytes32 sh = keccak256(
            abi.encode(
                keccak256(
                    "RedeemIntent(address owner,address refundRecipient,uint256 lusdIn,uint256 ethToPool,bytes32 ethTransactHash,uint256 maxFeePct,uint256 deadline)"
                ),
                i.owner,
                i.refundRecipient,
                i.lusdIn,
                i.ethToPool,
                i.ethTransactHash,
                i.maxFeePct,
                i.deadline
            )
        );
        return keccak256(abi.encodePacked(hex"1901", ds, sh));
    }

    function _sig(ParnoteRedeemAdapter.RedeemIntent memory i)
        internal
        view
        returns (ParnoteRedeemAdapter.Sig memory s)
    {
        (s.v, s.r, s.s) = vm.sign(ownerPk, _digest(i));
    }

    function _permit(uint256 amount, uint256 deadline) internal view returns (ParnoteRedeemAdapter.Sig memory s) {
        (s.v, s.r, s.s) = vm.sign(ownerPk, lusd.permitDigest(owner, REDEEM_A, amount, lusd.nonces(owner), deadline));
    }

    function _call(ParnoteRedeemAdapter.RedeemIntent memory i) internal {
        ParnoteRedeemAdapter.Sig memory s = _sig(i);
        ParnoteRedeemAdapter.Sig memory p = _permit(i.lusdIn, i.deadline);
        vm.prank(relayer);
        redeem.redeemToPool(i, s, p, hints, ethArgs);
    }

    function _expect(ParnoteRedeemAdapter.RedeemIntent memory i, bytes memory err) internal {
        ParnoteRedeemAdapter.Sig memory s = _sig(i);
        ParnoteRedeemAdapter.Sig memory p = _permit(i.lusdIn, i.deadline);
        vm.prank(relayer);
        vm.expectRevert(err);
        redeem.redeemToPool(i, s, p, hints, ethArgs);
    }

    /// RA-1: full burn; exact ETH into P[ETH]; relayer gets the surplus; zero deltas.
    function test_RA1_FullBurnDepositsExactEth() public {
        uint256 supplyBefore = lusd.totalSupply();
        _call(intent);
        assertEq(lusd.totalSupply(), supplyBefore - 1100e18, "fully burned");
        assertEq(P_ETH_A.balance, 0.5 ether);
        assertEq(pEth.trackedTvlGwei(), 0.5e9);
        uint256 eth = (1100e18 * 1e18) / 2000e18;
        assertEq(relayer.balance, eth - (eth * 5e15) / 1e18 - 0.5 ether, "surplus to relayer");
        assertEq(REDEEM_A.balance, 0);
        assertEq(lusd.balanceOf(REDEEM_A), 0);
        assertTrue(pEth.nullifierSpent(ethArgs.nf0));
    }

    /// RA-2: MIN_NET_DEBT truncation leaves unburned LUSD, refunded to refundRecipient.
    function test_RA2_MinNetDebtTruncationRefund() public {
        // Rebuild Liquity: trove A redeems fully (1,000 LUSD), trove B would drop below MIN_NET_DEBT.
        tm.clearTroves();
        tm.setPrice(1900e18);
        tm.addTrove(1200e18, 5e18);
        tm.addTrove(2000e18, 10e18);
        hints.partialRedemptionHintNICR = tm.nicrAfter(1, 100e18);
        ParnoteRedeemAdapter.RedeemIntent memory i = intent;
        _expect(i, _err(0x9005)); // refundRecipient == 0 requires a complete burn
        i.refundRecipient = address(0xFEFE);
        _call(i);
        assertEq(lusd.balanceOf(address(0xFEFE)), 100e18, "unburned remainder refunded");
        assertEq(lusd.balanceOf(REDEEM_A), 0);
        assertEq(P_ETH_A.balance, 0.5 ether);
    }

    /// RA-3: a stale hint that redeems nothing reverts atomically in Liquity; owner keeps the LUSD.
    function test_RA3_StaleHintReverts() public {
        hints.partialRedemptionHintNICR = 1;
        ParnoteRedeemAdapter.Sig memory s = _sig(intent);
        ParnoteRedeemAdapter.Sig memory p = _permit(intent.lusdIn, intent.deadline);
        vm.prank(relayer);
        vm.expectRevert("TroveManager: Unable to redeem any amount");
        redeem.redeemToPool(intent, s, p, hints, ethArgs);
        assertEq(lusd.balanceOf(owner), 10_000e18);
    }

    /// RA-4: under-delivery reverts 0x9006.
    function test_RA4_UnderDelivery() public {
        tm.setPrice(2300e18);
        hints.partialRedemptionHintNICR = tm.nicrAfter(0, 1100e18);
        _expect(intent, _err(0x9006));
    }

    /// RA-5: a front-run permit does not block the redemption.
    function test_RA5_FrontRunPermit() public {
        ParnoteRedeemAdapter.Sig memory p = _permit(intent.lusdIn, intent.deadline);
        lusd.permit(owner, REDEEM_A, intent.lusdIn, intent.deadline, p.v, p.r, p.s);
        ParnoteRedeemAdapter.Sig memory s = _sig(intent);
        vm.prank(relayer);
        redeem.redeemToPool(intent, s, p, hints, ethArgs);
        assertEq(P_ETH_A.balance, 0.5 ether);
        // permitSig.r == 0 skips the permit entirely.
        assertEq(lusd.allowance(owner, REDEEM_A), 0);
    }

    /// RA-6: expired intents revert 0x9001.
    function test_RA6_Expired() public {
        ParnoteRedeemAdapter.RedeemIntent memory i = intent;
        i.deadline = block.timestamp - 1;
        _expect(i, _err(0x9001));
    }

    /// RA-7: signature rules (wrong signer, high-S, bad v) revert 0x9003.
    function test_RA7_SignatureRules() public {
        ParnoteRedeemAdapter.Sig memory s = _sig(intent);
        ParnoteRedeemAdapter.Sig memory p = _permit(intent.lusdIn, intent.deadline);
        ParnoteRedeemAdapter.Sig memory hs = ParnoteRedeemAdapter.Sig({
            v: s.v == 27 ? 28 : 27,
            r: s.r,
            s: bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - uint256(s.s))
        });
        vm.prank(relayer);
        vm.expectRevert(_err(0x9003));
        redeem.redeemToPool(intent, hs, p, hints, ethArgs);
        ParnoteRedeemAdapter.Sig memory bv = ParnoteRedeemAdapter.Sig({v: 29, r: s.r, s: s.s});
        vm.prank(relayer);
        vm.expectRevert(_err(0x9003));
        redeem.redeemToPool(intent, bv, p, hints, ethArgs);
        (, uint256 otherPk) = makeAddrAndKey("other");
        ParnoteRedeemAdapter.Sig memory os;
        (os.v, os.r, os.s) = vm.sign(otherPk, _digest(intent));
        vm.prank(relayer);
        vm.expectRevert(_err(0x9003));
        redeem.redeemToPool(intent, os, p, hints, ethArgs);
    }

    /// RA-8: receive() reverts unless ActivePool inside redeemCollateral.
    function test_RA8_ReceiveGuard() public {
        vm.deal(AP_A, 1 ether);
        vm.prank(AP_A);
        (bool ok, bytes memory e) = REDEEM_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(_code(e), 0x9007);
        vm.deal(address(this), 1 ether);
        (ok, e) = REDEEM_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(_code(e), 0x9007);
    }

    /// RA-9: reentrancy through the relayer surplus push hits the lock; a rejecting relayer fails 0x9008.
    function test_RA9_ReentrancyAndRelayerPayout() public {
        ParnoteRedeemAdapter.Sig memory s = _sig(intent);
        ParnoteRedeemAdapter.Sig memory p = _permit(intent.lusdIn, intent.deadline);
        bytes memory data = abi.encodeCall(ParnoteRedeemAdapter.redeemToPool, (intent, s, p, hints, ethArgs));
        RejectingRelayer rj = new RejectingRelayer();
        vm.expectRevert(_err(0x9008));
        rj.relay(redeem, data);
        ReentrantRelayer rr = new ReentrantRelayer();
        rr.relay(redeem, data);
        assertEq(_code(rr.lastRevert()), 0x9009);
    }

    /// RA-10: pre-existing LUSD and ETH donations neither brick nor leak; replay reverts 0x500D.
    function test_RA10_DonationsAndReplay() public {
        lusd.mint(REDEEM_A, 7e18);
        vm.deal(REDEEM_A, 3 ether);
        _call(intent);
        assertEq(lusd.balanceOf(REDEEM_A), 7e18);
        assertEq(REDEEM_A.balance, 3 ether);
        hints.partialRedemptionHintNICR = tm.nicrAfter(0, 1100e18);
        ParnoteRedeemAdapter.RedeemIntent memory i = intent;
        i.deadline += 1; // fresh signature, same proof
        _expect(i, abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500D)));
    }

    /// Intent validation 0x9002 and transact-hash binding 0x9004.
    function test_IntentRules() public {
        ParnoteRedeemAdapter.RedeemIntent memory i = intent;
        i.maxFeePct = 0.004e18;
        _expect(i, _err(0x9002));
        i = intent;
        i.ethToPool = 0.5 ether + 1;
        _expect(i, _err(0x9002));
        i = intent;
        i.refundRecipient = TM_A;
        _expect(i, _err(0x9002));
        i = intent;
        i.refundRecipient = P_ETH_A;
        _expect(i, _err(0x9002));
        i = intent;
        i.lusdIn = 0;
        _expect(i, _err(0x9002));
        i = intent;
        i.ethTransactHash = bytes32(uint256(1));
        _expect(i, _err(0x9004));
        // Canonical deposit-only profile.
        ethArgs.flags = 1;
        i = intent;
        i.ethTransactHash = keccak256(abi.encode(ethArgs));
        _expect(i, _err(0x9002));
    }

    function test_DomainAndEip5267() public {
        (bytes1 fields, string memory name, string memory version, uint256 cid, address vc, bytes32 salt,) =
            redeem.eip712Domain();
        assertEq(fields, hex"0f");
        assertEq(name, "ParnoteRedeemAdapter");
        assertEq(version, "1");
        assertEq(cid, block.chainid);
        assertEq(vc, REDEEM_A);
        assertEq(salt, bytes32(0));
        assertEq(redeem.intentDigest(intent), _digest(intent));
        vm.chainId(7);
        assertEq(redeem.intentDigest(intent), _digest(intent), "dynamic fallback after a chain id change");
    }

    function test_ConstructorConfig() public {
        vm.expectRevert(_err(0x900A));
        new ParnoteRedeemAdapter(P_ETH_A, LUSD_A, AP_A, AP_A); // LUSD names another TroveManager
        vm.expectRevert(_err(0x900A));
        new ParnoteRedeemAdapter(P_ETH_A, P_ETH_A, TM_A, AP_A); // not a token
        vm.chainId(1);
        vm.expectRevert(_err(0x900A));
        new ParnoteRedeemAdapter(P_ETH_A, LUSD_A, TM_A, AP_A); // non-canonical on chain id 1
    }
}
