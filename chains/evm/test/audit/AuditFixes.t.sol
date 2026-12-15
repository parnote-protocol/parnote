// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ILUSDToken} from "../../src/interfaces/ILiquity.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {TokenLib} from "../../src/lib/TokenLib.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {MockToken} from "../mocks/MockTokens.sol";
import {MockActivePool} from "../mocks/MockLiquity.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";
import {EdBase} from "../utils/EdBase.sol";
import {Base} from "../utils/Base.sol";
import {Vm} from "forge-std/Vm.sol";

/// @dev Runtime that returns tload(2) of the account it runs at (PUSH1 2, TLOAD, PUSH1 0,
/// MSTORE, PUSH1 32, PUSH1 0, RETURN). Etched over a contract, it reads that contract's
/// transient slot 2 (POOL_RECEIVED_WEI).
bytes constant TLOAD2_READER = hex"60025c60005260206000f3";

/// @dev Foundry clears transient storage between the top-level calls of a test, so the
/// funding call and the read run inside one call of this contract: call `target` with
/// `data`, swap in TLOAD2_READER, read slot 2, restore the code.
contract SlotTwoProbe {
    Vm internal constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function callThenRead(address target, bytes calldata data) external payable returns (uint256 v) {
        (bool ok, bytes memory err) = target.call{value: msg.value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(err, 32), mload(err))
            }
        }
        bytes memory code = target.code;
        VM.etch(target, TLOAD2_READER);
        bytes memory ret;
        (ok, ret) = target.staticcall("");
        require(ok && ret.length == 32, "probe");
        v = abi.decode(ret, (uint256));
        VM.etch(target, code);
    }
}

abstract contract TransientProbe is Base {
    /// @dev Calls `target` with `data` and returns its transient slot 2 at the end of that call.
    function _callSlot2(address target, bytes memory data) internal returns (uint256) {
        return new SlotTwoProbe().callThenRead(target, data);
    }
}

contract TokenLibProbe {
    function bal(address token, address who) external view returns (bool ok, uint256 b) {
        return TokenLib.tryBalanceOf(token, who);
    }
}

contract RevertWithWord {
    fallback() external {
        assembly ("memory-safe") {
            mstore(0, 0xdeadbeef)
            revert(0, 32)
        }
    }
}

contract ShortReturn {
    fallback() external {
        assembly ("memory-safe") {
            mstore(0, not(0))
            return(0, 31)
        }
    }
}

/// @notice EVM-P2-2 and the P3 fixes on the secp256k1 escrows, the bond, TokenLib and P[LUSD].
contract AuditSecpTest is EscrowBase, TransientProbe {
    TF internal f;
    bytes internal terms;
    uint256 internal vault;
    uint256 internal fee;

    function setUp() public {
        _deployAll(true);
        f = _defaults();
        terms = _enc(f);
        (fee, vault) = _vault(f);
        vm.deal(alice, 100 ether);
        vm.deal(DEPOSITOR, 100 ether);
    }

    function _open() internal returns (bytes32 h) {
        vm.prank(alice);
        h = escEth.openSwapPublic{value: vault * GWEI}(terms);
    }

    function _ready() internal returns (bytes32 h) {
        h = _open();
        vm.prank(alice);
        escEth.setReady(terms);
    }

    function _status(bytes32 h) internal view returns (uint8 st) {
        (st,,,,) = escEth.getSwap(h);
    }

    // ------------------------------------------------------------ EVM-P2-2
    function test_P2_2_AliceConsentBlocksSetReady() public {
        bytes32 h = _open();
        vm.prank(alice);
        escEth.cancelMutual(terms);
        vm.prank(alice);
        vm.expectRevert(_err(0x700A));
        escEth.setReady(terms);
        assertEq(_status(h), 1);
    }

    /// @dev T32-P2-1: Bob's cancel consent in Open also forbids setReady, so the stipend is
    /// never pushed to a Bob who already walked away, and Alice's own consent then completes
    /// the cancel and returns payout + fee + stipend to her in full.
    function test_T32_P2_1_BobConsentBlocksSetReady() public {
        bytes32 h = _open();
        vm.prank(bob);
        escEth.cancelMutual(terms);
        uint256 bob0 = bob.balance;
        uint256 acc0 = escEth.accruedDeployerFeeWei();
        vm.prank(alice);
        vm.expectRevert(_err(0x700A));
        escEth.setReady(terms);
        assertEq(bob.balance, bob0, "stipend not disbursed");
        assertEq(_status(h), 1);
        vm.prank(alice);
        escEth.cancelMutual(terms);
        assertEq(_status(h), 5);
        address dest = address(0xD7);
        vm.prank(alice);
        escEth.settlePublic(terms, dest);
        assertEq(dest.balance, vault * GWEI, "payout + fee + stipend");
        assertEq(escEth.accruedDeployerFeeWei(), acc0);
        assertEq(ESC_ETH_A.balance, acc0);
    }

    function test_P2_2_BobConsentBlocksClaim() public {
        bytes32 h = _ready();
        vm.prank(bob);
        escEth.cancelMutual(terms);
        vm.prank(bob);
        vm.expectRevert(_err(0x700A));
        escEth.claim(terms, bytes32(UB));
        // Alice's consent alone does not block Bob's claim.
        f.aliceSalt = bytes16(keccak256("p2-2"));
        terms = _enc(f);
        bytes32 h2 = _ready();
        vm.prank(alice);
        escEth.cancelMutual(terms);
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        assertEq(_status(h2), 3);
        assertEq(_status(h), 2);
    }

    /// @dev EVM-P2-2 keeps refund open after Alice's own consent, so a Bob who never
    /// consents cannot hold her vault: she refunds from Open at t0 and from Ready at
    /// t_claim_deadline exactly as without consent.
    function test_P2_2_AliceConsentDoesNotBlockRefund() public {
        bytes32 h = _open();
        vm.prank(alice);
        escEth.cancelMutual(terms);
        vm.warp(f.t0);
        vm.prank(alice);
        escEth.refund(terms, bytes32(UA));
        assertEq(_status(h), 4);
        // From Ready after the claim deadline.
        f.aliceSalt = bytes16(keccak256("p2-2"));
        f.t0 = uint64(block.timestamp + 100);
        f.tReady = uint64(block.timestamp + 200);
        f.tTargetRefund = f.tReady + f.claimWindow + 172_800;
        terms = _enc(f);
        bytes32 h2 = _ready();
        vm.prank(alice);
        escEth.cancelMutual(terms);
        vm.warp(block.timestamp + f.claimWindow - 1);
        vm.prank(alice);
        vm.expectRevert(_err(0x700C)); // still the claim window
        escEth.refund(terms, bytes32(UA));
        vm.warp(block.timestamp + 1);
        vm.prank(alice);
        escEth.refund(terms, bytes32(UA));
        assertEq(_status(h2), 4);
        vm.prank(alice);
        escEth.settlePublic(terms, alice);
    }

    function test_P2_2_LusdLeafSharesTheGuards() public {
        TF memory g = _defaults();
        g.tag = bytes16("ethereum:ETH");
        bytes memory t = _enc(g);
        (, uint256 v) = _vault(g);
        lusd.mint(alice, v * GWEI);
        vm.prank(alice);
        lusd.approve(ESC_LUSD_A, type(uint256).max);
        vm.prank(alice);
        escLusd.openSwapPublic(t);
        vm.prank(alice);
        escLusd.setReady(t);
        vm.prank(bob);
        escLusd.cancelMutual(t);
        vm.prank(bob);
        vm.expectRevert(_err(0x700A));
        escLusd.claim(t, bytes32(UB));
    }

    // ------------------------------------------------------------ P3.8 and P3.9
    function test_P3_8_ZeroFeeRecipientWithFeeRejected() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        IParnotePool.TransactArgs memory a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        a.fee = 1;
        vm.expectRevert(_err(0x7011));
        escEth.fundSwapFromPool(terms, a);
        // settleToPool, same rule.
        _open();
        vm.warp(f.t0);
        vm.prank(alice);
        escEth.refund(terms, bytes32(UA));
        IParnotePool.TransactArgs memory d = _stub(IParnotePool(P_ETH_A), 3, uint64(vault), 0, 1);
        vm.prank(alice);
        vm.expectRevert(_err(0x7011));
        escEth.settleToPool(terms, d);
        d.fee = 0;
        vm.prank(alice);
        escEth.settleToPool(terms, d);
    }

    function test_P3_9_QuoteSharesAmountRules() public {
        TF memory g = _defaults();
        g.payout = 0;
        vm.expectRevert(_err(0x7006));
        escEth.quote(_enc(g));
        g = _defaults();
        g.target = 0;
        vm.expectRevert(_err(0x7006));
        escEth.quote(_enc(g));
        g = _defaults();
        g.payout = type(uint64).max;
        vm.expectRevert(_err(0x7006));
        escEth.quote(_enc(g));
        (uint64 qf, uint64 qv) = escEth.quote(terms);
        assertEq(qf, fee);
        assertEq(qv, vault);
    }

    // ------------------------------------------------------------ P3.3 constructors
    function test_P3_3_SecpConstructorPoolChecks() public {
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(address(0xBEEF0001)); // no code
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(address(0xffff)); // precompile range
        address self = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(self);
        assertEq(new ParnoteEscrowSecp256k1(P_ETH_A).POOL(), P_ETH_A);
    }

    function test_P3_3_BondConstructorPoolChecks() public {
        bytes memory e = abi.encodeWithSelector(ParnoteBond.BondError.selector, uint16(0x100E));
        vm.expectRevert(e);
        new ParnoteBond(address(0xBEEF0001));
        vm.expectRevert(e);
        new ParnoteBond(address(0));
        vm.expectRevert(e);
        new ParnoteBond(address(0x0100));
        address self = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.expectRevert(e);
        new ParnoteBond(self);
        assertEq(new ParnoteBond(P_ETH_A).POOL(), P_ETH_A);
    }

    // ------------------------------------------------------------ P3.4 LUSD settleToPool delta
    function test_P3_4_LusdDepositToPoolExactDebit() public {
        TF memory g = _defaults();
        g.tag = bytes16("ethereum:ETH");
        bytes memory t = _enc(g);
        (uint256 gfee, uint256 v) = _vault(g);
        lusd.mint(alice, v * GWEI);
        vm.prank(alice);
        lusd.approve(ESC_LUSD_A, type(uint256).max);
        vm.prank(alice);
        escLusd.openSwapPublic(t);
        vm.warp(g.t0);
        vm.prank(alice);
        escLusd.refund(t, bytes32(UA));
        uint64 winner = g.payout + uint64(gfee) + g.stipend;
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_LUSD_A), 5, winner, 0, 0);
        bytes memory balCall = abi.encodeWithSelector(ILUSDToken.balanceOf.selector, ESC_LUSD_A);
        // The escrow balance does not move by exactly the winner amount.
        vm.mockCall(LUSD_A, balCall, abi.encode(uint256(7)));
        vm.prank(alice);
        vm.expectRevert(_err(0x7012));
        escLusd.settleToPool(t, a);
        vm.clearMockedCalls();
        // An unreadable balance is refused too.
        vm.mockCallRevert(LUSD_A, balCall, "");
        vm.prank(alice);
        vm.expectRevert(_err(0x7012));
        escLusd.settleToPool(t, a);
        vm.clearMockedCalls();
        vm.prank(alice);
        escLusd.settleToPool(t, a);
        assertEq(lusd.balanceOf(ESC_LUSD_A), 0);
        assertEq(pLusd.trackedTvlGwei(), winner);
    }

    // ------------------------------------------------------------ P3.10 transient slot 2
    function test_P3_10_EscrowClearsPoolReceived() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        IParnotePool.TransactArgs memory a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        uint256 slot2 = _callSlot2(ESC_ETH_A, abi.encodeCall(escEth.fundSwapFromPool, (terms, a)));
        assertEq(ESC_ETH_A.balance, vault * GWEI);
        assertEq(slot2, 0, "POOL_RECEIVED_WEI cleared");
    }

    function test_P3_10_BondClearsPoolReceived() public {
        uint64 bonded = 50_000_000;
        vm.prank(COLD);
        bytes32 id = bond.createBond(bonded, bytes16(uint128(1)), bytes32(uint256(7)), bytes32(uint256(8)), 1);
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: uint256(bonded) * GWEI}(_stub(IParnotePool(P_ETH_A), 1, bonded, 0, 0));
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_ETH_A), 2, 0, bonded, 0);
        a.recipient = BOND_A;
        uint256 slot2 = _callSlot2(BOND_A, abi.encodeCall(bond.fundBondFromPool, (id, a)));
        assertEq(BOND_A.balance, uint256(bonded) * GWEI);
        assertEq(slot2, 0, "POOL_RECEIVED_WEI cleared");
    }

    // ------------------------------------------------------------ P3.1 TokenLib and P[LUSD]
    function test_P3_1_TryBalanceOfZeroOnFailure() public {
        TokenLibProbe p = new TokenLibProbe();
        address[3] memory bad = [address(0xE0A), address(new RevertWithWord()), address(new ShortReturn())];
        for (uint256 i; i < 3; ++i) {
            (bool ok, uint256 b) = p.bal(bad[i], address(this));
            assertFalse(ok);
            assertEq(b, 0, "balance zeroed on failure");
        }
        lusd.mint(address(this), 42);
        (bool ok2, uint256 b2) = p.bal(LUSD_A, address(this));
        assertTrue(ok2);
        assertEq(b2, 42);
    }

    function test_P3_1_PoolLusdBalanceRevertsWhenUnreadable() public {
        vm.mockCallRevert(LUSD_A, abi.encodeWithSelector(ILUSDToken.balanceOf.selector, P_LUSD_A), "");
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5011)));
        pLusd.poolBalance();
        vm.clearMockedCalls();
        assertEq(pLusd.poolBalance(), 0);
    }
}

/// @notice EVM-P2-2 and the P3 fixes on the Ed25519 escrows and the RFQ router.
contract AuditEdTest is EdBase, TransientProbe {
    string internal fx;
    Keys internal k;
    TE internal f;
    bytes internal terms;
    uint256 internal vault;

    uint256 internal constant MAKER_SK = 0x3a4e7203;
    uint256 internal constant TAKER_SK = 0x7a4e7203;

    function setUp() public {
        _deployEd(true);
        fx = _fx("escrow_ed");
        k = _keys(fx, ".eth");
        f = _defaultsE(k);
        terms = _encE(f);
        (, vault) = _vaultE(f);
        vm.deal(ealice, 100 ether);
        vm.deal(DEPOSITOR, 100 ether);
    }

    function _open() internal returns (bytes32 h) {
        vm.prank(ealice);
        h = escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
    }

    function _ready() internal returns (bytes32 h) {
        h = _open();
        vm.prank(ealice);
        escEdEth.setReady(terms);
    }

    function _status(bytes32 h) internal view returns (uint8 st) {
        (st,,,,) = escEdEth.getSwap(h);
    }

    function _resalt(string memory s) internal {
        f.aliceSalt = bytes16(keccak256(bytes(s)));
        terms = _encE(f);
    }

    // ------------------------------------------------------------ EVM-P2-2
    function test_P2_2_Ed_AliceConsentBlocksSetReady() public {
        bytes32 h = _open();
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.setReady(terms);
        assertEq(_status(h), 1);
    }

    /// @dev T32-P2-1 on the Ed25519 escrow: Bob's consent in Open forbids setReady (no
    /// stipend push), and Alice's consent completes the cancel with a full refund.
    function test_T32_P2_1_Ed_BobConsentBlocksSetReady() public {
        bytes32 h = _open();
        vm.prank(ebob);
        escEdEth.cancelMutual(terms);
        uint256 bob0 = ebob.balance;
        uint256 acc0 = escEdEth.accruedDeployerFeeWei();
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.setReady(terms);
        assertEq(ebob.balance, bob0, "stipend not disbursed");
        assertEq(_status(h), 1);
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        assertEq(_status(h), 6);
        address dest = address(0xD7);
        vm.prank(ealice);
        escEdEth.settlePublic(terms, dest);
        assertEq(dest.balance, vault * GWEI, "payout + fee + stipend");
        assertEq(escEdEth.accruedDeployerFeeWei(), acc0);
        assertEq(ESC_ED_ETH_A.balance, acc0);
    }

    /// @dev T32-P2-1 on the Ed25519 LUSD leaf (shared core).
    function test_T32_P2_1_EdLusd_BobConsentBlocksSetReady() public {
        Keys memory kl = _keys(fx, ".lusd");
        TE memory g = _defaultsE(kl);
        g.tag = bytes16("ethereum:LUSD");
        g.payout = 2000e9;
        bytes memory t = _encE(g);
        (, uint256 v) = _vaultE(g);
        lusd.mint(ealice, v * GWEI);
        vm.prank(ealice);
        lusd.approve(ESC_ED_LUSD_A, type(uint256).max);
        vm.prank(ealice);
        escEdLusd.openSwapPublic(t, kl.q);
        vm.prank(ebob);
        escEdLusd.cancelMutual(t);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdLusd.setReady(t);
        assertEq(lusd.balanceOf(ebob), 0, "stipend not disbursed");
        vm.prank(ealice);
        escEdLusd.cancelMutual(t);
        vm.prank(ealice);
        escEdLusd.settlePublic(t, address(0xD7));
        assertEq(lusd.balanceOf(address(0xD7)), v * GWEI);
    }

    // ------------------------------------------------------------ T32-P3-1
    /// @dev TABLE (runtime starts with 0x00 STOP, no receive path) may never be the pool
    /// fee recipient of an escrow-submitted transact, on either leaf, with or without fee.
    function test_T32_P3_1_TableIsForbiddenFeeRecipient() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        IParnotePool.TransactArgs memory a = _fundArgsE(IParnotePool(P_ETH_A), ESC_ED_ETH_A, 2, uint64(vault));
        a.feeRecipient = ED_TABLE_A;
        a.fee = 1;
        vm.expectRevert(_errE(0x8011));
        escEdEth.fundSwapFromPool(terms, k.q, a);
        a.fee = 0;
        vm.expectRevert(_errE(0x8011));
        escEdEth.fundSwapFromPool(terms, k.q, a);
        // settleToPool on the ETH leaf.
        _open();
        vm.warp(f.t0);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        IParnotePool.TransactArgs memory d = _stub(IParnotePool(P_ETH_A), 3, uint64(vault), 0, 0);
        d.feeRecipient = ED_TABLE_A;
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8011));
        escEdEth.settleToPool(terms, d);
        d.feeRecipient = address(0);
        vm.prank(ealice);
        escEdEth.settleToPool(terms, d);
        // settleToPool on the LUSD leaf (its own _checkFeeRecipient override).
        Keys memory kl = _keys(fx, ".lusd");
        TE memory g = _defaultsE(kl);
        g.tag = bytes16("ethereum:LUSD");
        g.payout = 2000e9;
        bytes memory t = _encE(g);
        (, uint256 v) = _vaultE(g);
        lusd.mint(ealice, v * GWEI);
        vm.prank(ealice);
        lusd.approve(ESC_ED_LUSD_A, type(uint256).max);
        vm.prank(ealice);
        escEdLusd.openSwapPublic(t, kl.q);
        vm.warp(g.t0);
        vm.prank(ealice);
        escEdLusd.refund(t, kl.sa);
        IParnotePool.TransactArgs memory e = _stub(IParnotePool(P_LUSD_A), 5, uint64(v), 0, 0);
        e.feeRecipient = ED_TABLE_A;
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8011));
        escEdLusd.settleToPool(t, e);
        e.feeRecipient = address(0);
        vm.prank(ealice);
        escEdLusd.settleToPool(t, e);
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), 0);
    }

    function test_P2_2_Ed_BobConsentBlocksClaim() public {
        bytes32 h = _ready();
        vm.prank(ebob);
        escEdEth.cancelMutual(terms);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.claim(terms, k.sb);
        _resalt("ed-p2-2");
        bytes32 h2 = _ready();
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        assertEq(_status(h2), 3);
        assertEq(_status(h), 2);
    }

    /// @dev EVM-P2-2 keeps refund open after Alice's own consent: a Bob who never consents
    /// cannot hold her vault until punish at t2.
    function test_P2_2_Ed_AliceConsentDoesNotBlockRefund() public {
        bytes32 h = _open();
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        vm.warp(f.t0);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        assertEq(_status(h), 4);
        // From Ready after the claim deadline; Bob's later punish finds the swap Refunded.
        _resalt("ed-p2-2");
        f.t0 = uint64(block.timestamp + 100);
        f.tReady = uint64(block.timestamp + 200);
        f.t2 = f.tReady + f.claimWindow + 172_800;
        terms = _encE(f);
        bytes32 h2 = _ready();
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        vm.warp(block.timestamp + f.claimWindow);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        vm.warp(f.t2);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.punish(terms);
        assertEq(_status(h2), 4);
    }

    // ------------------------------------------------------------ P3.7, P3.8
    function test_P3_7_TableIsForbiddenParty() public {
        TE memory g = _defaultsE(k);
        g.bob = ED_TABLE_A;
        bytes memory t = _encE(g);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8003));
        escEdEth.openSwapPublic{value: vault * GWEI}(t, k.q);
        g = _defaultsE(k);
        g.alice = ED_TABLE_A;
        t = _encE(g);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8003));
        escEdEth.openSwapPublic{value: vault * GWEI}(t, k.q);
        // As a settlement destination.
        _ready();
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x8011));
        escEdEth.settlePublic(terms, ED_TABLE_A);
        vm.prank(ebob);
        escEdEth.settlePublic(terms, address(0xD5));
    }

    function test_P3_8_Ed_ZeroFeeRecipientWithFeeRejected() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        IParnotePool.TransactArgs memory a = _fundArgsE(IParnotePool(P_ETH_A), ESC_ED_ETH_A, 2, uint64(vault));
        a.fee = 1;
        vm.expectRevert(_errE(0x8011));
        escEdEth.fundSwapFromPool(terms, k.q, a);
        a.fee = 0;
        uint256 slot2 = _callSlot2(ESC_ED_ETH_A, abi.encodeCall(escEdEth.fundSwapFromPool, (terms, k.q, a)));
        assertEq(ESC_ED_ETH_A.balance, vault * GWEI);
        assertEq(slot2, 0, "P3.10: POOL_RECEIVED_WEI cleared");
    }

    // ------------------------------------------------------------ P3.3
    function test_P3_3_EdConstructorPoolChecks() public {
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(address(0xBEEF0001), ED_TABLE_A); // pool without code
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(ED_TABLE_A, ED_TABLE_A); // pool == table
        assertEq(new ParnoteEscrowEd25519(P_ETH_A, ED_TABLE_A).POOL(), P_ETH_A);
    }

    // ------------------------------------------------------------ P3.4 on the Ed25519 LUSD leaf
    function test_P3_4_EdLusdDepositToPoolExactDebit() public {
        TE memory g = _defaultsE(_keys(fx, ".lusd"));
        g.tag = bytes16("ethereum:LUSD");
        g.payout = 2000e9;
        bytes memory t = _encE(g);
        (uint256 gfee, uint256 v) = _vaultE(g);
        Keys memory kl = _keys(fx, ".lusd");
        lusd.mint(ealice, v * GWEI);
        vm.prank(ealice);
        lusd.approve(ESC_ED_LUSD_A, type(uint256).max);
        vm.prank(ealice);
        escEdLusd.openSwapPublic(t, kl.q);
        vm.warp(g.t0);
        vm.prank(ealice);
        escEdLusd.refund(t, kl.sa);
        uint64 winner = g.payout + uint64(gfee) + g.stipend;
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_LUSD_A), 5, winner, 0, 0);
        vm.mockCall(
            LUSD_A, abi.encodeWithSelector(ILUSDToken.balanceOf.selector, ESC_ED_LUSD_A), abi.encode(uint256(7))
        );
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8012));
        escEdLusd.settleToPool(t, a);
        vm.clearMockedCalls();
        vm.prank(ealice);
        escEdLusd.settleToPool(t, a);
        assertEq(lusd.balanceOf(ESC_ED_LUSD_A), 0);
    }

    // ------------------------------------------------------------ P3.6, P3.10 RFQ router
    function _token() internal returns (MockToken token) {
        deployCodeTo("MockTokens.sol:MockToken", abi.encode(uint8(6)), TOKEN_A);
        token = MockToken(TOKEN_A);
    }

    function _signedOrder(IParnotePool.TransactArgs memory pa)
        internal
        view
        returns (ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig)
    {
        o.taker = vm.addr(TAKER_SK);
        o.maker = vm.addr(MAKER_SK);
        o.token = TOKEN_A;
        o.tokenAmount = 1500e6;
        o.nativeNetGwei = pa.publicIn;
        o.poolArgsHash = keccak256(abi.encode(pa));
        o.deadline = uint64(block.timestamp + 600);
        o.nonce = uint256(keccak256(abi.encode(pa.flags, pa.feeRecipient)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TAKER_SK, rfq.hashTokenToNativeOrder(o));
        sig = abi.encodePacked(r, s, v);
    }

    function test_P3_6_FillTokenToPoolFlagsAndFeeRecipient() public {
        MockToken token = _token();
        address taker = vm.addr(TAKER_SK);
        address maker = vm.addr(MAKER_SK);
        token.mint(taker, 1_000_000e6);
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        vm.deal(maker, 10 ether);
        uint64 net = 500_000_000;
        uint256 gross = (uint256(net) + (uint256(net) * 5) / 10_000) * GWEI;
        uint8[3] memory badFlags = [0x04, 0x80, 0x07];
        for (uint256 i; i < 3; ++i) {
            IParnotePool.TransactArgs memory pa = _stub(IParnotePool(P_ETH_A), 10 + i, net, 0, 0);
            pa.flags = badFlags[i];
            (ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig) = _signedOrder(pa);
            vm.prank(maker);
            vm.expectRevert(_errR(0xA012));
            rfq.fillTokenToPool{value: gross}(o, sig, "", pa);
        }
        address[2] memory badFr = [RFQ_A, P_ETH_A];
        for (uint256 i; i < 2; ++i) {
            IParnotePool.TransactArgs memory pa = _stub(IParnotePool(P_ETH_A), 20 + i, net, 0, 0);
            pa.feeRecipient = badFr[i];
            (ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig) = _signedOrder(pa);
            vm.prank(maker);
            vm.expectRevert(_errR(0xA007));
            rfq.fillTokenToPool{value: gross}(o, sig, "", pa);
        }
        // Flag 0x01 with a regular fee recipient is accepted.
        IParnotePool.TransactArgs memory ok = _stub(IParnotePool(P_ETH_A), 30, net, 0, 0);
        ok.flags = 0x01;
        ok.feeRecipient = FEE_RECIPIENT;
        (ParnoteRfqRouter.TokenToNativeOrder memory o2, bytes memory sig2) = _signedOrder(ok);
        vm.prank(maker);
        rfq.fillTokenToPool{value: gross}(o2, sig2, "", ok);
        assertEq(pEth.trackedTvlGwei(), net);
    }

    function _quote(uint256 nonce)
        internal
        view
        returns (ParnoteRfqRouter.NativeToTokenQuote memory q, bytes memory sig, uint64 gross)
    {
        q.maker = vm.addr(MAKER_SK);
        q.token = TOKEN_A;
        q.tokenAmount = 2500e6;
        q.nativeNetGwei = 1e9;
        q.deadline = uint64(block.timestamp + 600);
        q.nonce = nonce;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(MAKER_SK, rfq.hashNativeToTokenQuote(q));
        sig = abi.encodePacked(r, s, v);
        gross = uint64(q.nativeNetGwei + (uint256(q.nativeNetGwei) * 5) / 10_000);
    }

    function _poolArgs(ParnoteRfqRouter.NativeToTokenQuote memory q, address recipient, uint256 seed, uint64 gross)
        internal
        view
        returns (IParnotePool.TransactArgs memory pa)
    {
        pa = _stub(IParnotePool(P_ETH_A), seed, 0, gross, 0);
        pa.recipient = RFQ_A;
        pa.flags = 0x02;
        pa.adapterDataHash = keccak256(abi.encode(rfq.POOL_TO_TOKEN_TAG(), rfq.hashNativeToTokenQuote(q), recipient));
    }

    function test_P3_6_FillPoolToTokenFlagsAndFeeRecipient_P3_10() public {
        MockToken token = _token();
        address maker = vm.addr(MAKER_SK);
        address recipient = address(0xbeef02);
        token.mint(maker, 1_000_000e6);
        vm.prank(maker);
        token.approve(RFQ_A, type(uint256).max);
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        uint8[3] memory badFlags = [0x06, 0x82, 0x00];
        for (uint256 i; i < 3; ++i) {
            (ParnoteRfqRouter.NativeToTokenQuote memory q, bytes memory sig, uint64 gross) = _quote(100 + i);
            IParnotePool.TransactArgs memory pa = _poolArgs(q, recipient, 40 + i, gross);
            pa.flags = badFlags[i];
            vm.expectRevert(_errR(0xA012));
            rfq.fillPoolToToken(q, sig, recipient, pa);
        }
        address[2] memory badFr = [RFQ_A, P_ETH_A];
        for (uint256 i; i < 2; ++i) {
            (ParnoteRfqRouter.NativeToTokenQuote memory q, bytes memory sig, uint64 gross) = _quote(200 + i);
            IParnotePool.TransactArgs memory pa = _poolArgs(q, recipient, 50 + i, gross);
            pa.feeRecipient = badFr[i];
            vm.expectRevert(_errR(0xA007));
            rfq.fillPoolToToken(q, sig, recipient, pa);
        }
        (ParnoteRfqRouter.NativeToTokenQuote memory q2, bytes memory sig2, uint64 gross2) = _quote(300);
        IParnotePool.TransactArgs memory good = _poolArgs(q2, recipient, 60, gross2);
        uint256 makerBefore = maker.balance;
        uint256 slot2 = _callSlot2(RFQ_A, abi.encodeCall(rfq.fillPoolToToken, (q2, sig2, recipient, good)));
        assertEq(maker.balance - makerBefore, uint256(q2.nativeNetGwei) * GWEI);
        assertEq(token.balanceOfMap(recipient), q2.tokenAmount);
        assertEq(slot2, 0, "POOL_RECEIVED_WEI cleared");
    }

    // ------------------------------------------------------------ T32-P3-2
    /// @dev A router-submitted transact with fee > 0 and fee recipient address(0) fails fast
    /// with the router's own 0xA007, before any token or native leg, on both pool paths.
    function test_T32_P3_2_ZeroFeeRecipientWithFeeFailsFast() public {
        MockToken token = _token();
        address taker = vm.addr(TAKER_SK);
        address maker = vm.addr(MAKER_SK);
        token.mint(taker, 1_000_000e6);
        token.mint(maker, 1_000_000e6);
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        vm.prank(maker);
        token.approve(RFQ_A, type(uint256).max);
        vm.deal(maker, 10 ether);
        uint64 net = 500_000_000;
        uint256 gross = (uint256(net) + (uint256(net) * 5) / 10_000) * GWEI;
        // fillTokenToPool.
        IParnotePool.TransactArgs memory pa = _stub(IParnotePool(P_ETH_A), 70, net, 0, 1);
        assertEq(pa.feeRecipient, address(0));
        (ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig) = _signedOrder(pa);
        vm.prank(maker);
        vm.expectRevert(_errR(0xA007));
        rfq.fillTokenToPool{value: gross}(o, sig, "", pa);
        // fillPoolToToken.
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        (ParnoteRfqRouter.NativeToTokenQuote memory q, bytes memory qsig, uint64 qgross) = _quote(400);
        IParnotePool.TransactArgs memory pb = _poolArgs(q, address(0xbeef03), 71, qgross);
        pb.fee = 1;
        vm.expectRevert(_errR(0xA007));
        rfq.fillPoolToToken(q, qsig, address(0xbeef03), pb);
        // Nothing moved and both nonces stay unused.
        assertEq(token.balanceOfMap(taker), 1_000_000e6);
        assertEq(token.balanceOfMap(maker), 1_000_000e6);
        assertFalse(rfq.isNonceUsed(taker, o.nonce));
        assertFalse(rfq.isNonceUsed(maker, q.nonce));
    }
}

/// @notice P3.5: ParnoteRedeemAdapter step-7 delta guard and constructor distinctness checks.
contract AuditRedeemTest is Base {
    function setUp() public {
        _deployAll(false);
    }

    function _err(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ParnoteRedeemAdapter.RedeemError.selector, c);
    }

    function test_P3_5_ConstructorDistinctAndActivePoolPin() public {
        address[4][6] memory bad = [
            [LUSD_A, LUSD_A, TM_A, AP_A],
            [TM_A, LUSD_A, TM_A, AP_A],
            [AP_A, LUSD_A, TM_A, AP_A],
            [P_ETH_A, LUSD_A, TM_A, LUSD_A],
            [P_ETH_A, LUSD_A, TM_A, TM_A],
            [P_ETH_A, LUSD_A, TM_A, SP_A] // TroveManager.activePool() != SP_A
        ];
        for (uint256 i; i < 6; ++i) {
            vm.expectRevert(_err(0x900A));
            new ParnoteRedeemAdapter(bad[i][0], bad[i][1], bad[i][2], bad[i][3]);
        }
        // A second ActivePool that TroveManager does not name is refused too.
        MockActivePool other = new MockActivePool();
        vm.expectRevert(_err(0x900A));
        new ParnoteRedeemAdapter(P_ETH_A, LUSD_A, TM_A, address(other));
        assertEq(new ParnoteRedeemAdapter(P_ETH_A, LUSD_A, TM_A, AP_A).ACTIVE_POOL(), AP_A);
    }

    function test_P3_5_Step7ShrinkingBalanceIsTypedError() public {
        string memory fx = _fx("redeem");
        (address owner, uint256 ownerPk) = makeAddrAndKey("redeem-owner");
        IParnotePool.TransactArgs memory ethArgs = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        ParnoteRedeemAdapter.RedeemIntent memory intent = ParnoteRedeemAdapter.RedeemIntent({
            owner: owner,
            refundRecipient: address(0),
            lusdIn: 1100e18,
            ethToPool: 0.5 ether,
            ethTransactHash: keccak256(abi.encode(ethArgs)),
            maxFeePct: 0.01e18,
            deadline: block.timestamp + 600
        });
        lusd.mint(owner, 10_000e18);
        vm.prank(owner);
        lusd.approve(REDEEM_A, type(uint256).max);
        ParnoteRedeemAdapter.Sig memory s;
        (s.v, s.r, s.s) = vm.sign(ownerPk, redeem.intentDigest(intent));
        ParnoteRedeemAdapter.Sig memory noPermit;
        ParnoteRedeemAdapter.RedeemHints memory hints;
        // balanceOf(adapter) reads 5,000 LUSD before the pull and 0 after it.
        bytes[] memory rets = new bytes[](2);
        rets[0] = abi.encode(uint256(5000e18));
        rets[1] = abi.encode(uint256(0));
        vm.mockCalls(LUSD_A, abi.encodeWithSelector(ILUSDToken.balanceOf.selector, REDEEM_A), rets);
        vm.expectRevert(_err(0x9005)); // was Panic(0x11)
        redeem.redeemToPool(intent, s, noPermit, hints, ethArgs);
    }
}
