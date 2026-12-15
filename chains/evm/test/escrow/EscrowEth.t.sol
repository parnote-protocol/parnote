// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";

contract RevertingPayee {
    receive() external payable {
        revert("no");
    }
}

contract GasBurner {
    receive() external payable {
        while (true) {}
    }
}

/// @dev Destination that re-enters the escrow and records the revert data.
contract EscrowReenterer {
    ParnoteEscrowSecp256k1 internal esc;
    bytes public terms;
    bytes public lastRevert;

    constructor(ParnoteEscrowSecp256k1 e) {
        esc = e;
    }

    function setTerms(bytes memory t) external {
        terms = t;
    }

    receive() external payable {
        try esc.setReady(terms) {}
        catch (bytes memory e) {
            lastRevert = e;
        }
    }
}

/// @notice ETH escrow leaf: ES-1..ES-19 unit and fuzz tests over the stub-verifier pool.
contract EscrowEthTest is EscrowBase {
    TF internal f;
    bytes internal terms;
    bytes32 internal h;
    uint256 internal vault;
    uint256 internal fee;

    function setUp() public {
        _deployAll(true);
        f = _defaults();
        terms = _enc(f);
        (fee, vault) = _vault(f);
        vm.deal(alice, 1000 ether);
        vm.deal(DEPOSITOR, 1000 ether);
    }

    function _open() internal returns (bytes32) {
        vm.prank(alice);
        h = escEth.openSwapPublic{value: vault * GWEI}(terms);
        return h;
    }

    function _ready() internal {
        _open();
        vm.prank(alice);
        escEth.setReady(terms);
    }

    function _status() internal view returns (uint8 st, uint8 fl) {
        (st, fl,,,) = escEth.getSwap(h);
    }

    function _openExpect(TF memory g, uint16 code) internal {
        bytes memory t = _enc(g);
        (, uint256 v) = _vault(g);
        if (v > type(uint64).max) v = 0;
        vm.prank(alice);
        vm.expectRevert(_err(code));
        escEth.openSwapPublic{value: v * GWEI}(t);
    }

    // ------------------------------------------------------------ ES-1
    function test_ES1_TermsHashReference() public view {
        assertEq(terms.length, 356);
        assertEq(escEth.termsHashOf(terms), _refHash(ESC_ETH_A, terms));
        assertTrue(escEth.termsHashOf(terms) != escLusd.termsHashOf(terms));
    }

    function testFuzz_ES1_AnyByteChangesHash(uint16 pos, uint8 x) public view {
        pos = uint16(bound(pos, 0, 355));
        x = uint8(bound(x, 1, 255));
        bytes memory t = bytes(terms);
        bytes32 h0 = escEth.termsHashOf(t);
        t[pos] = bytes1(uint8(t[pos]) ^ x);
        assertTrue(escEth.termsHashOf(t) != h0);
    }

    /// Fork safety: terms_hash ignores block.chainid; host_chain_id is checked only at opening.
    function test_ES1_ChainIdOnlyBindsAtOpening() public {
        bytes32 h0 = escEth.termsHashOf(terms);
        vm.chainId(999);
        assertEq(escEth.termsHashOf(terms), h0);
        vm.prank(alice);
        vm.expectRevert(_err(0x7008));
        escEth.openSwapPublic{value: vault * GWEI}(terms);
    }

    function test_ES1_LengthRule() public {
        vm.expectRevert(_err(0x7001));
        escEth.termsHashOf(new bytes(355));
        vm.expectRevert(_err(0x7001));
        escEth.quote(new bytes(357));
    }

    // ------------------------------------------------------------ ES-2
    function test_ES2_OpeningRules() public {
        TF memory g;
        g = _defaults();
        g.tag = bytes16("bitcointBTC"); // no colon
        _openExpect(g, 0x7002);
        g = _defaults();
        g.tag = bytes16(0);
        _openExpect(g, 0x7002);
        g = _defaults();
        g.tag = bytes16(bytes.concat("a:b", hex"00", "c"));
        _openExpect(g, 0x7002);
        g = _defaults();
        g.tag = bytes16(bytes.concat("a :b"));
        _openExpect(g, 0x7002);
        g = _defaults();
        g.alice = address(0);
        _openExpect(g, 0x7003);
        g = _defaults();
        g.bob = P_ETH_A;
        _openExpect(g, 0x7003);
        g = _defaults();
        g.bob = ESC_ETH_A;
        _openExpect(g, 0x7003);
        g = _defaults();
        g.uay ^= 1;
        _openExpect(g, 0x7004);
        g = _defaults();
        g.ubx = g.uax;
        g.uby = SECP_P - g.uay; // -U_a: same x
        _openExpect(g, 0x7004);
        g = _defaults();
        g.uax = 0;
        _openExpect(g, 0x7004);
        g = _defaults();
        g.xonly = g.uax;
        _openExpect(g, 0x7005);
        g = _defaults();
        g.xonly = SECP_P;
        _openExpect(g, 0x7005);
        g = _defaults();
        g.payout = 0;
        _openExpect(g, 0x7006);
        g = _defaults();
        g.target = 0;
        _openExpect(g, 0x7006);
        g = _defaults();
        g.payout = type(uint64).max;
        _openExpect(g, 0x7006);
        g = _defaults();
        g.t0 = uint64(block.timestamp);
        _openExpect(g, 0x7007);
        g = _defaults();
        g.tReady = g.t0;
        _openExpect(g, 0x7007);
        g = _defaults();
        g.claimWindow = 1199;
        _openExpect(g, 0x7007);
        g = _defaults();
        g.tTargetRefund = g.tReady + g.claimWindow + 86_399;
        _openExpect(g, 0x7007);
        g = _defaults();
        g.tTargetRefund = 0x100000000;
        _openExpect(g, 0x7007);
        g = _defaults();
        g.host = 1;
        _openExpect(g, 0x7008);
        g = _defaults();
        g.minConf = 0;
        _openExpect(g, 0x7008);
        g = _defaults();
        g.network = 0;
        _openExpect(g, 0x7008);
        // Valid terms open; the same terms cannot open twice.
        _open();
        vm.prank(alice);
        vm.expectRevert(_err(0x7009));
        escEth.openSwapPublic{value: vault * GWEI}(terms);
        vm.prank(alice);
        vm.expectRevert(_err(0x700F));
        escEth.openSwapPublic{value: 1}(_enc(_withSalt(1)));
    }

    function _withSalt(uint256 s) internal returns (TF memory g) {
        g = _defaults();
        g.aliceSalt = bytes16(keccak256(abi.encode(s)));
    }

    // ------------------------------------------------------------ ES-3, ES-15
    function testFuzz_ES3_ES15_ConservationAndFee(uint64 p, uint64 s, uint8 outcome, bool stipendFails) public {
        p = uint64(bound(p, 1, 50e9));
        s = uint64(bound(s, 0, 1e9));
        f.payout = p;
        f.stipend = s;
        terms = _enc(f);
        (fee, vault) = _vault(f);
        assertEq(fee, (uint256(p) * 5) / 10_000);
        (uint64 qf, uint64 qv) = escEth.quote(terms);
        assertEq(qf, fee);
        assertEq(qv, vault);
        _open();
        if (stipendFails) vm.etch(bob, address(new RevertingPayee()).code);
        outcome = uint8(bound(outcome, 0, 2));
        uint256 sPaid;
        if (outcome == 0) {
            vm.prank(alice);
            escEth.setReady(terms);
            (, uint8 fl) = _status();
            sPaid = (fl & 1) != 0 ? s : 0;
            vm.prank(bob);
            escEth.claim(terms, bytes32(UB));
        } else if (outcome == 1) {
            vm.warp(f.t0);
            vm.prank(alice);
            escEth.refund(terms, bytes32(UA));
        } else {
            vm.prank(alice);
            escEth.cancelMutual(terms);
            vm.prank(bob);
            escEth.cancelMutual(terms);
        }
        address winner = outcome == 0 ? bob : alice;
        address dest = address(0xD157);
        vm.prank(winner);
        escEth.settlePublic(terms, dest);
        uint256 accrued = escEth.accruedDeployerFeeWei();
        assertEq(accrued, outcome == 0 ? fee * GWEI : 0);
        assertEq(sPaid * GWEI + dest.balance + accrued, vault * GWEI, "ES-3 conservation");
        assertEq(ESC_ETH_A.balance, accrued);
    }

    // ------------------------------------------------------------ ES-6
    function testFuzz_ES6_ClaimRefundExclusive(uint32 dt) public {
        _ready();
        (,, uint40 tcd,,) = escEth.getSwap(h);
        vm.warp(block.timestamp + dt);
        bool canClaim = block.timestamp < tcd;
        uint256 snap = vm.snapshotState();
        vm.prank(bob);
        (bool okClaim,) = ESC_ETH_A.call(abi.encodeCall(EscrowCoreSecp256k1.claim, (terms, bytes32(UB))));
        vm.revertToState(snap);
        vm.prank(alice);
        (bool okRefund,) = ESC_ETH_A.call(abi.encodeCall(EscrowCoreSecp256k1.refund, (terms, bytes32(UA))));
        assertEq(okClaim, canClaim);
        assertEq(okRefund, !canClaim);
        assertFalse(okClaim && okRefund);
        assertLe(uint256(tcd), uint256(f.tTargetRefund) + 3600, "refundSecretless never before refund");
    }

    // ------------------------------------------------------------ ES-7
    function test_ES7_MulBaseEqVectors() public {
        assertTrue(escEth.mulBaseEq(bytes32(uint256(1)), 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf));
        assertTrue(escEth.mulBaseEq(bytes32(uint256(2)), 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF));
        assertTrue(escEth.mulBaseEq(bytes32(SECP_N - 1), vm.addr(SECP_N - 1)));
        assertFalse(escEth.mulBaseEq(bytes32(0), address(0)));
        assertFalse(escEth.mulBaseEq(bytes32(SECP_N), vm.addr(1)));
        assertFalse(escEth.mulBaseEq(bytes32(uint256(3)), vm.addr(4)));
        // Boundary: s = u * G_x mod N == SECP_HALF_N (low-S branch), and HALF_N + 1 (high-S branch).
        uint256 gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
        uint256 gxInv = _modexp(gx, SECP_N - 2, SECP_N);
        uint256 half = SECP_N >> 1;
        uint256 u1 = mulmod(half, gxInv, SECP_N);
        uint256 u2 = mulmod(half + 1, gxInv, SECP_N);
        assertTrue(escEth.mulBaseEq(bytes32(u1), vm.addr(u1)));
        assertTrue(escEth.mulBaseEq(bytes32(u2), vm.addr(u2)));
    }

    function testFuzz_ES7_MulBaseEq(uint256 u, address other) public {
        u = bound(u, 1, SECP_N - 1);
        address want = vm.addr(u);
        assertTrue(escEth.mulBaseEq(bytes32(u), want));
        vm.assume(other != want);
        assertFalse(escEth.mulBaseEq(bytes32(u), other));
    }

    // ------------------------------------------------------------ ES-8, ES-9
    function test_ES8_SecretCallsIgnorePoolAndPayees() public {
        _ready();
        vm.etch(P_ETH_A, hex"fe");
        vm.etch(bob, address(new RevertingPayee()).code);
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        (uint8 st,,,, bytes32 secret) = escEth.getSwap(h);
        assertEq(st, 3);
        assertEq(secret, bytes32(UB));
    }

    function test_ES9_SecretsPerOutcome() public {
        _open();
        vm.prank(alice);
        vm.expectRevert(_err(0x700C));
        escEth.refund(terms, bytes32(UA));
        vm.warp(f.t0);
        vm.prank(alice);
        vm.expectRevert(_err(0x700E));
        escEth.refund(terms, bytes32(UB));
        vm.prank(alice);
        escEth.refund(terms, bytes32(UA));
        (uint8 st,,,, bytes32 secret) = escEth.getSwap(h);
        assertEq(st, 4);
        assertEq(secret, bytes32(UA));
        vm.prank(alice);
        vm.expectRevert(_err(0x700A));
        escEth.refund(terms, bytes32(UA));
    }

    function test_ES9_SecretlessAndCancelled() public {
        _ready();
        vm.warp(f.tTargetRefund + 3599);
        vm.prank(alice);
        vm.expectRevert(_err(0x700C));
        escEth.refundSecretless(terms);
        vm.warp(f.tTargetRefund + 3600);
        vm.prank(alice);
        escEth.refundSecretless(terms);
        (uint8 st,,,, bytes32 secret) = escEth.getSwap(h);
        assertEq(st, 4);
        assertEq(secret, bytes32(0));
    }

    /// cancelMutual: two independent checks; a self-swap cancels in one call.
    function test_ES9_CancelMutualAndSelfSwap() public {
        _open();
        vm.prank(alice);
        escEth.cancelMutual(terms);
        (uint8 st, uint8 fl) = _status();
        assertEq(st, 1);
        assertEq(fl, 0x04);
        vm.prank(address(0x1234));
        vm.expectRevert(_err(0x700B));
        escEth.cancelMutual(terms);
        vm.prank(bob);
        escEth.cancelMutual(terms);
        (st,) = _status();
        assertEq(st, 5);
        // Self-swap.
        TF memory g = _withSalt(7);
        g.bob = alice;
        bytes memory t = _enc(g);
        vm.prank(alice);
        bytes32 hs = escEth.openSwapPublic{value: vault * GWEI}(t);
        vm.prank(alice);
        escEth.cancelMutual(t);
        (st,,,,) = escEth.getSwap(hs);
        assertEq(st, 5);
    }

    // ------------------------------------------------------------ ES-10
    function testFuzz_ES10_CallerChecks(address x) public {
        vm.assume(x != alice && x != bob);
        _open();
        vm.prank(x);
        vm.expectRevert(_err(0x700B));
        escEth.setReady(terms);
        vm.prank(bob);
        vm.expectRevert(_err(0x700B));
        escEth.setReady(terms);
        vm.prank(alice);
        escEth.setReady(terms);
        vm.prank(alice);
        vm.expectRevert(_err(0x700B));
        escEth.claim(terms, bytes32(UB));
        vm.prank(x);
        vm.expectRevert(_err(0x700B));
        escEth.refundSecretless(terms);
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        vm.prank(alice);
        vm.expectRevert(_err(0x700B));
        escEth.settlePublic(terms, alice);
    }

    // ------------------------------------------------------------ ES-11
    function test_ES11_StipendOnceAndGasFloor() public {
        _open();
        vm.prank(alice);
        vm.expectRevert(_err(0x7018));
        escEth.setReady{gas: 75_000}(terms);
        vm.prank(alice);
        escEth.setReady(terms);
        assertEq(bob.balance, uint256(f.stipend) * GWEI);
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        vm.prank(bob);
        escEth.settlePublic(terms, address(0xD1));
        assertEq(address(0xD1).balance, uint256(f.payout) * GWEI, "stipend not paid twice");
    }

    function test_ES11_RevertingAndBurningBobCannotBlockSetReady() public {
        _open();
        vm.etch(bob, address(new GasBurner()).code);
        vm.prank(alice);
        escEth.setReady{gas: 200_000}(terms);
        (uint8 st, uint8 fl) = _status();
        assertEq(st, 2);
        assertEq(fl & 1, 0, "undisbursed");
        vm.etch(bob, "");
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        vm.prank(bob);
        escEth.settlePublic(terms, address(0xD2));
        assertEq(address(0xD2).balance, (uint256(f.payout) + f.stipend) * GWEI, "stipend paid at settlement");
    }

    // ------------------------------------------------------------ ES-12, ES-13
    function test_ES12_FundSwapFromPool() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        uint64 drop = 3e6;
        IParnotePool.TransactArgs memory a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault) + drop);
        uint256 aliceBefore = alice.balance;
        vm.recordLogs();
        vm.prank(address(0x5ab));
        bytes32 hh = escEth.fundSwapFromPool(terms, a);
        assertEq(hh, _refHash(ESC_ETH_A, terms));
        assertEq(ESC_ETH_A.balance, vault * GWEI);
        assertEq(alice.balance - aliceBefore, uint256(drop) * GWEI, "gas drop");
        // The pool saw flags 0x02 and adapterDataHash = terms_hash.
        a.flags = 0x02;
        a.adapterDataHash = hh;
        assertTrue(IParnotePool(P_ETH_A).nullifierSpent(a.nf0));
        // A copy of the adapter-bound withdrawal submitted to the pool directly fails A-1.
        IParnotePool.TransactArgs memory c = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 3, uint64(vault));
        c.flags = 0x02;
        c.adapterDataHash = hh;
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5007)));
        IParnotePool(P_ETH_A).transact(c);
    }

    function test_ES12_FundArgRules() public {
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(_stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0));
        IParnotePool.TransactArgs memory a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault) - 1);
        vm.expectRevert(_err(0x7010));
        escEth.fundSwapFromPool(terms, a);
        a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        a.recipient = alice;
        vm.expectRevert(_err(0x7010));
        escEth.fundSwapFromPool(terms, a);
        a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        a.flags = 0x04;
        vm.expectRevert(_err(0x7010));
        escEth.fundSwapFromPool(terms, a);
        a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        a.feeRecipient = P_ETH_A;
        vm.expectRevert(_err(0x7011));
        escEth.fundSwapFromPool(terms, a);
        // Pool reverts bubble up (unknown root) and nothing opens.
        a = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, uint64(vault));
        a.root = 7;
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500C)));
        escEth.fundSwapFromPool(terms, a);
    }

    function test_ES13_ReceiveGuard() public {
        vm.deal(address(this), 1 ether);
        (bool ok, bytes memory e) = ESC_ETH_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(_code(e), 0x7013);
        vm.deal(P_ETH_A, 1 ether);
        vm.prank(P_ETH_A);
        (ok, e) = ESC_ETH_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(_code(e), 0x7013);
        // A plain (non adapter-bound) pool withdrawal addressed to the escrow reverts at the pool.
        IParnotePool.TransactArgs memory d = _stub(IParnotePool(P_ETH_A), 1, 5e9, 0, 0);
        vm.prank(DEPOSITOR);
        IParnotePool(P_ETH_A).transact{value: 5 ether}(d);
        IParnotePool.TransactArgs memory w = _fundArgs(IParnotePool(P_ETH_A), ESC_ETH_A, 2, 1e9);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5012)));
        IParnotePool(P_ETH_A).transact(w);
    }

    // ------------------------------------------------------------ ES-14
    function test_ES14_SettleToPool() public {
        _ready();
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        uint64 winner = f.payout;
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_ETH_A), 9, winner + 1, 0, 0);
        vm.prank(bob);
        vm.expectRevert(_err(0x7010));
        escEth.settleToPool(terms, a);
        a = _stub(IParnotePool(P_ETH_A), 9, winner, 0, 0);
        a.flags = 0x02;
        vm.prank(bob);
        vm.expectRevert(_err(0x7010));
        escEth.settleToPool(terms, a);
        a = _stub(IParnotePool(P_ETH_A), 9, winner, 0, 0);
        a.feeRecipient = ESC_ETH_A;
        vm.prank(bob);
        vm.expectRevert(_err(0x7011));
        escEth.settleToPool(terms, a);
        a = _stub(IParnotePool(P_ETH_A), 9, winner, 0, 0);
        vm.prank(alice);
        vm.expectRevert(_err(0x700B));
        escEth.settleToPool(terms, a);
        vm.prank(bob);
        escEth.settleToPool(terms, a);
        assertEq(pEth.trackedTvlGwei(), winner);
        assertEq(ESC_ETH_A.balance, fee * GWEI);
        vm.prank(bob);
        vm.expectRevert(_err(0x7015));
        escEth.settleToPool(terms, a);
    }

    // ------------------------------------------------------------ ES-15
    function test_ES15_FeeRecipientCannotBlockAndSweepSendsAccrualOnly() public {
        _ready();
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        address r = escEth.DEPLOYER_FEE_RECIPIENT();
        vm.etch(r, address(new RevertingPayee()).code);
        vm.prank(bob);
        escEth.settlePublic(terms, bob);
        vm.expectRevert(_err(0x7014));
        escEth.sweepDeployerFee();
        assertEq(escEth.accruedDeployerFeeWei(), fee * GWEI);
        vm.etch(r, "");
        vm.deal(ESC_ETH_A, ESC_ETH_A.balance + 5 ether); // forced donation is never swept
        escEth.sweepDeployerFee();
        assertEq(r.balance, fee * GWEI);
        assertEq(ESC_ETH_A.balance, 5 ether);
        vm.expectRevert(_err(0x7019));
        escEth.sweepDeployerFee();
        assertEq(escEth.DEPLOYER_FEE_BPS(), 5);
    }

    // ------------------------------------------------------------ ES-16
    function test_ES16_ReentrancyThroughDestination() public {
        _ready();
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        EscrowReenterer re = new EscrowReenterer(escEth);
        re.setTerms(terms);
        vm.prank(bob);
        escEth.settlePublic(terms, address(re));
        assertEq(_code(re.lastRevert()), 0x7017);
    }

    function test_ES16_SettlePublicForbiddenDestinations() public {
        _ready();
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        address[3] memory bad = [address(0), ESC_ETH_A, P_ETH_A];
        for (uint256 i; i < 3; ++i) {
            vm.prank(bob);
            vm.expectRevert(_err(0x7011));
            escEth.settlePublic(terms, bad[i]);
        }
        address rp = address(new RevertingPayee());
        vm.prank(bob);
        vm.expectRevert(_err(0x7014));
        escEth.settlePublic(terms, rp);
    }

    // ------------------------------------------------------------ ES-17
    function test_ES17_CloseSettledAndNoReopen() public {
        _open();
        vm.warp(f.t0);
        vm.prank(alice);
        escEth.refund(terms, bytes32(UA));
        vm.expectRevert(_err(0x7016));
        escEth.closeSettled(terms);
        vm.prank(alice);
        escEth.settlePublic(terms, alice);
        (,,, uint40 settledAt,) = escEth.getSwap(h);
        vm.warp(uint256(settledAt) + 2_592_000 - 1);
        vm.expectRevert(_err(0x7016));
        escEth.closeSettled(terms);
        vm.warp(uint256(settledAt) + 2_592_000);
        escEth.closeSettled(terms);
        (uint8 st,,,, bytes32 secret) = escEth.getSwap(h);
        assertEq(st, 0);
        assertEq(secret, bytes32(0));
        vm.prank(alice);
        vm.expectRevert(_err(0x7007));
        escEth.openSwapPublic{value: vault * GWEI}(terms);
    }

    // ------------------------------------------------------------ ES-18
    function test_ES18_ReclaimAfterRollback() public {
        _ready();
        uint256 snap = vm.snapshotState();
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        vm.revertToState(snap);
        (uint8 st,) = _status();
        assertEq(st, 2);
        vm.prank(bob);
        escEth.claim(terms, bytes32(UB));
        (st,) = _status();
        assertEq(st, 3);
    }

    // ------------------------------------------------------------ ES-19 (unit form)
    /// A forced deposit keeps an EOA sender; an L1 contract is aliased and fails the caller check.
    function test_ES19_AliasedSenderRejected() public {
        _ready();
        address l1Contract = address(0x1000);
        address aliased =
            address(uint160(uint256(uint160(l1Contract)) + uint160(0x1111000000000000000000000000000000001111)));
        assertEq(
            address(uint160(uint256(uint160(address(0))) + uint160(0x1111000000000000000000000000000000001111))),
            address(0x1111000000000000000000000000000000001111)
        );
        unchecked {
            assertEq(
                address(uint160(type(uint160).max) + uint160(0x1111000000000000000000000000000000001111)),
                address(0x1111000000000000000000000000000000001110)
            );
        }
        vm.prank(aliased);
        vm.expectRevert(_err(0x700B));
        escEth.claim(terms, bytes32(UB));
        vm.prank(bob); // forced deposit from Bob's own EOA: msg.sender unchanged
        escEth.claim(terms, bytes32(UB));
    }

    // ------------------------------------------------------------ constructor
    function test_ConstructorSelfTestAndAssertions() public {
        ParnoteEscrowSecp256k1 e = new ParnoteEscrowSecp256k1(P_ETH_A);
        assertEq(e.POOL(), P_ETH_A);
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(address(0));
        address feeR = escEth.DEPLOYER_FEE_RECIPIENT();
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(feeR);
        // A chain whose ecrecover misbehaves fails the self-test.
        vm.mockCall(address(1), bytes(""), abi.encode(address(0x1234)));
        vm.expectRevert(_err(0x701A));
        new ParnoteEscrowSecp256k1(P_ETH_A);
    }

    /// Non-zero integrator_id is bound: two terms that differ only in it have different hashes.
    function test_IntegratorIdBinding() public {
        TF memory g = _defaults();
        g.integratorId = 0xC0FFEE01;
        bytes memory t = _enc(g);
        assertTrue(escEth.termsHashOf(t) != escEth.termsHashOf(terms));
        vm.prank(alice);
        bytes32 hh = escEth.openSwapPublic{value: vault * GWEI}(t);
        assertEq(hh, _refHash(ESC_ETH_A, t));
    }
}
