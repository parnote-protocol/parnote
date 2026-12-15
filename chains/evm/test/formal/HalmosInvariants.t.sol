// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {EscrowCoreEd25519} from "../../src/escrow/EscrowCoreEd25519.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {ParnoteEd25519Table} from "../../src/ed25519/ParnoteEd25519Table.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {ParnotePoolHarness} from "../harness/PoolHarness.sol";

/// @dev Exposes the internal fee math of 06-SPEC Section 2; every other function is the router's own.
contract RfqFeeHarness is ParnoteRfqRouter {
    constructor(address pool) ParnoteRfqRouter(pool) {}

    function feeMath(uint64 nativeNetGwei) external pure returns (uint256 netWei, uint256 grossGwei, uint256 feeGwei) {
        return _feeMath(nativeNetGwei);
    }
}

/// @title HalmosInvariants
/// @notice Symbolic properties for halmos (`check_*`). Every property, constant and bound
/// below is transcribed from spec/evm/01..06 (section cited per assertion), never read
/// back from the contracts, and scripts/halmos_mutation.sh shows that each check fails
/// on targeted mutants of the production code (anti-vacuity).
/// @dev Modelling notes. The pool is the stub-verifier harness (Groth16 is out of scope
/// here and covered by the real-proof suites). Under halmos, SHA-256 and ecrecover are
/// uninterpreted functions, so a secret check passes on some paths and fails on others;
/// properties that need a successful claim or refund keep only the passing paths
/// (`vm.assume(ok)`), and properties about guards that precede the secret check hold on
/// every path. Run through scripts/halmos_run.py (halmos 0.3.x SHA-256 sort fix).
contract HalmosInvariants is Test {
    // ------------------------------------------------------------ spec constants
    uint256 internal constant GWEI = 1e9;
    uint256 internal constant T0 = 1_800_000_000;
    // 01-SPEC Section 2.2.
    uint256 internal constant SPEC_TVL_START_GWEI = 10_000_000_000;
    uint256 internal constant SPEC_TVL_END_GWEI = 1_000_000_000_000;
    uint256 internal constant SPEC_TVL_RAMP_S = 7_776_000;
    uint256 internal constant SPEC_TVL_UNCAPPED = type(uint64).max;
    uint256 internal constant SPEC_ROOT_HISTORY_LEN = 4096;
    // 02-SPEC Section 2, 04-SPEC Section 2.
    uint256 internal constant SPEC_MIN_CLAIM_WINDOW_S = 1200;
    uint256 internal constant SPEC_MIN_TARGET_REFUND_GAP_S = 86_400;
    uint256 internal constant SPEC_MIN_REFUND_WINDOW_S = 86_400;
    uint256 internal constant SPEC_FEE_BPS = 5;
    // 03-SPEC Section 2.
    uint256 internal constant SPEC_UNBONDING_MAINNET_S = 604_800;
    uint256 internal constant SPEC_UNBONDING_TESTNET_S = 600;
    uint256 internal constant SPEC_MIN_BOND_GWEI = 10_000_000;

    // secp256k1 G, 2G and the x coordinate of 3G (u_a = 1, u_b = 2).
    uint256 internal constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 internal constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    uint256 internal constant G2X = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5;
    uint256 internal constant G2Y = 0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A;
    uint256 internal constant G3X = 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9;

    address internal constant ALICE = address(0xA11CE0001);
    address internal constant BOB = address(0xB0B0001);
    address internal constant DEP = address(0xD0001);
    address internal constant DEST = address(0xD0002);
    address internal constant COLD = address(0xC01D0001);

    ParnotePoolHarness internal pool;
    ParnoteEscrowSecp256k1 internal escS;
    ParnoteEd25519Table internal table;
    ParnoteEscrowEd25519 internal escE;
    ParnoteBond internal bond;
    RfqFeeHarness internal rfq;

    uint256[8] internal edPts;
    uint256[8] internal edQ;
    bytes32 internal edSa;
    bytes32 internal edSb;

    function setUp() public {
        vm.warp(T0);
        pool = new ParnotePoolHarness();
        escS = new ParnoteEscrowSecp256k1(address(pool));
        table = new ParnoteEd25519Table();
        escE = new ParnoteEscrowEd25519(address(pool), address(table));
        bond = new ParnoteBond(address(pool));
        rfq = new RfqFeeHarness(address(pool));
        // Ed25519 points, cofactor witnesses and secrets of test/fixtures/escrow_ed.json (".eth").
        edPts = [
            0x3e94c4456c0b5c8d72cd2aa58d504a706d75aaf6cde0edbb36c1a1d8a530b557,
            0x2b75dbf33c1bd0b2ae548992da4483ab4b213b4d726977e0e81d83928be9e105,
            0x76de64909dc39d27e0b3aa180b8387d8f3c0c456110f8a0b20a739a200b31271,
            0x6ebcc76f9f078527d6a6bd23bcbfbf068005015fe1f577911cab9cee639a4b14,
            0x1b0b525b187b17a5ead8c6413a1d34eab97f6178d49dbe5f13e7e79a17ba6788,
            0x0be85e3ce69a319d071ec98ccac30723290bc2dc3745bace31318ec1b893975a,
            0x0c2e6fe5906cb1d707fb4b0de10380925705a8a35cfca3fde2a817e7b040319b,
            0x133cdc026a4c36cb0d15224784f18bf9296d13490eb9d2108d45fdbbe594cff4
        ];
        edQ = [
            0x50fd8b78ab3b0fbe4d3b897a01cd6b1cd8e7d65fc78720f7aa8038f406221819,
            0x6c9ee0b1cb2000b7efb21cffe37d42ef91ee0f486be6278a21fb6aae75d6ec44,
            0x26ce5f77f080e5f0beea74a4612bc9540652c2d0465b67bfcb98d0eeb7c9a108,
            0x5bdfb50d9daeb0c32100eeedc49b1a032fad82047c15a6174ec644977292ac37,
            0x7aa334565ca04ff218c1e6a5e76e194c76c7bb07b3de54c438f37fb67b8322ba,
            0x15a710830fcb1fcbd54ebda0d4532997d03c67b2c13f48029d1a8a1d79c97ec4,
            0x17f1c5a14b963c4c4e5aee81a2f7759210425955d13d9ead09fb2c59c6e14e6c,
            0x53364f76afa2492b606a7b932830a97bd30cd5e3a5c05c1ad2a686e2ee26683d
        ];
        edSa = 0x005a000000000000000000000000000000000000000000000000000000000001;
        edSb = 0x005b000000000000000000000000000000000000000000000000000000000002;
        vm.deal(ALICE, 1 << 128);
        vm.deal(DEP, 1 << 128);
    }

    // ------------------------------------------------------------ helpers
    function _isErr(bytes memory ret, bytes4 sel, uint16 code) internal pure returns (bool) {
        return keccak256(ret) == keccak256(abi.encodeWithSelector(sel, code));
    }

    function _poolArgs(uint256 seed, uint64 pin, uint64 pout, address rcp)
        internal
        view
        returns (IParnotePool.TransactArgs memory a)
    {
        a.root = pool.currentRoot();
        a.rootIndex = pool.rootHead();
        a.nf0 = 0x1000 + 2 * seed;
        a.nf1 = 0x1001 + 2 * seed;
        a.cm0 = 0x2000 + 2 * seed;
        a.cm1 = 0x2001 + 2 * seed;
        a.publicIn = pin;
        a.publicOut = pout;
        a.recipient = rcp;
        a.ct = new bytes(178);
    }

    /// @dev 02-SPEC Section 4: the 356-byte secp256k1 terms.
    function _secpTerms(uint64 payout, uint64 stipend, uint64 t0, uint64 tr, uint64 ttr, uint32 cw, bytes16 salt)
        internal
        view
        returns (bytes memory)
    {
        bytes memory a =
            abi.encodePacked(uint64(block.chainid), bytes16("bitcoin:tBTC"), ALICE, BOB, GX, GY, G2X, G2Y, G3X);
        bytes memory b = abi.encodePacked(salt, bytes16(0), uint64(100), payout, stipend, uint64(1e8), t0, tr, ttr);
        return abi.encodePacked(a, b, cw, uint32(1), keccak256("regtest"), uint32(0));
    }

    /// @dev 04-SPEC Section 4: the 452-byte Ed25519 terms.
    function _edTerms(uint64 payout, uint64 stipend, uint64 t0, uint64 tr, uint64 t2, uint32 cw, bytes16 salt)
        internal
        view
        returns (bytes memory)
    {
        uint256[8] memory p = edPts;
        bytes memory a = abi.encodePacked(uint64(block.chainid), bytes16("zephyr:tZPH"), ALICE, BOB, p);
        bytes memory b = abi.encodePacked(salt, bytes16(0), uint64(1000), payout, stipend, uint64(1e12));
        return abi.encodePacked(a, b, t0, tr, t2, cw, uint32(10), keccak256("zephyr-testnet"), uint32(0));
    }

    /// @dev 02-SPEC Section 8 and 04-SPEC Section 9: F = floor(P * 5 / 10_000), V = P + F + S.
    function _specVault(uint256 p, uint256 s) internal pure returns (uint256 f, uint256 v) {
        f = (p * SPEC_FEE_BPS) / 10_000;
        v = p + f + s;
    }

    // ============================================================ 1. pool
    /// @notice 01-SPEC Section 10.3 (EVM-P2-1): every insert advances root_head, so two
    /// inserts in one block.timestamp keep two distinct live roots. Section 16 and EP-9:
    /// cap(e) is exactly TVL_START at e = 0, TVL_START + floor(990e9 * e / 7_776_000) for
    /// 0 < e < 7_776_000 and 2^64 - 1 from 7_776_000 s on, for every symbolic e.
    /// Monotonicity follows from that exact form (floor of a non-decreasing linear function)
    /// with the region boundaries ordered as asserted below; a direct symbolic e1 <= e2
    /// query over the 256-bit division times out in z3 after 10 minutes, so it is not posed.
    /// Section 7.3 step 13: the cap is checked only when new_tvl > tracked_tvl, so a
    /// withdrawal is never refused, even with tracked_tvl above cap(now).
    function check_pool_root_ring_same_second_and_tvl_cap(uint40 dt, uint40 e, uint64 tracked) public {
        // (a) Same-second inserts at any timestamp from the end of the ramp on (the cap is
        // then 2^64 - 1, which keeps the 256-bit ramp division out of this path).
        vm.assume(dt >= SPEC_TVL_RAMP_S && dt < 1 << 32);
        vm.warp(T0 + dt);
        vm.prank(DEP);
        pool.transact{value: 1 ether}(_poolArgs(1, 1e9, 0, address(0)));
        uint16 h1 = pool.rootHead();
        uint256 r1 = pool.currentRoot();
        vm.prank(DEP);
        pool.transact{value: 1 ether}(_poolArgs(2, 1e9, 0, address(0)));
        uint16 h2 = pool.rootHead();
        uint256 r2 = pool.currentRoot();
        assert(h2 == (uint256(h1) + 1) % SPEC_ROOT_HISTORY_LEN);
        assert(r1 != r2);
        assert(pool.roots(h1) == r1);
        assert(pool.roots(h2) == r2);

        // (b) TVL ramp: exact spec form in all three regions, ordered region boundaries.
        vm.assume(e < 1 << 33);
        vm.warp(T0 + SPEC_TVL_RAMP_S - 1);
        uint256 last = pool.tvlCapGwei();
        assert(SPEC_TVL_START_GWEI <= last && last <= SPEC_TVL_END_GWEI && last < SPEC_TVL_UNCAPPED);
        vm.warp(T0 + e);
        uint256 c = pool.tvlCapGwei();
        if (e == 0) {
            assert(c == SPEC_TVL_START_GWEI);
        } else if (e < SPEC_TVL_RAMP_S) {
            assert(c == SPEC_TVL_START_GWEI + ((SPEC_TVL_END_GWEI - SPEC_TVL_START_GWEI) * e) / SPEC_TVL_RAMP_S);
        } else {
            assert(c == SPEC_TVL_UNCAPPED);
        }

        // (c) Withdrawals are never refused by the cap, even with tracked_tvl far above cap(now):
        // at e = 0 the cap is TVL_START (10 ETH) and tracked ranges from 2 ETH to 2^64 - 1 gwei.
        // The payout is a concrete 1 ETH; a symbolic payout amount makes the wei-scaled balance
        // queries time out in z3 and adds nothing to the cap property, which depends on tracked.
        vm.warp(T0);
        vm.assume(tracked >= 2e9);
        uint256 s = uint256(vm.load(address(pool), bytes32(0)));
        vm.store(address(pool), bytes32(0), bytes32((s & ~uint256(type(uint64).max)) | tracked));
        vm.deal(address(pool), uint256(tracked) * GWEI);
        (bool ok,) = address(pool).call(abi.encodeCall(pool.transact, (_poolArgs(3, 0, 1e9, DEST))));
        assert(ok);
        assert(pool.trackedTvlGwei() == tracked - 1e9);
        assert(DEST.balance == 1 ether);
    }

    // ============================================================ 2. secp256k1 escrow
    /// @notice 02-SPEC Section 4 (0x7007): an opening succeeds iff block.timestamp < t0 <
    /// t_ready_deadline, 500_000_000 <= t_target_refund <= 0xFFFFFFFF, t_target_refund >=
    /// t_ready_deadline + claim_window + 86_400 and claim_window >= 1_200. Section 7 with
    /// EVM-P2-2: Alice's consent forbids setReady and Bob's forbids claim (0x700A); Alice's
    /// consent never blocks her refund. Section 8: Claimed accrues exactly
    /// F = floor(P * 5 / 10_000), Refunded and Cancelled accrue 0, and the conservation
    /// identity (S - S_left) + winner + fee == V leaves zero dust.
    function check_escrow_secp_timelocks_cancel_and_fee(
        uint64 t0,
        uint64 tr,
        uint64 ttr,
        uint32 cw,
        uint64 payout,
        uint64 stipend,
        uint8 path,
        uint40 dtAct
    ) public {
        bytes4 sel = EscrowCoreSecp256k1.EscrowError.selector;
        // (a) Timelocks, both directions.
        {
            bytes memory t = _secpTerms(1e9, 0, t0, tr, ttr, cw, bytes16("timelocks"));
            (, uint256 v) = _specVault(1e9, 0);
            vm.prank(ALICE);
            (bool ok,) = address(escS).call{value: v * GWEI}(abi.encodeCall(escS.openSwapPublic, (t)));
            bool rules = block.timestamp < t0 && t0 < tr && ttr >= 500_000_000 && ttr <= 0xFFFFFFFF
                && uint256(ttr) >= uint256(tr) + cw + SPEC_MIN_TARGET_REFUND_GAP_S && cw >= SPEC_MIN_CLAIM_WINDOW_S;
            assert(ok == rules);
        }
        uint64 a0 = uint64(T0 + 3600);
        uint64 ar = uint64(T0 + 7200);
        uint32 acw = 3600;
        uint64 attr = ar + acw + 172_800;
        // (b) EVM-P2-2 cancel guards.
        {
            bytes memory t = _secpTerms(1e9, 1e6, a0, ar, attr, acw, bytes16("cancel-a"));
            (, uint256 v) = _specVault(1e9, 1e6);
            vm.prank(ALICE);
            escS.openSwapPublic{value: v * GWEI}(t);
            vm.prank(ALICE);
            escS.cancelMutual(t);
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = address(escS).call(abi.encodeCall(escS.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x700A));
            // Her own consent never blocks her refund: it can fail only on the secret.
            vm.warp(uint256(a0) + (dtAct % 1_000_000));
            vm.prank(ALICE);
            (ok, ret) = address(escS).call(abi.encodeCall(escS.refund, (t, bytes32(uint256(1)))));
            assert(ok || _isErr(ret, sel, 0x700E));
            vm.warp(T0);
        }
        {
            bytes memory t = _secpTerms(1e9, 1e6, a0, ar, attr, acw, bytes16("cancel-b"));
            (, uint256 v) = _specVault(1e9, 1e6);
            vm.prank(ALICE);
            escS.openSwapPublic{value: v * GWEI}(t);
            vm.prank(ALICE);
            escS.setReady(t);
            vm.prank(BOB);
            escS.cancelMutual(t);
            vm.warp(T0 + (dtAct % acw));
            vm.prank(BOB);
            (bool ok, bytes memory ret) = address(escS).call(abi.encodeCall(escS.claim, (t, bytes32(uint256(2)))));
            assert(!ok && _isErr(ret, sel, 0x700A));
            vm.warp(T0);
        }
        // (c) Fee accrual and zero dust over the three terminal paths.
        vm.assume(payout != 0 && payout < 1 << 40 && stipend < 1 << 32 && path < 3);
        (uint256 fee, uint256 vault) = _specVault(payout, stipend);
        bytes memory terms = _secpTerms(payout, stipend, a0, ar, attr, acw, bytes16("fee"));
        uint256 acc0 = escS.accruedDeployerFeeWei();
        uint256 esc0 = address(escS).balance;
        vm.prank(ALICE);
        escS.openSwapPublic{value: vault * GWEI}(terms);
        uint256 stipendPaid;
        uint256 bob0 = BOB.balance;
        if (path == 0) {
            vm.prank(ALICE);
            escS.setReady(terms);
            stipendPaid = BOB.balance - bob0;
            vm.prank(BOB);
            (bool ok,) = address(escS).call(abi.encodeCall(escS.claim, (terms, bytes32(uint256(2)))));
            vm.assume(ok);
            vm.prank(BOB);
            escS.settlePublic(terms, DEST);
        } else if (path == 1) {
            vm.warp(a0);
            vm.prank(ALICE);
            (bool ok,) = address(escS).call(abi.encodeCall(escS.refund, (terms, bytes32(uint256(1)))));
            vm.assume(ok);
            vm.prank(ALICE);
            escS.settlePublic(terms, DEST);
        } else {
            vm.prank(ALICE);
            escS.cancelMutual(terms);
            vm.prank(BOB);
            escS.cancelMutual(terms);
            vm.prank(ALICE);
            escS.settlePublic(terms, DEST);
        }
        uint256 accrued = escS.accruedDeployerFeeWei() - acc0;
        assert(accrued == (path == 0 ? fee * GWEI : 0));
        assert(stipendPaid + DEST.balance + accrued == vault * GWEI);
        assert(address(escS).balance - esc0 == accrued);
    }

    // ============================================================ 3. Ed25519 escrow
    /// @notice 04-SPEC Section 4 (0x8007): an opening succeeds iff block.timestamp < t0 <=
    /// t_ready_deadline, t2 <= 0xFFFFFFFFFF, t_ready_deadline + claim_window + 86_400 <= t2
    /// and claim_window >= 1_200. Section 8 with EVM-P2-2: Alice's consent forbids setReady
    /// and Bob's forbids claim (0x800A); Alice's consent never blocks her refund (the honest
    /// s_a refunds after it). Section 8.4: punish from Open
    /// succeeds iff block.timestamp >= t2. Section 9: Claimed accrues exactly F, Refunded,
    /// Punished and Cancelled accrue 0, and the conservation identity leaves zero dust.
    function check_escrow_ed25519_timelocks_cancel_and_fee(
        uint64 t0,
        uint64 tr,
        uint64 t2,
        uint32 cw,
        uint64 payout,
        uint8 path,
        uint40 dtAct
    ) public {
        bytes4 sel = EscrowCoreEd25519.EscrowError.selector;
        uint256[8] memory q = edQ;
        // (a) Timelocks, both directions.
        {
            bytes memory t = _edTerms(1e9, 0, t0, tr, t2, cw, bytes16("timelocks"));
            (, uint256 v) = _specVault(1e9, 0);
            vm.prank(ALICE);
            (bool ok,) = address(escE).call{value: v * GWEI}(abi.encodeCall(escE.openSwapPublic, (t, q)));
            bool rules = block.timestamp < t0 && t0 <= tr && t2 <= 0xFFFFFFFFFF
                && uint256(tr) + cw + SPEC_MIN_REFUND_WINDOW_S <= uint256(t2) && cw >= SPEC_MIN_CLAIM_WINDOW_S;
            assert(ok == rules);
        }
        uint64 a0 = uint64(T0 + 3600);
        uint64 ar = uint64(T0 + 7200);
        uint32 acw = 3600;
        uint64 a2 = ar + acw + 172_800;
        // (b) EVM-P2-2 cancel guards and the punish window.
        {
            bytes memory t = _edTerms(1e9, 1e6, a0, ar, a2, acw, bytes16("cancel-a"));
            (, uint256 v) = _specVault(1e9, 1e6);
            vm.prank(ALICE);
            escE.openSwapPublic{value: v * GWEI}(t, q);
            vm.prank(ALICE);
            escE.cancelMutual(t);
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = address(escE).call(abi.encodeCall(escE.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x800A));
            // Her own consent never blocks her refund (the honest secret is computed concretely).
            vm.warp(a0);
            vm.prank(ALICE);
            (ok,) = address(escE).call(abi.encodeCall(escE.refund, (t, edSa)));
            assert(ok);
            vm.warp(T0);
        }
        {
            // Punish window on an Open swap.
            bytes memory t = _edTerms(1e9, 1e6, a0, ar, a2, acw, bytes16("punish"));
            (, uint256 v) = _specVault(1e9, 1e6);
            vm.prank(ALICE);
            escE.openSwapPublic{value: v * GWEI}(t, q);
            vm.warp(uint256(a2) - 500_000 + (dtAct % 1_000_000));
            vm.prank(BOB);
            (bool ok,) = address(escE).call(abi.encodeCall(escE.punish, (t)));
            assert(ok == (block.timestamp >= a2));
            vm.warp(T0);
        }
        {
            bytes memory t = _edTerms(1e9, 1e6, a0, ar, a2, acw, bytes16("cancel-b"));
            (, uint256 v) = _specVault(1e9, 1e6);
            vm.prank(ALICE);
            escE.openSwapPublic{value: v * GWEI}(t, q);
            vm.prank(ALICE);
            escE.setReady(t);
            vm.prank(BOB);
            escE.cancelMutual(t);
            vm.warp(T0 + (dtAct % acw));
            vm.prank(BOB);
            (bool ok, bytes memory ret) = address(escE).call(abi.encodeCall(escE.claim, (t, edSb)));
            assert(!ok && _isErr(ret, sel, 0x800A));
            vm.warp(T0);
        }
        // (c) Fee accrual and zero dust over the four terminal paths (stipend 0: no push).
        vm.assume(payout != 0 && payout < 1 << 40 && path < 4);
        (uint256 fee, uint256 vault) = _specVault(payout, 0);
        bytes memory terms = _edTerms(payout, 0, a0, ar, a2, acw, bytes16("fee"));
        uint256 acc0 = escE.accruedDeployerFeeWei();
        uint256 esc0 = address(escE).balance;
        vm.prank(ALICE);
        escE.openSwapPublic{value: vault * GWEI}(terms, q);
        if (path == 0) {
            vm.prank(ALICE);
            escE.setReady(terms);
            vm.prank(BOB);
            escE.claim(terms, edSb);
            vm.prank(BOB);
            escE.settlePublic(terms, DEST);
        } else if (path == 1) {
            vm.warp(a0);
            vm.prank(ALICE);
            escE.refund(terms, edSa);
            vm.prank(ALICE);
            escE.settlePublic(terms, DEST);
        } else if (path == 2) {
            vm.warp(a2);
            vm.prank(BOB);
            escE.punish(terms);
            vm.prank(BOB);
            escE.settlePublic(terms, DEST);
        } else {
            vm.prank(BOB);
            escE.cancelMutual(terms);
            vm.prank(ALICE);
            escE.cancelMutual(terms);
            vm.prank(ALICE);
            escE.settlePublic(terms, DEST);
        }
        uint256 accrued = escE.accruedDeployerFeeWei() - acc0;
        assert(accrued == (path == 0 ? fee * GWEI : 0));
        assert(DEST.balance + accrued == vault * GWEI);
        assert(address(escE).balance - esc0 == accrued);
    }

    // ============================================================ 4. bond
    /// @notice 03-SPEC Sections 4 and 9: 0 bps (the withdrawal pays exactly bonded_gwei *
    /// 10^9 and the bond keeps nothing), the unbonding delay is 600 s on chain ids 11155111
    /// and 84532 and 604_800 s elsewhere (withdrawal succeeds iff now >= unlock_requested_at
    /// + delay), and the state moves Unfunded -> Active -> Unlocking -> None only.
    function check_bond_unbonding_and_conservation(uint8 m, uint8 net, uint40 dtUnlock, uint40 dtWithdraw) public {
        vm.assume(m != 0 && net < 3 && dtUnlock < 1 << 32 && dtWithdraw < 1 << 32);
        uint256 chain = net == 0 ? 11_155_111 : (net == 1 ? 84_532 : 1);
        vm.chainId(chain);
        uint256 delay = chain == 1 ? SPEC_UNBONDING_MAINNET_S : SPEC_UNBONDING_TESTNET_S;
        uint64 bonded = uint64(uint256(m) * SPEC_MIN_BOND_GWEI);
        vm.prank(COLD);
        bytes32 id = bond.createBond(bonded, bytes16("salt"), bytes32(uint256(7)), bytes32(uint256(8)), 1);
        (uint8 st,,,,,,,,,) = bond.getBond(id);
        assert(st == 1);
        vm.prank(DEP);
        pool.transact{value: uint256(bonded) * GWEI}(_poolArgs(1, bonded, 0, address(0)));
        bond.fundBondFromPool(id, _poolArgs(2, 0, bonded, address(bond)));
        (st,,,,,,,,,) = bond.getBond(id);
        assert(st == 2);
        assert(bond.totalBondedGwei() == bonded);
        assert(address(bond).balance == uint256(bonded) * GWEI);
        vm.warp(T0 + dtUnlock);
        vm.prank(COLD);
        bond.requestUnlock(id);
        (st,,,,,,,,,) = bond.getBond(id);
        assert(st == 3);
        uint256 tUnlock = block.timestamp;
        vm.warp(tUnlock + dtWithdraw);
        vm.prank(COLD);
        (bool ok, bytes memory ret) = address(bond).call(abi.encodeCall(bond.withdrawPublic, (id, DEST)));
        assert(ok == (dtWithdraw >= delay));
        if (ok) {
            assert(DEST.balance == uint256(bonded) * GWEI);
            assert(address(bond).balance == 0);
            assert(bond.totalBondedGwei() == 0);
            (st,,,,,,,,,) = bond.getBond(id);
            assert(st == 0);
        } else {
            assert(_isErr(ret, ParnoteBond.BondError.selector, 0x1011));
            assert(bond.totalBondedGwei() == bonded);
        }
    }

    // ============================================================ 5. RFQ router
    /// @notice 06-SPEC Section 2: every accepted net has feeGwei = floor(net * 5 / 10_000),
    /// gross = net + fee <= 2^64 - 1 and netWei = net * 10^9 (so nativeGrossWei = gross * 10^9
    /// < 2^94 cannot overflow), and net == 0 is refused. Section 4: nonceBitmap word = nonce >> 8, bit = nonce & 0xff, so marking one
    /// nonce never marks another, and a used nonce is refused 0xA005.
    function check_rfq_fee_and_nonce_bitmap(uint64 net, uint256 n1, uint256 n2, address signer) public {
        // Fee math against the spec expression.
        uint256 m = type(uint64).max;
        uint256 specFee = (uint256(net) * SPEC_FEE_BPS) / 10_000;
        (bool ok, bytes memory ret) = address(rfq).call(abi.encodeCall(rfq.feeMath, (net)));
        if (ok) {
            (uint256 netWei, uint256 grossGwei, uint256 feeGwei) = abi.decode(ret, (uint256, uint256, uint256));
            assert(net != 0);
            assert(feeGwei == specFee);
            assert(grossGwei == uint256(net) + specFee && grossGwei <= m);
            assert(netWei == uint256(net) * GWEI);
            // grossGwei <= 2^64 - 1, so nativeGrossWei = grossGwei * 10^9 < 2^94 cannot overflow and
            // equals (net + fee) * 10^9 by the line above; the distributive identity itself is not
            // posed (z3 times out on it at 10 minutes).
        }
        // net == 0 is refused. Two properties are left to the Forge suites (Rfq.t.sol: "zero
        // amounts and uint64 overflow 0xA006", testFuzz_G5_ExactFeeAccrual): that every refusal
        // carries 0xA006, and that only gross > 2^64 - 1 is refused. Both need the solver to
        // rule out the checked-multiplication Panic branch of net * 10^9, which z3 cannot do
        // within 10 minutes.
        if (net == 0) assert(!ok);
        // Nonce bitmap bijection.
        vm.assume(n1 != n2 && signer != address(0) && signer != address(this));
        vm.prank(signer);
        rfq.cancelNonce(n1);
        assert(rfq.isNonceUsed(signer, n1));
        assert(!rfq.isNonceUsed(signer, n2));
        assert(!rfq.isNonceUsed(address(this), n1));
        assert(rfq.nonceBitmap(signer, n1 >> 8) & (uint256(1) << (n1 & 0xff)) != 0);
        vm.prank(signer);
        (ok, ret) = address(rfq).call(abi.encodeCall(rfq.cancelNonce, (n1)));
        assert(!ok && _isErr(ret, ParnoteRfqRouter.RfqError.selector, 0xA005));
        vm.prank(signer);
        (ok,) = address(rfq).call(abi.encodeCall(rfq.cancelNonce, (n2)));
        assert(ok);
    }
}
