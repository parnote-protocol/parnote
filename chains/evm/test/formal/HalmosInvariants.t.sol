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
import {ParnotePool} from "../../src/pool/ParnotePool.sol";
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
/// properties that need a successful secp256k1 claim or refund keep only the passing paths
/// (`vm.assume(ok)`, after asserting that the only refusal is the secret check 0x700E),
/// and properties about guards that precede the secret check hold on every path. Every
/// other state transition is called through `_ok` / `_okV`, which assert success, so a
/// broken liveness path is a counterexample rather than a silently pruned revert. Run through scripts/halmos_run.py (halmos 0.3.x SHA-256 sort fix).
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
    address internal constant DEST_B = address(0xD0003);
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

    /// @dev Calls `target` (honouring a pending vm.prank) and asserts success, so a broken
    /// liveness path is a counterexample instead of a silently pruned revert.
    function _ok(address target, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call(data);
        assert(ok);
    }

    function _okV(address target, uint256 value, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        assert(ok);
    }

    /// @dev Under halmos, SHA-256 is an uninterpreted function (also on concrete inputs), so
    /// two different terms may receive the same terms_hash and an opening may land on a
    /// slot already in use. SHA-256 collision resistance is stated here explicitly: the
    /// terms_hash of every new swap names an empty slot. Without it, the strict `_ok`
    /// liveness asserts report such collision paths as (spurious) counterexamples.
    function _fresh(address esc, bytes memory terms) internal view {
        (bool ok, bytes memory r) = esc.staticcall(abi.encodeWithSignature("termsHashOf(bytes)", terms));
        assert(ok);
        (ok, r) = esc.staticcall(abi.encodeWithSignature("getSwap(bytes32)", abi.decode(r, (bytes32))));
        assert(ok);
        (uint8 st,,,,) = abi.decode(r, (uint8, uint8, uint40, uint40, bytes32));
        vm.assume(st == 0);
    }

    /// @dev setReady with a non-zero stipend reads gasleft() (02-SPEC Section 7.3, 04-SPEC
    /// Section 8.3: the 80_000 gas floor before the push), which halmos models as a free
    /// symbol. The only refusal allowed is that gas floor (`gasCode`); every other revert is
    /// a counterexample. Paths with too little gas are then dropped (an environment input).
    function _ready(address esc, bytes memory terms, bytes4 sel, uint16 gasCode) internal {
        vm.prank(ALICE);
        (bool ok, bytes memory ret) = esc.call(abi.encodeWithSignature("setReady(bytes)", terms));
        assert(ok || _isErr(ret, sel, gasCode));
        vm.assume(ok);
    }

    /// @dev Lemma for every checked wei scaling x * 10^9 of a sum x of uint64 gwei values
    /// (pool solvency, escrow vault, fee and stipend transfers, RFQ net): solc's guard asks
    /// whether x != 0 and (x * 10^9) / x != 10^9, a 256-bit division that z3 (and yices)
    /// do not decide within 10 minutes once x is symbolic. The identity holds for every x <=
    /// (2^256 - 1) / 10^9 (about 2^226), and every x passed here is below 2^67, so the
    /// assumption prunes no input; it only hands the solver that identity in the same terms
    /// as the guard (MUL then DIV, as solc emits them).
    function _assumeWeiScale(uint256 x) internal pure {
        uint256 q;
        assembly ("memory-safe") {
            q := div(mul(x, 1000000000), x)
        }
        vm.assume(x == 0 || q == GWEI);
    }

    // ============================================================ 1. pool
    // The pool under test is ParnotePoolHarness, which inherits ParnotePool and overrides
    // only _verifyProof (the `ParnotePool base = pool` conversion below does not compile
    // otherwise), so the TVL constants are the production ones, checked against the spec
    // values in check_pool_tvl_ramp_formula. Each check starts from the concrete setUp
    // state and stores at most one symbolic value into slot 0, so root_head (slot 0 bits
    // [104, 120)) and the roots[root_head] slot index stay concrete in every transact.

    /// @notice 01-SPEC Section 10.3 (EVM-P2-1): every insert advances root_head, so two
    /// inserts in one block.timestamp keep two distinct live roots, and the ring wraps from
    /// root_head == 4095 to (4095 + 1) & 4095 == 0 without touching roots[4095].
    function check_pool_root_ring_and_wrap(uint40 dt) public {
        ParnotePool base = pool;
        // Same-second inserts at any timestamp from the end of the ramp on (the cap is then
        // 2^64 - 1, which keeps the 256-bit ramp division out of this path).
        vm.assume(dt >= SPEC_TVL_RAMP_S && dt < 1 << 32);
        vm.warp(T0 + dt);
        vm.prank(DEP);
        _okV(address(base), 1 ether, abi.encodeCall(pool.transact, (_poolArgs(1, 1e9, 0, address(0)))));
        uint16 h1 = pool.rootHead();
        uint256 r1 = pool.currentRoot();
        vm.prank(DEP);
        _okV(address(pool), 1 ether, abi.encodeCall(pool.transact, (_poolArgs(2, 1e9, 0, address(0)))));
        uint16 h2 = pool.rootHead();
        uint256 r2 = pool.currentRoot();
        assert(h2 == (uint256(h1) + 1) % SPEC_ROOT_HISTORY_LEN);
        assert(r1 != r2);
        assert(pool.roots(h1) == r1);
        assert(pool.roots(h2) == r2);

        // Ring wrap-around: force root_head = 4095 (slot 0 bits [104, 120), Section 10.1
        // packing) with the live root in roots[4095] (slot 35 + 4095), then insert once.
        uint256 s0 = uint256(vm.load(address(pool), bytes32(0)));
        uint256 last = SPEC_ROOT_HISTORY_LEN - 1;
        vm.store(address(pool), bytes32(0), bytes32((s0 & ~(uint256(0xffff) << 104)) | (last << 104)));
        vm.store(address(pool), bytes32(uint256(35 + last)), bytes32(r2));
        assert(pool.rootHead() == last && pool.currentRoot() == r2);
        vm.prank(DEP);
        _okV(address(pool), 1 ether, abi.encodeCall(pool.transact, (_poolArgs(4, 1e9, 0, address(0)))));
        uint256 rw = pool.currentRoot();
        assert(pool.rootHead() == (last + 1) & (SPEC_ROOT_HISTORY_LEN - 1));
        assert(pool.rootHead() == 0);
        assert(rw != r2 && pool.roots(0) == rw && pool.roots(last) == r2);
    }

    /// @notice 01-SPEC Section 16 and EP-9: cap(e) is exactly TVL_START at e = 0, TVL_START
    /// + floor(990e9 * e / 7_776_000) for 0 < e < 7_776_000 and 2^64 - 1 from 7_776_000 s
    /// on, for every symbolic e. Monotonicity follows from that exact form (floor of a
    /// non-decreasing linear function) with the region boundaries ordered as asserted below;
    /// a direct symbolic e1 <= e2 query over the 256-bit division times out in z3 after 10
    /// minutes, so it is not posed.
    function check_pool_tvl_ramp_formula(uint40 e) public {
        vm.assume(e < 1 << 33);
        vm.warp(T0 + SPEC_TVL_RAMP_S - 1);
        {
            uint256 lastCap = pool.tvlCapGwei();
            assert(SPEC_TVL_START_GWEI <= lastCap && lastCap <= SPEC_TVL_END_GWEI && lastCap < SPEC_TVL_UNCAPPED);
        }
        vm.warp(T0 + e);
        uint256 c = pool.tvlCapGwei();
        if (e == 0) {
            assert(c == SPEC_TVL_START_GWEI);
        } else if (e < SPEC_TVL_RAMP_S) {
            assert(c == SPEC_TVL_START_GWEI + ((SPEC_TVL_END_GWEI - SPEC_TVL_START_GWEI) * e) / SPEC_TVL_RAMP_S);
        } else {
            assert(c == SPEC_TVL_UNCAPPED);
        }
    }

    /// @dev Sets tracked_tvl (slot 0 bits [0, 64), Section 10.1 packing) over the concrete
    /// setUp state and funds the pool to match, so only the low 64 bits are symbolic.
    function _setTracked(uint64 tracked) internal {
        uint256 s = uint256(vm.load(address(pool), bytes32(0)));
        vm.store(address(pool), bytes32(0), bytes32((s & ~uint256(type(uint64).max)) | tracked));
        vm.deal(address(pool), uint256(tracked) * GWEI);
    }

    /// @notice 01-SPEC Section 7.3 step 13: the cap is checked only when new_tvl >
    /// tracked_tvl, so a withdrawal is never refused, even with tracked_tvl far above
    /// cap(now): at e = 0 the cap is TVL_START (10 ETH) and tracked ranges from 2 ETH to
    /// 2^64 - 1 gwei. The payout is a concrete 1 ETH; a symbolic payout amount makes the
    /// wei-scaled balance queries time out in z3 and adds nothing to the cap property,
    /// which depends on tracked.
    function check_pool_tvl_cap_withdrawal(uint64 tracked) public {
        vm.assume(tracked >= 2e9);
        _setTracked(tracked);
        _ok(address(pool), abi.encodeCall(pool.transact, (_poolArgs(3, 0, 1e9, DEST))));
        assert(pool.trackedTvlGwei() == tracked - 1e9);
        assert(DEST.balance == 1 ether);
    }

    /// @notice 01-SPEC Section 7.3 step 13 and Section 16: a deposit during the ramp (0 <=
    /// eCap < 7_776_000) is refused 0x5010 iff tracked_tvl + public_in > cap(eCap) (spec
    /// form), and accepted otherwise. public_in is a concrete 1 ETH for the reason given in
    /// check_pool_tvl_cap_withdrawal; tracked spans both sides of every cap, over the whole
    /// uint64 range.
    function check_pool_tvl_cap_deposit(uint64 tracked, uint32 eCap) public {
        vm.assume(eCap < SPEC_TVL_RAMP_S);
        // Solvency product (tracked_tvl + public_in) * 10^9 of an accepted deposit.
        _assumeWeiScale(uint256(tracked) + 1e9);
        _setTracked(tracked);
        vm.warp(T0 + eCap);
        uint256 capS = eCap == 0
            ? SPEC_TVL_START_GWEI
            : SPEC_TVL_START_GWEI + ((SPEC_TVL_END_GWEI - SPEC_TVL_START_GWEI) * eCap) / SPEC_TVL_RAMP_S;
        vm.prank(DEP);
        (bool ok, bytes memory ret) =
            address(pool).call{value: 1 ether}(abi.encodeCall(pool.transact, (_poolArgs(5, 1e9, 0, address(0)))));
        if (uint256(tracked) + 1e9 > capS) {
            assert(!ok && _isErr(ret, PoolCore.PoolError.selector, 0x5010));
            assert(pool.trackedTvlGwei() == tracked);
        } else {
            assert(ok);
            assert(pool.trackedTvlGwei() == uint256(tracked) + 1e9);
        }
    }

    // ============================================================ 2. secp256k1 escrow
    // Valid timelocks shared by the cancel-guard and fee checks of both escrows: t0 =
    // T0 + 1 h, t_ready_deadline = T0 + 2 h, claim_window = 1 h, and t_target_refund (secp)
    // or t2 (Ed25519) = t_ready_deadline + claim_window + 48 h.
    uint64 internal constant A0 = uint64(T0 + 3600);
    uint64 internal constant AR = uint64(T0 + 7200);
    uint32 internal constant ACW = 3600;
    uint64 internal constant A2 = AR + ACW + 172_800;

    /// @notice 02-SPEC Section 4 (0x7007): an opening succeeds iff block.timestamp < t0 <
    /// t_ready_deadline, 500_000_000 <= t_target_refund <= 0xFFFFFFFF, t_target_refund >=
    /// t_ready_deadline + claim_window + 86_400 and claim_window >= 1_200.
    function check_escrow_secp_timelocks(uint64 t0, uint64 tr, uint64 ttr, uint32 cw) public {
        bytes memory t = _secpTerms(1e9, 0, t0, tr, ttr, cw, bytes16("timelocks"));
        (, uint256 v) = _specVault(1e9, 0);
        vm.prank(ALICE);
        (bool ok,) = address(escS).call{value: v * GWEI}(abi.encodeCall(escS.openSwapPublic, (t)));
        bool rules = block.timestamp < t0 && t0 < tr && ttr >= 500_000_000 && ttr <= 0xFFFFFFFF
            && uint256(ttr) >= uint256(tr) + cw + SPEC_MIN_TARGET_REFUND_GAP_S && cw >= SPEC_MIN_CLAIM_WINDOW_S;
        assert(ok == rules);
    }

    /// @notice 02-SPEC Section 7 with EVM-P2-2 and T32-P2-1: Alice's or Bob's consent
    /// forbids setReady and Bob's forbids claim (0x700A); Alice's consent never blocks her
    /// refund; after Bob's consent in Open no stipend is pushed and Alice's consent
    /// completes the cancel with V returned in full. ecrecover is an uninterpreted function
    /// under halmos, so claim and refund (the ecrecover-dependent transitions) may fail only
    /// with 0x700E; every other transition, openSwapPublic included, must succeed (`_ok`,
    /// `_okV`).
    function check_escrow_secp_cancel_guards(uint40 dtAct) public {
        bytes4 sel = EscrowCoreSecp256k1.EscrowError.selector;
        address esc = address(escS);
        (, uint256 v) = _specVault(1e9, 1e6);
        {
            bytes memory t = _secpTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-a"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escS.openSwapPublic, (t)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (t)));
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escS.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x700A));
            // Her own consent never blocks her refund: it can fail only on the secret.
            vm.warp(uint256(A0) + (dtAct % 1_000_000));
            vm.prank(ALICE);
            (ok, ret) = esc.call(abi.encodeCall(escS.refund, (t, bytes32(uint256(1)))));
            assert(ok || _isErr(ret, sel, 0x700E));
            vm.warp(T0);
        }
        {
            bytes memory t = _secpTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-b"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escS.openSwapPublic, (t)));
            _ready(esc, t, sel, 0x7018);
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (t)));
            vm.warp(T0 + (dtAct % ACW));
            vm.prank(BOB);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escS.claim, (t, bytes32(uint256(2)))));
            assert(!ok && _isErr(ret, sel, 0x700A));
            vm.warp(T0);
        }
        {
            // T32-P2-1: Bob consents in Open; setReady is refused before any stipend push and
            // Alice's consent completes the cancel, returning V = P + F + S in full.
            bytes memory t = _secpTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-bob-open"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escS.openSwapPublic, (t)));
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (t)));
            uint256 bobB = BOB.balance;
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escS.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x700A));
            assert(BOB.balance == bobB);
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (t)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.settlePublic, (t, DEST_B)));
            assert(DEST_B.balance == v * GWEI);
        }
    }

    /// @notice 02-SPEC Section 8: over the five terminal paths (Open -> Ready -> Claimed,
    /// Open -> Refunded, Open -> Cancelled, Ready -> Refunded, Ready -> Cancelled), Claimed
    /// accrues exactly F = floor(P * 5 / 10_000), Refunded and Cancelled accrue 0, and the
    /// conservation identity (S - S_left) + winner + fee == V leaves zero dust. claim and
    /// refund may fail only with 0x700E (ecrecover, see check_escrow_secp_cancel_guards);
    /// every other transition must succeed.
    function check_escrow_secp_fee_and_conservation(uint64 payout, uint64 stipend, uint8 path) public {
        bytes4 sel = EscrowCoreSecp256k1.EscrowError.selector;
        address esc = address(escS);
        vm.assume(payout != 0 && payout < 1 << 40 && stipend < 1 << 32 && path < 5);
        (uint256 fee, uint256 vault) = _specVault(payout, stipend);
        // Wei scalings of P, S, F, P + S, P + F and V (tautologies, see _assumeWeiScale).
        _assumeWeiScale(payout);
        _assumeWeiScale(stipend);
        _assumeWeiScale(fee);
        _assumeWeiScale(uint256(payout) + stipend);
        _assumeWeiScale(uint256(payout) + fee);
        _assumeWeiScale(vault);
        bytes memory terms = _secpTerms(payout, stipend, A0, AR, A2, ACW, bytes16("fee"));
        uint256 acc0 = escS.accruedDeployerFeeWei();
        uint256 esc0 = esc.balance;
        uint256 bob0 = BOB.balance;
        _fresh(esc, terms);
        vm.prank(ALICE);
        _okV(esc, vault * GWEI, abi.encodeCall(escS.openSwapPublic, (terms)));
        if (path == 0 || path >= 3) _ready(esc, terms, sel, 0x7018);
        if (path == 0) {
            vm.prank(BOB);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escS.claim, (terms, bytes32(uint256(2)))));
            assert(ok || _isErr(ret, sel, 0x700E));
            vm.assume(ok);
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escS.settlePublic, (terms, DEST)));
        } else if (path == 1 || path == 3) {
            // From Open at t0; from Ready at t_claim_deadline = T0 + claim_window.
            vm.warp(path == 1 ? A0 : T0 + ACW);
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escS.refund, (terms, bytes32(uint256(1)))));
            assert(ok || _isErr(ret, sel, 0x700E));
            vm.assume(ok);
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.settlePublic, (terms, DEST)));
        } else {
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (terms)));
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escS.cancelMutual, (terms)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escS.settlePublic, (terms, DEST)));
        }
        uint256 stipendPaid = BOB.balance - bob0;
        uint256 accrued = escS.accruedDeployerFeeWei() - acc0;
        assert(stipendPaid == ((path == 0 || path >= 3) ? stipend * GWEI : 0));
        assert(accrued == (path == 0 ? fee * GWEI : 0));
        assert(stipendPaid + DEST.balance + accrued == vault * GWEI);
        assert(esc.balance - esc0 == accrued);
    }

    // ============================================================ 3. Ed25519 escrow
    /// @notice 04-SPEC Section 4 (0x8007): an opening succeeds iff block.timestamp < t0 <=
    /// t_ready_deadline, t2 <= 0xFFFFFFFFFF, t_ready_deadline + claim_window + 86_400 <= t2
    /// and claim_window >= 1_200.
    function check_escrow_ed25519_timelocks(uint64 t0, uint64 tr, uint64 t2, uint32 cw) public {
        uint256[8] memory q = edQ;
        bytes memory t = _edTerms(1e9, 0, t0, tr, t2, cw, bytes16("timelocks"));
        (, uint256 v) = _specVault(1e9, 0);
        vm.prank(ALICE);
        (bool ok,) = address(escE).call{value: v * GWEI}(abi.encodeCall(escE.openSwapPublic, (t, q)));
        bool rules = block.timestamp < t0 && t0 <= tr && t2 <= 0xFFFFFFFFFF
            && uint256(tr) + cw + SPEC_MIN_REFUND_WINDOW_S <= uint256(t2) && cw >= SPEC_MIN_CLAIM_WINDOW_S;
        assert(ok == rules);
    }

    /// @notice 04-SPEC Section 8 with EVM-P2-2 and T32-P2-1: Alice's or Bob's consent
    /// forbids setReady and Bob's forbids claim (0x800A); Alice's consent never blocks her
    /// refund (the honest s_a refunds after it); after Bob's consent in Open no stipend is
    /// pushed and Alice's consent completes the cancel with V returned in full. Section 8.4:
    /// punish from Open succeeds iff block.timestamp >= t2. All Ed25519 arithmetic is
    /// concrete here, so every transition must succeed (`_ok`, `_okV`).
    function check_escrow_ed25519_cancel_guards(uint40 dtAct) public {
        bytes4 sel = EscrowCoreEd25519.EscrowError.selector;
        address esc = address(escE);
        uint256[8] memory q = edQ;
        (, uint256 v) = _specVault(1e9, 1e6);
        {
            bytes memory t = _edTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-a"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escE.openSwapPublic, (t, q)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (t)));
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escE.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x800A));
            // Her own consent never blocks her refund (the honest secret is computed concretely).
            vm.warp(A0);
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.refund, (t, edSa)));
            vm.warp(T0);
        }
        {
            // Punish window on an Open swap.
            bytes memory t = _edTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("punish"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escE.openSwapPublic, (t, q)));
            vm.warp(uint256(A2) - 500_000 + (dtAct % 1_000_000));
            vm.prank(BOB);
            (bool ok,) = esc.call(abi.encodeCall(escE.punish, (t)));
            assert(ok == (block.timestamp >= A2));
            vm.warp(T0);
        }
        {
            bytes memory t = _edTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-b"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escE.openSwapPublic, (t, q)));
            _ready(esc, t, sel, 0x8018);
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (t)));
            vm.warp(T0 + (dtAct % ACW));
            vm.prank(BOB);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escE.claim, (t, edSb)));
            assert(!ok && _isErr(ret, sel, 0x800A));
            vm.warp(T0);
        }
        {
            // T32-P2-1: Bob consents in Open; setReady is refused before any stipend push and
            // Alice's consent completes the cancel, returning V = P + F + S in full.
            bytes memory t = _edTerms(1e9, 1e6, A0, AR, A2, ACW, bytes16("cancel-bob-open"));
            _fresh(esc, t);
            vm.prank(ALICE);
            _okV(esc, v * GWEI, abi.encodeCall(escE.openSwapPublic, (t, q)));
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (t)));
            uint256 bobB = BOB.balance;
            vm.prank(ALICE);
            (bool ok, bytes memory ret) = esc.call(abi.encodeCall(escE.setReady, (t)));
            assert(!ok && _isErr(ret, sel, 0x800A));
            assert(BOB.balance == bobB);
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (t)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.settlePublic, (t, DEST_B)));
            assert(DEST_B.balance == v * GWEI);
        }
    }

    /// @notice 04-SPEC Section 9: over the seven terminal paths (Open -> Ready -> Claimed,
    /// Open -> Refunded, Open -> Punished, Open -> Cancelled, Ready -> Refunded, Ready ->
    /// Cancelled, Ready -> Punished) with a symbolic stipend, Claimed accrues exactly F,
    /// Refunded, Punished and Cancelled (from Open or Ready) accrue 0, a stipend pushed at
    /// setReady is never paid again (S_left == 0 once STIPEND_DISBURSED is set), and the
    /// conservation identity leaves zero dust. Every transition must succeed (`_ok`).
    function check_escrow_ed25519_fee_and_conservation(uint64 payout, uint64 stipend, uint8 path) public {
        bytes4 sel = EscrowCoreEd25519.EscrowError.selector;
        address esc = address(escE);
        uint256[8] memory q = edQ;
        vm.assume(payout != 0 && payout < 1 << 40 && stipend < 1 << 32 && path < 7);
        (uint256 fee, uint256 vault) = _specVault(payout, stipend);
        // Wei scalings of P, S, F, P + S, P + F and V (tautologies, see _assumeWeiScale).
        _assumeWeiScale(payout);
        _assumeWeiScale(stipend);
        _assumeWeiScale(fee);
        _assumeWeiScale(uint256(payout) + stipend);
        _assumeWeiScale(uint256(payout) + fee);
        _assumeWeiScale(vault);
        bytes memory terms = _edTerms(payout, stipend, A0, AR, A2, ACW, bytes16("fee"));
        uint256 acc0 = escE.accruedDeployerFeeWei();
        uint256 esc0 = esc.balance;
        uint256 bob0 = BOB.balance;
        _fresh(esc, terms);
        vm.prank(ALICE);
        _okV(esc, vault * GWEI, abi.encodeCall(escE.openSwapPublic, (terms, q)));
        bool readyFirst = path == 0 || path >= 4;
        if (readyFirst) _ready(esc, terms, sel, 0x8018);
        bool bobWins = path == 0 || path == 2 || path == 6;
        if (path == 0) {
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escE.claim, (terms, edSb)));
        } else if (path == 1 || path == 4) {
            // From Open at t0; from Ready at t_claim_deadline = T0 + claim_window.
            vm.warp(path == 1 ? A0 : T0 + ACW);
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.refund, (terms, edSa)));
        } else if (path == 2 || path == 6) {
            vm.warp(A2);
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escE.punish, (terms)));
        } else {
            vm.prank(BOB);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (terms)));
            vm.prank(ALICE);
            _ok(esc, abi.encodeCall(escE.cancelMutual, (terms)));
        }
        vm.prank(bobWins ? BOB : ALICE);
        _ok(esc, abi.encodeCall(escE.settlePublic, (terms, DEST)));
        uint256 stipendPaid = BOB.balance - bob0;
        uint256 accrued = escE.accruedDeployerFeeWei() - acc0;
        assert(stipendPaid == (readyFirst ? stipend * GWEI : 0));
        assert(accrued == (path == 0 ? fee * GWEI : 0));
        assert(stipendPaid + DEST.balance + accrued == vault * GWEI);
        assert(esc.balance - esc0 == accrued);
    }

    // ============================================================ 4. bond
    /// @notice 03-SPEC Sections 4 and 9: 0 bps (the withdrawal pays exactly bonded_gwei *
    /// 10^9 and the bond keeps nothing), the unbonding delay is 600 s on chain ids 11155111
    /// and 84532 and 604_800 s on every other chain id (Ethereum 1, Base 8453, Arbitrum
    /// 42161, BSC 56, ...: `chain` is a free uint64), withdrawal succeeds iff now >=
    /// unlock_requested_at + delay, and the state moves Unfunded -> Active -> Unlocking ->
    /// None only. Every transition before the withdrawal must succeed (`_ok`).
    function check_bond_unbonding_and_conservation(uint8 m, uint64 chain, uint40 dtUnlock, uint40 dtWithdraw) public {
        vm.assume(m != 0 && chain != 0 && dtUnlock < 1 << 32 && dtWithdraw < 1 << 32);
        vm.chainId(chain);
        uint256 delay = (chain == 11_155_111 || chain == 84_532) ? SPEC_UNBONDING_TESTNET_S : SPEC_UNBONDING_MAINNET_S;
        uint64 bonded = uint64(uint256(m) * SPEC_MIN_BOND_GWEI);
        vm.prank(COLD);
        bytes memory r = _ok(
            address(bond),
            abi.encodeCall(bond.createBond, (bonded, bytes16("salt"), bytes32(uint256(7)), bytes32(uint256(8)), 1))
        );
        bytes32 id = abi.decode(r, (bytes32));
        (uint8 st,,,,,,,,,) = bond.getBond(id);
        assert(st == 1);
        vm.prank(DEP);
        _okV(
            address(pool), uint256(bonded) * GWEI, abi.encodeCall(pool.transact, (_poolArgs(1, bonded, 0, address(0))))
        );
        _ok(address(bond), abi.encodeCall(bond.fundBondFromPool, (id, _poolArgs(2, 0, bonded, address(bond)))));
        (st,,,,,,,,,) = bond.getBond(id);
        assert(st == 2);
        assert(bond.totalBondedGwei() == bonded);
        assert(address(bond).balance == uint256(bonded) * GWEI);
        vm.warp(T0 + dtUnlock);
        vm.prank(COLD);
        _ok(address(bond), abi.encodeCall(bond.requestUnlock, (id)));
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
    /// @dev Concrete fee-math point: accepted with the spec fee, gross and wei values.
    function _feeAt(uint64 net, uint256 expectedFee) internal view {
        (bool ok, bytes memory ret) = address(rfq).staticcall(abi.encodeCall(rfq.feeMath, (net)));
        assert(ok);
        (uint256 netWei, uint256 grossGwei, uint256 feeGwei) = abi.decode(ret, (uint256, uint256, uint256));
        assert(feeGwei == expectedFee && feeGwei == (uint256(net) * SPEC_FEE_BPS) / 10_000);
        assert(grossGwei == uint256(net) + expectedFee && grossGwei <= type(uint64).max);
        assert(netWei == uint256(net) * GWEI);
    }

    /// @notice 06-SPEC Section 2: every net in (0, 2^40) is accepted (asserted, not assumed,
    /// so a refusing _feeMath is a counterexample) with feeGwei = floor(net * 5 / 10_000),
    /// gross = net + fee <= 2^64 - 1 and netWei = net * 10^9 (so nativeGrossWei = gross *
    /// 10^9 < 2^94 cannot overflow), and net == 0 is refused 0xA006. Concrete boundaries:
    /// 1, 1_999 (fee 0), 2_000 (fee 1), 10^9, the largest accepted net 18_437_525_311_054_024_603
    /// (gross == 2^64 - 1) and the first refused one. Section 4: nonceBitmap word = nonce >>
    /// 8, bit = nonce & 0xff, so marking one nonce never marks another, and a used nonce is
    /// refused 0xA005.
    function check_rfq_fee_and_nonce_bitmap(uint64 net, uint256 n1, uint256 n2, address signer) public {
        bytes4 rsel = ParnoteRfqRouter.RfqError.selector;
        // Fee math against the spec expression. The symbolic domain is bounded to (0, 2^40):
        // above it z3 cannot rule out the checked-multiplication Panic branch of net * 10^9
        // within 10 minutes; the concrete points below cover the top of the uint64 range.
        // netWei = net * 10^9 (tautology, see _assumeWeiScale).
        _assumeWeiScale(net);
        (bool ok, bytes memory ret) = address(rfq).call(abi.encodeCall(rfq.feeMath, (net)));
        if (net == 0) {
            assert(!ok && _isErr(ret, rsel, 0xA006));
        } else if (net < 1 << 40) {
            assert(ok);
            (uint256 netWei, uint256 grossGwei, uint256 feeGwei) = abi.decode(ret, (uint256, uint256, uint256));
            uint256 specFee = (uint256(net) * SPEC_FEE_BPS) / 10_000;
            assert(feeGwei == specFee);
            assert(grossGwei == uint256(net) + specFee && grossGwei <= type(uint64).max);
            assert(netWei == uint256(net) * GWEI);
        }
        _feeAt(1, 0);
        _feeAt(1999, 0);
        _feeAt(2000, 1);
        _feeAt(1e9, 500_000);
        _feeAt(18_437_525_311_054_024_603, 9_218_762_655_527_012);
        (ok, ret) = address(rfq).staticcall(abi.encodeCall(rfq.feeMath, (18_437_525_311_054_024_604)));
        assert(!ok && _isErr(ret, rsel, 0xA006));
        // Nonce bitmap bijection.
        vm.assume(n1 != n2 && signer != address(0) && signer != address(this));
        vm.prank(signer);
        _ok(address(rfq), abi.encodeCall(rfq.cancelNonce, (n1)));
        assert(rfq.isNonceUsed(signer, n1));
        assert(!rfq.isNonceUsed(signer, n2));
        assert(!rfq.isNonceUsed(address(this), n1));
        assert(rfq.nonceBitmap(signer, n1 >> 8) & (uint256(1) << (n1 & 0xff)) != 0);
        vm.prank(signer);
        (ok, ret) = address(rfq).call(abi.encodeCall(rfq.cancelNonce, (n1)));
        assert(!ok && _isErr(ret, rsel, 0xA005));
        vm.prank(signer);
        (ok,) = address(rfq).call(abi.encodeCall(rfq.cancelNonce, (n2)));
        assert(ok);
    }
}
