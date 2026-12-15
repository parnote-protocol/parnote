// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {MerkleZeros} from "../../src/crypto/MerkleZeros.sol";
import {PoseidonRef} from "../utils/PoseidonRef.sol";
import {BAD_PROOF} from "../harness/PoolHarness.sol";
import {Base} from "../utils/Base.sol";

/// @dev Payee that re-enters the pool from its receive() and records the revert data.
contract Reenterer {
    IParnotePool internal pool;
    bytes public lastRevert;
    bool internal armed;
    IParnotePool.TransactArgs internal inner;

    constructor(IParnotePool p) {
        pool = p;
    }

    function arm(IParnotePool.TransactArgs memory a) external {
        inner = a;
        armed = true;
    }

    receive() external payable {
        if (!armed) return;
        armed = false;
        try pool.transact(inner) {}
        catch (bytes memory e) {
            lastRevert = e;
        }
    }
}

contract Rejecter {
    receive() external payable {
        revert("no");
    }
}

/// @notice Stub-verifier unit and fuzz tests of PoolCore through the ETH and LUSD harness pools.
contract PoolUnitTest is Base {
    IParnotePool internal pool;
    uint256 internal seed;

    function setUp() public {
        _deployAll(true);
        pool = IParnotePool(P_ETH_A);
        vm.deal(DEPOSITOR, 1_000_000 ether);
    }

    function _next(uint64 pin, uint64 pout, uint64 fee) internal returns (IParnotePool.TransactArgs memory a) {
        a = _stub(pool, ++seed, pin, pout, fee);
    }

    function _send(IParnotePool.TransactArgs memory a) internal returns (uint64 leaf, uint256 root) {
        vm.prank(DEPOSITOR);
        return pool.transact{value: uint256(a.publicIn) * GWEI}(a);
    }

    function _expect(IParnotePool.TransactArgs memory a, uint256 value, uint16 code) internal {
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, code));
        pool.transact{value: value}(a);
    }

    function _deposit(uint64 gwei_) internal {
        _send(_next(gwei_, 0, 0));
    }

    // ------------------------------------------------------------ layout and constructor
    function test_StorageLayoutAndConstructor() public view {
        uint256 s = uint256(vm.load(P_ETH_A, bytes32(uint256(0))));
        assertEq(uint40(s >> 120), T, "deploy_ts");
        assertEq(uint40(s >> 160), 0, "last_root_ts = 0");
        assertEq(uint64(s), 0);
        assertEq(uint256(vm.load(P_ETH_A, bytes32(uint256(35)))), MerkleZeros.ZERO_32, "roots[0] at slot 35");
        assertEq(pool.currentRoot(), MerkleZeros.ZERO_32);
        assertEq(pool.deployTs(), T);
        assertEq(pool.syncAccumulator(), bytes32(0));
    }

    // ------------------------------------------------------------ error codes (Section 6.2)
    function test_Errors_ParseFlagsAmounts() public {
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        a.ct = new bytes(177);
        _expect(a, GWEI, 0x5001);
        a = _next(1, 0, 0);
        a.flags = 0x04;
        _expect(a, GWEI, 0x5002);
        a = _next(1, 0, 0);
        a.adapterDataHash = bytes32(uint256(1));
        _expect(a, GWEI, 0x5008);
        a = _next(1, 1, 0);
        _expect(a, GWEI, 0x5003);
        a = _next(1, 0, 0);
        _expect(a, GWEI + 1, 0x5004);
        a = _next(0, 0, 0);
        _expect(a, 1, 0x5004);
    }

    function test_Errors_Recipients() public {
        _deposit(10e9);
        IParnotePool.TransactArgs memory a = _next(0, 1, 0);
        _expect(a, 0, 0x5005);
        a.recipient = P_ETH_A;
        _expect(a, 0, 0x5005);
        a = _next(0, 0, 1);
        _expect(a, 0, 0x5006);
        a.feeRecipient = P_ETH_A;
        _expect(a, 0, 0x5006);
    }

    /// EP-11: an adapter-bound withdrawal can be executed only by its recipient.
    function test_EP11_RuleA1() public {
        _deposit(10e9);
        IParnotePool.TransactArgs memory a = _next(0, 1e9, 0);
        a.flags = 0x02;
        a.adapterDataHash = keccak256("adapter");
        a.recipient = RECIPIENT;
        _expect(a, 0, 0x5007);
        assertFalse(pool.nullifierSpent(a.nf0));
        vm.prank(RECIPIENT);
        pool.transact(a);
        assertEq(RECIPIENT.balance, 1 ether);
    }

    function test_Errors_CanonicalNullifiersCommitmentsRoots() public {
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        a.root = R_BN254;
        _expect(a, GWEI, 0x5009);
        a = _next(1, 0, 0);
        a.cm1 = R_BN254 + 5;
        _expect(a, GWEI, 0x5009);
        a = _next(1, 0, 0);
        a.nf1 = a.nf0;
        _expect(a, GWEI, 0x500A);
        a = _next(1, 0, 0);
        a.cm0 = 0;
        _expect(a, GWEI, 0x500B);
        a = _next(1, 0, 0);
        a.rootIndex = 4096;
        _expect(a, GWEI, 0x500C);
        a = _next(1, 0, 0);
        a.rootIndex = 1;
        a.root = 0;
        _expect(a, GWEI, 0x500C);
        a = _next(1, 0, 0);
        a.root = 12_345;
        _expect(a, GWEI, 0x500C);
        a = _next(1, 0, 0);
        a.proof[0] = BAD_PROOF;
        _expect(a, GWEI, 0x500E);
    }

    function test_Errors_TvlAndPayouts() public {
        _deposit(1e9);
        IParnotePool.TransactArgs memory t = _next(0, 1e9, 1);
        t.recipient = RECIPIENT;
        t.feeRecipient = FEE_RECIPIENT;
        _expect(t, 0, 0x500F);
        IParnotePool.TransactArgs memory a = _next(0, 0.5e9, 0);
        a.recipient = address(new Rejecter());
        _expect(a, 0, 0x5012);
        a = _next(0, 0, 0.5e9);
        a.feeRecipient = address(new Rejecter());
        _expect(a, 0, 0x5013);
    }

    /// EP-17: reentrancy through recipient or feeRecipient hits the lock (0x5014).
    function test_EP17_ReentrancyThroughPayees() public {
        _deposit(10e9);
        Reenterer r = new Reenterer(pool);
        IParnotePool.TransactArgs memory inner = _next(0, 0, 0);
        r.arm(inner);
        IParnotePool.TransactArgs memory a = _next(0, 1e9, 0);
        a.recipient = address(r);
        _send(a);
        assertEq(_code(r.lastRevert()), 0x5014);
        r.arm(inner);
        a = _next(0, 0, 1e9);
        a.feeRecipient = address(r);
        _send(a);
        assertEq(_code(r.lastRevert()), 0x5014);
        assertFalse(pool.nullifierSpent(inner.nf0));
    }

    /// EP-18: plain ETH transfers revert (no receive, no fallback).
    function test_EP18_PlainEtherRejected() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = P_ETH_A.call{value: 1}("");
        assertFalse(ok);
        (ok,) = P_ETH_A.call{value: 1}(hex"12345678");
        assertFalse(ok);
    }

    // ------------------------------------------------------------ fuzz
    /// EP-2: the packing is a bijection on uint64 triples.
    function testFuzz_EP2_PackUnpack(uint64 a, uint64 b, uint64 c) public pure {
        uint256 p = uint256(a) | (uint256(b) << 64) | (uint256(c) << 128);
        assertEq(uint64(p), a);
        assertEq(uint64(p >> 64), b);
        assertEq(uint64(p >> 128), c);
        assertLt(p, 1 << 192);
    }

    /// EP-3: public in and out are exclusive; msg.value must equal publicIn * 10^9.
    function testFuzz_EP3_ValueRules(uint64 pin, uint64 pout, uint96 value) public {
        pin = uint64(bound(pin, 0, 5e9));
        IParnotePool.TransactArgs memory a = _next(pin, pout, 0);
        a.recipient = RECIPIENT;
        vm.deal(DEPOSITOR, uint256(value) + 10 ether);
        vm.prank(DEPOSITOR);
        if (pin != 0 && pout != 0) {
            vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5003)));
        } else if (uint256(value) != uint256(pin) * GWEI) {
            vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5004)));
        } else if (pout != 0) {
            vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500F)));
        }
        pool.transact{value: value}(a);
    }

    /// EP-8: a nullifier is accepted at most once, in either position.
    function testFuzz_EP8_NullifierOnce(uint256 nf) public {
        nf = bound(nf, 1, R_BN254 - 2);
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        a.nf0 = nf;
        _send(a);
        IParnotePool.TransactArgs memory b = _next(1, 0, 0);
        b.nf1 = nf;
        if (b.nf0 == nf) b.nf0 = nf + 1;
        _expect(b, GWEI, 0x500D);
    }

    // ------------------------------------------------------------ TVL cap (EP-9)
    function test_EP9_TvlCapVectors() public {
        uint256[5] memory el = [uint256(0), 1, 3_888_000, 7_775_999, 7_776_000];
        uint64[5] memory capEth =
            [uint64(10_000_000_000), 10_000_127_314, 505_000_000_000, 999_999_872_685, type(uint64).max];
        for (uint256 i; i < 5; ++i) {
            vm.warp(T + el[i]);
            assertEq(pool.tvlCapGwei(), capEth[i]);
        }
        // LUSD: 25,000 -> 2,500,000 LUSD.
        vm.warp(T);
        assertEq(pLusd.tvlCapGwei(), 25_000e9);
        vm.warp(T + 3_888_000);
        assertEq(pLusd.tvlCapGwei(), 1_262_500e9);
        vm.warp(T + 7_776_000);
        assertEq(pLusd.tvlCapGwei(), type(uint64).max);
    }

    function testFuzz_EP9_CapMonotone(uint32 a, uint32 b) public {
        (a, b) = a < b ? (a, b) : (b, a);
        vm.warp(T + a);
        uint64 ca = pool.tvlCapGwei();
        vm.warp(T + b);
        assertGe(pool.tvlCapGwei(), ca);
    }

    function test_EP9_CapOnlyOnNetDeposit() public {
        _deposit(10e9);
        _expect(_next(1, 0, 0), GWEI, 0x5010);
        // A deposit with a fee that keeps new_tvl <= tracked passes the cap check.
        IParnotePool.TransactArgs memory a = _next(1, 0, 1);
        a.feeRecipient = FEE_RECIPIENT;
        _send(a);
        assertEq(pool.trackedTvlGwei(), 10e9);
        // Donations are excluded: force-sent ETH never lifts the cap or the TVL.
        vm.deal(P_ETH_A, P_ETH_A.balance + 100 ether);
        _expect(_next(1, 0, 0), GWEI, 0x5010);
    }

    // ------------------------------------------------------------ root ring (EP-10, EVM-P2-1)
    function test_EP10_RootRingAdvancesOnEveryInsert() public {
        vm.warp(T + 1);
        _deposit(1e9);
        assertEq(pool.rootHead(), 1);
        uint256 r1 = pool.currentRoot();
        _deposit(1e9); // same timestamp: a new slot, never an overwrite
        assertEq(pool.rootHead(), 2);
        assertEq(pool.roots(1), r1);
        assertTrue(pool.currentRoot() != r1);
        assertEq(pool.lastRootTs(), T + 1);
        vm.warp(T + 2);
        _deposit(1e9);
        assertEq(pool.rootHead(), 3);
        assertEq(pool.lastRootTs(), T + 2);
        assertEq(pool.roots(0), MerkleZeros.ZERO_32);
        // The earlier intra-timestamp root is still accepted.
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        a.root = r1;
        a.rootIndex = 1;
        _send(a);
        assertEq(pool.rootHead(), 4);
    }

    /// @dev EVM-P2-1 regression: sub-second chains (Arbitrum One about 0.25 s, BSC
    /// about 0.75 s) produce consecutive blocks with one block.timestamp. A proof built
    /// against the root at the end of block N stays valid after block N + 1 inserts.
    function test_EVM_P2_1_SameTimestampBlocksKeepBothRoots() public {
        vm.warp(T + 10);
        vm.roll(100);
        _deposit(1e9);
        uint16 h1 = pool.rootHead();
        uint256 r1 = pool.currentRoot();
        vm.roll(101); // next block, same integer second
        _deposit(1e9);
        uint16 h2 = pool.rootHead();
        uint256 r2 = pool.currentRoot();
        assertEq(h2, (h1 + 1) & 4095);
        assertTrue(r1 != r2);
        assertEq(pool.roots(h1), r1, "block N root retained");
        assertEq(pool.roots(h2), r2, "block N + 1 root retained");
        // Spend against both roots, still in the same second.
        vm.roll(102);
        IParnotePool.TransactArgs memory a = _next(0, 1e9, 0);
        a.recipient = RECIPIENT;
        a.root = r1;
        a.rootIndex = h1;
        _send(a);
        a = _next(0, 1e9, 0);
        a.recipient = RECIPIENT;
        a.root = r2;
        a.rootIndex = h2;
        _send(a);
        assertEq(RECIPIENT.balance, 2 ether);
        // Each withdrawal also inserts its two output commitments: two more slots.
        assertEq(pool.rootHead(), (h1 + 3) & 4095);
        assertEq(pool.roots(h1), r1);
        assertEq(pool.roots(h2), r2);
    }

    function test_EP10_RingWraps() public {
        // head = 4095, last_root_ts = T.
        uint256 s = uint256(vm.load(P_ETH_A, bytes32(uint256(0))));
        s = (s & ~(uint256(0xffff) << 104) & ~(uint256(type(uint40).max) << 160)) | (uint256(4095) << 104) | (T << 160);
        vm.store(P_ETH_A, bytes32(uint256(0)), bytes32(s));
        vm.store(P_ETH_A, bytes32(uint256(35 + 4095)), bytes32(MerkleZeros.ZERO_32));
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        assertEq(a.rootIndex, 4095);
        vm.warp(T + 5);
        _send(a);
        assertEq(pool.rootHead(), 0);
        assertTrue(pool.roots(0) != MerkleZeros.ZERO_32);
    }

    // ------------------------------------------------------------ capacity (EP-7)
    function test_EP7_TerminalExitAtCapacity() public {
        _deposit(5e9);
        uint256 s = uint256(vm.load(P_ETH_A, bytes32(uint256(0))));
        s = (s & ~(uint256(type(uint40).max) << 64)) | (uint256(1) << 96);
        vm.store(P_ETH_A, bytes32(uint256(0)), bytes32(s));
        assertEq(pool.nextLeafIndex(), 1 << 32);
        uint256 root = pool.currentRoot();
        IParnotePool.TransactArgs memory a = _next(0, 1e9, 0);
        a.recipient = RECIPIENT;
        _expect(a, 0, 0x500B);
        a.cm0 = 0;
        a.cm1 = 0;
        bytes32 accBefore = pool.syncAccumulator();
        (uint64 leaf, uint256 newRoot) = _send(a);
        // inserted = 0x00 in the accumulator preimage of a terminal exit.
        assertEq(
            pool.syncAccumulator(),
            sha256(abi.encodePacked("parnote-sync-evm-v1", accBefore, uint8(0), a.cm0, a.cm1, a.nf0, a.nf1, a.ct))
        );
        assertEq(leaf, 1 << 32);
        assertEq(newRoot, root);
        assertEq(pool.nextLeafIndex(), 1 << 32);
        assertEq(RECIPIENT.balance, 1 ether);
    }

    // ------------------------------------------------------------ tree (EP-6)
    /// @dev Reference: Solana-style incremental insert that writes every zero-bit level.
    uint256[32] internal refFilled;

    function _refInsert(uint256 next, uint256 cm0, uint256 cm1) internal returns (uint256 node) {
        bytes memory z = MerkleZeros.table();
        uint256 i = next >> 1;
        node = PoseidonRef.hash2(cm0, cm1);
        for (uint256 lvl = 1; lvl < 32; ++lvl) {
            uint256 zl;
            assembly {
                zl := mload(add(z, shl(5, lvl)))
            }
            if ((i >> (lvl - 1)) & 1 == 1) {
                node = PoseidonRef.hash2(refFilled[lvl], node);
            } else {
                refFilled[lvl] = node;
                node = PoseidonRef.hash2(node, zl);
            }
        }
    }

    /// EP-6: roots equal the reference algorithm, including long carry chains
    /// (start index 2^k - 2 pairs with arbitrary but shared frontier values).
    function testFuzz_EP6_InsertMatchesReference(uint8 k, uint256 salt) public {
        k = uint8(bound(k, 1, 31));
        uint256 pairs = (uint256(1) << k) - 1; // pair index with k low one-bits
        uint256 next = pairs * 2;
        uint256 s = uint256(vm.load(P_ETH_A, bytes32(uint256(0))));
        s = (s & ~(uint256(type(uint40).max) << 64)) | (next << 64);
        vm.store(P_ETH_A, bytes32(uint256(0)), bytes32(s));
        for (uint256 lvl = 1; lvl < 32; ++lvl) {
            uint256 v = uint256(keccak256(abi.encode(salt, lvl))) % R_BN254;
            vm.store(P_ETH_A, bytes32(3 + lvl), bytes32(v));
            refFilled[lvl] = v;
        }
        for (uint256 j; j < 3 && next < (uint256(1) << 32); ++j) {
            IParnotePool.TransactArgs memory a = _next(1, 0, 0);
            uint256 want = _refInsert(next, a.cm0, a.cm1);
            (, uint256 got) = _send(a);
            assertEq(got, want);
            next += 2;
            vm.warp(block.timestamp + 1);
        }
    }

    /// Single-write frontier: at most one filledSubtrees slot changes per insert.
    function test_EP6_SingleWriteFrontier() public {
        for (uint256 j; j < 8; ++j) {
            uint256[32] memory before;
            for (uint256 l = 1; l < 32; ++l) {
                before[l] = pool.filledSubtrees(l);
            }
            _deposit(1e6);
            uint256 changed;
            for (uint256 l = 1; l < 32; ++l) {
                if (pool.filledSubtrees(l) != before[l]) ++changed;
            }
            assertLe(changed, 1);
        }
    }

    // ------------------------------------------------------------ views
    function test_Poseidon2ViewRejectsNonCanonical() public {
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5009)));
        pool.poseidon2(R_BN254, 0);
        assertEq(pool.poseidon2(0, 0), MerkleZeros.ZERO_1);
    }

    function test_ComputeExtHashRejectsBadCt() public {
        IParnotePool.TransactArgs memory a = _next(1, 0, 0);
        a.ct = new bytes(10);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5001)));
        pool.computeExtHash(a, DEPOSITOR);
    }

    /// EP-12: every bound field changes ext_hash; unbound fields do not.
    function testFuzz_EP12_ExtHashSensitivity(uint8 which) public {
        IParnotePool.TransactArgs memory a = _next(0, 1, 2);
        a.flags = 0x03;
        a.recipient = RECIPIENT;
        a.feeRecipient = FEE_RECIPIENT;
        a.adapterDataHash = keccak256("x");
        uint256 h = pool.computeExtHash(a, DEPOSITOR);
        which = uint8(bound(which, 0, 6));
        if (which == 0) a.recipient = DEPOSITOR;
        if (which == 1) a.feeRecipient = DEPOSITOR;
        if (which == 2) a.adapterDataHash = keccak256("y");
        if (which == 3) a.flags = 0x01;
        if (which == 4) a.ct[0] = bytes1(uint8(a.ct[0]) ^ 0x80);
        if (which == 5) a.fee = 3;
        if (which == 6) vm.chainId(1);
        assertTrue(pool.computeExtHash(a, DEPOSITOR) != h);
        // The caller is unbound when publicIn == 0.
        if (which == 6) vm.chainId(31_337);
        a = _next(0, 1, 2);
        assertEq(pool.computeExtHash(a, DEPOSITOR), pool.computeExtHash(a, RECIPIENT));
    }

    // ------------------------------------------------------------ LUSD leaf
    function test_Lusd_DepositPullsFromSenderAndForbiddenRecipient() public {
        IParnotePool lp = IParnotePool(P_LUSD_A);
        lusd.mint(DEPOSITOR, 100e18);
        IParnotePool.TransactArgs memory a = _stub(lp, 1, 50e9, 0, 0);
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5004)));
        lp.transact(a); // no allowance
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.prank(DEPOSITOR);
        lp.transact(a);
        assertEq(lusd.balanceOf(P_LUSD_A), 50e18);
        // Liquity-forbidden recipient: TroveManager. Reverts 0x5012 and spends nothing.
        IParnotePool.TransactArgs memory w = _stub(lp, 2, 0, 10e9, 0);
        w.recipient = TM_A;
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5012)));
        lp.transact(w);
        assertFalse(lp.nullifierSpent(w.nf0));
        w.recipient = RECIPIENT;
        lp.transact(w);
        assertEq(lusd.balanceOf(RECIPIENT), 10e18);
    }

    function test_Lusd_TransactWithPermitRequiresDeposit() public {
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_LUSD_A), 1, 0, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5004)));
        pLusd.transactWithPermit(a, 0, 0, 0, 0);
    }

    function test_Lusd_PermitDeposit() public {
        (address owner, uint256 pk) = makeAddrAndKey("permit-owner");
        lusd.mint(owner, 100e18);
        uint256 deadline = block.timestamp + 600;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, lusd.permitDigest(owner, P_LUSD_A, 40e18, 0, deadline));
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_LUSD_A), 3, 40e9, 0, 0);
        vm.prank(owner);
        pLusd.transactWithPermit(a, deadline, v, r, s);
        assertEq(lusd.balanceOf(P_LUSD_A), 40e18);
        assertEq(lusd.allowance(owner, P_LUSD_A), 0);
    }

    function test_Lusd_ConstructorPins() public {
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5015)));
        deployCode("ParnotePoolLUSD.sol:ParnotePoolLUSD", abi.encode(address(0x1234)));
        vm.chainId(1);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5015)));
        deployCode("ParnotePoolLUSD.sol:ParnotePoolLUSD", abi.encode(LUSD_A));
    }
}
