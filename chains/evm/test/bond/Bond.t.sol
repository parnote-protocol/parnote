// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {Base} from "../utils/Base.sol";

contract BondReenterer {
    ParnoteBond internal b;
    bytes32 internal id;
    bytes public lastRevert;

    constructor(ParnoteBond b_, bytes32 id_) {
        b = b_;
        id = id_;
    }

    receive() external payable {
        try b.requestUnlock(id) {}
        catch (bytes memory e) {
            lastRevert = e;
        }
    }
}

/// @notice ParnoteBond (03-SPEC-EVM-BOND.md): EB-1..EB-16 unit and fuzz tests with the stub
/// verifier, plus real-proof funding and withdrawal through the production pool.
contract BondTest is Base {
    bytes16 internal constant SALT = bytes16(0x0123456789abcdef0123456789abcdef);
    bytes32 internal constant HOT = bytes32(uint256(0x407));
    bytes32 internal constant ONION = keccak256("onion");
    uint64 internal constant BONDED = 50_000_000;

    function _err(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ParnoteBond.BondError.selector, c);
    }

    function _create(address cold, bytes16 salt, uint64 amount) internal returns (bytes32 id) {
        vm.prank(cold);
        id = bond.createBond(amount, salt, HOT, ONION, 0xFF);
    }

    function _fund(bytes32 id, uint64 amount, uint256 seed) internal {
        IParnotePool p = IParnotePool(P_ETH_A);
        IParnotePool.TransactArgs memory d = _stub(p, seed, amount, 0, 0);
        vm.deal(DEPOSITOR, uint256(amount) * GWEI);
        vm.prank(DEPOSITOR);
        p.transact{value: uint256(amount) * GWEI}(d);
        IParnotePool.TransactArgs memory a = _stub(p, seed + 1, 0, amount, 0);
        a.recipient = BOND_A;
        bond.fundBondFromPool(id, a);
    }

    function _state(bytes32 id) internal view returns (uint8 st) {
        (st,,,,,,,,,) = bond.getBond(id);
    }

    // ------------------------------------------------------------ real proofs
    function test_RealProofs_FundAndWithdrawToPool() public {
        _deployAll(false);
        string memory fx = _fx("bond");
        IParnotePool.TransactArgs memory d = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        vm.deal(COLD, 1 ether);
        vm.prank(COLD);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes32 id = _create(COLD, SALT, BONDED);
        assertEq(id, vm.parseJsonBytes32(fx, ".bondId"), "EB-16 bond_id reference");
        assertEq(bond.adapterDataHashOf(id), vm.parseJsonBytes32(fx, ".adapterDataHash"), "EB-12 reference");
        vm.warp(_u(fx, ".fund.ts"));
        // EB-13: the funding proof fails when sent to the pool directly.
        IParnotePool.TransactArgs memory a = _args(fx, ".fund");
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5007)));
        pEth.transact(a);
        // EB-13: and for another bond (other salt, same owner and amount).
        bytes32 other = _create(COLD, bytes16(uint128(1)), BONDED);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        bond.fundBondFromPool(other, a);
        bond.fundBondFromPool(id, a);
        assertEq(_state(id), 2);
        assertEq(BOND_A.balance, uint256(BONDED) * GWEI);
        assertEq(bond.totalBondedGwei(), BONDED);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(_u(fx, ".withdrawToPool.ts"));
        vm.prank(COLD);
        bond.withdrawToPool(id, _args(fx, ".withdrawToPool"));
        assertEq(BOND_A.balance, 0);
        assertEq(bond.totalBondedGwei(), 0);
        assertEq(_state(id), 0);
    }

    function test_EB13_HotKeyRotationInvalidatesProof() public {
        _deployAll(false);
        string memory fx = _fx("bond");
        IParnotePool.TransactArgs memory d = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        vm.deal(COLD, 1 ether);
        vm.prank(COLD);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes32 id = _create(COLD, SALT, BONDED);
        vm.prank(COLD);
        bond.rotateHotKey(id, bytes32(uint256(0x408)));
        vm.warp(_u(fx, ".fund.ts"));
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        bond.fundBondFromPool(id, _args(fx, ".fund"));
    }

    // ------------------------------------------------------------ stub verifier
    function test_CreateRulesAndBitmask() public {
        _deployAll(true);
        vm.startPrank(COLD);
        vm.expectRevert(_err(0x100A));
        bond.createBond(9_999_999, SALT, HOT, ONION, 0);
        vm.expectRevert(_err(0x100A));
        bond.createBond(15_000_000, SALT, HOT, ONION, 0);
        vm.expectRevert(_err(0x100B));
        bond.createBond(BONDED, SALT, 0, ONION, 0);
        vm.expectRevert(_err(0x100C));
        bond.createBond(BONDED, SALT, HOT, 0, 0);
        bytes32 id = bond.createBond(BONDED, SALT, HOT, ONION, 1 << 7); // ethereum:LUSD bit
        vm.expectRevert(_err(0x1008));
        bond.createBond(BONDED, SALT, HOT, ONION, 0);
        vm.stopPrank();
        (uint8 st, uint64 b, address cold, bytes32 hot, bytes32 onion, uint64 mask, uint64 rev, uint40 fa,, uint40 du) =
            bond.getBond(id);
        assertEq(st, 1);
        assertEq(b, BONDED);
        assertEq(cold, COLD);
        assertEq(hot, HOT);
        assertEq(onion, ONION);
        assertEq(mask, 0x80);
        assertEq(rev, 1);
        assertEq(fa, 0);
        assertEq(du, 0);
        assertEq(id, sha256(abi.encodePacked("parnote-bond-evm-v1", block.chainid, BOND_A, COLD, SALT)));
        assertEq(bond.bondIdOf(COLD, SALT), id);
    }

    /// EB-16: bond_id changes with chain id, contract, owner and salt.
    function testFuzz_EB16_BondId(address cold, bytes16 salt) public {
        _deployAll(true);
        bytes32 id = bond.bondIdOf(cold, salt);
        assertEq(id, sha256(abi.encodePacked("parnote-bond-evm-v1", block.chainid, BOND_A, cold, salt)));
        assertTrue(bond.bondIdOf(address(uint160(cold) ^ 1), salt) != id);
        assertTrue(bond.bondIdOf(cold, salt ^ bytes16(uint128(1))) != id);
        vm.chainId(1);
        assertTrue(bond.bondIdOf(cold, salt) != id);
    }

    /// EB-1, EB-12: fund rules; exact zero-fee withdrawal.
    function test_EB1_EB12_FundAndWithdrawPublic() public {
        _deployAll(true);
        bytes32 id = _create(COLD, SALT, BONDED);
        IParnotePool p = IParnotePool(P_ETH_A);
        IParnotePool.TransactArgs memory d = _stub(p, 1, BONDED * 2, 0, 0);
        vm.deal(DEPOSITOR, 1 ether);
        vm.prank(DEPOSITOR);
        p.transact{value: uint256(BONDED) * 2 * GWEI}(d);
        IParnotePool.TransactArgs memory a = _stub(p, 2, 0, BONDED + 1, 0);
        a.recipient = BOND_A;
        vm.expectRevert(_err(0x100F));
        bond.fundBondFromPool(id, a);
        a.publicOut = BONDED;
        a.flags = 0x04;
        vm.expectRevert(_err(0x100F));
        bond.fundBondFromPool(id, a);
        a.flags = 0;
        a.feeRecipient = P_ETH_A;
        vm.expectRevert(_err(0x100E));
        bond.fundBondFromPool(id, a);
        a.feeRecipient = address(0);
        bond.fundBondFromPool(id, a);
        (,,,,,,, uint40 fa,, uint40 du) = bond.getBond(id);
        assertEq(fa, block.timestamp);
        assertEq(du, block.timestamp);
        vm.expectRevert(_err(0x1009));
        bond.fundBondFromPool(id, a);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(block.timestamp + 604_799);
        vm.prank(COLD);
        vm.expectRevert(_err(0x1011));
        bond.withdrawPublic(id, RECIPIENT);
        vm.warp(block.timestamp + 1);
        vm.prank(COLD);
        vm.expectRevert(_err(0x100E));
        bond.withdrawPublic(id, P_ETH_A);
        vm.prank(COLD);
        bond.withdrawPublic(id, RECIPIENT);
        assertEq(RECIPIENT.balance, uint256(BONDED) * GWEI, "EB-1 exact, zero fee");
        assertEq(BOND_A.balance, 0);
    }

    /// EB-6: every cold-only function rejects other callers; None reverts 0x1009 first.
    function testFuzz_EB6_ColdOnly(address x) public {
        _deployAll(true);
        vm.assume(x != COLD);
        bytes32 id = _create(COLD, SALT, BONDED);
        vm.startPrank(x);
        vm.expectRevert(_err(0x100B));
        bond.closeUnfunded(id);
        vm.expectRevert(_err(0x100B));
        bond.updateDescriptor(id, ONION, 0);
        vm.expectRevert(_err(0x100B));
        bond.rotateHotKey(id, bytes32(uint256(9)));
        vm.expectRevert(_err(0x1009));
        bond.requestUnlock(bytes32(uint256(123)));
        vm.stopPrank();
    }

    /// EB-7: 600 s exactly on 11155111 and 84532, 604_800 s on every other id.
    function testFuzz_EB7_DelayByChainId(uint64 cid) public {
        _deployAll(true);
        vm.assume(cid != 0);
        vm.chainId(cid);
        uint40 want = (cid == 11_155_111 || cid == 84_532) ? 600 : 604_800;
        assertEq(bond.unbondingDelayS(), want);
    }

    /// EB-8, EB-9, EB-10, EB-11: descriptor soft-pause, revisions, cancelUnlock reset.
    function test_EB8_EB11_DescriptorLifecycle() public {
        _deployAll(true);
        bytes32 id = _create(COLD, SALT, BONDED);
        _fund(id, BONDED, 10);
        (,,,,,,, uint40 fa0,,) = bond.getBond(id);
        vm.warp(block.timestamp + 100);
        vm.startPrank(COLD);
        bond.updateDescriptor(id, ONION, 0); // soft pause
        bond.updateDescriptor(id, keccak256("o2"), type(uint64).max);
        vm.expectRevert(_err(0x100C));
        bond.updateDescriptor(id, 0, 1);
        vm.expectRevert(_err(0x100B));
        bond.rotateHotKey(id, HOT);
        bond.rotateHotKey(id, bytes32(uint256(0x999)));
        vm.stopPrank();
        (uint8 st, uint64 b, address cold, bytes32 hot,, uint64 mask, uint64 rev, uint40 fa,, uint40 du) =
            bond.getBond(id);
        assertEq(st, 2);
        assertEq(b, BONDED);
        assertEq(cold, COLD);
        assertEq(hot, bytes32(uint256(0x999)));
        assertEq(mask, type(uint64).max);
        assertEq(rev, 4);
        assertEq(fa, fa0, "funded_at unchanged by descriptor updates");
        assertEq(du, block.timestamp);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.prank(COLD);
        vm.expectRevert(_err(0x1009));
        bond.updateDescriptor(id, ONION, 1);
        vm.prank(COLD);
        vm.expectRevert(_err(0x1009));
        bond.rotateHotKey(id, bytes32(uint256(0x1000)));
        assertEq(bond.withdrawableAt(id), block.timestamp + 604_800);
        vm.warp(block.timestamp + 50);
        vm.prank(COLD);
        bond.cancelUnlock(id);
        (st,,,,,,, fa,,) = bond.getBond(id);
        (,,,,,,,, uint40 ur,) = bond.getBond(id);
        assertEq(st, 2);
        assertEq(fa, block.timestamp, "EB-10 funded_at reset");
        assertEq(ur, 0);
        assertEq(bond.withdrawableAt(id), 0);
    }

    function test_CloseUnfundedAndRecreate() public {
        _deployAll(true);
        bytes32 id = _create(COLD, SALT, BONDED);
        vm.prank(COLD);
        bond.closeUnfunded(id);
        assertEq(_state(id), 0);
        assertEq(_create(COLD, SALT, BONDED), id);
        (,,,,,, uint64 rev,,,) = bond.getBond(id);
        assertEq(rev, 1);
    }

    /// EB-14: receive() reverts unless POOL during fundBondFromPool.
    function test_EB14_ReceiveGuard() public {
        _deployAll(true);
        vm.deal(address(this), 1 ether);
        (bool ok, bytes memory e) = BOND_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(_code(e), 0x1013);
    }

    /// EB-15: reentrancy through exitRecipient hits the lock.
    function test_EB15_ReentrancyThroughExitRecipient() public {
        _deployAll(true);
        bytes32 id = _create(COLD, SALT, BONDED);
        _fund(id, BONDED, 20);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(block.timestamp + 604_800);
        BondReenterer re = new BondReenterer(bond, id);
        vm.prank(COLD);
        bond.withdrawPublic(id, address(re));
        assertEq(_code(re.lastRevert()), 0x1015);
    }

    /// withdrawToPool argument rules (stub verifier).
    function test_WithdrawToPoolRules() public {
        _deployAll(true);
        bytes32 id = _create(COLD, SALT, BONDED);
        _fund(id, BONDED, 30);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(block.timestamp + 604_800);
        IParnotePool.TransactArgs memory a = _stub(IParnotePool(P_ETH_A), 40, BONDED - 1, 0, 0);
        vm.prank(COLD);
        vm.expectRevert(_err(0x100F));
        bond.withdrawToPool(id, a);
        a = _stub(IParnotePool(P_ETH_A), 40, BONDED, 0, 0);
        a.feeRecipient = BOND_A;
        vm.prank(COLD);
        vm.expectRevert(_err(0x100E));
        bond.withdrawToPool(id, a);
        a = _stub(IParnotePool(P_ETH_A), 40, BONDED, 0, 0);
        vm.prank(RECIPIENT);
        vm.expectRevert(_err(0x100B));
        bond.withdrawToPool(id, a);
        vm.prank(COLD);
        bond.withdrawToPool(id, a);
        assertEq(pEth.trackedTvlGwei(), BONDED);
    }

    function test_MinBond() public {
        _deployAll(true);
        assertEq(bond.MIN_BOND_GWEI(), 10_000_000);
        assertEq(bond.POOL(), P_ETH_A);
    }
}
