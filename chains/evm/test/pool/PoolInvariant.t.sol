// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {Base} from "../utils/Base.sol";

contract ForceSender {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// @dev Random deposits, withdrawals, private transfers and force-sends against the harness pool.
contract PoolHandler is Test {
    IParnotePool internal pool;
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 public ghostIn;
    uint256 public ghostOut;
    uint256 public seed;
    uint40 public lastNext;
    bool public nextViolated;
    address internal constant SINK = address(0xdead00);

    constructor(IParnotePool p) {
        pool = p;
    }

    function _args(uint64 pin, uint64 pout, uint64 fee) internal returns (IParnotePool.TransactArgs memory a) {
        ++seed;
        a.root = pool.currentRoot();
        a.rootIndex = pool.rootHead();
        a.nf0 = uint256(keccak256(abi.encode("h0", seed))) % R;
        a.nf1 = uint256(keccak256(abi.encode("h1", seed))) % R;
        a.cm0 = (uint256(keccak256(abi.encode("c0", seed))) % R) | 1;
        a.cm1 = (uint256(keccak256(abi.encode("c1", seed))) % R) | 1;
        a.publicIn = pin;
        a.publicOut = pout;
        a.fee = fee;
        a.recipient = SINK;
        a.feeRecipient = SINK;
        a.ct = new bytes(178);
    }

    function _check() internal {
        uint40 n = pool.nextLeafIndex();
        if (n < lastNext || n % 2 != 0 || n > (uint40(1) << 32)) nextViolated = true;
        lastNext = n;
    }

    function deposit(uint64 gwei_, uint64 fee) public {
        gwei_ = uint64(bound(gwei_, 1, 1e9));
        fee = uint64(bound(fee, 0, gwei_));
        IParnotePool.TransactArgs memory a = _args(gwei_, 0, fee);
        vm.deal(address(this), uint256(gwei_) * 1e9);
        try pool.transact{value: uint256(gwei_) * 1e9}(a) {
            ghostIn += gwei_;
            ghostOut += fee;
        } catch {}
        _check();
        vm.warp(block.timestamp + 1);
    }

    function withdraw(uint64 out, uint64 fee) public {
        uint64 tvl = pool.trackedTvlGwei();
        if (tvl == 0) return;
        out = uint64(bound(out, 0, tvl));
        fee = uint64(bound(fee, 0, tvl - out));
        IParnotePool.TransactArgs memory a = _args(0, out, fee);
        try pool.transact(a) {
            ghostOut += uint256(out) + fee;
        } catch {}
        _check();
    }

    function transfer() public {
        try pool.transact(_args(0, 0, 0)) {} catch {}
        _check();
    }

    function forceSend(uint96 wei_) public {
        wei_ = uint96(bound(wei_, 1, 5 ether));
        vm.deal(address(this), wei_);
        new ForceSender{value: wei_}(payable(address(pool)));
    }
}

/// @notice EP-4 (solvency with force-sent ETH), EP-5 (flow conservation), EP-7 (leaf index).
contract PoolInvariantTest is Base {
    PoolHandler internal h;

    function setUp() public {
        _deployAll(true);
        h = new PoolHandler(IParnotePool(P_ETH_A));
        targetContract(address(h));
    }

    function invariant_EP4_Solvency() public view {
        assertGe(P_ETH_A.balance, uint256(pEth.trackedTvlGwei()) * 1e9);
    }

    function invariant_EP5_FlowConservation() public view {
        assertEq(uint256(pEth.trackedTvlGwei()), h.ghostIn() - h.ghostOut());
    }

    function invariant_EP7_LeafIndex() public view {
        assertFalse(h.nextViolated());
        assertEq(pEth.nextLeafIndex() % 2, 0);
    }
}
