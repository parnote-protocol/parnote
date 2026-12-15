// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";

contract EthForcer {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// @dev Random lifecycle actions over a fixed set of ETH-escrow swaps.
contract EscrowHandler is Test {
    ParnoteEscrowSecp256k1 internal esc;
    bytes[] internal termsList;
    bytes32[] public hashes;
    address internal alice;
    address internal bob;
    uint256 internal constant UA = 0xA11CE;
    uint256 internal constant UB = 0xB0B;
    mapping(bytes32 => uint8) public lastStatus;
    bool public badEdge;
    bool public secretViolation;

    constructor(ParnoteEscrowSecp256k1 e, bytes[] memory ts, address a, address b) {
        esc = e;
        alice = a;
        bob = b;
        for (uint256 i; i < ts.length; ++i) {
            termsList.push(ts[i]);
            hashes.push(e.termsHashOf(ts[i]));
        }
        vm.deal(a, 1e30);
    }

    function count() external view returns (uint256) {
        return hashes.length;
    }

    function termsAt(uint256 i) external view returns (bytes memory) {
        return termsList[i];
    }

    function _pick(uint256 i) internal view returns (bytes memory t, bytes32 h) {
        i = i % termsList.length;
        return (termsList[i], hashes[i]);
    }

    function _edgeOk(uint8 a, uint8 b) internal pure returns (bool) {
        if (a == b) return true;
        if (a == 0) return b == 1;
        if (a == 1) return b == 2 || b == 4 || b == 5;
        if (a == 2) return b == 3 || b == 4 || b == 5;
        return b == 0; // terminal -> None by closeSettled
    }

    function _after(bytes32 h) internal {
        (uint8 st,,,, bytes32 sec) = esc.getSwap(h);
        if (!_edgeOk(lastStatus[h], st)) badEdge = true;
        if (st == 3 && sec != bytes32(UB)) secretViolation = true;
        if (st == 5 && sec != bytes32(0)) secretViolation = true;
        if (st == 4 && sec != bytes32(UA) && sec != bytes32(0)) secretViolation = true;
        lastStatus[h] = st;
    }

    function open(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        (, uint64 v) = esc.quote(t);
        vm.prank(alice);
        try esc.openSwapPublic{value: uint256(v) * 1e9}(t) {} catch {}
        _after(h);
    }

    function ready(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(alice);
        try esc.setReady(t) {} catch {}
        _after(h);
    }

    function claim(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(bob);
        try esc.claim(t, bytes32(UB)) {} catch {}
        _after(h);
    }

    function refund(uint256 i, bool secretless) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(alice);
        if (secretless) {
            try esc.refundSecretless(t) {} catch {}
        } else {
            try esc.refund(t, bytes32(UA)) {} catch {}
        }
        _after(h);
    }

    function cancel(uint256 i, bool byBob) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(byBob ? bob : alice);
        try esc.cancelMutual(t) {} catch {}
        _after(h);
    }

    function settle(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        (uint8 st,,,,) = esc.getSwap(h);
        vm.prank(st == 3 ? bob : alice);
        try esc.settlePublic(t, address(0xD00D)) {} catch {}
        _after(h);
    }

    function close(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        try esc.closeSettled(t) {} catch {}
        _after(h);
    }

    function sweep() public {
        try esc.sweepDeployerFee() {} catch {}
    }

    function warp(uint32 dt) public {
        vm.warp(block.timestamp + bound(dt, 1, 40 days));
    }

    function force(uint96 amount) public {
        amount = uint96(bound(amount, 1, 10 ether));
        vm.deal(address(this), amount);
        new EthForcer{value: amount}(payable(address(esc)));
    }
}

/// @notice ES-4 (solvency incl. force-sent ETH), ES-5 (state edges), ES-9 (secret per outcome).
contract EscrowInvariantTest is EscrowBase {
    EscrowHandler internal h;

    function setUp() public {
        _deployAll(true);
        bytes[] memory ts = new bytes[](4);
        for (uint256 i; i < 4; ++i) {
            TF memory g = _defaults();
            g.aliceSalt = bytes16(keccak256(abi.encode(i)));
            g.payout = uint64(1e9 * (i + 1));
            g.stipend = uint64(i % 2 == 0 ? 1e6 : 0);
            ts[i] = _enc(g);
        }
        h = new EscrowHandler(escEth, ts, alice, bob);
        targetContract(address(h));
    }

    function invariant_ES4_Solvency() public view {
        uint256 owed = escEth.accruedDeployerFeeWei();
        for (uint256 i; i < h.count(); ++i) {
            bytes memory t = h.termsAt(i);
            (uint8 st, uint8 fl,,,) = escEth.getSwap(h.hashes(i));
            if (st == 0 || (fl & 2) != 0) continue;
            (, uint64 v) = escEth.quote(t);
            uint256 stipend = uint256(uint64(bytes8(_slice8(t, 272))));
            owed += (uint256(v) - ((fl & 1) != 0 ? stipend : 0)) * 1e9;
        }
        assertGe(ESC_ETH_A.balance, owed);
    }

    function _slice8(bytes memory b, uint256 off) internal pure returns (bytes8 r) {
        assembly {
            r := mload(add(add(b, 32), off))
        }
    }

    function invariant_ES5_Edges() public view {
        assertFalse(h.badEdge());
    }

    function invariant_ES9_Secrets() public view {
        assertFalse(h.secretViolation());
    }
}

/// @dev Random bond lifecycles with a stub pool.
contract BondHandler is Test {
    ParnoteBond internal bond;
    IParnotePool internal pool;
    bytes32[] public ids;
    address[] internal colds;
    mapping(bytes32 => uint8) public lastState;
    mapping(bytes32 => uint64) public sizeOf;
    bool public badEdge;
    uint256 internal seed;
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    constructor(ParnoteBond b, IParnotePool p) {
        bond = b;
        pool = p;
        for (uint256 i; i < 3; ++i) {
            colds.push(address(uint160(0xC01D0 + i)));
        }
    }

    function count() external view returns (uint256) {
        return ids.length;
    }

    function _edgeOk(uint8 a, uint8 b) internal pure returns (bool) {
        if (a == b) return true;
        if (a == 0) return b == 1;
        if (a == 1) return b == 2 || b == 0;
        if (a == 2) return b == 3;
        return b == 2 || b == 0;
    }

    function _after(bytes32 id) internal {
        (uint8 st,,,,,,,,,) = bond.getBond(id);
        if (!_edgeOk(lastState[id], st)) badEdge = true;
        lastState[id] = st;
    }

    function _pick(uint256 i) internal view returns (bytes32 id, address cold) {
        if (ids.length == 0) return (bytes32(0), address(0));
        id = ids[i % ids.length];
        (,, cold,,,,,,,) = bond.getBond(id);
    }

    function create(uint8 c, uint8 mult, uint64 mask) public {
        address cold = colds[c % colds.length];
        uint64 amt = uint64(10_000_000) * uint64(bound(mult, 1, 20));
        vm.prank(cold);
        try bond.createBond(amt, bytes16(uint128(++seed)), bytes32(uint256(7)), bytes32(uint256(8)), mask) returns (
            bytes32 id
        ) {
            ids.push(id);
            sizeOf[id] = amt;
            _after(id);
        } catch {}
    }

    function fund(uint256 i) public {
        (bytes32 id,) = _pick(i);
        if (id == 0) return;
        uint64 amt = sizeOf[id];
        IParnotePool.TransactArgs memory d;
        d.root = pool.currentRoot();
        d.rootIndex = pool.rootHead();
        d.nf0 = uint256(keccak256(abi.encode("b0", ++seed))) % R;
        d.nf1 = uint256(keccak256(abi.encode("b1", seed))) % R;
        d.cm0 = 1;
        d.cm1 = 2;
        d.publicIn = amt;
        d.ct = new bytes(178);
        vm.deal(address(this), uint256(amt) * 1e9);
        try pool.transact{value: uint256(amt) * 1e9}(d) {}
        catch {
            return;
        }
        d.nf0 = uint256(keccak256(abi.encode("b2", seed))) % R;
        d.nf1 = uint256(keccak256(abi.encode("b3", seed))) % R;
        d.root = pool.currentRoot();
        d.rootIndex = pool.rootHead();
        d.publicIn = 0;
        d.publicOut = amt;
        d.recipient = address(bond);
        try bond.fundBondFromPool(id, d) {} catch {}
        _after(id);
    }

    function unlock(uint256 i, bool cancelIt) public {
        (bytes32 id, address cold) = _pick(i);
        if (id == 0) return;
        vm.prank(cold);
        if (cancelIt) {
            try bond.cancelUnlock(id) {} catch {}
        } else {
            try bond.requestUnlock(id) {} catch {}
        }
        _after(id);
    }

    function withdraw(uint256 i) public {
        (bytes32 id, address cold) = _pick(i);
        if (id == 0) return;
        vm.prank(cold);
        try bond.withdrawPublic(id, address(0xE817)) {} catch {}
        _after(id);
    }

    function closeIt(uint256 i) public {
        (bytes32 id, address cold) = _pick(i);
        if (id == 0) return;
        vm.prank(cold);
        try bond.closeUnfunded(id) {} catch {}
        _after(id);
    }

    function warp(uint32 dt) public {
        vm.warp(block.timestamp + bound(dt, 1, 10 days));
    }

    function force(uint96 amount) public {
        amount = uint96(bound(amount, 1, 10 ether));
        vm.deal(address(this), amount);
        new EthForcer{value: amount}(payable(address(bond)));
    }

    /// Ghost: sum of bonded_gwei over Active and Unlocking bonds.
    function ghostTotal() external view returns (uint256 s) {
        for (uint256 i; i < ids.length; ++i) {
            (uint8 st, uint64 b,,,,,,,,) = bond.getBond(ids[i]);
            if (st == 2 || st == 3) s += b;
        }
    }
}

/// @notice EB-2 (solvency incl. force-sent ETH), EB-3 (ghost total), EB-5 (state edges).
contract BondInvariantTest is EscrowBase {
    BondHandler internal h;

    function setUp() public {
        _deployAll(true);
        h = new BondHandler(bond, IParnotePool(P_ETH_A));
        targetContract(address(h));
    }

    function invariant_EB2_Solvency() public view {
        assertGe(BOND_A.balance, uint256(bond.totalBondedGwei()) * 1e9);
    }

    function invariant_EB3_GhostTotal() public view {
        assertEq(uint256(bond.totalBondedGwei()), h.ghostTotal());
    }

    function invariant_EB5_Edges() public view {
        assertFalse(h.badEdge());
    }
}
