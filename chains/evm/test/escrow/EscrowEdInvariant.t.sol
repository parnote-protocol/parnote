// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {EdBase} from "../utils/EdBase.sol";
import {ForceSender} from "../mocks/MockTokens.sol";

/// @dev Random lifecycle actions over a fixed set of Ed25519 ETH-escrow swaps.
contract EdEscrowHandler is Test {
    ParnoteEscrowEd25519 internal esc;
    bytes[] internal termsList;
    bytes32[] public hashes;
    uint256[8] internal q;
    bytes32 internal sa;
    bytes32 internal sb;
    address internal alice;
    address internal bob;
    mapping(bytes32 => uint8) public lastStatus;
    bool public badEdge;
    bool public secretViolation;

    constructor(
        ParnoteEscrowEd25519 e,
        bytes[] memory ts,
        uint256[8] memory q_,
        bytes32 sa_,
        bytes32 sb_,
        address a,
        address b
    ) {
        esc = e;
        q = q_;
        sa = sa_;
        sb = sb_;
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

    /// @dev EE-11: None -> Open -> Ready -> Claimed; Open or Ready -> Refunded, Punished or
    /// Cancelled; terminal -> None by closeSettled.
    function _edgeOk(uint8 a, uint8 b) internal pure returns (bool) {
        if (a == b) return true;
        if (a == 0) return b == 1;
        if (a == 1) return b == 2 || b == 4 || b == 5 || b == 6;
        if (a == 2) return b == 3 || b == 4 || b == 5 || b == 6;
        return b == 0;
    }

    function _after(bytes32 h) internal {
        (uint8 st,,,, bytes32 sec) = esc.getSwap(h);
        if (!_edgeOk(lastStatus[h], st)) badEdge = true;
        if (st == 3 && sec != sb) secretViolation = true;
        if (st == 4 && sec != sa) secretViolation = true;
        if ((st <= 2 || st >= 5) && sec != bytes32(0)) secretViolation = true;
        lastStatus[h] = st;
    }

    function open(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        (, uint64 v) = esc.quote(t);
        vm.prank(alice);
        try esc.openSwapPublic{value: uint256(v) * 1e9}(t, q) {} catch {}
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
        try esc.claim(t, sb) {} catch {}
        _after(h);
    }

    function refund(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(alice);
        try esc.refund(t, sa) {} catch {}
        _after(h);
    }

    function punish(uint256 i) public {
        (bytes memory t, bytes32 h) = _pick(i);
        vm.prank(bob);
        try esc.punish(t) {} catch {}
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
        vm.prank(st == 3 || st == 5 ? bob : alice);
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
        new ForceSender{value: amount}(payable(address(esc)));
    }
}

/// @notice EE-10 (solvency with force-sent ETH), EE-11 (state edges), EE-14 (secret per outcome).
contract EscrowEdInvariantTest is EdBase {
    EdEscrowHandler internal h;

    function setUp() public {
        _deployEd(true);
        string memory fx = _fx("escrow_ed");
        Keys memory k = _keys(fx, ".eth");
        bytes[] memory ts = new bytes[](4);
        for (uint256 i; i < 4; ++i) {
            TE memory g = _defaultsE(k);
            g.aliceSalt = bytes16(keccak256(abi.encode(i)));
            g.payout = uint64(1e9 * (i + 1));
            g.stipend = uint64(i % 2 == 0 ? 1e6 : 0);
            ts[i] = _encE(g);
        }
        h = new EdEscrowHandler(escEdEth, ts, k.q, k.sa, k.sb, ealice, ebob);
        targetContract(address(h));
    }

    function invariant_EE10_Solvency() public view {
        uint256 owed = escEdEth.accruedDeployerFeeWei();
        for (uint256 i; i < h.count(); ++i) {
            bytes memory t = h.termsAt(i);
            (uint8 st, uint8 fl,,,) = escEdEth.getSwap(h.hashes(i));
            if (st == 0 || (fl & 2) != 0) continue;
            (, uint64 v) = escEdEth.quote(t);
            uint256 stipend = _word(t, 368) >> 192;
            owed += (uint256(v) - ((fl & 1) != 0 ? stipend : 0)) * 1e9;
        }
        assertGe(ESC_ED_ETH_A.balance, owed);
    }

    function invariant_EE11_Edges() public view {
        assertFalse(h.badEdge());
    }

    function invariant_EE14_Secrets() public view {
        assertFalse(h.secretViolation());
    }
}
