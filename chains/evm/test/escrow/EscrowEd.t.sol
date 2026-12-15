// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {EscrowCoreEd25519} from "../../src/escrow/EscrowCoreEd25519.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {Ed25519Yul as E} from "../../src/ed25519/Ed25519Yul.sol";
import {Ed25519Constants as C} from "../../src/ed25519/Ed25519Constants.sol";
import {DeployerFeeConfig} from "../../src/config/DeployerFeeConfig.sol";
import {EdBase} from "../utils/EdBase.sol";
import {ForceSender} from "../mocks/MockTokens.sol";

/// @dev Records the revert data of one re-entrant call, then accepts the value.
contract ReentryProbe {
    address public target;
    bytes public data;
    bytes public lastRevert;
    bool public tried;

    function arm(address t, bytes calldata d) external {
        target = t;
        data = d;
    }

    receive() external payable {
        if (target != address(0) && !tried) {
            tried = true;
            (bool ok, bytes memory ret) = target.call(data);
            require(!ok, "re-entry succeeded");
            lastRevert = ret;
        }
    }
}

contract Reverter {
    receive() external payable {
        revert("no");
    }
}

contract GasBurner {
    receive() external payable {
        while (true) {}
    }
}

/// @notice 04-SPEC-EVM-ESCROW-ED25519.md on the ETH leaf: ST-1..ST-12, constructor pins, EE-1,
/// EE-2, EE-4, EE-9, EE-11 to EE-22 (units, fuzz and real Groth16 proofs for the pool paths).
contract EscrowEdTest is EdBase {
    string internal fx;
    Keys internal k;

    function setUp() public {
        _deployEd(false);
        fx = _fx("escrow_ed");
        k = _keys(fx, ".eth");
        vm.deal(ealice, 100 ether);
        vm.deal(ebob, 1 ether);
    }

    // ------------------------------------------------------------ helpers
    function _open(TE memory f) internal returns (bytes memory terms, bytes32 h) {
        terms = _encE(f);
        (, uint256 vault) = _vaultE(f);
        vm.prank(ealice);
        h = escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
    }

    function _ready(TE memory f) internal returns (bytes memory terms, bytes32 h) {
        (terms, h) = _open(f);
        vm.prank(f.alice);
        escEdEth.setReady(terms);
    }

    function _status(bytes32 h) internal view returns (uint8 st) {
        (st,,,,) = escEdEth.getSwap(h);
    }

    function _expectOpenRevert(TE memory f, uint16 code) internal {
        bytes memory terms = _encE(f);
        (, uint256 vault) = _vaultE(f);
        if (vault > type(uint64).max) vault = 1;
        vm.prank(ealice);
        vm.expectRevert(_errE(code));
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
    }

    // ------------------------------------------------------------ ST-1..ST-12 and constructor
    /// @dev ST-1..ST-12 of Section 3.2 through the deployed views of the ETH leaf.
    function test_SelfTest_ST1toST12_Views() public view {
        _selfTestViews(EscrowCoreEd25519(address(escEdEth)));
    }

    function _selfTestViews(EscrowCoreEd25519 esc) internal view {
        assertEq(esc.combTableSha256(), C.COMB_TABLE_SHA256, "ST-1");
        assertTrue(esc.mulBaseEq(bytes32(uint256(1)), E.BX, E.BY), "ST-2");
        assertTrue(esc.mulBaseEq(bytes32(uint256(2)), C.X2, C.Y2), "ST-3");
        assertTrue(esc.mulBaseEq(bytes32(E.L - 1), E.NEG_BX, E.BY), "ST-4");
        assertTrue(esc.mulBaseEq(bytes32(uint256(1) << 252), C.XH, C.YH), "ST-5");
        assertFalse(esc.mulBaseEq(bytes32(0), E.BX, E.BY), "ST-6");
        assertFalse(esc.mulBaseEq(bytes32(E.L), E.BX, E.BY), "ST-7 L");
        assertFalse(esc.mulBaseEq(bytes32(E.L + 1), E.BX, E.BY), "ST-7 L+1");
        assertFalse(esc.mulBaseEq(bytes32(uint256(1)), E.NEG_BX, E.BY), "ST-8");
        assertFalse(esc.mulBaseEq(bytes32(uint256(1)), 0, E.P - 1), "ST-9 mulBaseEq");
        assertFalse(esc.pointCheck(0, E.P - 1, 0, E.P - 1), "ST-9 pointCheck");
        assertFalse(esc.pointCheck(E.NEG_BX, E.NEG_BY, C.QBX, C.QBY), "ST-10");
        assertTrue(esc.pointCheck(E.BX, E.BY, C.QBX, C.QBY), "ST-11");
        assertFalse(esc.pointCheck(0, 1, 0, 1), "ST-12");
        assertEq(esc.TABLE(), ED_TABLE_A);
        assertEq(esc.DEPLOYER_FEE_BPS(), 5);
        assertEq(esc.DEPLOYER_FEE_RECIPIENT(), DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT);
    }

    function test_SelfTest_ST1toST12_ViewsLusdLeaf() public view {
        _selfTestViews(EscrowCoreEd25519(address(escEdLusd)));
    }

    /// @dev Section 14.2: size 12_289, byte 0 == 0x00, SHA-256 and code hash of the table are
    /// pinned in the constructor; any deviation reverts 0x801A. Bad pools revert 0x801A too.
    function test_Constructor_TablePinsAndConfig() public {
        bytes memory good = ED_TABLE_A.code;
        address bad = address(0xbad7ab1e);
        // No code.
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(P_ETH_A, bad);
        // One flipped table byte (size and STOP byte intact).
        bytes memory flipped = bytes.concat(good);
        flipped[5000] = bytes1(uint8(flipped[5000]) ^ 1);
        vm.etch(bad, flipped);
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(P_ETH_A, bad);
        // Non-STOP first byte.
        bytes memory noStop = bytes.concat(good);
        noStop[0] = 0x5b;
        vm.etch(bad, noStop);
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(P_ETH_A, bad);
        // Wrong size (table without the STOP byte, and with one extra byte).
        vm.etch(bad, bytes.concat(good, hex"00"));
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(P_ETH_A, bad);
        // Another contract (the pool) as table.
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(P_ETH_A, P_ETH_A);
        // Pool zero or in the precompile range.
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(address(0), ED_TABLE_A);
        vm.expectRevert(_errE(0x801A));
        new ParnoteEscrowEd25519(address(0x0a), ED_TABLE_A);
        // The good table deploys.
        ParnoteEscrowEd25519 ok = new ParnoteEscrowEd25519(P_ETH_A, ED_TABLE_A);
        assertEq(ok.POOL(), P_ETH_A);
    }

    // ------------------------------------------------------------ EE-1 terms_hash
    function test_EE1_TermsHashReferenceAndBinding() public {
        TE memory f = _defaultsE(k);
        f.integratorId = 0xdeadbeef;
        bytes memory terms = _encE(f);
        assertEq(terms.length, 452);
        bytes32 h = escEdEth.termsHashOf(terms);
        assertEq(h, _refHashE(ESC_ED_ETH_A, terms));
        // The LUSD leaf binds its own address.
        assertEq(escEdLusd.termsHashOf(terms), _refHashE(ESC_ED_LUSD_A, terms));
        assertTrue(escEdLusd.termsHashOf(terms) != h);
        // Every byte is bound (host_chain_id at 0..7, integrator_id at 448..451).
        for (uint256 i; i < 452; ++i) {
            bytes memory m = bytes.concat(terms);
            m[i] = bytes1(uint8(m[i]) ^ 0x01);
            assertTrue(escEdEth.termsHashOf(m) != h, "byte bound");
        }
        // Runtime chain id alone does not change the hash.
        vm.chainId(999);
        assertEq(escEdEth.termsHashOf(terms), h);
        // Length rule.
        vm.expectRevert(_errE(0x8001));
        escEdEth.termsHashOf(bytes.concat(terms, hex"00"));
        // The JS reference encoder of the fixtures (gen_fixtures.mjs) agrees.
        bytes memory fxTerms = vm.parseJsonBytes(fx, ".eth.terms");
        assertEq(escEdEth.termsHashOf(fxTerms), vm.parseJsonBytes32(fx, ".eth.termsHash"));
        assertEq(
            escEdLusd.termsHashOf(vm.parseJsonBytes(fx, ".lusd.terms")), vm.parseJsonBytes32(fx, ".lusd.termsHash")
        );
    }

    function testFuzz_EE1_TermsHashDifferential(bytes32 seed, uint32 integratorId, uint64 host) public view {
        TE memory f = _defaultsE(k);
        f.integratorId = integratorId;
        f.host = host;
        f.aliceSalt = bytes16(seed);
        bytes memory terms = _encE(f);
        assertEq(escEdEth.termsHashOf(terms), _refHashE(ESC_ED_ETH_A, terms));
    }

    // ------------------------------------------------------------ EE-2, EE-4 opening guards
    function test_EE2_OpeningGuards() public {
        TE memory f;
        // 0x8001 length.
        vm.expectRevert(_errE(0x8001));
        escEdEth.openSwapPublic(new bytes(451), k.q);
        // 0x8002 tag: empty, no colon, non-printable, gap, trailing junk.
        bytes16[5] memory tags =
            [bytes16(0), bytes16("zephyrZPH"), bytes16(hex"7a3a1f"), bytes16(hex"7a3a00415a"), bytes16(hex"20")];
        for (uint256 i; i < tags.length; ++i) {
            f = _defaultsE(k);
            f.tag = tags[i];
            _expectOpenRevert(f, 0x8002);
        }
        // 0x8003 authorities.
        address[3] memory badAuth = [address(0), ESC_ED_ETH_A, P_ETH_A];
        for (uint256 i; i < 3; ++i) {
            f = _defaultsE(k);
            f.alice = badAuth[i];
            _expectOpenRevert(f, 0x8003);
            f = _defaultsE(k);
            f.bob = badAuth[i];
            _expectOpenRevert(f, 0x8003);
        }
        // 0x8006 amounts.
        f = _defaultsE(k);
        f.payout = 0;
        _expectOpenRevert(f, 0x8006);
        f = _defaultsE(k);
        f.target = 0;
        _expectOpenRevert(f, 0x8006);
        f = _defaultsE(k);
        f.payout = type(uint64).max;
        _expectOpenRevert(f, 0x8006);
        // 0x8007 timelocks.
        f = _defaultsE(k);
        f.t0 = uint64(block.timestamp);
        _expectOpenRevert(f, 0x8007);
        f = _defaultsE(k);
        f.t0 = f.tReady + 1;
        _expectOpenRevert(f, 0x8007);
        f = _defaultsE(k);
        f.t2 = f.tReady + f.claimWindow + 86_399;
        _expectOpenRevert(f, 0x8007);
        f = _defaultsE(k);
        f.claimWindow = 1199;
        f.t2 = f.tReady + 1199 + 86_400;
        _expectOpenRevert(f, 0x8007);
        f = _defaultsE(k);
        f.t2 = 0x10000000000;
        _expectOpenRevert(f, 0x8007);
        // 0x8008 host chain id and target parameters.
        f = _defaultsE(k);
        f.host = uint64(block.chainid + 1);
        _expectOpenRevert(f, 0x8008);
        f = _defaultsE(k);
        f.minConf = 0;
        _expectOpenRevert(f, 0x8008);
        f = _defaultsE(k);
        f.network = bytes32(0);
        _expectOpenRevert(f, 0x8008);
        // Boundary values open: t0 == t_ready_deadline, the exact 86_400 floor, claim_window 1_200.
        f = _defaultsE(k);
        f.t0 = f.tReady;
        f.claimWindow = 1200;
        f.t2 = f.tReady + 1200 + 86_400;
        (bytes memory terms, bytes32 h) = _open(f);
        assertEq(_status(h), 1);
        // 0x8009 duplicate.
        (, uint256 vault) = _vaultE(f);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8009));
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
        // 0x800F value.
        f = _defaultsE(k);
        terms = _encE(f);
        (, vault) = _vaultE(f);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800F));
        escEdEth.openSwapPublic{value: vault * GWEI - 1}(terms, k.q);
    }

    /// @dev 0x8004 / 0x8005 per point, and the pair rules (EE-3, EE-4).
    function test_EE2_EE4_PointGuardsAndPairRules() public {
        for (uint256 i; i < 4; ++i) {
            // x >= P, y >= P, identity, off curve: 0x8004.
            TE memory f = _defaultsE(k);
            f.pts[2 * i] += E.P;
            _expectOpenRevert(f, 0x8004);
            f = _defaultsE(k);
            f.pts[2 * i + 1] = addmod(f.pts[2 * i + 1], 1, E.P);
            _expectOpenRevert(f, 0x8004);
            f = _defaultsE(k);
            f.pts[2 * i] = 0;
            f.pts[2 * i + 1] = 1;
            _expectOpenRevert(f, 0x8004);
            // Wrong witness (the next key's): 0x8005.
            f = _defaultsE(k);
            uint256[8] memory q = k.q;
            q[2 * i] = k.q[(2 * i + 2) % 8];
            q[2 * i + 1] = k.q[(2 * i + 3) % 8];
            bytes memory terms = _encE(f);
            (, uint256 vault) = _vaultE(f);
            vm.prank(ealice);
            vm.expectRevert(_errE(0x8005));
            escEdEth.openSwapPublic{value: vault * GWEI}(terms, q);
        }
        // S_b == S_a and S_b == -S_a (with valid witnesses): pair rule 0x8004. Same for U.
        for (uint256 pair; pair < 2; ++pair) {
            uint256 a = pair * 4;
            for (uint256 negate; negate < 2; ++negate) {
                TE memory f = _defaultsE(k);
                uint256[8] memory q = k.q;
                f.pts[a + 2] = negate == 1 ? E.P - f.pts[a] : f.pts[a];
                f.pts[a + 3] = f.pts[a + 1];
                q[a + 2] = negate == 1 ? E.P - k.q[a] : k.q[a];
                q[a + 3] = k.q[a + 1];
                bytes memory terms = _encE(f);
                (, uint256 vault) = _vaultE(f);
                vm.prank(ealice);
                vm.expectRevert(_errE(0x8004));
                escEdEth.openSwapPublic{value: vault * GWEI}(terms, q);
            }
        }
        // A mixed-order S_a = B + (0, -1) = (-B.x, -B.y) with the witness of B: 0x8005.
        TE memory g = _defaultsE(k);
        uint256[8] memory qq = k.q;
        g.pts[0] = E.NEG_BX;
        g.pts[1] = E.NEG_BY;
        qq[0] = C.QBX;
        qq[1] = C.QBY;
        bytes memory t2 = _encE(g);
        (, uint256 v2) = _vaultE(g);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8005));
        escEdEth.openSwapPublic{value: v2 * GWEI}(t2, qq);
    }

    // ------------------------------------------------------------ public lifecycles
    /// @dev Open -> Ready -> Claimed -> settlePublic -> sweep -> closeSettled (EE-11, EE-14, EE-19, EE-21).
    function test_Lifecycle_PublicClaim() public {
        TE memory f = _defaultsE(k);
        f.integratorId = 42;
        (bytes memory terms, bytes32 h) = _open(f);
        (uint256 fee, uint256 vault) = _vaultE(f);
        assertEq(ESC_ED_ETH_A.balance, vault * GWEI);
        (uint64 qf, uint64 qv) = escEdEth.quote(terms);
        assertEq(qf, fee);
        assertEq(qv, vault);
        // claim is unreachable in Open.
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.claim(terms, k.sb);
        // setReady pushes the stipend.
        uint256 bob0 = ebob.balance;
        vm.prank(ealice);
        escEdEth.setReady(terms);
        assertEq(ebob.balance - bob0, uint256(f.stipend) * GWEI);
        (uint8 st, uint8 flags, uint40 tcd,,) = escEdEth.getSwap(h);
        assertEq(st, 2);
        assertEq(flags, 1);
        assertEq(tcd, block.timestamp + f.claimWindow);
        assertLe(uint256(tcd), uint256(f.t2) - 86_400, "EE-12");
        // claim guards.
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800B));
        escEdEth.claim(terms, k.sb);
        bytes32[5] memory wrong =
            [k.sa, bytes32(uint256(k.sb) + 1), bytes32(uint256(k.sb) + E.L), bytes32(0), _rev(k.sb)];
        for (uint256 i; i < wrong.length; ++i) {
            vm.prank(ebob);
            vm.expectRevert(_errE(0x800E));
            escEdEth.claim(terms, wrong[i]);
        }
        // refund is excluded before t_claim_deadline.
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800C));
        escEdEth.refund(terms, k.sa);
        vm.warp(tcd - 1);
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        bytes32 secret;
        (st,,,, secret) = escEdEth.getSwap(h);
        assertEq(st, 3);
        assertEq(secret, k.sb);
        // No refund or punish after a claim.
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.refund(terms, k.sa);
        vm.warp(f.t2);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.punish(terms);
        // Settlement: winner Bob, Pg (stipend already paid), fee accrued.
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800B));
        escEdEth.settlePublic(terms, ealice);
        address[3] memory badDest = [address(0), ESC_ED_ETH_A, P_ETH_A];
        for (uint256 i; i < 3; ++i) {
            vm.prank(ebob);
            vm.expectRevert(_errE(0x8011));
            escEdEth.settlePublic(terms, badDest[i]);
        }
        address dest = address(0xde57);
        vm.prank(ebob);
        escEdEth.settlePublic(terms, dest);
        assertEq(dest.balance, uint256(f.payout) * GWEI);
        assertEq(escEdEth.accruedDeployerFeeWei(), fee * GWEI);
        assertEq(ESC_ED_ETH_A.balance, fee * GWEI, "zero dust");
        vm.prank(ebob);
        vm.expectRevert(_errE(0x8015));
        escEdEth.settlePublic(terms, dest);
        // Sweep sends the accrual only.
        vm.deal(address(this), 1 ether);
        new ForceSender{value: 1 ether}(payable(ESC_ED_ETH_A));
        escEdEth.sweepDeployerFee();
        assertEq(DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT.balance, fee * GWEI);
        assertEq(ESC_ED_ETH_A.balance, 1 ether, "force-sent ETH stays trapped");
        vm.expectRevert(_errE(0x8019));
        escEdEth.sweepDeployerFee();
        // closeSettled only after 30 days; the terms can never be re-opened.
        vm.expectRevert(_errE(0x8016));
        escEdEth.closeSettled(terms);
        vm.warp(block.timestamp + 2_592_000);
        escEdEth.closeSettled(terms);
        (st,,,, secret) = escEdEth.getSwap(h);
        assertEq(st, 0);
        assertEq(secret, bytes32(0));
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8007));
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
    }

    function _rev(bytes32 x) internal pure returns (bytes32 r) {
        for (uint256 i; i < 32; ++i) {
            r |= bytes32(uint256(uint8(x[i])) << (8 * i));
        }
    }

    /// @dev refund from Open at t0 (not before), reveals s_a; Alice gets Pg + F + St.
    function test_Lifecycle_RefundFromOpen() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _open(f);
        (, uint256 vault) = _vaultE(f);
        vm.warp(f.t0 - 1);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800C));
        escEdEth.refund(terms, k.sa);
        vm.warp(f.t0);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800B));
        escEdEth.refund(terms, k.sa);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800E));
        escEdEth.refund(terms, k.sb);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        (uint8 st,,,, bytes32 secret) = escEdEth.getSwap(h);
        assertEq(st, 4);
        assertEq(secret, k.sa, "every Refunded swap carries s_a");
        // setReady is no longer possible.
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.setReady(terms);
        address dest = address(0xa11ce);
        vm.prank(ealice);
        escEdEth.settlePublic(terms, dest);
        assertEq(dest.balance, vault * GWEI, "Pg + F + St");
        assertEq(escEdEth.accruedDeployerFeeWei(), 0);
        assertEq(ESC_ED_ETH_A.balance, 0);
    }

    /// @dev refund from Ready at t_claim_deadline; refund has no upper bound (valid after t2 until punish).
    function test_Lifecycle_RefundFromReadyAfterT2() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _ready(f);
        (,, uint40 tcd,,) = escEdEth.getSwap(h);
        vm.warp(tcd - 1);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800C));
        escEdEth.refund(terms, k.sa);
        // claim is excluded from t_claim_deadline on.
        vm.warp(tcd);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800D));
        escEdEth.claim(terms, k.sb);
        vm.warp(f.t2 + 1000);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        assertEq(_status(h), 4);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.punish(terms);
        uint256 a0 = ealice.balance;
        vm.prank(ealice);
        escEdEth.settlePublic(terms, ealice);
        (uint256 fee,) = _vaultE(f);
        assertEq(ealice.balance - a0, (uint256(f.payout) + fee) * GWEI, "stipend already disbursed");
    }

    /// @dev punish from Open and from Ready at t2 (not before); no secret; Bob gets Pg + F + St_left.
    function test_Lifecycle_PunishOpenAndReady() public {
        // From Open: the stipend was never disbursed.
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _open(f);
        (, uint256 vault) = _vaultE(f);
        vm.warp(f.t2 - 1);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800C));
        escEdEth.punish(terms);
        vm.warp(f.t2);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800B));
        escEdEth.punish(terms);
        vm.prank(ebob);
        escEdEth.punish(terms);
        (uint8 st,,,, bytes32 secret) = escEdEth.getSwap(h);
        assertEq(st, 5);
        assertEq(secret, bytes32(0));
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.refund(terms, k.sa);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800B));
        escEdEth.settlePublic(terms, ealice);
        address dest = address(0xb0b);
        vm.prank(ebob);
        escEdEth.settlePublic(terms, dest);
        assertEq(dest.balance, vault * GWEI);
        assertEq(escEdEth.accruedDeployerFeeWei(), 0);
        // From Ready: stipend disbursed, so Bob gets Pg + F.
        vm.warp(T);
        f = _defaultsE(k);
        f.aliceSalt = bytes16(keccak256("second"));
        (terms, h) = _ready(f);
        vm.warp(f.t2);
        vm.prank(ebob);
        escEdEth.punish(terms);
        address dest2 = address(0xb0b2);
        vm.prank(ebob);
        escEdEth.settlePublic(terms, dest2);
        (uint256 fee,) = _vaultE(f);
        assertEq(dest2.balance, (uint256(f.payout) + fee) * GWEI);
    }

    /// @dev cancelMutual: two consents, a self-swap in one call, third parties and terminal states refused.
    function test_Lifecycle_CancelMutual() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _ready(f);
        vm.prank(address(0xbeef));
        vm.expectRevert(_errE(0x800B));
        escEdEth.cancelMutual(terms);
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        (uint8 st, uint8 flags,,,) = escEdEth.getSwap(h);
        assertEq(st, 2);
        assertEq(flags & 0x0c, 0x04);
        vm.prank(ebob);
        escEdEth.cancelMutual(terms);
        assertEq(_status(h), 6);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800A));
        escEdEth.cancelMutual(terms);
        uint256 a0 = ealice.balance;
        vm.prank(ealice);
        escEdEth.settlePublic(terms, ealice);
        (uint256 fee,) = _vaultE(f);
        assertEq(ealice.balance - a0, (uint256(f.payout) + fee) * GWEI);
        // Self-swap: alice == bob cancels in one call.
        f = _defaultsE(k);
        f.bob = ealice;
        f.aliceSalt = bytes16(keccak256("self"));
        (terms, h) = _open(f);
        vm.prank(ealice);
        escEdEth.cancelMutual(terms);
        assertEq(_status(h), 6);
    }

    /// @dev setReady: caller, state, the inclusive t_ready_deadline, the 80_000 gas floor, and a
    /// reverting or gas-burning Bob who cannot block it (stipend paid at settlement instead).
    function test_SetReady_GuardsAndStipend() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _open(f);
        vm.prank(ebob);
        vm.expectRevert(_errE(0x800B));
        escEdEth.setReady(terms);
        vm.warp(f.tReady + 1);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800D));
        escEdEth.setReady(terms);
        vm.warp(f.tReady);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x8018));
        escEdEth.setReady{gas: 70_000}(terms);
        vm.prank(ealice);
        escEdEth.setReady(terms);
        vm.prank(ealice);
        vm.expectRevert(_errE(0x800A));
        escEdEth.setReady(terms);
        // Gas-burning and reverting Bobs.
        address[2] memory bobs = [address(new GasBurner()), address(new Reverter())];
        for (uint256 i; i < 2; ++i) {
            vm.warp(T);
            f = _defaultsE(k);
            f.bob = bobs[i];
            f.aliceSalt = bytes16(keccak256(abi.encode("bad bob", i)));
            (terms, h) = _ready(f);
            (, uint8 flags,,,) = escEdEth.getSwap(h);
            assertEq(flags & 1, 0, "stipend not disbursed");
            vm.warp(f.t2);
            vm.prank(bobs[i]);
            escEdEth.punish(terms);
            address dest = address(uint160(0xd0d0 + i));
            vm.prank(bobs[i]);
            escEdEth.settlePublic(terms, dest);
            (uint256 fee, uint256 vault) = _vaultE(f);
            assertEq(dest.balance, vault * GWEI, "stipend paid at settlement");
            fee;
        }
    }

    /// @dev EE-13: claim, refund and punish work with a reverting pool (no external call but 0x02).
    function test_EE13_SecretCallsIgnorePoolAndPayees() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _ready(f);
        vm.etch(P_ETH_A, hex"fe");
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        assertEq(_status(h), 3);
        f.aliceSalt = bytes16(keccak256("x"));
        vm.etch(P_ETH_A, hex"00");
        (terms, h) = _open(f);
        vm.etch(P_ETH_A, hex"fe");
        vm.warp(f.t0);
        vm.prank(ealice);
        escEdEth.refund(terms, k.sa);
        assertEq(_status(h), 4);
    }

    /// @dev EE-20: a re-entrant destination is refused with 0x8017 inside the payout.
    function test_EE20_ReentrancyThroughDestination() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms,) = _ready(f);
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        ReentryProbe p = new ReentryProbe();
        p.arm(ESC_ED_ETH_A, abi.encodeCall(escEdEth.sweepDeployerFee, ()));
        vm.prank(ebob);
        escEdEth.settlePublic(terms, address(p));
        assertEq(p.lastRevert(), _errE(0x8017));
        // A reverting destination fails the payout with 0x8014 and changes nothing.
        f.aliceSalt = bytes16(keccak256("y"));
        (terms,) = _ready(f);
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        address r = address(new Reverter());
        vm.prank(ebob);
        vm.expectRevert(_errE(0x8014));
        escEdEth.settlePublic(terms, r);
    }

    /// @dev receive() accepts nothing outside fundSwapFromPool (0x8013).
    function test_ReceiveRejectsUnexpectedEther() public {
        vm.deal(address(this), 1 ether);
        (bool ok, bytes memory ret) = ESC_ED_ETH_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(ret, _errE(0x8013));
        vm.deal(P_ETH_A, 1 ether);
        vm.prank(P_ETH_A);
        (ok, ret) = ESC_ED_ETH_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(ret, _errE(0x8013));
    }

    /// @dev EE-22 and fork safety: a chain-id change mid-swap does not strand it; a rolled-back
    /// claim can be repeated before t_claim_deadline; new terms for the old chain id cannot open.
    function test_EE22_ForkSafetyAndRollback() public {
        TE memory f = _defaultsE(k);
        (bytes memory terms, bytes32 h) = _open(f);
        vm.chainId(999);
        assertEq(escEdEth.termsHashOf(terms), h);
        vm.prank(ealice);
        escEdEth.setReady(terms);
        uint256 snap = vm.snapshotState();
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        vm.revertToState(snap);
        assertEq(_status(h), 2);
        vm.prank(ebob);
        escEdEth.claim(terms, k.sb);
        vm.prank(ebob);
        escEdEth.settlePublic(terms, ebob);
        // Opening needs host_chain_id == block.chainid.
        f.aliceSalt = bytes16(keccak256("fork"));
        _expectOpenRevert(f, 0x8008);
        f.host = 999;
        (, h) = _open(f);
        assertEq(_status(h), 1);
    }

    /// @dev integrator_id: opaque, bound in terms_hash, and two swaps differing only in it coexist.
    function test_IntegratorIdBinding() public {
        TE memory f = _defaultsE(k);
        f.integratorId = 1;
        (, bytes32 h1) = _open(f);
        f.integratorId = 2;
        (bytes memory t2, bytes32 h2) = _open(f);
        assertTrue(h1 != h2);
        assertEq(uint32(bytes4(_slice(t2, 448, 4))), 2);
        assertEq(_status(h1), 1);
        assertEq(_status(h2), 1);
    }

    function _slice(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory r) {
        r = new bytes(len);
        for (uint256 i; i < len; ++i) {
            r[i] = b[off + i];
        }
    }

    // ------------------------------------------------------------ EE-9, EE-15, EE-19 fuzz
    /// @dev Zero-dust conservation (St - St_left) + winner + fee == V on every terminal status.
    function testFuzz_EE9_Conservation(uint64 payout, uint64 stipend, uint8 path, bool burnStipend) public {
        payout = uint64(bound(payout, 1, 1e12));
        stipend = uint64(bound(stipend, 0, 1e10));
        path = uint8(bound(path, 0, 4));
        TE memory f = _defaultsE(k);
        f.payout = payout;
        f.stipend = stipend;
        if (burnStipend) f.bob = address(new GasBurner());
        else f.bob = address(uint160(0xb0b0b0));
        (uint256 fee, uint256 vault) = _vaultE(f);
        vm.deal(ealice, vault * GWEI);
        (bytes memory terms, bytes32 h) = _open(f);
        uint256 stPaid;
        if (path != 4) {
            uint256 b0 = f.bob.balance;
            vm.prank(ealice);
            escEdEth.setReady(terms);
            stPaid = (f.bob.balance - b0) / GWEI;
        }
        (,, uint40 tcd,,) = escEdEth.getSwap(h);
        address winner;
        if (path == 0) {
            vm.prank(f.bob);
            escEdEth.claim(terms, k.sb);
            winner = f.bob;
        } else if (path == 1) {
            vm.warp(tcd);
            vm.prank(ealice);
            escEdEth.refund(terms, k.sa);
            winner = ealice;
        } else if (path == 2 || path == 4) {
            vm.warp(f.t2);
            vm.prank(f.bob);
            escEdEth.punish(terms);
            winner = f.bob;
        } else {
            vm.prank(ealice);
            escEdEth.cancelMutual(terms);
            vm.prank(f.bob);
            escEdEth.cancelMutual(terms);
            winner = ealice;
        }
        address dest = address(0xd00d);
        vm.prank(winner);
        escEdEth.settlePublic(terms, dest);
        uint256 winnerGwei = dest.balance / GWEI;
        uint256 feeAccrued = escEdEth.accruedDeployerFeeWei() / GWEI;
        assertEq(stPaid + winnerGwei + feeAccrued, vault, "conservation");
        assertEq(feeAccrued, path == 0 ? fee : 0, "fee only on Claimed");
        assertEq(ESC_ED_ETH_A.balance, feeAccrued * GWEI, "no dust");
    }

    /// @dev Only Alice may setReady / refund, only Bob may claim / punish.
    function testFuzz_EE15_CallerChecks(address caller) public {
        vm.assume(caller != ealice && caller != ebob);
        TE memory f = _defaultsE(k);
        (bytes memory terms,) = _open(f);
        vm.startPrank(caller);
        vm.expectRevert(_errE(0x800B));
        escEdEth.setReady(terms);
        vm.warp(f.t0);
        vm.expectRevert(_errE(0x800B));
        escEdEth.refund(terms, k.sa);
        vm.expectRevert(_errE(0x800B));
        escEdEth.claim(terms, k.sb);
        vm.warp(f.t2);
        vm.expectRevert(_errE(0x800B));
        escEdEth.punish(terms);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ shielded paths (real proofs)
    function _depositAndFundEth() internal returns (bytes memory terms, bytes32 h) {
        IParnotePool.TransactArgs memory d = _args(fx, ".eth.deposit");
        vm.warp(_u(fx, ".eth.deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        terms = vm.parseJsonBytes(fx, ".eth.terms");
        vm.warp(_u(fx, ".eth.fund.ts"));
        vm.prank(address(0x5e1a7));
        h = escEdEth.fundSwapFromPool(terms, k.q, _args(fx, ".eth.fund"));
        assertEq(h, vm.parseJsonBytes32(fx, ".eth.termsHash"));
    }

    /// @dev EE-17, EE-18: shielded funding with the gas drop, claim, settleToPool (3 real proofs).
    function test_Shielded_Eth_FundClaimSettleToPool() public {
        (bytes memory terms, bytes32 h) = _depositAndFundEth();
        uint256 vault = _u(fx, ".eth.vault");
        assertEq(REV_AUTH.balance, _u(fx, ".eth.drop") * GWEI, "gas drop to Alice");
        assertEq(ESC_ED_ETH_A.balance, vault * GWEI);
        assertEq(_status(h), 1);
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEdEth.setReady(terms);
        assertEq(FOL_AUTH.balance, _u(fx, ".eth.stipend") * GWEI);
        vm.warp(T + 300);
        vm.prank(FOL_AUTH);
        escEdEth.claim(terms, k.sb);
        IParnotePool.TransactArgs memory s = _args(fx, ".eth.settleClaimed");
        // settleToPool argument rules.
        IParnotePool.TransactArgs memory bad = _args(fx, ".eth.settleClaimed");
        bad.publicIn = s.publicIn + 1;
        vm.warp(_u(fx, ".eth.settleClaimed.ts"));
        vm.prank(FOL_AUTH);
        vm.expectRevert(_errE(0x8010));
        escEdEth.settleToPool(terms, bad);
        bad = _args(fx, ".eth.settleClaimed");
        bad.flags = 0x02;
        vm.prank(FOL_AUTH);
        vm.expectRevert(_errE(0x8010));
        escEdEth.settleToPool(terms, bad);
        bad = _args(fx, ".eth.settleClaimed");
        bad.feeRecipient = ESC_ED_ETH_A;
        vm.prank(FOL_AUTH);
        vm.expectRevert(_errE(0x8011));
        escEdEth.settleToPool(terms, bad);
        vm.prank(REV_AUTH);
        vm.expectRevert(_errE(0x800B));
        escEdEth.settleToPool(terms, s);
        vm.prank(FOL_AUTH);
        escEdEth.settleToPool(terms, s);
        assertEq(pEth.trackedTvlGwei(), _u(fx, ".eth.payout"), "Bob's shielded note");
        assertEq(ESC_ED_ETH_A.balance, _u(fx, ".eth.fee") * GWEI, "zero dust");
        assertEq(escEdEth.accruedDeployerFeeWei(), _u(fx, ".eth.fee") * GWEI);
    }

    /// @dev Shielded funding then punish at t2 and settleToPool of Pg + F (real proofs).
    function test_Shielded_Eth_FundPunishSettleToPool() public {
        (bytes memory terms, bytes32 h) = _depositAndFundEth();
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEdEth.setReady(terms);
        bytes memory raw = terms;
        uint256 t2 = _word(raw, 400) >> 192;
        vm.warp(t2);
        vm.prank(FOL_AUTH);
        escEdEth.punish(terms);
        assertEq(_status(h), 5);
        vm.warp(_u(fx, ".eth.settlePunished.ts"));
        vm.prank(FOL_AUTH);
        escEdEth.settleToPool(terms, _args(fx, ".eth.settlePunished"));
        assertEq(pEth.trackedTvlGwei(), _u(fx, ".eth.payout") + _u(fx, ".eth.fee"));
        assertEq(ESC_ED_ETH_A.balance, 0, "zero dust");
    }

    /// @dev EE-17: the fund proof cannot be landed at the pool directly (A-1) or with other terms;
    /// the escrow-side argument rules revert 0x8010 / 0x8011 before the pool call.
    function test_EE17_FundProofBindingAndArgs() public {
        IParnotePool.TransactArgs memory d = _args(fx, ".eth.deposit");
        vm.warp(_u(fx, ".eth.deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes memory terms = vm.parseJsonBytes(fx, ".eth.terms");
        IParnotePool.TransactArgs memory a = _args(fx, ".eth.fund");
        vm.warp(_u(fx, ".eth.fund.ts"));
        // Directly at the pool: only the escrow may execute an adapter-bound withdrawal.
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5007)));
        pEth.transact(a);
        // With other terms: the escrow substitutes the other terms_hash and the proof fails.
        TE memory f = _defaultsE(k);
        f.payout = 1;
        f.stipend = 0;
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        escEdEth.fundSwapFromPool(_encE(f), k.q, a);
        // Escrow-side rules.
        IParnotePool.TransactArgs memory b = _args(fx, ".eth.fund");
        b.publicIn = 1;
        vm.expectRevert(_errE(0x8010));
        escEdEth.fundSwapFromPool(terms, k.q, b);
        b = _args(fx, ".eth.fund");
        b.publicOut = uint64(_u(fx, ".eth.vault") - 1);
        vm.expectRevert(_errE(0x8010));
        escEdEth.fundSwapFromPool(terms, k.q, b);
        b = _args(fx, ".eth.fund");
        b.flags = 0x04;
        vm.expectRevert(_errE(0x8010));
        escEdEth.fundSwapFromPool(terms, k.q, b);
        b = _args(fx, ".eth.fund");
        b.recipient = REV_AUTH;
        vm.expectRevert(_errE(0x8010));
        escEdEth.fundSwapFromPool(terms, k.q, b);
        b = _args(fx, ".eth.fund");
        b.feeRecipient = P_ETH_A;
        vm.expectRevert(_errE(0x8011));
        escEdEth.fundSwapFromPool(terms, k.q, b);
        // The genuine call succeeds afterwards (nothing was consumed).
        escEdEth.fundSwapFromPool(terms, k.q, a);
    }
}
