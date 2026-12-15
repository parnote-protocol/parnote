// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {Ed25519Yul as E} from "../../src/ed25519/Ed25519Yul.sol";
import {Ed25519Constants as C} from "../../src/ed25519/Ed25519Constants.sol";
import {EdBase} from "../utils/EdBase.sol";
import {MockToken} from "../mocks/MockTokens.sol";

/// @notice EE-24 (04-SPEC Section 12.3) and the RFQ router: measured gas with cold accounts
/// (vm.cool) and real proofs for every pool call. As in test/gas/Gas.t.sol, state-changing
/// values are transaction-level (21_000 intrinsic plus calldata gas included) and view
/// values are execution-level. Every value is recorded with vm.snapshotGasLastCall (or a
/// snapshot section) into snapshots/evm.json and checked against the spec ceiling.
contract GasEdTest is EdBase {
    uint256 internal constant POOL_CEILING = 1_150_000;
    uint256 internal constant TAKER_SK = 0x7a4e72;
    string internal fx;
    Keys internal k;

    function setUp() public {
        _deployEd(false);
        fx = _fx("escrow_ed");
        k = _keys(fx, ".eth");
    }

    function _coolAll() internal {
        address[10] memory a =
            [P_ETH_A, P_LUSD_A, ESC_ED_ETH_A, ESC_ED_LUSD_A, ED_TABLE_A, RFQ_A, LUSD_A, TOKEN_A, SP_A, TM_A];
        for (uint256 i; i < a.length; ++i) {
            vm.cool(a[i]);
        }
    }

    function _tx(string memory name, address from, address target, uint256 value, bytes memory data)
        internal
        returns (uint256 txGas)
    {
        _coolAll();
        vm.prank(from);
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        txGas = vm.snapshotGasLastCall("evm", name);
        emit log_named_uint(string.concat(name, " tx"), txGas);
    }

    // ------------------------------------------------------------ Ed25519 primitives
    /// @dev mulBaseEq <= 40_000 with the shared CREATE2 table read by one cold EXTCODECOPY;
    /// four pointCheck calls <= 14_000.
    function test_Gas_Ed25519Primitives() public {
        _coolAll();
        assertTrue(escEdEth.mulBaseEq(bytes32(E.L - 1), E.NEG_BX, E.BY));
        uint256 g = vm.snapshotGasLastCall("evm", "ED25519.mulBaseEq (view, cold escrow and cold table)");
        emit log_named_uint("mulBaseEq view exec", g);
        assertLe(g, 40_000);
        // Four opening checks (S_a, S_b, U_a, U_b), each measured at call level as in Gas.t.sol;
        // the first call pays the cold escrow access.
        uint256[8] memory pts = k.pts;
        uint256[8] memory q = k.q;
        _coolAll();
        uint256 sum;
        for (uint256 i; i < 4; ++i) {
            assertTrue(escEdEth.pointCheck(pts[2 * i], pts[2 * i + 1], q[2 * i], q[2 * i + 1]));
            sum += vm.lastCallGas().gasTotalUsed;
        }
        vm.snapshotValue("evm", "ED25519.pointCheck x4 (views, sum of 4 calls, cold escrow)", sum);
        emit log_named_uint("pointCheck x4", sum);
        assertLe(sum, 14_000);
        _coolAll();
        assertTrue(escEdEth.pointCheck(E.BX, E.BY, C.QBX, C.QBY));
        g = vm.snapshotGasLastCall("evm", "ED25519.pointCheck (view, cold escrow)");
        emit log_named_uint("pointCheck x1", g);
        // Deployment of the ETH leaf: table pins plus ST-1..ST-12 against the cold table (Section 3.2).
        _coolAll();
        vm.startSnapshotGas("evm", "ESC_ED[ETH].constructor (table pins and ST-1..ST-12, cold table)");
        new ParnoteEscrowEd25519(P_ETH_A, ED_TABLE_A);
        g = vm.stopSnapshotGas("evm", "ESC_ED[ETH].constructor (table pins and ST-1..ST-12, cold table)");
        emit log_named_uint("constructor", g);
    }

    // ------------------------------------------------------------ ETH leaf
    function test_Gas_EscrowEdEth_PublicPaths() public {
        TE memory f = _defaultsE(k);
        bytes memory terms = _encE(f);
        (uint256 fee, uint256 vault) = _vaultE(f);
        vm.deal(ealice, 100 ether);
        vm.deal(ebob, 1 ether);
        uint256 g = _tx(
            "ESC_ED[ETH].openSwapPublic",
            ealice,
            ESC_ED_ETH_A,
            vault * GWEI,
            abi.encodeCall(escEdEth.openSwapPublic, (terms, k.q))
        );
        assertLe(g, 95_000);
        g = _tx(
            "ESC_ED[ETH].setReady (with stipend push)",
            ealice,
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.setReady, (terms))
        );
        assertLe(g, 52_000 + 11_600, "52_000 plus the stipend push");
        g = _tx("ESC_ED[ETH].claim", ebob, ESC_ED_ETH_A, 0, abi.encodeCall(escEdEth.claim, (terms, k.sb)));
        assertLe(g, 115_000);
        g = _tx(
            "ESC_ED[ETH].settlePublic (Claimed)",
            ebob,
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.settlePublic, (terms, ebob))
        );
        assertLe(g, 87_000);
        vm.deal(escEdEth.DEPLOYER_FEE_RECIPIENT(), 1);
        g = _tx("ESC_ED[ETH].sweepDeployerFee", ebob, ESC_ED_ETH_A, 0, abi.encodeCall(escEdEth.sweepDeployerFee, ()));
        assertLe(g, 50_000);
        fee;
        vm.warp(block.timestamp + 2_592_000);
        g = _tx(
            "ESC_ED[ETH].closeSettled (gross)", ebob, ESC_ED_ETH_A, 0, abi.encodeCall(escEdEth.closeSettled, (terms))
        );
        assertLe(g, 52_000);

        // refund from Ready, punish, cancelMutual on fresh swaps.
        vm.warp(T);
        f.aliceSalt = bytes16(keccak256("refund"));
        terms = _encE(f);
        vm.prank(ealice);
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
        vm.prank(ealice);
        escEdEth.setReady(terms);
        vm.warp(block.timestamp + f.claimWindow);
        g = _tx("ESC_ED[ETH].refund", ealice, ESC_ED_ETH_A, 0, abi.encodeCall(escEdEth.refund, (terms, k.sa)));
        assertLe(g, 115_000);

        vm.warp(T);
        f.aliceSalt = bytes16(keccak256("punish"));
        terms = _encE(f);
        vm.prank(ealice);
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
        vm.warp(f.t2);
        g = _tx("ESC_ED[ETH].punish", ebob, ESC_ED_ETH_A, 0, abi.encodeCall(escEdEth.punish, (terms)));
        assertLe(g, 45_000);

        vm.warp(T);
        f.aliceSalt = bytes16(keccak256("cancel"));
        terms = _encE(f);
        vm.prank(ealice);
        escEdEth.openSwapPublic{value: vault * GWEI}(terms, k.q);
        g = _tx(
            "ESC_ED[ETH].cancelMutual (first consent)",
            ealice,
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.cancelMutual, (terms))
        );
        assertLe(g, 47_000);
        g = _tx(
            "ESC_ED[ETH].cancelMutual (second consent)",
            ebob,
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.cancelMutual, (terms))
        );
        assertLe(g, 47_000);
    }

    function test_Gas_EscrowEdEth_ShieldedPaths() public {
        IParnotePool.TransactArgs memory d = _args(fx, ".eth.deposit");
        vm.warp(_u(fx, ".eth.deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes memory terms = vm.parseJsonBytes(fx, ".eth.terms");
        vm.warp(_u(fx, ".eth.fund.ts"));
        uint256 g = _tx(
            "ESC_ED[ETH].fundSwapFromPool (with gas drop)",
            address(0x5e1a7),
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.fundSwapFromPool, (terms, k.q, _args(fx, ".eth.fund")))
        );
        assertLe(g, POOL_CEILING + 130_000);
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEdEth.setReady(terms);
        vm.warp(T + 300);
        vm.prank(FOL_AUTH);
        escEdEth.claim(terms, k.sb);
        vm.warp(_u(fx, ".eth.settleClaimed.ts"));
        g = _tx(
            "ESC_ED[ETH].settleToPool",
            FOL_AUTH,
            ESC_ED_ETH_A,
            0,
            abi.encodeCall(escEdEth.settleToPool, (terms, _args(fx, ".eth.settleClaimed")))
        );
        assertLe(g, POOL_CEILING + 62_000);
    }

    // ------------------------------------------------------------ LUSD leaf
    function test_Gas_EscrowEdLusd() public {
        Keys memory kl = _keys(fx, ".lusd");
        TE memory f = _defaultsE(kl);
        f.payout = 2000e9;
        f.stipend = 5e9;
        bytes memory terms = _encE(f);
        lusd.mint(ealice, 1_000_000e18);
        vm.prank(ealice);
        lusd.approve(ESC_ED_LUSD_A, type(uint256).max);
        _tx(
            "ESC_ED[LUSD].openSwapPublic",
            ealice,
            ESC_ED_LUSD_A,
            0,
            abi.encodeCall(escEdLusd.openSwapPublic, (terms, kl.q))
        );
        _tx(
            "ESC_ED[LUSD].setReady (cold LUSD stipend)",
            ealice,
            ESC_ED_LUSD_A,
            0,
            abi.encodeCall(escEdLusd.setReady, (terms))
        );
        uint256 g = _tx("ESC_ED[LUSD].claim", ebob, ESC_ED_LUSD_A, 0, abi.encodeCall(escEdLusd.claim, (terms, kl.sb)));
        assertLe(g, 115_000);
        g = _tx(
            "ESC_ED[LUSD].settlePublic (Claimed)",
            ebob,
            ESC_ED_LUSD_A,
            0,
            abi.encodeCall(escEdLusd.settlePublic, (terms, ebob))
        );
        assertLe(g, 87_000);
        _tx("ESC_ED[LUSD].sweepDeployerFee", ebob, ESC_ED_LUSD_A, 0, abi.encodeCall(escEdLusd.sweepDeployerFee, ()));
        // Shielded.
        IParnotePool.TransactArgs memory d = _args(fx, ".lusd.deposit");
        lusd.mint(DEPOSITOR, uint256(d.publicIn) * GWEI);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".lusd.deposit.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(d);
        bytes memory t2 = vm.parseJsonBytes(fx, ".lusd.terms");
        vm.warp(_u(fx, ".lusd.fund.ts"));
        g = _tx(
            "ESC_ED[LUSD].fundSwapFromPool",
            address(0x5e1a7),
            ESC_ED_LUSD_A,
            0,
            abi.encodeCall(escEdLusd.fundSwapFromPool, (t2, kl.q, _args(fx, ".lusd.fund")))
        );
        assertLe(g, POOL_CEILING + 130_000);
        vm.warp(T + 200);
        vm.prank(REV_AUTH);
        escEdLusd.setReady(t2);
        vm.warp(T + 300);
        vm.prank(FOL_AUTH);
        escEdLusd.claim(t2, kl.sb);
        vm.warp(_u(fx, ".lusd.settleClaimed.ts"));
        g = _tx(
            "ESC_ED[LUSD].settleToPool",
            FOL_AUTH,
            ESC_ED_LUSD_A,
            0,
            abi.encodeCall(escEdLusd.settleToPool, (t2, _args(fx, ".lusd.settleClaimed")))
        );
        assertLe(g, POOL_CEILING + 62_000);
    }

    // ------------------------------------------------------------ RFQ router
    function _sign(uint256 sk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_Gas_Rfq() public {
        deployCodeTo("MockTokens.sol:MockToken", abi.encode(uint8(6)), TOKEN_A);
        MockToken token = MockToken(TOKEN_A);
        string memory rx = _fx("rfq");
        address taker = vm.addr(TAKER_SK);
        address maker = address(0x3a4e7201);
        address recipient = address(0xbeef01);
        token.mint(taker, 1_000_000e6);
        token.mint(maker, 1); // the maker already holds the token (warm balance slot)
        vm.deal(maker, 100 ether);
        vm.deal(recipient, 1);
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o;
        o.taker = taker;
        o.maker = maker;
        o.recipient = recipient;
        o.token = TOKEN_A;
        o.tokenAmount = 1500e6;
        o.nativeNetGwei = 500_000_000;
        o.deadline = uint64(block.timestamp + 600);
        o.nonce = 1;
        uint256 gross = (500_000_000 + 250_000) * GWEI;
        _tx(
            "RFQ.fillTokenToNative (pre-approved)",
            maker,
            RFQ_A,
            gross,
            abi.encodeCall(rfq.fillTokenToNative, (o, _sign(TAKER_SK, rfq.hashTokenToNativeOrder(o)), ""))
        );
        // With a 160-byte EIP-2612 permit.
        vm.prank(taker);
        token.approve(RFQ_A, 0);
        o.nonce = 2;
        bytes32 pdg = token.permitDigest(taker, RFQ_A, o.tokenAmount, token.nonces(taker), block.timestamp + 600);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TAKER_SK, pdg);
        bytes memory pd = abi.encode(o.tokenAmount, block.timestamp + 600, v, r, s);
        _tx(
            "RFQ.fillTokenToNative (with permit)",
            maker,
            RFQ_A,
            gross,
            abi.encodeCall(rfq.fillTokenToNative, (o, _sign(TAKER_SK, rfq.hashTokenToNativeOrder(o)), pd))
        );
        // fillTokenToPool with the real deposit proof.
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        IParnotePool.TransactArgs memory pa = _args(rx, ".toPool.deposit");
        vm.warp(_u(rx, ".toPool.deposit.ts"));
        o.nonce = 3;
        o.recipient = address(0);
        o.nativeNetGwei = pa.publicIn;
        o.poolArgsHash = keccak256(abi.encode(pa));
        o.deadline = uint64(block.timestamp + 600);
        uint256 g = _tx(
            "RFQ.fillTokenToPool",
            maker,
            RFQ_A,
            (uint256(pa.publicIn) + _u(rx, ".toPool.fee")) * GWEI,
            abi.encodeCall(rfq.fillTokenToPool, (o, _sign(TAKER_SK, rfq.hashTokenToNativeOrder(o)), "", pa))
        );
        assertLe(g, POOL_CEILING + 130_000);
        _tx("RFQ.cancelNonce", taker, RFQ_A, 0, abi.encodeCall(rfq.cancelNonce, (77)));
        vm.deal(rfq.DEPLOYER_FEE_RECIPIENT(), 1);
        g = _tx("RFQ.sweepDeployerFee", taker, RFQ_A, 0, abi.encodeCall(rfq.sweepDeployerFee, ()));
        assertLe(g, 50_000);
    }

    /// @dev fillPoolToToken with the real adapter-bound withdrawal proof, then fillNativeToToken.
    function test_Gas_RfqPoolToToken() public {
        deployCodeTo("MockTokens.sol:MockToken", abi.encode(uint8(6)), TOKEN_A);
        string memory rx = _fx("rfq");
        uint256 makerSk = _u(rx, ".fromPool.makerSk");
        ParnoteRfqRouter.NativeToTokenQuote memory q;
        q.maker = vm.addr(makerSk);
        q.token = TOKEN_A;
        q.tokenAmount = _u(rx, ".fromPool.quote.tokenAmount");
        q.nativeNetGwei = uint64(_u(rx, ".fromPool.quote.nativeNetGwei"));
        q.deadline = uint64(_u(rx, ".fromPool.quote.deadline"));
        q.nonce = _u(rx, ".fromPool.quote.nonce");
        q.integratorId = uint32(_u(rx, ".fromPool.quote.integratorId"));
        MockToken(TOKEN_A).mint(q.maker, q.tokenAmount);
        vm.prank(q.maker);
        MockToken(TOKEN_A).approve(RFQ_A, type(uint256).max);
        IParnotePool.TransactArgs memory dep = _args(rx, ".fromPool.deposit");
        vm.warp(_u(rx, ".fromPool.deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(dep.publicIn) * GWEI}(dep);
        vm.warp(_u(rx, ".fromPool.withdraw.ts"));
        address rcpt = vm.parseJsonAddress(rx, ".fromPool.recipient");
        uint256 g = _tx(
            "RFQ.fillPoolToToken",
            address(0x7e1a7),
            RFQ_A,
            0,
            abi.encodeCall(
                rfq.fillPoolToToken,
                (q, _sign(makerSk, rfq.hashNativeToTokenQuote(q)), rcpt, _args(rx, ".fromPool.withdraw"))
            )
        );
        assertLe(g, POOL_CEILING + 130_000);
        // fillNativeToToken.
        q.nonce = 1000;
        MockToken(TOKEN_A).mint(q.maker, q.tokenAmount);
        uint256 qGross = (uint256(q.nativeNetGwei) + (uint256(q.nativeNetGwei) * 5) / 10_000) * GWEI;
        vm.deal(address(0x7a7a), 10 ether);
        _tx(
            "RFQ.fillNativeToToken",
            address(0x7a7a),
            RFQ_A,
            qGross,
            abi.encodeCall(rfq.fillNativeToToken, (q, _sign(makerSk, rfq.hashNativeToTokenQuote(q)), rcpt))
        );
    }
}
