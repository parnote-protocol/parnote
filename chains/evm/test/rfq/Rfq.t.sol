// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {DeployerFeeConfig} from "../../src/config/DeployerFeeConfig.sol";
import {EdBase} from "../utils/EdBase.sol";
import {MockToken, NativeSink, ForceSender} from "../mocks/MockTokens.sol";

/// @dev Records the revert data of one re-entrant call and accepts native value.
contract RfqReentryProbe {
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

/// @notice 06-SPEC-EVM-RFQ-ROUTER.md Section 7, test groups 1 to 5 (group 6, the 4-chain CREATE2
/// identity, is in test/deploy/Create2IdentityEd.t.sol; the static scan is scripts/scan_forbidden.py).
contract RfqTest is EdBase {
    uint256 internal constant TAKER_SK = 0x7a4e72;
    uint256 internal constant MAKER_SK_T2N = 0x3a4e72;
    uint256 internal constant N_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    address internal taker;
    address internal maker = address(0x3a4e7201);
    address internal recipientT = address(0xbeef01);
    MockToken internal token;
    string internal fx;

    function setUp() public {
        _deployEd(false);
        deployCodeTo("MockTokens.sol:MockToken", abi.encode(uint8(6)), TOKEN_A);
        token = MockToken(TOKEN_A);
        taker = vm.addr(TAKER_SK);
        token.mint(taker, 1_000_000e6);
        vm.deal(maker, 100 ether);
        fx = _fx("rfq");
    }

    // ------------------------------------------------------------ helpers
    function _order() internal view returns (ParnoteRfqRouter.TokenToNativeOrder memory o) {
        o.taker = taker;
        o.maker = maker;
        o.recipient = recipientT;
        o.token = TOKEN_A;
        o.tokenAmount = 1500e6;
        o.nativeNetGwei = 500_000_000; // 0.5 ETH
        o.poolArgsHash = bytes32(0);
        o.deadline = uint64(block.timestamp + 600);
        o.nonce = 1;
        o.integratorId = 7;
    }

    /// @dev Independent EIP-712 reference (06-SPEC Section 3).
    function _refDomain(uint256 chainId) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ParnoteRfqRouter"),
                keccak256("1"),
                chainId,
                RFQ_A
            )
        );
    }

    function _refOrderDigest(ParnoteRfqRouter.TokenToNativeOrder memory o, uint256 chainId)
        internal
        pure
        returns (bytes32)
    {
        bytes32 sh = keccak256(
            abi.encode(
                keccak256(
                    "TokenToNativeOrder(address taker,address maker,address recipient,address token,uint256 tokenAmount,uint64 nativeNetGwei,bytes32 poolArgsHash,uint64 deadline,uint256 nonce,uint32 integratorId)"
                ),
                o.taker,
                o.maker,
                o.recipient,
                o.token,
                o.tokenAmount,
                o.nativeNetGwei,
                o.poolArgsHash,
                o.deadline,
                o.nonce,
                o.integratorId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _refDomain(chainId), sh));
    }

    function _refQuoteDigest(ParnoteRfqRouter.NativeToTokenQuote memory q, uint256 chainId)
        internal
        pure
        returns (bytes32)
    {
        bytes32 sh = keccak256(
            abi.encode(
                keccak256(
                    "NativeToTokenQuote(address maker,address taker,address token,uint256 tokenAmount,uint64 nativeNetGwei,uint64 deadline,uint256 nonce,uint32 integratorId)"
                ),
                q.maker,
                q.taker,
                q.token,
                q.tokenAmount,
                q.nativeNetGwei,
                q.deadline,
                q.nonce,
                q.integratorId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _refDomain(chainId), sh));
    }

    function _sign(uint256 sk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signOrder(ParnoteRfqRouter.TokenToNativeOrder memory o) internal view returns (bytes memory) {
        return _sign(TAKER_SK, _refOrderDigest(o, block.chainid));
    }

    function _gross(uint64 net) internal pure returns (uint256 grossWei, uint256 feeGwei) {
        feeGwei = (uint256(net) * 5) / 10_000;
        grossWei = (uint256(net) + feeGwei) * GWEI;
    }

    function _fill(ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig, bytes memory permitData) internal {
        (uint256 grossWei,) = _gross(o.nativeNetGwei);
        vm.prank(maker);
        rfq.fillTokenToNative{value: grossWei}(o, sig, permitData);
    }

    function _expectFill(ParnoteRfqRouter.TokenToNativeOrder memory o, bytes memory sig, bytes memory pd, uint16 c)
        internal
    {
        (uint256 grossWei,) = _gross(o.nativeNetGwei);
        vm.prank(maker);
        vm.expectRevert(_errR(c));
        rfq.fillTokenToNative{value: grossWei}(o, sig, pd);
    }

    function _permitData(uint256 value, uint256 deadline) internal view returns (bytes memory) {
        bytes32 d = token.permitDigest(taker, RFQ_A, value, token.nonces(taker), deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TAKER_SK, d);
        return abi.encode(value, deadline, v, r, s);
    }

    // ------------------------------------------------------------ group 1: fillTokenToNative
    function test_G1_PreApprovedFillAndEvent() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        bytes32 digest = _refOrderDigest(o, block.chainid);
        assertEq(rfq.hashTokenToNativeOrder(o), digest, "EIP-712 reference");
        assertEq(rfq.domainSeparator(), _refDomain(block.chainid));
        (uint256 grossWei, uint256 feeGwei) = _gross(o.nativeNetGwei);
        vm.expectEmit(address(rfq));
        emit ParnoteRfqRouter.RfqFilled(
            digest, maker, taker, TOKEN_A, o.tokenAmount, o.nativeNetGwei, uint64(feeGwei), true, false, 7
        );
        _fill(o, _signOrder(o), "");
        assertEq(token.balanceOfMap(maker), o.tokenAmount);
        assertEq(recipientT.balance, uint256(o.nativeNetGwei) * GWEI);
        assertEq(RFQ_A.balance, grossWei - uint256(o.nativeNetGwei) * GWEI);
        assertEq(rfq.accruedDeployerFeeWei(), feeGwei * GWEI);
        assertEq(token.balanceOfMap(RFQ_A), 0, "zero ERC-20 TVL");
        assertTrue(rfq.isNonceUsed(taker, 1));
    }

    function test_G1_Permit160AndFrontRunResilience() public {
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        bytes memory pd = _permitData(o.tokenAmount, block.timestamp + 600);
        assertEq(pd.length, 160);
        _fill(o, _signOrder(o), pd);
        assertEq(token.balanceOfMap(maker), o.tokenAmount);
        // Front-run: an observer lands the same permit first; the fill still succeeds.
        o.nonce = 2;
        pd = _permitData(o.tokenAmount, block.timestamp + 600);
        (uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) =
            abi.decode(pd, (uint256, uint256, uint8, bytes32, bytes32));
        vm.prank(address(0xf0f0));
        token.permit(taker, RFQ_A, value, deadline, v, r, s);
        _fill(o, _signOrder(o), pd);
        assertEq(token.balanceOfMap(maker), 2 * o.tokenAmount);
        // A permit that fails (bad signature) and leaves no allowance: the pull decides (0xA00F).
        o.nonce = 3;
        pd = abi.encode(o.tokenAmount, block.timestamp + 600, uint8(27), bytes32(uint256(1)), bytes32(uint256(2)));
        _expectFill(o, _signOrder(o), pd, 0xA00F);
    }

    function test_G1_MalformedPermitData() public {
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        bytes memory sig = _signOrder(o);
        bytes memory good = _permitData(o.tokenAmount, block.timestamp + 600);
        // Wrong lengths, including raw calldata injection attempts.
        _expectFill(o, sig, bytes.concat(good, hex"00"), 0xA013);
        _expectFill(o, sig, new bytes(159), 0xA013);
        _expectFill(o, sig, abi.encodeWithSelector(bytes4(0xd505accf), taker, maker, 1, 2, 3, 4, 5), 0xA013);
        // value < tokenAmount.
        _expectFill(o, sig, _permitData(o.tokenAmount - 1, block.timestamp + 600), 0xA013);
        // v that is not a uint8.
        _expectFill(o, sig, abi.encode(o.tokenAmount, block.timestamp, uint256(256), bytes32(0), bytes32(0)), 0xA013);
    }

    function test_G1_TokenReturnVariants() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        // USDT-style void return succeeds.
        token.setMode(1);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        _fill(o, _signOrder(o), "");
        assertEq(token.balanceOfMap(maker), o.tokenAmount);
        // false, non-canonical 2, and a 1-byte return: 0xA00F.
        uint256[3] memory bad = [uint256(3), 4, 5];
        for (uint256 i; i < 3; ++i) {
            token.setMode(bad[i]);
            o.nonce = 10 + i;
            _expectFill(o, _signOrder(o), "", 0xA00F);
        }
        // Fee on transfer and a decreasing sender balance: 0xA009.
        token.setMode(2);
        o.nonce = 20;
        _expectFill(o, _signOrder(o), "", 0xA009);
        token.setMode(7);
        o.nonce = 21;
        _expectFill(o, _signOrder(o), "", 0xA009);
        // balanceOf failing: 0xA008.
        token.setMode(8);
        o.nonce = 22;
        _expectFill(o, _signOrder(o), "", 0xA008);
    }

    function test_G1_FillerRulesAndValidation() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        bytes memory sig = _signOrder(o);
        (uint256 grossWei,) = _gross(o.nativeNetGwei);
        // Self-fill (taker == msg.sender): 0xA003.
        vm.deal(taker, 10 ether);
        vm.prank(taker);
        vm.expectRevert(_errR(0xA003));
        rfq.fillTokenToNative{value: grossWei}(o, sig, "");
        // Restricted maker: another filler 0xA003.
        vm.deal(address(0xf111), 10 ether);
        vm.prank(address(0xf111));
        vm.expectRevert(_errR(0xA003));
        rfq.fillTokenToNative{value: grossWei}(o, sig, "");
        // msg.value off by one wei: 0xA00A.
        vm.prank(maker);
        vm.expectRevert(_errR(0xA00A));
        rfq.fillTokenToNative{value: grossWei - 1}(o, sig, "");
        // Amount and address rules.
        ParnoteRfqRouter.TokenToNativeOrder memory b = _order();
        b.tokenAmount = 0;
        _expectFill(b, _signOrder(b), "", 0xA006);
        b = _order();
        b.nativeNetGwei = 0;
        _expectFill(b, _signOrder(b), "", 0xA006);
        b = _order();
        b.nativeNetGwei = type(uint64).max;
        vm.prank(maker);
        vm.expectRevert(_errR(0xA006));
        rfq.fillTokenToNative(b, _signOrder(b), "");
        b = _order();
        b.taker = address(0);
        _expectFill(b, sig, "", 0xA011);
        b = _order();
        b.recipient = address(0);
        _expectFill(b, _signOrder(b), "", 0xA011);
        address[3] memory badRecipients = [RFQ_A, P_ETH_A, TOKEN_A];
        for (uint256 i; i < 3; ++i) {
            b = _order();
            b.recipient = badRecipients[i];
            _expectFill(b, _signOrder(b), "", 0xA007);
        }
        address[4] memory badTokens = [address(0), P_ETH_A, RFQ_A, address(0xe0a)];
        for (uint256 i; i < 4; ++i) {
            b = _order();
            b.token = badTokens[i];
            _expectFill(b, _signOrder(b), "", 0xA008);
        }
        b = _order();
        b.poolArgsHash = bytes32(uint256(1));
        _expectFill(b, _signOrder(b), "", 0xA012);
        // Open order (maker == 0): any filler but the taker.
        b = _order();
        b.maker = address(0);
        bytes memory s2 = _signOrder(b);
        vm.deal(address(0xf222), 10 ether);
        vm.prank(address(0xf222));
        rfq.fillTokenToNative{value: grossWei}(b, s2, "");
        assertEq(token.balanceOfMap(address(0xf222)), b.tokenAmount);
        // A reverting native recipient: 0xA00E.
        b = _order();
        b.nonce = 99;
        b.recipient = address(new NativeSink());
        _expectFill(b, _signOrder(b), "", 0xA00E);
    }

    /// @dev EIP-1153 lock: re-entry through the token and through the native recipient reverts 0xA001.
    function test_G1_Reentrancy() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        token.setMode(6);
        token.setHook(RFQ_A, abi.encodeCall(rfq.cancelNonce, (5)));
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        _fill(o, _signOrder(o), "");
        assertFalse(token.hookOk());
        assertEq(token.hookRet(), _errR(0xA001));
        token.setMode(0);
        RfqReentryProbe p = new RfqReentryProbe();
        p.arm(RFQ_A, abi.encodeCall(rfq.sweepDeployerFee, ()));
        o.nonce = 2;
        o.recipient = address(p);
        _fill(o, _signOrder(o), "");
        assertEq(p.lastRevert(), _errR(0xA001));
    }

    // ------------------------------------------------------------ group 2: fillTokenToPool
    function _poolOrder(IParnotePool.TransactArgs memory pa)
        internal
        view
        returns (ParnoteRfqRouter.TokenToNativeOrder memory o)
    {
        o = _order();
        o.recipient = address(0);
        o.nativeNetGwei = pa.publicIn;
        o.poolArgsHash = keccak256(abi.encode(pa));
    }

    function test_G2_FillTokenToPool_RealProof() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        IParnotePool.TransactArgs memory pa = _args(fx, ".toPool.deposit");
        ParnoteRfqRouter.TokenToNativeOrder memory o = _poolOrder(pa);
        (uint256 grossWei, uint256 feeGwei) = _gross(o.nativeNetGwei);
        assertEq(feeGwei, _u(fx, ".toPool.fee"));
        vm.warp(_u(fx, ".toPool.deposit.ts"));
        o.deadline = uint64(block.timestamp + 600);
        bytes memory sig = _signOrder(o);
        vm.prank(maker);
        rfq.fillTokenToPool{value: grossWei}(o, sig, "", pa);
        assertEq(pEth.trackedTvlGwei(), pa.publicIn, "shielded note for the taker");
        assertEq(P_ETH_A.balance, uint256(pa.publicIn) * GWEI);
        assertEq(token.balanceOfMap(maker), o.tokenAmount);
        assertEq(RFQ_A.balance, feeGwei * GWEI);
        assertEq(rfq.accruedDeployerFeeWei(), feeGwei * GWEI);
    }

    function test_G2_FillTokenToPool_BindingAndMode() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        IParnotePool.TransactArgs memory pa = _args(fx, ".toPool.deposit");
        vm.warp(_u(fx, ".toPool.deposit.ts"));
        ParnoteRfqRouter.TokenToNativeOrder memory o = _poolOrder(pa);
        o.deadline = uint64(block.timestamp + 600);
        (uint256 grossWei,) = _gross(o.nativeNetGwei);
        bytes memory sig = _signOrder(o);
        // Substituted poolArgs: 0xA00B.
        IParnotePool.TransactArgs memory other = _args(fx, ".toPool.deposit");
        other.cm0 ^= 1;
        vm.prank(maker);
        vm.expectRevert(_errR(0xA00B));
        rfq.fillTokenToPool{value: grossWei}(o, sig, "", other);
        // publicIn != nativeNetGwei: 0xA012.
        ParnoteRfqRouter.TokenToNativeOrder memory b = _poolOrder(pa);
        b.nativeNetGwei = pa.publicIn + 1;
        (uint256 g2,) = _gross(b.nativeNetGwei);
        vm.prank(maker);
        vm.expectRevert(_errR(0xA012));
        rfq.fillTokenToPool{value: g2}(b, _signOrder(b), "", pa);
        // publicOut != 0: 0xA012.
        IParnotePool.TransactArgs memory po = _args(fx, ".toPool.deposit");
        po.publicOut = 1;
        b = _poolOrder(po);
        vm.prank(maker);
        vm.expectRevert(_errR(0xA012));
        rfq.fillTokenToPool{value: grossWei}(b, _signOrder(b), "", po);
        // recipient != 0 or poolArgsHash == 0: 0xA012.
        b = _poolOrder(pa);
        b.recipient = recipientT;
        vm.prank(maker);
        vm.expectRevert(_errR(0xA012));
        rfq.fillTokenToPool{value: grossWei}(b, _signOrder(b), "", pa);
        b = _poolOrder(pa);
        b.poolArgsHash = bytes32(0);
        vm.prank(maker);
        vm.expectRevert(_errR(0xA012));
        rfq.fillTokenToPool{value: grossWei}(b, _signOrder(b), "", pa);
        // The genuine fill still works afterwards.
        vm.prank(maker);
        rfq.fillTokenToPool{value: grossWei}(o, sig, "", pa);
    }

    // ------------------------------------------------------------ group 3: native/pool -> token
    function _fxQuote() internal view returns (ParnoteRfqRouter.NativeToTokenQuote memory q, uint256 makerSk) {
        makerSk = _u(fx, ".fromPool.makerSk");
        q.maker = vm.parseJsonAddress(fx, ".fromPool.quote.maker");
        q.taker = vm.parseJsonAddress(fx, ".fromPool.quote.taker");
        q.token = vm.parseJsonAddress(fx, ".fromPool.quote.token");
        q.tokenAmount = _u(fx, ".fromPool.quote.tokenAmount");
        q.nativeNetGwei = uint64(_u(fx, ".fromPool.quote.nativeNetGwei"));
        q.deadline = uint64(_u(fx, ".fromPool.quote.deadline"));
        q.nonce = _u(fx, ".fromPool.quote.nonce");
        q.integratorId = uint32(_u(fx, ".fromPool.quote.integratorId"));
    }

    /// @dev Memory structs alias on assignment; mutations go to an explicit copy.
    function _copyQ(ParnoteRfqRouter.NativeToTokenQuote memory q)
        internal
        pure
        returns (ParnoteRfqRouter.NativeToTokenQuote memory c)
    {
        c = abi.decode(abi.encode(q), (ParnoteRfqRouter.NativeToTokenQuote));
    }

    function _fromPoolDeposit() internal {
        IParnotePool.TransactArgs memory d = _args(fx, ".fromPool.deposit");
        vm.warp(_u(fx, ".fromPool.deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
    }

    function test_G3_FillPoolToToken_RealProofAndHijacks() public {
        (ParnoteRfqRouter.NativeToTokenQuote memory q, uint256 makerSk) = _fxQuote();
        assertEq(vm.addr(makerSk), q.maker, "JS maker address");
        bytes32 digest = rfq.hashNativeToTokenQuote(q);
        assertEq(digest, vm.parseJsonBytes32(fx, ".fromPool.digest"), "JS EIP-712 reference");
        assertEq(digest, _refQuoteDigest(q, block.chainid));
        bytes memory sig = _sign(makerSk, digest);
        token.mint(q.maker, q.tokenAmount);
        vm.prank(q.maker);
        token.approve(RFQ_A, type(uint256).max);
        _fromPoolDeposit();
        IParnotePool.TransactArgs memory w = _args(fx, ".fromPool.withdraw");
        address recipient = vm.parseJsonAddress(fx, ".fromPool.recipient");
        assertEq(w.adapterDataHash, keccak256(abi.encode(rfq.POOL_TO_TOKEN_TAG(), digest, recipient)));
        vm.warp(_u(fx, ".fromPool.withdraw.ts"));
        address relayer = address(0x7e1a7);
        // Hijack 1: the same proof and quote with a swapped recipient.
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA00B));
        rfq.fillPoolToToken(q, sig, relayer, w);
        // Hijack 2: an attacker's own quote (cheaper tokens) with the victim's proof.
        uint256 attackerSk = 0xa77ac4e7;
        ParnoteRfqRouter.NativeToTokenQuote memory aq = _copyQ(q);
        aq.maker = vm.addr(attackerSk);
        aq.tokenAmount = 1;
        bytes memory asig = _sign(attackerSk, _refQuoteDigest(aq, block.chainid));
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA00B));
        rfq.fillPoolToToken(aq, asig, recipient, w);
        // The copied proof cannot be landed at the pool directly (pool rule A-1).
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5007)));
        pEth.transact(w);
        // Argument rules.
        IParnotePool.TransactArgs memory b = _args(fx, ".fromPool.withdraw");
        b.publicOut -= 1;
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA00C));
        rfq.fillPoolToToken(q, sig, recipient, b);
        b = _args(fx, ".fromPool.withdraw");
        b.flags = 0;
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA012));
        rfq.fillPoolToToken(q, sig, recipient, b);
        b = _args(fx, ".fromPool.withdraw");
        b.recipient = relayer;
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA012));
        rfq.fillPoolToToken(q, sig, recipient, b);
        b = _args(fx, ".fromPool.withdraw");
        b.publicIn = 1;
        vm.prank(relayer);
        vm.expectRevert(_errR(0xA012));
        rfq.fillPoolToToken(q, sig, recipient, b);
        // The genuine relayed fill (quote.taker == 0 for relayer privacy).
        uint256 m0 = q.maker.balance;
        vm.prank(relayer);
        rfq.fillPoolToToken(q, sig, recipient, w);
        assertEq(token.balanceOfMap(recipient), q.tokenAmount);
        assertEq(q.maker.balance - m0, uint256(q.nativeNetGwei) * GWEI);
        assertEq(rfq.accruedDeployerFeeWei(), _u(fx, ".fromPool.fee") * GWEI);
        assertEq(RFQ_A.balance, _u(fx, ".fromPool.fee") * GWEI);
        assertEq(pEth.trackedTvlGwei(), 0);
        assertTrue(rfq.isNonceUsed(q.maker, q.nonce));
    }

    function test_G3_FillNativeToToken() public {
        uint256 msk = 0x5e11e4;
        ParnoteRfqRouter.NativeToTokenQuote memory q;
        q.maker = vm.addr(msk);
        q.token = TOKEN_A;
        q.tokenAmount = 999e6;
        q.nativeNetGwei = 300_000_000;
        q.deadline = uint64(block.timestamp + 60);
        q.nonce = 3;
        q.integratorId = 1;
        token.mint(q.maker, q.tokenAmount);
        vm.prank(q.maker);
        token.approve(RFQ_A, type(uint256).max);
        bytes memory sig = _sign(msk, _refQuoteDigest(q, block.chainid));
        (uint256 grossWei, uint256 feeGwei) = _gross(q.nativeNetGwei);
        address tk = address(0x7a7a);
        vm.deal(tk, 10 ether);
        // recipient rules.
        address[5] memory bad = [address(0), RFQ_A, P_ETH_A, q.maker, TOKEN_A];
        uint16[5] memory codes = [uint16(0xA011), 0xA007, 0xA007, 0xA007, 0xA007];
        for (uint256 i; i < 5; ++i) {
            vm.prank(tk);
            vm.expectRevert(_errR(codes[i]));
            rfq.fillNativeToToken{value: grossWei}(q, sig, bad[i]);
        }
        vm.prank(tk);
        vm.expectRevert(_errR(0xA00A));
        rfq.fillNativeToToken{value: grossWei + 1}(q, sig, tk);
        // Restricted taker.
        ParnoteRfqRouter.NativeToTokenQuote memory r = _copyQ(q);
        r.taker = address(0x7b7b);
        r.nonce = 4;
        bytes memory rsig = _sign(msk, _refQuoteDigest(r, block.chainid));
        vm.prank(tk);
        vm.expectRevert(_errR(0xA003));
        rfq.fillNativeToToken{value: grossWei}(r, rsig, tk);
        // Genuine fill.
        vm.prank(tk);
        rfq.fillNativeToToken{value: grossWei}(q, sig, tk);
        assertEq(token.balanceOfMap(tk), q.tokenAmount);
        assertEq(q.maker.balance, uint256(q.nativeNetGwei) * GWEI);
        assertEq(rfq.accruedDeployerFeeWei(), feeGwei * GWEI);
        // Replay: 0xA005.
        vm.prank(tk);
        vm.expectRevert(_errR(0xA005));
        rfq.fillNativeToToken{value: grossWei}(q, sig, tk);
    }

    function test_G3_UnsolicitedEthReverts() public {
        vm.deal(address(this), 1 ether);
        (bool ok, bytes memory ret) = RFQ_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(ret, _errR(0xA00D));
        vm.deal(P_ETH_A, 1 ether);
        vm.prank(P_ETH_A);
        (ok, ret) = RFQ_A.call{value: 1}("");
        assertFalse(ok);
        assertEq(ret, _errR(0xA00D));
    }

    // ------------------------------------------------------------ group 4: nonces, expiry, signatures
    function test_G4_CancelNonceReplayExpiry() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        o.nonce = 0x1234;
        bytes memory sig = _signOrder(o);
        // cancelNonce: unused succeeds, used reverts.
        vm.expectEmit(address(rfq));
        emit ParnoteRfqRouter.NonceCancelled(taker, 0x1234);
        vm.prank(taker);
        rfq.cancelNonce(0x1234);
        assertTrue(rfq.isNonceUsed(taker, 0x1234));
        assertFalse(rfq.isNonceUsed(taker, 0x1235));
        vm.prank(taker);
        vm.expectRevert(_errR(0xA005));
        rfq.cancelNonce(0x1234);
        _expectFill(o, sig, "", 0xA005);
        // Replay.
        o.nonce = 0x1235;
        sig = _signOrder(o);
        _fill(o, sig, "");
        _expectFill(o, sig, "", 0xA005);
        // Expiry: valid at the deadline, 0xA002 one second later.
        o.nonce = 0x1236;
        sig = _signOrder(o);
        vm.warp(o.deadline + 1);
        _expectFill(o, sig, "", 0xA002);
        vm.warp(o.deadline);
        _fill(o, sig, "");
    }

    function test_G4_SignatureForms() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TAKER_SK, _refOrderDigest(o, block.chainid));
        // High-S twin (same signer under raw ecrecover): 0xA004.
        bytes32 hs = bytes32(N_SECP - uint256(s));
        uint8 hv = v == 27 ? 28 : 27;
        assertEq(ecrecover(_refOrderDigest(o, block.chainid), hv, r, hs), taker);
        _expectFill(o, abi.encodePacked(r, hs, hv), "", 0xA004);
        // EIP-2098 64-byte compact form: 0xA004.
        bytes32 vs = bytes32(uint256(s) | (uint256(v - 27) << 255));
        _expectFill(o, abi.encodePacked(r, vs), "", 0xA004);
        // v in {0, 1}: 0xA004. A signature of another key: 0xA004.
        _expectFill(o, abi.encodePacked(r, s, v - 27), "", 0xA004);
        _expectFill(o, _sign(0xbad, _refOrderDigest(o, block.chainid)), "", 0xA004);
        // The genuine signature.
        _fill(o, abi.encodePacked(r, s, v), "");
    }

    /// @dev Domain separation: a signature for another chain id fails; the domain follows block.chainid.
    function test_G4_ChainIdDomainSeparation() public {
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        bytes memory sigMainnet = _sign(TAKER_SK, _refOrderDigest(o, 1));
        _expectFill(o, sigMainnet, "", 0xA004);
        bytes memory sigHere = _signOrder(o);
        vm.chainId(1);
        assertEq(rfq.domainSeparator(), _refDomain(1), "recomputed, never cached");
        _expectFill(o, sigHere, "", 0xA004);
        _fill(o, sigMainnet, "");
    }

    // ------------------------------------------------------------ group 5: sweepDeployerFee
    function testFuzz_G5_ExactFeeAccrual(uint64 net) public {
        net = uint64(bound(net, 1, 50e9));
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        o.nativeNetGwei = net;
        (uint256 grossWei, uint256 feeGwei) = _gross(net);
        vm.deal(maker, grossWei);
        _fill(o, _signOrder(o), "");
        assertEq(feeGwei, (uint256(net) * 5) / 10_000);
        assertEq(rfq.accruedDeployerFeeWei(), feeGwei * GWEI);
        assertEq(RFQ_A.balance, feeGwei * GWEI);
        assertEq(recipientT.balance, uint256(net) * GWEI);
    }

    function test_G5_SweepRules() public {
        address fr = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;
        vm.expectRevert(_errR(0xA010));
        rfq.sweepDeployerFee();
        vm.prank(taker);
        token.approve(RFQ_A, type(uint256).max);
        ParnoteRfqRouter.TokenToNativeOrder memory o = _order();
        _fill(o, _signOrder(o), "");
        (, uint256 feeGwei) = _gross(o.nativeNetGwei);
        // Force-fed native (SELFDESTRUCT and a raw balance bump) is never swept.
        vm.deal(address(this), 2 ether);
        new ForceSender{value: 1 ether}(payable(RFQ_A));
        vm.deal(RFQ_A, RFQ_A.balance + 0.5 ether);
        // A reverting recipient: 0xA00E, accrual restored.
        vm.etch(fr, address(new NativeSink()).code);
        vm.expectRevert(_errR(0xA00E));
        rfq.sweepDeployerFee();
        assertEq(rfq.accruedDeployerFeeWei(), feeGwei * GWEI);
        // A re-entrant recipient: the inner sweep reverts 0xA001 (CEI: accrual already zero).
        vm.etch(fr, address(new RfqReentryProbe()).code);
        RfqReentryProbe(payable(fr)).arm(RFQ_A, abi.encodeCall(rfq.sweepDeployerFee, ()));
        uint256 b0 = RFQ_A.balance;
        rfq.sweepDeployerFee();
        assertEq(RfqReentryProbe(payable(fr)).lastRevert(), _errR(0xA001));
        assertEq(fr.balance, feeGwei * GWEI);
        assertEq(RFQ_A.balance, b0 - feeGwei * GWEI);
        assertEq(RFQ_A.balance, 1.5 ether, "force-fed value stays");
        assertEq(rfq.accruedDeployerFeeWei(), 0);
        vm.expectRevert(_errR(0xA010));
        rfq.sweepDeployerFee();
    }

    // ------------------------------------------------------------ constructor
    function test_Constructor() public {
        vm.expectRevert(_errR(0xA011));
        new ParnoteRfqRouter(address(0));
        vm.expectRevert(_errR(0xA011));
        new ParnoteRfqRouter(address(0xc0de));
        ParnoteRfqRouter r = new ParnoteRfqRouter(P_ETH_A);
        assertEq(r.POOL(), P_ETH_A);
        assertEq(r.DEPLOYER_FEE_BPS(), 5);
        assertEq(r.POOL_TO_TOKEN_TAG(), keccak256("parnote-rfq-pool-to-token-v1"));
    }
}
