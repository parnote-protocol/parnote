// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {DeployerFeeConfig} from "../config/DeployerFeeConfig.sol";
import {TokenLib} from "../lib/TokenLib.sol";

/// @title ParnoteRfqRouter
/// @notice Stateless maker RFQ / delivery-versus-payment router
/// (06-SPEC-EVM-RFQ-ROUTER.md): one transaction swaps an exact-transfer ERC-20
/// against the host chain's native asset or its shielded pool `POOL`, with a
/// flat 5 bps gwei-aligned deployer fee on the native leg. Zero ERC-20 TVL
/// (every token moves `from -> to` directly), zero wrapped-native dependency,
/// no owner, no admin, no pause; identical CREATE2 bytecode on every chain.
/// @dev Storage: slot 0 nonceBitmap, slot 1 accruedDeployerFeeWei.
/// Transient: 0 reentrancy lock, 1 EXPECT_POOL, 2 POOL_RECEIVED_WEI.
/// Signers are EOAs (ecrecover, 65-byte low-S signatures); ERC-1271 is a non-goal.
contract ParnoteRfqRouter {
    /// @notice Signed by the taker (ERC-20 owner); filled by the maker with msg.value.
    struct TokenToNativeOrder {
        address taker;
        address maker;
        address recipient;
        address token;
        uint256 tokenAmount;
        uint64 nativeNetGwei;
        bytes32 poolArgsHash;
        uint64 deadline;
        uint256 nonce;
        uint32 integratorId;
    }

    /// @notice Signed by the maker (ERC-20 owner); filled by the taker with msg.value or from POOL.
    struct NativeToTokenQuote {
        address maker;
        address taker;
        address token;
        uint256 tokenAmount;
        uint64 nativeNetGwei;
        uint64 deadline;
        uint256 nonce;
        uint32 integratorId;
    }

    error RfqError(uint16 code);

    event RfqFilled(
        bytes32 indexed orderHash,
        address indexed maker,
        address indexed taker,
        address token,
        uint256 tokenAmount,
        uint64 nativeNetGwei,
        uint64 deployerFeeGwei,
        bool tokenToNative,
        bool usesPool,
        uint32 integratorId
    );
    event NonceCancelled(address indexed signer, uint256 indexed nonce);
    event DeployerFeeSwept(uint256 amountWei);

    // ------------------------------------------------------------ constants
    uint256 internal constant GWEI = 1_000_000_000;
    /// @notice Hard cap of DEPLOYER_FEE_BPS (2.00%).
    uint16 public constant MAX_DEPLOYER_FEE_BPS = 200;
    /// @notice Deployer fee on the native leg in basis points (canonical build: 5).
    uint16 public constant DEPLOYER_FEE_BPS = DeployerFeeConfig.DEPLOYER_FEE_BPS;
    /// @notice Deployer fee recipient; fees are accrued and swept, never pushed during a fill.
    address public constant DEPLOYER_FEE_RECIPIENT = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;
    /// @notice Domain tag of the fillPoolToToken adapter binding.
    bytes32 public constant POOL_TO_TOKEN_TAG = keccak256("parnote-rfq-pool-to-token-v1");

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant TOKEN_TO_NATIVE_TYPEHASH = keccak256(
        "TokenToNativeOrder(address taker,address maker,address recipient,address token,uint256 tokenAmount,uint64 nativeNetGwei,bytes32 poolArgsHash,uint64 deadline,uint256 nonce,uint32 integratorId)"
    );
    bytes32 public constant NATIVE_TO_TOKEN_TYPEHASH = keccak256(
        "NativeToTokenQuote(address maker,address taker,address token,uint256 tokenAmount,uint64 nativeNetGwei,uint64 deadline,uint256 nonce,uint32 integratorId)"
    );
    bytes32 internal constant NAME_HASH = keccak256("ParnoteRfqRouter");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    /// @dev secp256k1 n / 2 (EIP-2 low-S bound).
    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // Error codes (Section 5.5).
    uint16 internal constant E_REENTRANCY = 0xA001;
    uint16 internal constant E_EXPIRED = 0xA002;
    uint16 internal constant E_UNAUTHORIZED_FILLER = 0xA003;
    uint16 internal constant E_BAD_SIGNATURE = 0xA004;
    uint16 internal constant E_NONCE_USED = 0xA005;
    uint16 internal constant E_BAD_AMOUNT = 0xA006;
    uint16 internal constant E_BAD_RECIPIENT = 0xA007;
    uint16 internal constant E_BAD_TOKEN = 0xA008;
    uint16 internal constant E_EXACT_TRANSFER = 0xA009;
    uint16 internal constant E_BAD_MSG_VALUE = 0xA00A;
    uint16 internal constant E_POOL_BINDING = 0xA00B;
    uint16 internal constant E_POOL_OUTPUT = 0xA00C;
    uint16 internal constant E_UNEXPECTED_ETH = 0xA00D;
    uint16 internal constant E_NATIVE_TRANSFER = 0xA00E;
    uint16 internal constant E_TOKEN_TRANSFER = 0xA00F;
    uint16 internal constant E_NOTHING_TO_SWEEP = 0xA010;
    uint16 internal constant E_ZERO_ADDRESS = 0xA011;
    uint16 internal constant E_MODE = 0xA012;
    uint16 internal constant E_PERMIT_DATA = 0xA013;

    /// @notice The canonical native shielded pool (identical on every chain).
    address public immutable POOL;

    // ------------------------------------------------------------ storage
    /// @notice Shared maker/taker nonce space: word = nonce >> 8, bit = nonce & 0xff.
    mapping(address signer => mapping(uint256 word => uint256 bits)) public nonceBitmap; // slot 0
    /// @notice Accrued, unswept native deployer fee in wei (<= address(this).balance).
    uint256 public accruedDeployerFeeWei; // slot 1

    /// @dev Reads neither msg.sender nor block.chainid, so the init code and the
    /// CREATE2 address are identical on every chain. A bad pool reverts 0xA011;
    /// a bad fee configuration reverts 0xA007.
    constructor(address pool) {
        if (pool == address(0) || pool.code.length == 0) revert RfqError(E_ZERO_ADDRESS);
        address r = DEPLOYER_FEE_RECIPIENT;
        if (
            DEPLOYER_FEE_BPS > MAX_DEPLOYER_FEE_BPS || r == address(0) || uint160(r) <= 0xffff || r == pool
                || r == address(this)
        ) revert RfqError(E_BAD_RECIPIENT);
        POOL = pool;
    }

    // ------------------------------------------------------------ lock
    function _lock() internal {
        uint256 l;
        assembly ("memory-safe") {
            l := tload(0)
        }
        if (l != 0) revert RfqError(E_REENTRANCY);
        assembly ("memory-safe") {
            tstore(0, 1)
        }
    }

    function _unlock() internal {
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    // ------------------------------------------------------------ fills
    /// @notice The maker fills a taker-signed order: `tokenAmount` moves taker -> maker
    /// and exactly `nativeNetGwei` gwei go to `order.recipient`; msg.value pays net + fee.
    function fillTokenToNative(TokenToNativeOrder calldata order, bytes calldata sig, bytes calldata permitData)
        external
        payable
    {
        _lock();
        _checkOrder(order);
        if (order.poolArgsHash != bytes32(0)) revert RfqError(E_MODE);
        address recipient = order.recipient;
        if (recipient == address(0)) revert RfqError(E_ZERO_ADDRESS);
        if (recipient == address(this) || recipient == POOL || recipient == order.token) {
            revert RfqError(E_BAD_RECIPIENT);
        }
        (bytes32 digest, uint256 netWei, uint256 feeGwei) = _takerLegs(order, sig, permitData);
        emit RfqFilled(
            digest,
            msg.sender,
            order.taker,
            order.token,
            order.tokenAmount,
            order.nativeNetGwei,
            uint64(feeGwei),
            true,
            false,
            order.integratorId
        );
        _sendNative(recipient, netWei);
        _unlock();
    }

    /// @notice As fillTokenToNative, but the native leg is a POOL deposit with the
    /// taker-bound `poolArgs` (keccak256(abi.encode(poolArgs)) == order.poolArgsHash).
    function fillTokenToPool(
        TokenToNativeOrder calldata order,
        bytes calldata sig,
        bytes calldata permitData,
        IParnotePool.TransactArgs calldata poolArgs
    ) external payable {
        _lock();
        _checkOrder(order);
        if (order.recipient != address(0) || order.poolArgsHash == bytes32(0)) revert RfqError(E_MODE);
        if (keccak256(abi.encode(poolArgs)) != order.poolArgsHash) revert RfqError(E_POOL_BINDING);
        if (poolArgs.publicIn != order.nativeNetGwei || poolArgs.publicOut != 0 || poolArgs.flags & 0xFC != 0) {
            revert RfqError(E_MODE);
        }
        _checkPoolFeeRecipient(poolArgs.feeRecipient, poolArgs.fee);
        (bytes32 digest, uint256 netWei, uint256 feeGwei) = _takerLegs(order, sig, permitData);
        emit RfqFilled(
            digest,
            msg.sender,
            order.taker,
            order.token,
            order.tokenAmount,
            order.nativeNetGwei,
            uint64(feeGwei),
            true,
            true,
            order.integratorId
        );
        IParnotePool(POOL).transact{value: netWei}(poolArgs);
        _unlock();
    }

    /// @notice The taker fills a maker-signed quote with msg.value: `tokenAmount` moves
    /// maker -> `recipient` and exactly `nativeNetGwei` gwei go to the maker.
    function fillNativeToToken(NativeToTokenQuote calldata quote, bytes calldata sig, address recipient)
        external
        payable
    {
        _lock();
        (bytes32 digest, uint256 netWei, uint256 grossGwei, uint256 feeGwei) = _checkQuote(quote, sig, recipient);
        if (msg.value != grossGwei * GWEI) revert RfqError(E_BAD_MSG_VALUE);
        _makerLegs(quote, recipient, digest, netWei, feeGwei, false);
        _unlock();
    }

    /// @notice The taker fills a maker-signed quote from POOL: a shielded withdrawal to
    /// this router of exactly the gross amount, bound to (quote digest, recipient)
    /// through adapterDataHash and executable only by this router (pool rule A-1).
    function fillPoolToToken(
        NativeToTokenQuote calldata quote,
        bytes calldata sig,
        address recipient,
        IParnotePool.TransactArgs calldata poolArgs
    ) external {
        _lock();
        (bytes32 digest, uint256 netWei, uint256 grossGwei, uint256 feeGwei) = _checkQuote(quote, sig, recipient);
        if (poolArgs.publicIn != 0) revert RfqError(E_MODE);
        if (poolArgs.publicOut != grossGwei) revert RfqError(E_POOL_OUTPUT);
        if (poolArgs.recipient != address(this) || poolArgs.flags & 0xFC != 0 || poolArgs.flags & 0x02 == 0) {
            revert RfqError(E_MODE);
        }
        _checkPoolFeeRecipient(poolArgs.feeRecipient, poolArgs.fee);
        if (poolArgs.adapterDataHash != keccak256(abi.encode(POOL_TO_TOKEN_TAG, digest, recipient))) {
            revert RfqError(E_POOL_BINDING);
        }
        assembly ("memory-safe") {
            tstore(1, 1)
            tstore(2, 0)
        }
        IParnotePool(POOL).transact(poolArgs);
        uint256 received;
        assembly ("memory-safe") {
            tstore(1, 0)
            received := tload(2)
            tstore(2, 0)
        }
        if (received != grossGwei * GWEI) revert RfqError(E_POOL_OUTPUT);
        _makerLegs(quote, recipient, digest, netWei, feeGwei, true);
        _unlock();
    }

    /// @notice Burns one nonce of msg.sender (orders and quotes share the space).
    function cancelNonce(uint256 nonce) external {
        _lock();
        _useNonce(msg.sender, nonce);
        emit NonceCancelled(msg.sender, nonce);
        _unlock();
    }

    /// @notice Permissionless sweep of the accrued fee (never the balance) to DEPLOYER_FEE_RECIPIENT.
    function sweepDeployerFee() external {
        _lock();
        uint256 amount = accruedDeployerFeeWei;
        if (amount == 0) revert RfqError(E_NOTHING_TO_SWEEP);
        accruedDeployerFeeWei = 0;
        emit DeployerFeeSwept(amount);
        _sendNative(DEPLOYER_FEE_RECIPIENT, amount);
        _unlock();
    }

    /// @notice Accepts native value only from POOL inside fillPoolToToken; anything else reverts 0xA00D.
    receive() external payable {
        uint256 locked;
        uint256 expect;
        assembly ("memory-safe") {
            locked := tload(0)
            expect := tload(1)
        }
        if (msg.sender != POOL || locked != 1 || expect != 1) revert RfqError(E_UNEXPECTED_ETH);
        assembly ("memory-safe") {
            tstore(2, add(tload(2), callvalue()))
        }
    }

    // ------------------------------------------------------------ views
    function isNonceUsed(address signer, uint256 nonce) external view returns (bool) {
        return nonceBitmap[signer][nonce >> 8] & (1 << (nonce & 0xff)) != 0;
    }

    /// @notice EIP-712 domain separator, recomputed from block.chainid and address(this) (fork-safe).
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function hashTokenToNativeOrder(TokenToNativeOrder calldata order) external view returns (bytes32) {
        return _orderDigest(order);
    }

    function hashNativeToTokenQuote(NativeToTokenQuote calldata quote) external view returns (bytes32) {
        return _quoteDigest(quote);
    }

    // ------------------------------------------------------------ internals
    /// @dev Section 5.2 step 2.
    function _checkOrder(TokenToNativeOrder calldata order) internal view {
        if (block.timestamp > order.deadline) revert RfqError(E_EXPIRED);
        if (order.taker == address(0)) revert RfqError(E_ZERO_ADDRESS);
        if (order.taker == msg.sender || (order.maker != address(0) && order.maker != msg.sender)) {
            revert RfqError(E_UNAUTHORIZED_FILLER);
        }
        if (order.tokenAmount == 0) revert RfqError(E_BAD_AMOUNT);
        _validateToken(order.token);
    }

    /// @dev Section 5.2 steps 4 to 8: msg.value, taker signature, nonce, permit, exact pull, fee accrual.
    function _takerLegs(TokenToNativeOrder calldata order, bytes calldata sig, bytes calldata permitData)
        internal
        returns (bytes32 digest, uint256 netWei, uint256 feeGwei)
    {
        uint256 grossGwei;
        (netWei, grossGwei, feeGwei) = _feeMath(order.nativeNetGwei);
        if (msg.value != grossGwei * GWEI) revert RfqError(E_BAD_MSG_VALUE);
        digest = _orderDigest(order);
        _verify(digest, sig, order.taker);
        _useNonce(order.taker, order.nonce);
        _tryPermit(order.token, order.taker, order.tokenAmount, permitData);
        _safeTransferFromExact(order.token, order.taker, msg.sender, order.tokenAmount);
        accruedDeployerFeeWei += feeGwei * GWEI;
    }

    /// @dev Section 5.3 steps 2 to 4.
    function _checkQuote(NativeToTokenQuote calldata quote, bytes calldata sig, address recipient)
        internal
        returns (bytes32 digest, uint256 netWei, uint256 grossGwei, uint256 feeGwei)
    {
        if (block.timestamp > quote.deadline) revert RfqError(E_EXPIRED);
        if (quote.maker == address(0)) revert RfqError(E_ZERO_ADDRESS);
        if (quote.taker != address(0) && quote.taker != msg.sender) revert RfqError(E_UNAUTHORIZED_FILLER);
        if (recipient == address(0)) revert RfqError(E_ZERO_ADDRESS);
        if (recipient == address(this) || recipient == POOL || recipient == quote.maker || recipient == quote.token) {
            revert RfqError(E_BAD_RECIPIENT);
        }
        if (quote.tokenAmount == 0) revert RfqError(E_BAD_AMOUNT);
        _validateToken(quote.token);
        (netWei, grossGwei, feeGwei) = _feeMath(quote.nativeNetGwei);
        digest = _quoteDigest(quote);
        _verify(digest, sig, quote.maker);
        _useNonce(quote.maker, quote.nonce);
    }

    /// @dev Section 5.3 steps 6 to 9: exact pull maker -> recipient, fee accrual, event, maker payment.
    function _makerLegs(
        NativeToTokenQuote calldata quote,
        address recipient,
        bytes32 digest,
        uint256 netWei,
        uint256 feeGwei,
        bool usesPool
    ) internal {
        _safeTransferFromExact(quote.token, quote.maker, recipient, quote.tokenAmount);
        accruedDeployerFeeWei += feeGwei * GWEI;
        emit RfqFilled(
            digest,
            quote.maker,
            msg.sender,
            quote.token,
            quote.tokenAmount,
            quote.nativeNetGwei,
            uint64(feeGwei),
            false,
            usesPool,
            quote.integratorId
        );
        _sendNative(quote.maker, netWei);
    }

    /// @dev Section 2: gwei-aligned fee on the native leg, widened to uint256; reverts 0xA006.
    function _feeMath(uint64 nativeNetGwei) internal pure returns (uint256 netWei, uint256 grossGwei, uint256 feeGwei) {
        if (nativeNetGwei == 0) revert RfqError(E_BAD_AMOUNT);
        feeGwei = (uint256(nativeNetGwei) * DEPLOYER_FEE_BPS) / 10_000;
        grossGwei = uint256(nativeNetGwei) + feeGwei;
        if (grossGwei > type(uint64).max) revert RfqError(E_BAD_AMOUNT);
        netWei = uint256(nativeNetGwei) * GWEI;
    }

    function _orderDigest(TokenToNativeOrder calldata o) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                TOKEN_TO_NATIVE_TYPEHASH,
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
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _quoteDigest(NativeToTokenQuote calldata q) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                NATIVE_TO_TOKEN_TYPEHASH,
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
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @dev 65-byte r || s || v, v in {27, 28}, low-S; reverts 0xA004 unless ecrecover == signer != 0.
    function _verify(bytes32 digest, bytes calldata sig, address signer) internal pure {
        if (sig.length != 65) revert RfqError(E_BAD_SIGNATURE);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if ((v != 27 && v != 28) || uint256(s) > HALF_N) revert RfqError(E_BAD_SIGNATURE);
        address rec = ecrecover(digest, v, r, s);
        if (rec == address(0) || rec != signer) revert RfqError(E_BAD_SIGNATURE);
    }

    /// @dev Test-and-set of one nonce bit; reverts 0xA005 if already used.
    function _useNonce(address signer, uint256 nonce) internal {
        uint256 mask = 1 << (nonce & 0xff);
        uint256 word = nonceBitmap[signer][nonce >> 8];
        if (word & mask != 0) revert RfqError(E_NONCE_USED);
        nonceBitmap[signer][nonce >> 8] = word | mask;
    }

    /// @dev A relayer fee of a router-submitted transact may not be paid to this
    /// router or to POOL, nor to address(0) when fee > 0; else 0xA007 (checked before
    /// any token or native transfer, so the pool's own address(0) refusal is never reached).
    function _checkPoolFeeRecipient(address fr, uint64 fee) internal view {
        if (fr == address(this) || fr == POOL || (fr == address(0) && fee != 0)) revert RfqError(E_BAD_RECIPIENT);
    }

    /// @dev TokenLib.validateToken: not zero, POOL or this router, and has code; else 0xA008.
    function _validateToken(address token) internal view {
        if (token == address(0) || token == POOL || token == address(this) || token.code.length == 0) {
            revert RfqError(E_BAD_TOKEN);
        }
    }

    /// @dev TokenLib.safeBalanceOf: balanceOf with >= 32 bytes of return data; else 0xA008.
    function _balanceOf(address token, address account) internal view returns (uint256 bal) {
        bool ok;
        (ok, bal) = TokenLib.tryBalanceOf(token, account);
        if (!ok) revert RfqError(E_BAD_TOKEN);
    }

    /// @dev TokenLib.safeTransferFromExact: transferFrom with empty or canonical-true return
    /// (0xA00F), then exact sender and receiver balance deltas (0xA009). `from != to` always holds.
    function _safeTransferFromExact(address token, address from, address to, uint256 amount) internal {
        uint256 senderBefore = _balanceOf(token, from);
        uint256 recvBefore = _balanceOf(token, to);
        if (!TokenLib.tryTransferFrom(token, from, to, amount)) revert RfqError(E_TOKEN_TRANSFER);
        uint256 senderAfter = _balanceOf(token, from);
        uint256 recvAfter = _balanceOf(token, to);
        if (
            senderBefore < senderAfter || senderBefore - senderAfter != amount || recvAfter < recvBefore
                || recvAfter - recvBefore != amount
        ) revert RfqError(E_EXACT_TRANSFER);
    }

    /// @dev TokenLib.tryPermit: empty permitData is a no-op; otherwise exactly 160 bytes
    /// abi.encode(value, deadline, v, r, s) with value >= minValue and v < 256 (else 0xA013).
    /// The EIP-2612 call is rebuilt with the hardcoded selector 0xd505accf, owner and
    /// spender = this router; its result and return data are ignored, so a front-run
    /// permit cannot block the fill. The exact pull that follows is the sole arbiter.
    function _tryPermit(address token, address owner, uint256 minValue, bytes calldata permitData) internal {
        if (permitData.length == 0) return;
        if (permitData.length != 160) revert RfqError(E_PERMIT_DATA);
        uint256 value;
        uint256 v;
        assembly ("memory-safe") {
            value := calldataload(permitData.offset)
            v := calldataload(add(permitData.offset, 64))
        }
        if (value < minValue || v > 0xff) revert RfqError(E_PERMIT_DATA);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, shl(224, 0xd505accf))
            mstore(add(m, 0x04), and(owner, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(m, 0x24), address())
            mstore(add(m, 0x44), value)
            calldatacopy(add(m, 0x64), add(permitData.offset, 32), 128) // deadline, v, r, s
            pop(call(gas(), token, 0, m, 0xe4, 0, 0))
        }
    }

    /// @dev Zero-returndata-copy native transfer forwarding all gas; reverts 0xA00E on failure.
    function _sendNative(address to, uint256 amountWei) internal {
        bool ok;
        assembly ("memory-safe") {
            ok := call(gas(), to, amountWei, 0, 0, 0, 0)
        }
        if (!ok) revert RfqError(E_NATIVE_TRANSFER);
    }
}
