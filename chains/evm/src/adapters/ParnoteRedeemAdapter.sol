// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {ILUSDToken, ITroveManager, LiquityMainnet} from "../interfaces/ILiquity.sol";
import {TokenLib} from "../lib/TokenLib.sol";

/// @title ParnoteRedeemAdapter
/// @notice Stateless Ethereum L1 exit from LUSD into `P[ETH]` through Liquity v1
/// `TroveManager.redeemCollateral` (05-SPEC-EVM-LUSD-REDEEM-ADAPTER.md).
/// Zero persistent storage, 0 bps, no owner, no pause. The relayer earns the
/// ETH surplus above the signed `ethToPool`.
/// @dev Transient: slot 0 reentrancy lock, slot 1 EXPECT_ACTIVE_POOL. A
/// redeemed intent cannot be replayed: its P[ETH] deposit proof spends two
/// nullifiers and binds this adapter as depositor (pool rule A-2).
contract ParnoteRedeemAdapter {
    struct RedeemIntent {
        address owner;
        address refundRecipient;
        uint256 lusdIn;
        uint256 ethToPool;
        bytes32 ethTransactHash;
        uint256 maxFeePct;
        uint256 deadline;
    }

    struct RedeemHints {
        address firstRedemptionHint;
        address upperPartialRedemptionHint;
        address lowerPartialRedemptionHint;
        uint256 partialRedemptionHintNICR;
        uint256 maxIterations;
    }

    struct Sig {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    error RedeemError(uint16 code);

    event RedeemedToPool(
        address indexed owner, uint256 lusdBurned, uint256 ethToPool, uint256 relayerSurplusWei, address indexed relayer
    );

    uint256 internal constant GWEI = 1_000_000_000;
    uint256 internal constant SECP_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 internal constant MIN_MAX_FEE_PCT = 5e15; // 0.5% (Liquity REDEMPTION_FEE_FLOOR)
    uint256 internal constant MAX_MAX_FEE_PCT = 1e18;

    bytes32 public constant REDEEM_INTENT_TYPEHASH = keccak256(
        "RedeemIntent(address owner,address refundRecipient,uint256 lusdIn,uint256 ethToPool,bytes32 ethTransactHash,uint256 maxFeePct,uint256 deadline)"
    );
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("ParnoteRedeemAdapter");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    uint16 internal constant E_EXPIRED = 0x9001;
    uint16 internal constant E_INTENT = 0x9002;
    uint16 internal constant E_SIGNATURE = 0x9003;
    uint16 internal constant E_TRANSACT_HASH = 0x9004;
    uint16 internal constant E_INCOMPLETE = 0x9005;
    uint16 internal constant E_INSUFFICIENT_ETH = 0x9006;
    uint16 internal constant E_UNEXPECTED_ETHER = 0x9007;
    uint16 internal constant E_RELAYER_PAYOUT = 0x9008;
    uint16 internal constant E_REENTRANCY = 0x9009;
    uint16 internal constant E_CONFIG = 0x900A;

    address public immutable P_ETH;
    address public immutable LUSD;
    address public immutable TROVE_MANAGER;
    address public immutable ACTIVE_POOL;
    address public immutable STABILITY_POOL;
    address public immutable BORROWER_OPERATIONS;
    uint256 internal immutable CACHED_CHAIN_ID;
    bytes32 internal immutable CACHED_DOMAIN_SEPARATOR;

    /// @dev Reverts 0x900A unless all four addresses have code and are pairwise
    /// distinct, LUSD reports 18 decimals and names `troveManager` as its
    /// TroveManager, `troveManager.activePool()` (when the getter answers) is
    /// `activePool`, and, on chain id 1, all addresses are the canonical Liquity
    /// v1 / P[ETH] deployment values.
    constructor(address pEth, address lusd, address troveManager, address activePool) {
        if (
            pEth.code.length == 0 || lusd.code.length == 0 || troveManager.code.length == 0
                || activePool.code.length == 0 || pEth == lusd || pEth == troveManager || pEth == activePool
                || lusd == troveManager || lusd == activePool || troveManager == activePool
        ) revert RedeemError(E_CONFIG);
        {
            (bool ok, bytes memory ret) =
                troveManager.staticcall(abi.encodeWithSelector(ITroveManager.activePool.selector));
            if (ok && ret.length >= 32 && abi.decode(ret, (uint256)) != uint160(activePool)) {
                revert RedeemError(E_CONFIG);
            }
        }
        if (
            _word(lusd, ILUSDToken.decimals.selector) != 18
                || _word(lusd, ILUSDToken.troveManagerAddress.selector) != uint160(troveManager)
        ) revert RedeemError(E_CONFIG);
        if (
            block.chainid == 1
                && (lusd != LiquityMainnet.LUSD
                    || troveManager != LiquityMainnet.TROVE_MANAGER
                    || activePool != LiquityMainnet.ACTIVE_POOL)
        ) revert RedeemError(E_CONFIG);
        P_ETH = pEth;
        LUSD = lusd;
        TROVE_MANAGER = troveManager;
        ACTIVE_POOL = activePool;
        STABILITY_POOL = address(uint160(_word(lusd, ILUSDToken.stabilityPoolAddress.selector)));
        BORROWER_OPERATIONS = address(uint160(_word(lusd, ILUSDToken.borrowerOperationsAddress.selector)));
        CACHED_CHAIN_ID = block.chainid;
        CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    /// @dev Constructor-time getter read; any failure or an over-wide value reverts 0x900A.
    function _word(address target, bytes4 selector) private view returns (uint256 w) {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSelector(selector));
        if (!ok || ret.length < 32) revert RedeemError(E_CONFIG);
        w = abi.decode(ret, (uint256));
        if (w >> 160 != 0) revert RedeemError(E_CONFIG);
    }

    // ------------------------------------------------------------ EIP-712
    function _buildDomainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @notice The EIP-712 domain separator for the current chain id.
    function domainSeparator() public view returns (bytes32) {
        return block.chainid == CACHED_CHAIN_ID ? CACHED_DOMAIN_SEPARATOR : _buildDomainSeparator();
    }

    /// @notice EIP-5267 domain description.
    function eip712Domain()
        external
        view
        returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        )
    {
        return (hex"0f", "ParnoteRedeemAdapter", "1", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    /// @notice The EIP-712 digest an owner signs for `intent`.
    function intentDigest(RedeemIntent calldata intent) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                REDEEM_INTENT_TYPEHASH,
                intent.owner,
                intent.refundRecipient,
                intent.lusdIn,
                intent.ethToPool,
                intent.ethTransactHash,
                intent.maxFeePct,
                intent.deadline
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    // ------------------------------------------------------------ redeem
    /// @notice Burns `intent.lusdIn` through Liquity, deposits exactly
    /// `intent.ethToPool` wei into P[ETH] with `ethArgs`, refunds any
    /// MIN_NET_DEBT-truncated LUSD to `intent.refundRecipient`, and pays the
    /// ETH surplus to the relayer (`msg.sender`).
    function redeemToPool(
        RedeemIntent calldata intent,
        Sig calldata intentSig,
        Sig calldata permitSig,
        RedeemHints calldata hints,
        IParnotePool.TransactArgs calldata ethArgs
    ) external {
        // 1. Lock.
        {
            uint256 l;
            assembly ("memory-safe") {
                l := tload(0)
            }
            if (l != 0) revert RedeemError(E_REENTRANCY);
            assembly ("memory-safe") {
                tstore(0, 1)
            }
        }
        // 2. Deadline.
        if (block.timestamp > intent.deadline) revert RedeemError(E_EXPIRED);
        // 3. Intent and canonical P[ETH] deposit-only profile.
        _checkIntent(intent, ethArgs);
        // 4. Transact hash.
        if (keccak256(abi.encode(ethArgs)) != intent.ethTransactHash) revert RedeemError(E_TRANSACT_HASH);
        // 5. EIP-712 signature (low-S, v in {27, 28}).
        if (
            (intentSig.v != 27 && intentSig.v != 28) || uint256(intentSig.s) > SECP_HALF_N
                || !_recoverIs(intentDigest(intent), intentSig, intent.owner)
        ) revert RedeemError(E_SIGNATURE);
        // 6. Tolerant permit.
        if (permitSig.r != bytes32(0)) {
            try ILUSDToken(LUSD)
                .permit(
                    intent.owner, address(this), intent.lusdIn, intent.deadline, permitSig.v, permitSig.r, permitSig.s
                ) {}
                catch {}
        }
        // 7. Pull with an exact delta.
        uint256 lusdBalBefore = _lusdBalance();
        if (!TokenLib.tryTransferFrom(LUSD, intent.owner, address(this), intent.lusdIn)) {
            revert RedeemError(E_INCOMPLETE);
        }
        {
            uint256 afterBal = _lusdBalance();
            if (afterBal < lusdBalBefore || afterBal - lusdBalBefore != intent.lusdIn) {
                revert RedeemError(E_INCOMPLETE);
            }
        }
        // 8..9. Redeem; ETH arrives from ActivePool only inside this window.
        uint256 ethBalBefore = address(this).balance;
        assembly ("memory-safe") {
            tstore(1, 1)
        }
        ITroveManager(TROVE_MANAGER)
            .redeemCollateral(
                intent.lusdIn,
                hints.firstRedemptionHint,
                hints.upperPartialRedemptionHint,
                hints.lowerPartialRedemptionHint,
                hints.partialRedemptionHintNICR,
                hints.maxIterations,
                intent.maxFeePct
            );
        assembly ("memory-safe") {
            tstore(1, 0)
        }
        // 10. Unburned LUSD (MIN_NET_DEBT truncation) is refunded or rejected.
        uint256 unburned;
        {
            uint256 lusdBalAfter = _lusdBalance();
            if (lusdBalAfter < lusdBalBefore || lusdBalAfter > lusdBalBefore + intent.lusdIn) {
                revert RedeemError(E_INCOMPLETE);
            }
            unburned = lusdBalAfter - lusdBalBefore;
            if (unburned != 0) {
                if (
                    intent.refundRecipient == address(0)
                        || !TokenLib.tryTransfer(LUSD, intent.refundRecipient, unburned, gasleft())
                ) revert RedeemError(E_INCOMPLETE);
                if (_lusdBalance() != lusdBalBefore) revert RedeemError(E_INCOMPLETE);
            }
        }
        // 11. ETH delta.
        uint256 ethReceived = address(this).balance - ethBalBefore;
        if (ethReceived < intent.ethToPool) revert RedeemError(E_INSUFFICIENT_ETH);
        // 12. Deposit exactly ethToPool (this adapter is the bound depositor).
        IParnotePool(P_ETH).transact{value: intent.ethToPool}(ethArgs);
        // 13. Relayer surplus.
        uint256 surplus = ethReceived - intent.ethToPool;
        if (surplus != 0) {
            bool ok;
            assembly ("memory-safe") {
                ok := call(gas(), caller(), surplus, 0, 0, 0, 0)
            }
            if (!ok) revert RedeemError(E_RELAYER_PAYOUT);
        }
        // 14. Event; 15. unlock.
        emit RedeemedToPool(intent.owner, intent.lusdIn - unburned, intent.ethToPool, surplus, msg.sender);
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    /// @notice Accepts ETH only from Liquity ActivePool during redeemCollateral; else 0x9007.
    receive() external payable {
        uint256 expect;
        assembly ("memory-safe") {
            expect := tload(1)
        }
        if (msg.sender != ACTIVE_POOL || expect != 1) revert RedeemError(E_UNEXPECTED_ETHER);
    }

    // ------------------------------------------------------------ internals
    function _checkIntent(RedeemIntent calldata intent, IParnotePool.TransactArgs calldata ethArgs) internal view {
        address rr = intent.refundRecipient;
        if (
            intent.owner == address(0) || intent.owner == address(this)
                || (rr != address(0)
                    && (rr == LUSD
                        || rr == TROVE_MANAGER
                        || rr == STABILITY_POOL
                        || rr == BORROWER_OPERATIONS
                        || rr == P_ETH
                        || rr == address(this))) || intent.lusdIn == 0 || intent.ethToPool == 0
                || intent.ethToPool % GWEI != 0 || intent.maxFeePct < MIN_MAX_FEE_PCT
                || intent.maxFeePct > MAX_MAX_FEE_PCT || uint256(ethArgs.publicIn) * GWEI != intent.ethToPool
                || ethArgs.publicOut != 0 || ethArgs.fee != 0 || ethArgs.flags != 0
                || ethArgs.adapterDataHash != bytes32(0) || ethArgs.recipient != address(0)
        ) revert RedeemError(E_INTENT);
    }

    function _recoverIs(bytes32 digest, Sig calldata sig, address expected) internal view returns (bool ok) {
        uint8 v = sig.v;
        bytes32 r = sig.r;
        bytes32 s = sig.s;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, digest)
            mstore(add(m, 0x20), v)
            mstore(add(m, 0x40), r)
            mstore(add(m, 0x60), s)
            mstore(0x00, 0)
            let success := staticcall(gas(), 0x01, m, 0x80, 0x00, 0x20)
            let rec := mload(0x00)
            ok := and(and(success, eq(returndatasize(), 0x20)), and(iszero(iszero(rec)), eq(rec, expected)))
        }
    }

    function _lusdBalance() internal view returns (uint256 bal) {
        bool ok;
        (ok, bal) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok) revert RedeemError(E_INCOMPLETE);
    }
}
