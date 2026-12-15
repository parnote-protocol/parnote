// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";

/// @title ParnoteBond
/// @notice Maker bond registry in native ETH for Ethereum L1 and Base L2, one
/// shared bytecode (03-SPEC-EVM-BOND.md). Funded only from `P[ETH]`,
/// released to the cold authority only after an on-chain unbonding delay.
/// Strictly 0 bps: no fee of any kind, no slashing, no owner, no pause.
/// Every uint64 supported-assets bitmask is accepted (bit 7 = ethereum:LUSD).
/// @dev Storage: slot 0 `bonds` (four words at keccak256(bondId . 0) + 0..3),
/// slot 1 `totalBondedGwei`. Transient: 0 lock, 1 EXPECT_POOL, 2 POOL_RECEIVED_WEI.
contract ParnoteBond {
    uint256 internal constant GWEI = 1_000_000_000;
    /// @dev ASCII tags, left-aligned: "parnote-bond-evm-v1" (19 B), "parnote-bond-fund-evm-v1" (24 B).
    uint256 private constant BOND_ID_TAG = 0x7061726e6f74652d626f6e642d65766d2d763100000000000000000000000000;
    uint256 private constant BOND_FUND_TAG = 0x7061726e6f74652d626f6e642d66756e642d65766d2d76310000000000000000;
    uint256 internal constant UNBONDING_DELAY_MAINNET_S = 604_800;
    uint256 internal constant UNBONDING_DELAY_TESTNET_S = 600;

    uint256 internal constant B_NONE = 0;
    uint256 internal constant B_UNFUNDED = 1;
    uint256 internal constant B_ACTIVE = 2;
    uint256 internal constant B_UNLOCKING = 3;

    uint16 internal constant E_EXISTS = 0x1008;
    uint16 internal constant E_STATE = 0x1009;
    uint16 internal constant E_AMOUNT = 0x100A;
    uint16 internal constant E_AUTHORITY = 0x100B;
    uint16 internal constant E_ONION = 0x100C;
    uint16 internal constant E_ALIAS = 0x100E;
    uint16 internal constant E_TRANSACT_ARGS = 0x100F;
    uint16 internal constant E_VAULT_MISMATCH = 0x1010;
    uint16 internal constant E_UNBONDING = 0x1011;
    uint16 internal constant E_OVERFLOW = 0x1012;
    uint16 internal constant E_UNEXPECTED_ETHER = 0x1013;
    uint16 internal constant E_PAYOUT = 0x1014;
    uint16 internal constant E_REENTRANCY = 0x1015;

    error BondError(uint16 code);

    event BondCreated(
        bytes32 indexed bondId,
        address indexed coldAuthority,
        bytes32 indexed hotPubkey,
        bytes16 salt,
        uint64 bondedGwei,
        bytes32 onionV3Pubkey,
        uint64 supportedAssetsBitmask
    );
    event BondFunded(bytes32 indexed bondId, uint64 bondedGwei, uint40 fundedAt);
    event BondClosedUnfunded(bytes32 indexed bondId);
    event DescriptorUpdated(
        bytes32 indexed bondId, bytes32 onionV3Pubkey, uint64 supportedAssetsBitmask, uint64 descriptorRev
    );
    event HotKeyRotated(bytes32 indexed bondId, bytes32 indexed hotPubkey, uint64 descriptorRev);
    event UnlockRequested(bytes32 indexed bondId, uint40 unlockRequestedAt);
    event UnlockCancelled(bytes32 indexed bondId, uint40 fundedAt);
    event BondWithdrawn(bytes32 indexed bondId, address destination, uint64 bondedGwei);

    /// @dev w0: [0,8) state, [8,72) bonded_gwei, [72,232) cold_authority.
    /// w1: [0,40) funded_at, [40,80) unlock_requested_at, [80,120) descriptor_updated_at,
    /// [120,184) descriptor_rev, [184,248) supported_assets_bitmask.
    struct Bond {
        uint256 w0;
        uint256 w1;
        bytes32 hotPubkey;
        bytes32 onionV3Pubkey;
    }

    mapping(bytes32 bondId => Bond) internal _bonds; // slot 0
    /// @notice Sum of bonded_gwei over Active and Unlocking bonds.
    uint64 public totalBondedGwei; // slot 1

    /// @notice The P[ETH] pool.
    address public immutable POOL;

    /// @dev Reads no msg.sender and writes no storage. Reverts 0x100E unless
    /// `pool` is outside the precompile range, is not this contract and has code.
    constructor(address pool) {
        if (uint160(pool) <= 0xffff || pool == address(this) || pool.code.length == 0) revert BondError(E_ALIAS);
        POOL = pool;
    }

    // ------------------------------------------------------------ lock
    function _lock() internal {
        uint256 l;
        assembly ("memory-safe") {
            l := tload(0)
        }
        if (l != 0) revert BondError(E_REENTRANCY);
        assembly ("memory-safe") {
            tstore(0, 1)
        }
    }

    function _unlock() internal {
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    // ------------------------------------------------------------ helpers
    function _bondId(address cold, bytes16 salt) internal view returns (bytes32 id) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, BOND_ID_TAG)
            mstore(add(m, 19), chainid())
            mstore(add(m, 51), shl(96, address()))
            mstore(add(m, 71), shl(96, cold))
            mstore(add(m, 91), salt)
            if iszero(staticcall(gas(), 0x02, m, 107, 0x00, 0x20)) { revert(0, 0) }
            id := mload(0x00)
        }
    }

    function _adapterDataHash(bytes32 bondId, uint256 bonded, address cold, bytes32 hot)
        internal
        view
        returns (bytes32 h)
    {
        address pool = POOL;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, BOND_FUND_TAG)
            mstore(add(m, 24), chainid())
            mstore(add(m, 56), shl(96, address()))
            mstore(add(m, 76), shl(96, pool))
            mstore(add(m, 96), bondId)
            mstore(add(m, 128), shl(192, bonded))
            mstore(add(m, 136), shl(96, cold))
            mstore(add(m, 156), hot)
            if iszero(staticcall(gas(), 0x02, m, 188, 0x00, 0x20)) { revert(0, 0) }
            h := mload(0x00)
        }
    }

    function _delay() internal view returns (uint256) {
        return (block.chainid == 11_155_111 || block.chainid == 84_532)
            ? UNBONDING_DELAY_TESTNET_S
            : UNBONDING_DELAY_MAINNET_S;
    }

    /// @dev Loads w0 and requires a cold-authority caller; reverts 0x1009 for None first.
    function _cold(bytes32 bondId) internal view returns (uint256 w0) {
        w0 = _bonds[bondId].w0;
        if (w0 & 0xff == B_NONE) revert BondError(E_STATE);
        if (msg.sender != address(uint160(w0 >> 72))) revert BondError(E_AUTHORITY);
    }

    function _isAlias(address a) internal view returns (bool) {
        return a == address(0) || a == address(this) || a == POOL;
    }

    /// @dev descriptor_rev + 1 (0x1012 on overflow) and descriptor_updated_at = now.
    function _bumpDescriptor(uint256 w1) internal view returns (uint256, uint64 rev) {
        uint256 r = uint64(w1 >> 120) + uint256(1);
        if (r > type(uint64).max) revert BondError(E_OVERFLOW);
        rev = uint64(r);
        w1 = (w1 & ~(uint256(type(uint40).max) << 80) & ~(uint256(type(uint64).max) << 120)) | (block.timestamp << 80)
            | (r << 120);
        return (w1, rev);
    }

    /// @dev Requires Unlocking, cold caller and elapsed delay; deletes the bond and debits the total.
    function _withdrawCommon(bytes32 bondId) internal returns (uint256 bonded) {
        uint256 w0 = _cold(bondId);
        if (w0 & 0xff != B_UNLOCKING) revert BondError(E_STATE);
        uint256 w1 = _bonds[bondId].w1;
        if (block.timestamp < uint256(uint40(w1 >> 40)) + _delay()) revert BondError(E_UNBONDING);
        bonded = uint64(w0 >> 8);
        delete _bonds[bondId];
        totalBondedGwei = uint64(uint256(totalBondedGwei) - bonded);
    }

    // ------------------------------------------------------------ functions
    /// @notice Creates an Unfunded bond owned by msg.sender (cold authority).
    function createBond(
        uint64 bondedGwei,
        bytes16 salt,
        bytes32 hotPubkey,
        bytes32 onionV3Pubkey,
        uint64 supportedAssetsBitmask
    ) external returns (bytes32 bondId) {
        _lock();
        if (bondedGwei < MIN_BOND_GWEI() || bondedGwei % MIN_BOND_GWEI() != 0) revert BondError(E_AMOUNT);
        if (hotPubkey == bytes32(0)) revert BondError(E_AUTHORITY);
        if (onionV3Pubkey == bytes32(0)) revert BondError(E_ONION);
        bondId = _bondId(msg.sender, salt);
        Bond storage b = _bonds[bondId];
        if (b.w0 & 0xff != B_NONE) revert BondError(E_EXISTS);
        b.w0 = B_UNFUNDED | (uint256(bondedGwei) << 8) | (uint256(uint160(msg.sender)) << 72);
        b.w1 = (uint256(1) << 120) | (uint256(supportedAssetsBitmask) << 184);
        b.hotPubkey = hotPubkey;
        b.onionV3Pubkey = onionV3Pubkey;
        emit BondCreated(bondId, msg.sender, hotPubkey, salt, bondedGwei, onionV3Pubkey, supportedAssetsBitmask);
        _unlock();
    }

    /// @notice Permissionless funding through an adapter-bound P[ETH] withdrawal of exactly bonded_gwei.
    function fundBondFromPool(bytes32 bondId, IParnotePool.TransactArgs calldata args) external {
        _lock();
        Bond storage b = _bonds[bondId];
        uint256 w0 = b.w0;
        if (w0 & 0xff != B_UNFUNDED) revert BondError(E_STATE);
        uint256 bonded = uint64(w0 >> 8);
        if (args.publicIn != 0 || args.publicOut != bonded || args.flags & 0xFC != 0 || args.recipient != address(this))
        {
            revert BondError(E_TRANSACT_ARGS);
        }
        if (args.feeRecipient == address(this) || args.feeRecipient == POOL) revert BondError(E_ALIAS);
        IParnotePool.TransactArgs memory a = args;
        a.flags = (args.flags & 0x01) | 0x02;
        a.adapterDataHash = _adapterDataHash(bondId, bonded, address(uint160(w0 >> 72)), b.hotPubkey);
        {
            uint256 total = uint256(totalBondedGwei) + bonded;
            if (total > type(uint64).max) revert BondError(E_OVERFLOW);
            totalBondedGwei = uint64(total);
        }
        b.w0 = (w0 & ~uint256(0xff)) | B_ACTIVE;
        b.w1 = (b.w1 & ~uint256(type(uint40).max) & ~(uint256(type(uint40).max) << 80)) | block.timestamp
            | (block.timestamp << 80);
        emit BondFunded(bondId, uint64(bonded), uint40(block.timestamp));
        assembly ("memory-safe") {
            tstore(1, 1)
            tstore(2, 0)
        }
        IParnotePool(POOL).transact(a);
        uint256 received;
        assembly ("memory-safe") {
            tstore(1, 0)
            received := tload(2)
            tstore(2, 0)
        }
        if (received != bonded * GWEI) revert BondError(E_VAULT_MISMATCH);
        _unlock();
    }

    /// @notice Deletes an Unfunded bond (cold only). No ETH moves.
    function closeUnfunded(bytes32 bondId) external {
        _lock();
        uint256 w0 = _bonds[bondId].w0;
        if (w0 & 0xff != B_UNFUNDED) revert BondError(E_STATE);
        if (msg.sender != address(uint160(w0 >> 72))) revert BondError(E_AUTHORITY);
        delete _bonds[bondId];
        emit BondClosedUnfunded(bondId);
        _unlock();
    }

    /// @notice Updates the endpoint key and bitmask (Unfunded or Active, cold only). Any bitmask is accepted.
    function updateDescriptor(bytes32 bondId, bytes32 onionV3Pubkey, uint64 supportedAssetsBitmask) external {
        _lock();
        uint256 w0 = _cold(bondId);
        uint256 st = w0 & 0xff;
        if (st != B_UNFUNDED && st != B_ACTIVE) revert BondError(E_STATE);
        if (onionV3Pubkey == bytes32(0)) revert BondError(E_ONION);
        Bond storage b = _bonds[bondId];
        (uint256 w1, uint64 rev) = _bumpDescriptor(b.w1);
        b.w1 = (w1 & ~(uint256(type(uint64).max) << 184)) | (uint256(supportedAssetsBitmask) << 184);
        b.onionV3Pubkey = onionV3Pubkey;
        emit DescriptorUpdated(bondId, onionV3Pubkey, supportedAssetsBitmask, rev);
        _unlock();
    }

    /// @notice Rotates the hot key (Unfunded or Active, cold only).
    function rotateHotKey(bytes32 bondId, bytes32 newHotPubkey) external {
        _lock();
        uint256 w0 = _cold(bondId);
        uint256 st = w0 & 0xff;
        if (st != B_UNFUNDED && st != B_ACTIVE) revert BondError(E_STATE);
        Bond storage b = _bonds[bondId];
        if (newHotPubkey == bytes32(0) || newHotPubkey == b.hotPubkey) revert BondError(E_AUTHORITY);
        (uint256 w1, uint64 rev) = _bumpDescriptor(b.w1);
        b.w1 = w1;
        b.hotPubkey = newHotPubkey;
        emit HotKeyRotated(bondId, newHotPubkey, rev);
        _unlock();
    }

    /// @notice Active -> Unlocking (cold only).
    function requestUnlock(bytes32 bondId) external {
        _lock();
        uint256 w0 = _cold(bondId);
        if (w0 & 0xff != B_ACTIVE) revert BondError(E_STATE);
        Bond storage b = _bonds[bondId];
        b.w0 = (w0 & ~uint256(0xff)) | B_UNLOCKING;
        b.w1 = (b.w1 & ~(uint256(type(uint40).max) << 40)) | (block.timestamp << 40);
        emit UnlockRequested(bondId, uint40(block.timestamp));
        _unlock();
    }

    /// @notice Unlocking -> Active (cold only); resets funded_at to now.
    function cancelUnlock(bytes32 bondId) external {
        _lock();
        uint256 w0 = _cold(bondId);
        if (w0 & 0xff != B_UNLOCKING) revert BondError(E_STATE);
        Bond storage b = _bonds[bondId];
        b.w0 = (w0 & ~uint256(0xff)) | B_ACTIVE;
        b.w1 = (b.w1 & ~uint256(type(uint80).max)) | block.timestamp;
        emit UnlockCancelled(bondId, uint40(block.timestamp));
        _unlock();
    }

    /// @notice Pays exactly bonded_gwei * 10^9 wei to `exitRecipient` after the delay (cold only).
    function withdrawPublic(bytes32 bondId, address exitRecipient) external {
        _lock();
        uint256 bonded = _withdrawCommon(bondId);
        if (_isAlias(exitRecipient)) revert BondError(E_ALIAS);
        emit BondWithdrawn(bondId, exitRecipient, uint64(bonded));
        bool ok;
        uint256 amount = bonded * GWEI;
        assembly ("memory-safe") {
            ok := call(gas(), exitRecipient, amount, 0, 0, 0, 0)
        }
        if (!ok) revert BondError(E_PAYOUT);
        _unlock();
    }

    /// @notice Deposits exactly bonded_gwei into P[ETH] after the delay (cold only); the bond is the depositor.
    function withdrawToPool(bytes32 bondId, IParnotePool.TransactArgs calldata args) external {
        _lock();
        uint256 bonded = _withdrawCommon(bondId);
        if (
            args.publicIn != bonded || args.publicOut != 0 || args.flags & 0xFE != 0
                || args.adapterDataHash != bytes32(0)
        ) revert BondError(E_TRANSACT_ARGS);
        if (args.feeRecipient == address(this) || args.feeRecipient == POOL) revert BondError(E_ALIAS);
        emit BondWithdrawn(bondId, address(0), uint64(bonded));
        IParnotePool(POOL).transact{value: bonded * GWEI}(args);
        _unlock();
    }

    /// @notice Accepts ETH only from POOL during fundBondFromPool; anything else reverts 0x1013.
    receive() external payable {
        uint256 expect;
        assembly ("memory-safe") {
            expect := tload(1)
        }
        if (msg.sender != POOL || expect != 1) revert BondError(E_UNEXPECTED_ETHER);
        assembly ("memory-safe") {
            tstore(2, add(tload(2), callvalue()))
        }
    }

    // ------------------------------------------------------------ views
    function getBond(bytes32 bondId)
        external
        view
        returns (
            uint8 state,
            uint64 bondedGwei,
            address coldAuthority,
            bytes32 hotPubkey,
            bytes32 onionV3Pubkey,
            uint64 supportedAssetsBitmask,
            uint64 descriptorRev,
            uint40 fundedAt,
            uint40 unlockRequestedAt,
            uint40 descriptorUpdatedAt
        )
    {
        Bond storage b = _bonds[bondId];
        uint256 w0 = b.w0;
        uint256 w1 = b.w1;
        return (
            uint8(w0),
            uint64(w0 >> 8),
            address(uint160(w0 >> 72)),
            b.hotPubkey,
            b.onionV3Pubkey,
            uint64(w1 >> 184),
            uint64(w1 >> 120),
            uint40(w1),
            uint40(w1 >> 40),
            uint40(w1 >> 80)
        );
    }

    function bondIdOf(address coldAuthority, bytes16 salt) external view returns (bytes32) {
        return _bondId(coldAuthority, salt);
    }

    /// @notice The Section 8 adapter hash of an existing bond (zero for None).
    function adapterDataHashOf(bytes32 bondId) external view returns (bytes32) {
        Bond storage b = _bonds[bondId];
        uint256 w0 = b.w0;
        if (w0 & 0xff == B_NONE) return bytes32(0);
        return _adapterDataHash(bondId, uint64(w0 >> 8), address(uint160(w0 >> 72)), b.hotPubkey);
    }

    function unbondingDelayS() external view returns (uint40) {
        return uint40(_delay());
    }

    function withdrawableAt(bytes32 bondId) external view returns (uint40) {
        Bond storage b = _bonds[bondId];
        if (b.w0 & 0xff != B_UNLOCKING) return 0;
        return uint40(uint256(uint40(b.w1 >> 40)) + _delay());
    }

    /// @notice 0.01 ETH: bond floor and rounding step, in gwei.
    function MIN_BOND_GWEI() public pure returns (uint64) {
        return 10_000_000;
    }
}
