// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title IParnotePool
/// @notice ABI of the Parnote EVM shielded pools (01-SPEC-EVM-POOL.md Section 6).
/// `ParnotePool` (native ETH) and `ParnotePoolLUSD` (LUSD) share this ABI and
/// the 4-byte `transact` selector; only `ParnotePool.transact` is payable.
interface IParnotePool {
    /// @notice One `transact` call. Amounts are pool units (gwei, or 10^-9 LUSD).
    struct TransactArgs {
        uint256[8] proof; // [negA.x, negA.y, B.x_im, B.x_re, B.y_im, B.y_re, C.x, C.y]
        uint256 root;
        uint256 nf0;
        uint256 nf1;
        uint256 cm0;
        uint256 cm1;
        uint64 publicIn;
        uint64 publicOut;
        uint64 fee;
        uint16 rootIndex;
        uint8 flags;
        address recipient;
        address feeRecipient;
        bytes32 adapterDataHash;
        bytes ct; // exactly 178 bytes: ct_0[89] || ct_1[89]
    }

    error PoolError(uint16 code);

    event Transact(
        uint64 leafIndex,
        bool inserted,
        uint256 nf0,
        uint256 nf1,
        uint256 cm0,
        uint256 cm1,
        uint256 newRoot,
        uint64 publicIn,
        uint64 publicOut,
        uint64 fee,
        bytes32 syncAccumulator,
        bytes ct
    );

    function transact(TransactArgs calldata args) external payable returns (uint64 leafIndex, uint256 newRoot);

    function currentRoot() external view returns (uint256);
    function roots(uint256 index) external view returns (uint256);
    function rootHead() external view returns (uint16);
    function lastRootTs() external view returns (uint40);
    function nextLeafIndex() external view returns (uint40);
    function trackedTvlGwei() external view returns (uint64);
    function deployTs() external view returns (uint40);
    function tvlCapGwei() external view returns (uint64);
    function nullifierSpent(uint256 nf) external view returns (bool);
    function filledSubtrees(uint256 level) external view returns (uint256);
    function syncAccumulator() external view returns (bytes32);
    function poseidon2(uint256 a, uint256 b) external pure returns (uint256);
    function computeExtHash(TransactArgs calldata args, address caller) external view returns (uint256);
    function vkSha256() external pure returns (bytes32);
}

/// @title IParnotePoolLUSD
/// @notice Extra entry point of the Ethereum L1 LUSD pool (01-SPEC-EVM-POOL.md Section 19).
interface IParnotePoolLUSD {
    function LUSD() external view returns (address);

    function transactWithPermit(
        IParnotePool.TransactArgs calldata args,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (uint64 leafIndex, uint256 newRoot);
}
