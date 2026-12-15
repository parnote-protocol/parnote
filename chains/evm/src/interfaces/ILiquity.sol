// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title ILUSDToken
/// @notice The subset of Liquity v1 `LUSDToken` used by Parnote (ERC-20,
/// EIP-2612 `permit`, and the three immutable Liquity core addresses that
/// `LUSDToken._requireValidRecipient` rejects).
interface ILUSDToken {
    function decimals() external view returns (uint8);
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function permit(address owner, address spender, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external;
    function troveManagerAddress() external view returns (address);
    function stabilityPoolAddress() external view returns (address);
    function borrowerOperationsAddress() external view returns (address);
}

/// @title ITroveManager
/// @notice The Liquity v1 `TroveManager.redeemCollateral` entry point and its
/// public `activePool` getter (checked once by the redeem adapter constructor).
interface ITroveManager {
    function activePool() external view returns (address);

    function redeemCollateral(
        uint256 lusdAmount,
        address firstRedemptionHint,
        address upperPartialRedemptionHint,
        address lowerPartialRedemptionHint,
        uint256 partialRedemptionHintNICR,
        uint256 maxIterations,
        uint256 maxFee
    ) external;
}

/// @title LiquityMainnet
/// @notice Canonical Liquity v1 Ethereum mainnet addresses (chain id 1).
library LiquityMainnet {
    address internal constant LUSD = 0x5f98805A4E8be255a32880FDeC7F6728C6568bA0;
    address internal constant TROVE_MANAGER = 0xA39739EF8b0231DbFA0DcdA07d7e29faAbCf4bb2;
    address internal constant STABILITY_POOL = 0x66017D22b0f8556afDd19FC67041899Eb65a21bb;
    address internal constant BORROWER_OPERATIONS = 0x24179CD81c9e782A4096035f7eC97fB8B783e007;
    address internal constant ACTIVE_POOL = 0xDf9Eb223bAFBE5c5271415C75aeCD68C21fE3D7F;
}
