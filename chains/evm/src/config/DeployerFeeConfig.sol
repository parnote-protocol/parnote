// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title DeployerFeeConfig
/// @notice Compile-time deployer-fee configuration of the EVM swap escrows
/// (02-SPEC-EVM-ESCROW-SECP256K1.md Sections 2.1 and 3.1). Identical on every
/// chain, so the escrow bytecode and address stay identical too.
/// @dev DEVNET_TEST_ONLY recipient: `address(uint160(uint256(keccak256(
/// "parnote-evm-deployer-fee-recipient-devnet-test-only-v1"))))`. Nobody holds
/// its key, so a swept test fee is burned. The maintainer MUST replace it with
/// the final recipient before the escrows are frozen; every change alters the
/// escrow init code, address and runtime code hash, which CI pins.
library DeployerFeeConfig {
    /// @notice Canonical deployer fee in basis points (`0..=200`).
    uint16 internal constant DEPLOYER_FEE_BPS = 5;
    /// @notice Upper bound of `DEPLOYER_FEE_BPS`.
    uint16 internal constant MAX_DEPLOYER_FEE_BPS = 200;
    /// @notice The fee recipient (DEVNET_TEST_ONLY placeholder, see above).
    address internal constant DEPLOYER_FEE_RECIPIENT = 0x0D4570216d6ee123098a4ce39975bEBE53F281d0;
}
