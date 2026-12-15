// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title TokenLib
/// @notice Narrow low-level ERC-20 helpers with exact return-data checks.
/// @dev Every helper reports failure as `false` instead of reverting, so the
/// caller translates it into its own typed error (`PoolError`, `EscrowError`,
/// `RedeemError`). A call succeeds only if it did not revert and the return
/// data is either empty or at least 32 bytes whose first word is exactly 1.
/// The token MUST have code; every caller pins a token whose code length was
/// checked at construction. No return data is copied beyond the first word,
/// and only when it exists.
library TokenLib {
    /// @notice `token.transfer(to, amount)` forwarding `gasLimit` gas.
    function tryTransfer(address token, address to, uint256 amount, uint256 gasLimit) internal returns (bool ok) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, shl(224, 0xa9059cbb))
            mstore(add(m, 0x04), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(m, 0x24), amount)
            ok := call(gasLimit, token, 0, m, 0x44, 0x00, 0x20)
            // ok && (rds == 0 || (rds >= 32 && word == 1))
            ok := and(ok, or(iszero(returndatasize()), and(gt(returndatasize(), 0x1f), eq(mload(0x00), 1))))
        }
    }

    /// @notice `token.transferFrom(from, to, amount)` forwarding all gas.
    function tryTransferFrom(address token, address from, address to, uint256 amount) internal returns (bool ok) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, shl(224, 0x23b872dd))
            mstore(add(m, 0x04), and(from, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(m, 0x24), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(m, 0x44), amount)
            ok := call(gas(), token, 0, m, 0x64, 0x00, 0x20)
            ok := and(ok, or(iszero(returndatasize()), and(gt(returndatasize(), 0x1f), eq(mload(0x00), 1))))
        }
    }

    /// @notice `token.approve(spender, amount)` forwarding all gas.
    function tryApprove(address token, address spender, uint256 amount) internal returns (bool ok) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, shl(224, 0x095ea7b3))
            mstore(add(m, 0x04), and(spender, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(m, 0x24), amount)
            ok := call(gas(), token, 0, m, 0x44, 0x00, 0x20)
            ok := and(ok, or(iszero(returndatasize()), and(gt(returndatasize(), 0x1f), eq(mload(0x00), 1))))
        }
    }

    /// @notice `token.balanceOf(who)`; `ok` is false unless the call succeeded with
    /// >= 32 bytes, and `bal` is 0 whenever `ok` is false.
    function tryBalanceOf(address token, address who) internal view returns (bool ok, uint256 bal) {
        assembly ("memory-safe") {
            mstore(0x00, shl(224, 0x70a08231))
            mstore(0x04, and(who, 0xffffffffffffffffffffffffffffffffffffffff))
            ok := staticcall(gas(), token, 0x00, 0x24, 0x00, 0x20)
            ok := and(ok, gt(returndatasize(), 0x1f))
            bal := mul(ok, mload(0x00))
        }
    }
}
