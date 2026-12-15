// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {PoolCore} from "./PoolCore.sol";

/// @title ParnotePool
/// @notice `P[ETH]`: the native ETH Parnote shielded pool for Ethereum L1 and
/// Base L2, one shared bytecode (01-SPEC-EVM-POOL.md). One pool unit is one
/// gwei. 0 bps forever. No owner, no admin, no pause, no upgrade path, no
/// `receive()` and no `fallback()`. Zero ERC-20 code.
contract ParnotePool is PoolCore {
    /// @notice TVL ramp: 10 ETH at deploy to 1,000 ETH after 90 days, then uncapped.
    uint256 internal constant TVL_START_GWEI = 10_000_000_000;
    uint256 internal constant TVL_END_GWEI = 1_000_000_000_000;

    /// @dev No constructor argument, no msg.sender read: identical runtime code on every chain.
    constructor() PoolCore() {}

    /// @notice Executes one shielded transaction (Section 7). `msg.value` MUST equal `publicIn * 10^9`.
    function transact(IParnotePool.TransactArgs calldata args)
        external
        payable
        returns (uint64 leafIndex, uint256 newRoot)
    {
        _lock();
        (leafIndex, newRoot) = _transactUnlocked(args);
        _unlock();
    }

    function _pull(uint256 amountBaseUnits) internal view override returns (uint256 balanceAfter) {
        if (msg.value != amountBaseUnits) revert PoolError(E_VALUE);
        return address(this).balance;
    }

    function _poolBalance() internal view override returns (uint256) {
        return address(this).balance;
    }

    /// @dev Forwards all gas and copies no return data (defeats return-data bombs).
    function _push(address to, uint256 amountBaseUnits, uint16 errCode) internal override {
        bool ok;
        assembly ("memory-safe") {
            ok := call(gas(), to, amountBaseUnits, 0, 0, 0, 0)
        }
        if (!ok) revert PoolError(errCode);
    }

    function _tvlStart() internal pure override returns (uint256) {
        return TVL_START_GWEI;
    }

    function _tvlEnd() internal pure override returns (uint256) {
        return TVL_END_GWEI;
    }
}
