// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {ILUSDToken, LiquityMainnet} from "../interfaces/ILiquity.sol";
import {TokenLib} from "../lib/TokenLib.sol";
import {PoolCore} from "./PoolCore.sol";

/// @title ParnotePoolLUSD
/// @notice `P[LUSD]`: the Ethereum L1 LUSD Parnote shielded pool
/// (01-SPEC-EVM-POOL.md Section 19). Same circuit, same verifying key and
/// same `transact` selector as `P[ETH]`. One pool unit is 10^9 LUSD base
/// units (10^-9 LUSD). 0 bps forever. Non-payable; no `receive()` and no
/// `fallback()`. Not deployed on Base L2.
contract ParnotePoolLUSD is PoolCore {
    /// @notice TVL ramp: 25,000 LUSD at deploy to 2,500,000 LUSD after 90 days, then uncapped.
    uint256 internal constant LUSD_TVL_START = 25_000 * 1_000_000_000;
    uint256 internal constant LUSD_TVL_END = 2_500_000 * 1_000_000_000;

    /// @notice The pinned LUSD token (mainnet `0x5f98805A4E8be255a32880FDeC7F6728C6568bA0` on chain id 1).
    address public immutable LUSD;

    /// @dev Reverts `PoolError(0x5015)` unless `lusd` has code, reports 18
    /// decimals and, on chain id 1, is the canonical Liquity v1 LUSD.
    constructor(address lusd) PoolCore() {
        if (lusd.code.length == 0) revert PoolError(E_CONFIG);
        (bool ok, bytes memory ret) = lusd.staticcall(abi.encodeCall(ILUSDToken.decimals, ()));
        if (!ok || ret.length < 32 || abi.decode(ret, (uint256)) != 18) revert PoolError(E_CONFIG);
        if (block.chainid == 1 && lusd != LiquityMainnet.LUSD) revert PoolError(E_CONFIG);
        LUSD = lusd;
    }

    /// @notice Executes one shielded transaction. A deposit pulls `publicIn * 10^9`
    /// LUSD from `msg.sender`, which MUST have approved this pool.
    function transact(IParnotePool.TransactArgs calldata args) external returns (uint64 leafIndex, uint256 newRoot) {
        _lock();
        (leafIndex, newRoot) = _transactUnlocked(args);
        _unlock();
    }

    /// @notice Deposit with an EIP-2612 permit signed by `msg.sender`. The permit
    /// call is tolerant: a front-run (already consumed) permit does not block
    /// the deposit if the allowance is in place.
    function transactWithPermit(
        IParnotePool.TransactArgs calldata args,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (uint64 leafIndex, uint256 newRoot) {
        _lock();
        if (args.publicIn == 0) revert PoolError(E_VALUE);
        try ILUSDToken(LUSD).permit(msg.sender, address(this), uint256(args.publicIn) * GWEI, deadline, v, r, s) {}
            catch {}
        (leafIndex, newRoot) = _transactUnlocked(args);
        _unlock();
    }

    /// @dev Always pulls from `msg.sender`, never from a caller-supplied address.
    /// The post-transfer balance serves both the exact-delta check and the
    /// step-13 solvency check. A failed `transferFrom` reverts 0x5004
    /// (the deposit value was not delivered); a wrong delta reverts 0x5011.
    function _pull(uint256 amountBaseUnits) internal override returns (uint256 balanceAfter) {
        (bool ok, uint256 before) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok) revert PoolError(E_SOLVENCY);
        if (amountBaseUnits == 0) return before;
        if (!TokenLib.tryTransferFrom(LUSD, msg.sender, address(this), amountBaseUnits)) revert PoolError(E_VALUE);
        (ok, balanceAfter) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok || balanceAfter < before || balanceAfter - before != amountBaseUnits) revert PoolError(E_SOLVENCY);
    }

    /// @dev A failed `balanceOf` reverts 0x5011 instead of reporting a zero balance.
    function _poolBalance() internal view override returns (uint256 bal) {
        bool ok;
        (ok, bal) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok) revert PoolError(E_SOLVENCY);
    }

    /// @dev Low-level `LUSD.transfer`; any failure (including a Liquity-forbidden
    /// recipient) reverts `PoolError(errCode)` and spends nothing.
    function _push(address to, uint256 amountBaseUnits, uint16 errCode) internal override {
        if (!TokenLib.tryTransfer(LUSD, to, amountBaseUnits, gasleft())) revert PoolError(errCode);
    }

    function _tvlStart() internal pure override returns (uint256) {
        return LUSD_TVL_START;
    }

    function _tvlEnd() internal pure override returns (uint256) {
        return LUSD_TVL_END;
    }
}
