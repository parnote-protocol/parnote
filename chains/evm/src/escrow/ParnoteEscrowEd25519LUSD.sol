// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool, IParnotePoolLUSD} from "../interfaces/IParnotePool.sol";
import {ILUSDToken, LiquityMainnet} from "../interfaces/ILiquity.sol";
import {TokenLib} from "../lib/TokenLib.sol";
import {EscrowCoreEd25519} from "./EscrowCoreEd25519.sol";

/// @title ParnoteEscrowEd25519LUSD
/// @notice Ethereum L1 LUSD Ed25519 swap escrow (04-SPEC-EVM-ESCROW-ED25519.md
/// Section 14, with the LUSD leaf rules of 02-SPEC Section 14.1). Same terms,
/// state machine, comb table and 5 bps fee as the ETH leaf; all amounts are
/// 10^-9 LUSD pool units. Funds from and settles into `P[LUSD]`.
/// Non-payable; no `receive()` and no `fallback()`. Not deployed on Base L2.
contract ParnoteEscrowEd25519LUSD is EscrowCoreEd25519 {
    /// @notice LUSD stipend push gas and the gasleft() floor before it (cold ERC-20 transfer).
    uint256 internal constant LUSD_STIPEND_PUSH_GAS = 65_000;
    uint256 internal constant LUSD_STIPEND_PUSH_MIN_GASLEFT = 120_000;

    /// @notice The pinned LUSD token and the Liquity core addresses LUSD refuses as recipients.
    address public immutable LUSD;
    address public immutable TROVE_MANAGER;
    address public immutable STABILITY_POOL;
    address public immutable BORROWER_OPERATIONS;

    /// @dev Reverts 0x801A unless: LUSD has code and 18 decimals, P[LUSD]
    /// pins the same LUSD, the Liquity addresses read from LUSD are non-zero
    /// (and canonical on chain id 1), DEPLOYER_FEE_RECIPIENT is not a
    /// forbidden LUSD recipient, and the one-time max approval of POOL holds.
    /// Liquity v1 `LUSDToken.transferFrom` decrements every allowance, including
    /// `type(uint256).max`, by the amount pulled. The approval therefore shrinks
    /// with each P[LUSD] pull but cannot run out: the total LUSD supply is far below 2^255.
    constructor(address poolLusd, address lusd, address table) EscrowCoreEd25519(poolLusd, table) {
        if (lusd.code.length == 0 || poolLusd.code.length == 0) revert EscrowError(E_SELF_TEST);
        if (_word(lusd, ILUSDToken.decimals.selector) != 18) revert EscrowError(E_SELF_TEST);
        if (address(uint160(_word(poolLusd, IParnotePoolLUSD.LUSD.selector))) != lusd) revert EscrowError(E_SELF_TEST);
        address tm = address(uint160(_word(lusd, ILUSDToken.troveManagerAddress.selector)));
        address sp = address(uint160(_word(lusd, ILUSDToken.stabilityPoolAddress.selector)));
        address bo = address(uint160(_word(lusd, ILUSDToken.borrowerOperationsAddress.selector)));
        if (tm == address(0) || sp == address(0) || bo == address(0)) revert EscrowError(E_SELF_TEST);
        if (
            block.chainid == 1
                && (lusd != LiquityMainnet.LUSD
                    || tm != LiquityMainnet.TROVE_MANAGER
                    || sp != LiquityMainnet.STABILITY_POOL
                    || bo != LiquityMainnet.BORROWER_OPERATIONS)
        ) revert EscrowError(E_SELF_TEST);
        address r = DEPLOYER_FEE_RECIPIENT;
        if (r == lusd || r == tm || r == sp || r == bo) revert EscrowError(E_SELF_TEST);
        LUSD = lusd;
        TROVE_MANAGER = tm;
        STABILITY_POOL = sp;
        BORROWER_OPERATIONS = bo;
        if (
            !TokenLib.tryApprove(lusd, poolLusd, type(uint256).max)
                || ILUSDToken(lusd).allowance(address(this), poolLusd) != type(uint256).max
        ) revert EscrowError(E_SELF_TEST);
    }

    /// @dev Constructor-time getter read: one 32-byte word, address-sized where
    /// an address is expected; any failure reverts 0x801A.
    function _word(address target, bytes4 selector) private view returns (uint256 w) {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSelector(selector));
        if (!ok || ret.length < 32) revert EscrowError(E_SELF_TEST);
        w = abi.decode(ret, (uint256));
        if (selector != ILUSDToken.decimals.selector && w >> 160 != 0) revert EscrowError(E_SELF_TEST);
    }

    /// @notice Opens a swap funded with exactly `vault_required * 10^9` LUSD base
    /// units pulled from `msg.sender` (which MUST have approved this escrow).
    function openSwapPublic(bytes calldata terms, uint256[8] calldata q) external returns (bytes32 termsHash) {
        _lock();
        uint256 vault;
        (termsHash, vault) = _validateOpen(terms, q);
        uint256 amount = vault * GWEI;
        (bool ok, uint256 before) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok || !TokenLib.tryTransferFrom(LUSD, msg.sender, address(this), amount)) revert EscrowError(E_VALUE);
        uint256 afterBal;
        (ok, afterBal) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok || afterBal < before || afterBal - before != amount) revert EscrowError(E_VALUE);
        _markOpen(termsHash, terms, false);
        _unlock();
    }

    /// @notice Shielded opening from P[LUSD] with exact `publicOut == vault_required` (no gas drop).
    function fundSwapFromPool(bytes calldata terms, uint256[8] calldata q, IParnotePool.TransactArgs calldata args)
        external
        returns (bytes32 termsHash)
    {
        _lock();
        uint256 vault;
        (termsHash, vault) = _validateOpen(terms, q);
        if (args.publicOut != vault) revert EscrowError(E_TRANSACT_ARGS);
        IParnotePool.TransactArgs memory a = _poolFundArgs(args, termsHash);
        _markOpen(termsHash, terms, true);
        (bool ok, uint256 before) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok) revert EscrowError(E_POOL_RECEIVE);
        IParnotePool(POOL).transact(a);
        uint256 afterBal;
        (ok, afterBal) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok || afterBal < before || afterBal - before != vault * GWEI) revert EscrowError(E_POOL_RECEIVE);
        _unlock();
    }

    /// @dev Adds LUSD, TroveManager, StabilityPool and BorrowerOperations to the forbidden set.
    function _isForbiddenParty(address a) internal view override returns (bool) {
        return super._isForbiddenParty(a) || a == LUSD || a == TROVE_MANAGER || a == STABILITY_POOL
            || a == BORROWER_OPERATIONS;
    }

    /// @dev Forbids the LUSD set, this escrow, POOL and TABLE always; address(0) only when fee > 0.
    function _checkFeeRecipient(address fr, uint256 fee) internal view override {
        if (
            fr == address(this) || fr == POOL || fr == TABLE || fr == LUSD || fr == TROVE_MANAGER
                || fr == STABILITY_POOL || fr == BORROWER_OPERATIONS || (fr == address(0) && fee != 0)
        ) revert EscrowError(E_ALIAS);
    }

    function _pushPayout(address to, uint256 amountBase) internal override returns (bool) {
        return TokenLib.tryTransfer(LUSD, to, amountBase, gasleft());
    }

    function _pushStipend(address to, uint256 amountBase) internal override returns (bool) {
        return TokenLib.tryTransfer(LUSD, to, amountBase, LUSD_STIPEND_PUSH_GAS);
    }

    function _stipendMinGasleft() internal pure override returns (uint256) {
        return LUSD_STIPEND_PUSH_MIN_GASLEFT;
    }

    /// @dev P[LUSD] pulls `amountBase` from this escrow through the constructor-time
    /// max approval; this escrow's balance MUST fall by exactly `amountBase` (0x8012).
    function _depositToPool(IParnotePool.TransactArgs calldata args, uint256 amountBase) internal override {
        (bool ok, uint256 before) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok) revert EscrowError(E_POOL_RECEIVE);
        IParnotePool(POOL).transact(args);
        uint256 afterBal;
        (ok, afterBal) = TokenLib.tryBalanceOf(LUSD, address(this));
        if (!ok || before < afterBal || before - afterBal != amountBase) revert EscrowError(E_POOL_RECEIVE);
    }
}
