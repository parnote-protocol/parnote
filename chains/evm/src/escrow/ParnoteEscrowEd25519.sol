// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {EscrowCoreEd25519} from "./EscrowCoreEd25519.sol";

/// @title ParnoteEscrowEd25519
/// @notice Native ETH Ed25519 swap escrow against CryptoNote chains (monero:*,
/// zephyr:*), one shared bytecode for Ethereum L1 and L2s
/// (04-SPEC-EVM-ESCROW-ED25519.md). Funds from and settles into `P[ETH]`.
/// Zero ERC-20 code. No owner, no admin, no pause.
contract ParnoteEscrowEd25519 is EscrowCoreEd25519 {
    /// @notice ETH stipend push gas and the gasleft() floor before it. The CALL
    /// carries value, so the callee receives STIPEND_PUSH_GAS plus the 2,300 gas
    /// EVM call stipend (32,300 in total); the caller pays the 9,000 value surcharge.
    uint256 internal constant STIPEND_PUSH_GAS = 30_000;
    uint256 internal constant STIPEND_PUSH_MIN_GASLEFT = 80_000;

    constructor(address pool, address table) EscrowCoreEd25519(pool, table) {}

    /// @notice Opens a swap funded with exactly `vault_required * 10^9` wei from any
    /// caller. `q` holds the cofactor witnesses of S_a, S_b, U_a, U_b.
    function openSwapPublic(bytes calldata terms, uint256[8] calldata q) external payable returns (bytes32 termsHash) {
        _lock();
        uint256 vault;
        (termsHash, vault) = _validateOpen(terms, q);
        if (msg.value != vault * GWEI) revert EscrowError(E_VALUE);
        _markOpen(termsHash, terms, false);
        _unlock();
    }

    /// @notice Single-transaction shielded opening: an adapter-bound P[ETH]
    /// withdrawal to this escrow with adapterDataHash = terms_hash, plus an
    /// optional gas drop `publicOut - vault_required` to Alice.
    function fundSwapFromPool(bytes calldata terms, uint256[8] calldata q, IParnotePool.TransactArgs calldata args)
        external
        returns (bytes32 termsHash)
    {
        _lock();
        uint256 vault;
        (termsHash, vault) = _validateOpen(terms, q);
        if (args.publicOut < vault) revert EscrowError(E_TRANSACT_ARGS);
        IParnotePool.TransactArgs memory a = _poolFundArgs(args, termsHash);
        _markOpen(termsHash, terms, true);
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
        if (received != uint256(args.publicOut) * GWEI) revert EscrowError(E_POOL_RECEIVE);
        uint256 drop = uint256(args.publicOut) - vault;
        if (drop != 0 && !_pushPayout(_alice(terms), drop * GWEI)) revert EscrowError(E_PAYOUT);
        _unlock();
    }

    /// @notice Accepts ETH only from POOL during fundSwapFromPool; anything else reverts 0x8013.
    receive() external payable {
        uint256 expect;
        assembly ("memory-safe") {
            expect := tload(1)
        }
        if (msg.sender != POOL || expect != 1) revert EscrowError(E_UNEXPECTED_ETHER);
        assembly ("memory-safe") {
            tstore(2, add(tload(2), callvalue()))
        }
    }

    function _pushPayout(address to, uint256 amountBase) internal override returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(gas(), to, amountBase, 0, 0, 0, 0)
        }
    }

    function _pushStipend(address to, uint256 amountBase) internal override returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(STIPEND_PUSH_GAS, to, amountBase, 0, 0, 0, 0)
        }
    }

    function _stipendMinGasleft() internal pure override returns (uint256) {
        return STIPEND_PUSH_MIN_GASLEFT;
    }

    function _depositToPool(IParnotePool.TransactArgs calldata args, uint256 amountBase) internal override {
        IParnotePool(POOL).transact{value: amountBase}(args);
    }
}
