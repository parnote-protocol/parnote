// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {ParnoteInvariantHandler} from "./ParnoteInvariantHandler.sol";

/// @title MedusaHarness
/// @notice Medusa (crytic/medusa) entry point of the Task 33 stateful differential fuzzer.
/// Medusa deploys this contract (medusa.json `targetContracts`), calls the inherited
/// `ParnoteInvariantHandler` actions in sequences of `callSequenceLength` (>= 100) and
/// checks the six `property_*` functions below after every call, mirroring the six
/// `invariant_*` checks of ParnoteInvariants.t.sol. The `Violation` event and
/// `firstFailure()` name the first divergence of a shrunk sequence.
/// Medusa reports two kinds of tests: these six `property_*` checks, and one assertion test
/// per public handler action (44), which fails only on a compiler-inserted panic in the
/// top-level call. The handler runs every action body in a guarded self-call and never
/// reverts, so any revert inside an action becomes a sticky failure bit read here.
/// @dev Only the hevm cheatcodes declared in `IHevm` are used (warp, deal, prank,
/// sign, addr, chainId, load), all supported by Medusa. The constructor deploys the full system
/// with `new`, so medusa.json keeps `codeSizeCheckDisabled` and raises the gas limits.
contract MedusaHarness is ParnoteInvariantHandler {
    function property_solvency_and_conservation() public view returns (bool) {
        if (failBits & F_SOLVENCY != 0) return false;
        (bool a,) = checkBalances();
        (bool b,) = checkBacking();
        return a && b;
    }

    function property_nullifier_monotonicity() public view returns (bool) {
        if (failBits & F_NULLIFIER != 0) return false;
        (bool a,) = checkNullifiers();
        return a;
    }

    function property_tvl_cap_and_ramp() public view returns (bool) {
        if (failBits & F_TVL != 0) return false;
        (bool a,) = checkTvl();
        return a;
    }

    function property_escrow_state_machine() public view returns (bool) {
        if (failBits & F_ESCROW != 0) return false;
        (bool a,) = checkEscrows();
        return a;
    }

    function property_bond_timelock_and_permissions() public view returns (bool) {
        if (failBits & F_BOND != 0) return false;
        (bool a,) = checkBonds();
        return a;
    }

    function property_adapter_and_rfq_no_stuck_funds() public view returns (bool) {
        if (failBits & F_ADAPTER != 0) return false;
        (bool a,) = checkAdapters();
        return a;
    }
}
