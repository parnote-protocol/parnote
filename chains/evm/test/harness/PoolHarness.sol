// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {ParnotePool} from "../../src/pool/ParnotePool.sol";
import {ParnotePoolLUSD} from "../../src/pool/ParnotePoolLUSD.sol";

/// @dev Stub verifier for state-machine, fuzz and invariant tests (03-SPEC-EVM-BOND.md
/// Section 14: "Invariant runs use a pool harness with a stubbed verifier"). A proof
/// whose first word is BAD_PROOF is rejected with 0x500E; every other proof passes.
/// Integration tests use the production pools and real proofs.
uint256 constant BAD_PROOF = 0xbad;

contract ParnotePoolHarness is ParnotePool {
    function _verifyProof(uint256 argsCd, uint256, uint256) internal pure override returns (uint256) {
        uint256 w0;
        assembly {
            w0 := calldataload(argsCd)
        }
        return w0 == BAD_PROOF ? 0x500E : 0;
    }
}

contract ParnotePoolLUSDHarness is ParnotePoolLUSD {
    constructor(address lusd) ParnotePoolLUSD(lusd) {}

    function _verifyProof(uint256 argsCd, uint256, uint256) internal pure override returns (uint256) {
        uint256 w0;
        assembly {
            w0 := calldataload(argsCd)
        }
        return w0 == BAD_PROOF ? 0x500E : 0;
    }
}
