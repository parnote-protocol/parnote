// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Ed25519Yul} from "../../src/ed25519/Ed25519Yul.sol";

/// @dev Exposes the internal Ed25519Yul functions for isolated tests and gas measurement.
contract Ed25519Harness {
    address public immutable TABLE;

    constructor(address table) {
        TABLE = table;
    }

    function mulBaseEq(uint256 s, uint256 x, uint256 y) external view returns (bool) {
        return Ed25519Yul.mulBaseEq(TABLE, s, x, y);
    }

    function pointCheckCode(uint256 x, uint256 y, uint256 qx, uint256 qy) external pure returns (uint256) {
        return Ed25519Yul.pointCheckCode(x, y, qx, qy);
    }

    function onCurve(uint256 x, uint256 y) external pure returns (bool) {
        return Ed25519Yul.onCurve(x, y);
    }

    function mul8(uint256 qx, uint256 qy) external pure returns (uint256, uint256, uint256) {
        return Ed25519Yul.mul8(qx, qy);
    }

    function tableSha256() external view returns (bytes32) {
        return Ed25519Yul.tableSha256(TABLE);
    }
}
