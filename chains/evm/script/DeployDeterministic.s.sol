// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ParnotePool} from "../src/pool/ParnotePool.sol";
import {ParnotePoolLUSD} from "../src/pool/ParnotePoolLUSD.sol";
import {ParnoteEscrowSecp256k1} from "../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {ParnoteBond} from "../src/bond/ParnoteBond.sol";
import {ParnoteRedeemAdapter} from "../src/adapters/ParnoteRedeemAdapter.sol";
import {DeployerFeeConfig} from "../src/config/DeployerFeeConfig.sol";

/// @title DeployDeterministic
/// @notice Deterministic deployment through the deterministic deployment proxy
/// 0x4e59b44847b379578588920cA78FbF26c0B4956C. The shared ETH contracts
/// (P[ETH], the ETH secp256k1 escrow, the bond) get the same address and
/// runtime code on chain ids 1, 11155111, 8453 and 84532. The LUSD contracts
/// and the redeem adapter are Ethereum L1 only (1, 11155111).
/// @dev Not for live use in this task: run only against a local node. The
/// script refuses to deploy unless the proxy has code, and verifies the
/// predicted address and a non-empty runtime after every deployment.
contract DeployDeterministic is Script {
    address internal constant DETERMINISTIC_PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    bytes32 internal constant SALT_POOL = sha256("parnote-evm-pool-v1");
    bytes32 internal constant SALT_ESCROW = sha256("parnote-evm-escrow-secp-v1");
    bytes32 internal constant SALT_BOND = sha256("parnote-evm-bond-v1");
    bytes32 internal constant SALT_POOL_LUSD = sha256("parnote-evm-pool-lusd-v1");
    bytes32 internal constant SALT_ESCROW_LUSD = sha256("parnote-evm-escrow-secp-lusd-v1");
    bytes32 internal constant SALT_REDEEM = sha256("parnote-evm-redeem-adapter-v1");

    struct Shared {
        address pool;
        address escrow;
        address bond;
    }

    struct L1Lusd {
        address poolLusd;
        address escrowLusd;
        address redeem;
    }

    function run() external {
        vm.startBroadcast();
        Shared memory s = deployShared();
        vm.stopBroadcast();
        if (block.chainid == 1 || block.chainid == 11_155_111) {
            address lusd = vm.envAddress("PARNOTE_LUSD");
            address tm = vm.envAddress("PARNOTE_TROVE_MANAGER");
            address ap = vm.envAddress("PARNOTE_ACTIVE_POOL");
            vm.startBroadcast();
            deployL1Lusd(s.pool, lusd, tm, ap);
            vm.stopBroadcast();
        }
    }

    function predict(bytes32 salt, bytes memory initCode) public pure returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), DETERMINISTIC_PROXY, salt, keccak256(initCode)))))
        );
    }

    function _deploy(bytes32 salt, bytes memory initCode) internal returns (address a) {
        require(DETERMINISTIC_PROXY.code.length > 0, "deterministic deployment proxy missing");
        a = predict(salt, initCode);
        if (a.code.length == 0) {
            (bool ok, bytes memory ret) = DETERMINISTIC_PROXY.call(abi.encodePacked(salt, initCode));
            require(ok && ret.length == 20 && address(bytes20(ret)) == a, "deployment failed");
        }
        require(a.code.length > 0, "empty runtime");
    }

    function sharedInitCodes() public pure returns (bytes memory pool, bytes memory escrow, bytes memory bond) {
        pool = type(ParnotePool).creationCode;
        address p = predict(SALT_POOL, pool);
        escrow = abi.encodePacked(type(ParnoteEscrowSecp256k1).creationCode, abi.encode(p));
        bond = abi.encodePacked(type(ParnoteBond).creationCode, abi.encode(p));
    }

    function deployShared() public returns (Shared memory s) {
        (bytes memory pool, bytes memory escrow, bytes memory bond) = sharedInitCodes();
        s.pool = _deploy(SALT_POOL, pool);
        s.escrow = _deploy(SALT_ESCROW, escrow);
        s.bond = _deploy(SALT_BOND, bond);
        address r = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;
        require(r != s.pool && r != s.escrow && r != s.bond, "fee recipient aliases a contract");
    }

    function deployL1Lusd(address pEth, address lusd, address tm, address ap) public returns (L1Lusd memory l) {
        require(block.chainid == 1 || block.chainid == 11_155_111, "LUSD contracts are Ethereum L1 only");
        l.poolLusd = _deploy(SALT_POOL_LUSD, abi.encodePacked(type(ParnotePoolLUSD).creationCode, abi.encode(lusd)));
        l.escrowLusd = _deploy(
            SALT_ESCROW_LUSD,
            abi.encodePacked(type(ParnoteEscrowSecp256k1LUSD).creationCode, abi.encode(l.poolLusd, lusd))
        );
        l.redeem = _deploy(
            SALT_REDEEM, abi.encodePacked(type(ParnoteRedeemAdapter).creationCode, abi.encode(pEth, lusd, tm, ap))
        );
    }
}
