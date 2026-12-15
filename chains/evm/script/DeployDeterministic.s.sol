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
import {ParnoteEd25519Table} from "../src/ed25519/ParnoteEd25519Table.sol";
import {Ed25519Yul} from "../src/ed25519/Ed25519Yul.sol";
import {Ed25519Constants} from "../src/ed25519/Ed25519Constants.sol";
import {EscrowCoreEd25519} from "../src/escrow/EscrowCoreEd25519.sol";
import {ParnoteEscrowEd25519} from "../src/escrow/ParnoteEscrowEd25519.sol";
import {ParnoteEscrowEd25519LUSD} from "../src/escrow/ParnoteEscrowEd25519LUSD.sol";
import {ParnoteRfqRouter} from "../src/rfq/ParnoteRfqRouter.sol";

/// @title DeployDeterministic
/// @notice Deterministic deployment through the deterministic deployment proxy
/// 0x4e59b44847b379578588920cA78FbF26c0B4956C. The shared ETH contracts
/// (P[ETH], the ETH secp256k1 escrow, the bond) get the same address and
/// runtime code on chain ids 1, 11155111, 8453 and 84532. The LUSD contracts
/// and the redeem adapter are Ethereum L1 only (1, 11155111). The Ed25519
/// comb table, the ETH Ed25519 escrow and the RFQ router are shared too
/// (identical on 1, 11155111, 8453, 84532, 42161, 56); the LUSD Ed25519
/// escrow is Ethereum L1 only.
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
    bytes32 internal constant SALT_ED25519_TABLE = sha256("parnote-evm-ed25519-table-v1");
    bytes32 internal constant SALT_ESCROW_ED = sha256("parnote-evm-escrow-ed25519-v1");
    bytes32 internal constant SALT_ESCROW_ED_LUSD = sha256("parnote-evm-escrow-ed25519-lusd-v1");
    bytes32 internal constant SALT_RFQ = sha256("parnote-evm-rfq-router-v1");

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

    struct EdRfq {
        address table;
        address escrowEd;
        address rfq;
    }

    function run() external {
        vm.startBroadcast();
        Shared memory s = deployShared();
        EdRfq memory e = deployEdRfq(s.pool);
        vm.stopBroadcast();
        if (block.chainid == 1 || block.chainid == 11_155_111) {
            address lusd = vm.envAddress("PARNOTE_LUSD");
            address tm = vm.envAddress("PARNOTE_TROVE_MANAGER");
            address ap = vm.envAddress("PARNOTE_ACTIVE_POOL");
            vm.startBroadcast();
            L1Lusd memory l = deployL1Lusd(s.pool, lusd, tm, ap);
            deployL1LusdEd(l.poolLusd, lusd, e.table);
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

    function edRfqInitCodes(address pool)
        public
        pure
        returns (bytes memory table, bytes memory escrowEd, bytes memory rfq)
    {
        table = type(ParnoteEd25519Table).creationCode;
        address tbl = predict(SALT_ED25519_TABLE, table);
        escrowEd = abi.encodePacked(type(ParnoteEscrowEd25519).creationCode, abi.encode(pool, tbl));
        rfq = abi.encodePacked(type(ParnoteRfqRouter).creationCode, abi.encode(pool));
    }

    /// @notice Deploys the comb table, the ETH Ed25519 escrow and the RFQ router, then
    /// repeats ST-1..ST-12 against the deployed escrow (04-SPEC Section 5.6).
    function deployEdRfq(address pool) public returns (EdRfq memory e) {
        (bytes memory table, bytes memory escrowEd, bytes memory rfq) = edRfqInitCodes(pool);
        e.table = _deploy(SALT_ED25519_TABLE, table);
        require(e.table.code.length == Ed25519Yul.TABLE_RUNTIME_LEN, "table size");
        require(e.table.codehash == Ed25519Constants.COMB_TABLE_CODEHASH, "table code hash");
        e.escrowEd = _deploy(SALT_ESCROW_ED, escrowEd);
        e.rfq = _deploy(SALT_RFQ, rfq);
        address r = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;
        require(r != e.table && r != e.escrowEd && r != e.rfq, "fee recipient aliases a contract");
        require(verifyEd(e.escrowEd), "Ed25519 self-test failed on the deployed escrow");
    }

    function deployL1LusdEd(address poolLusd, address lusd, address table) public returns (address escrowEdLusd) {
        require(block.chainid == 1 || block.chainid == 11_155_111, "LUSD contracts are Ethereum L1 only");
        escrowEdLusd = _deploy(
            SALT_ESCROW_ED_LUSD,
            abi.encodePacked(type(ParnoteEscrowEd25519LUSD).creationCode, abi.encode(poolLusd, lusd, table))
        );
        require(verifyEd(escrowEdLusd), "Ed25519 self-test failed on the deployed LUSD escrow");
    }

    /// @notice ST-1..ST-12 through the deployed views (mulBaseEq, pointCheck, combTableSha256).
    function verifyEd(address escrow) public view returns (bool) {
        EscrowCoreEd25519 x = EscrowCoreEd25519(escrow);
        uint256 l = Ed25519Yul.L;
        uint256 p = Ed25519Yul.P;
        uint256 bx = Ed25519Yul.BX;
        uint256 by = Ed25519Yul.BY;
        uint256 nbx = Ed25519Yul.NEG_BX;
        return x.combTableSha256() == Ed25519Constants.COMB_TABLE_SHA256 && x.mulBaseEq(bytes32(uint256(1)), bx, by)
            && x.mulBaseEq(bytes32(uint256(2)), Ed25519Constants.X2, Ed25519Constants.Y2)
            && x.mulBaseEq(bytes32(l - 1), nbx, by)
            && x.mulBaseEq(bytes32(uint256(1) << 252), Ed25519Constants.XH, Ed25519Constants.YH)
            && !x.mulBaseEq(bytes32(0), bx, by) && !x.mulBaseEq(bytes32(l), bx, by)
            && !x.mulBaseEq(bytes32(l + 1), bx, by) && !x.mulBaseEq(bytes32(uint256(1)), nbx, by)
            && !x.mulBaseEq(bytes32(uint256(1)), 0, p - 1) && !x.pointCheck(0, p - 1, 0, p - 1)
            && !x.pointCheck(nbx, Ed25519Yul.NEG_BY, Ed25519Constants.QBX, Ed25519Constants.QBY)
            && x.pointCheck(bx, by, Ed25519Constants.QBX, Ed25519Constants.QBY) && !x.pointCheck(0, 1, 0, 1);
    }
}
