// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ParnotePool} from "../../src/pool/ParnotePool.sol";
import {ParnotePoolLUSD} from "../../src/pool/ParnotePoolLUSD.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";
import {MockLUSD, MockActivePool, MockTroveManager} from "../mocks/MockLiquity.sol";

/// @dev Shared deployment at the fixed fixture addresses (tools/gen_fixtures.mjs).
abstract contract Base is Test {
    uint256 internal constant T = 1_800_000_000;
    uint256 internal constant GWEI = 1e9;
    uint256 internal constant R_BN254 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 internal constant P_BN254 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;

    address internal constant P_ETH_A = address(uint160(0x5000000000000000000000000000000000000001));
    address internal constant P_LUSD_A = address(uint160(0x5000000000000000000000000000000000000002));
    address internal constant ESC_ETH_A = address(uint160(0x5000000000000000000000000000000000000003));
    address internal constant ESC_LUSD_A = address(uint160(0x5000000000000000000000000000000000000004));
    address internal constant BOND_A = address(uint160(0x5000000000000000000000000000000000000005));
    address internal constant REDEEM_A = address(uint160(0x5000000000000000000000000000000000000006));
    address internal constant LUSD_A = address(uint160(0x5000000000000000000000000000000000000010));
    address internal constant TM_A = address(uint160(0x5000000000000000000000000000000000000011));
    address internal constant AP_A = address(uint160(0x5000000000000000000000000000000000000012));
    address internal constant SP_A = address(uint160(0x5000000000000000000000000000000000000013));
    address internal constant BO_A = address(uint160(0x5000000000000000000000000000000000000014));

    address internal constant DEPOSITOR = address(uint160(0x00d000000000000000000000000000000000000001));
    address internal constant RECIPIENT = address(uint160(0x00d000000000000000000000000000000000000002));
    address internal constant FEE_RECIPIENT = address(uint160(0x00d000000000000000000000000000000000000003));
    address internal constant REV_AUTH = address(uint160(0x00a000000000000000000000000000000000000001));
    address internal constant FOL_AUTH = address(uint160(0x00a000000000000000000000000000000000000002));
    address internal constant REV_AUTH2 = address(uint160(0x00a000000000000000000000000000000000000003));
    address internal constant FOL_AUTH2 = address(uint160(0x00a000000000000000000000000000000000000004));
    address internal constant COLD = address(uint160(0x00c000000000000000000000000000000000000001));

    ParnotePool internal pEth;
    ParnotePoolLUSD internal pLusd;
    ParnoteEscrowSecp256k1 internal escEth;
    ParnoteEscrowSecp256k1LUSD internal escLusd;
    ParnoteBond internal bond;
    ParnoteRedeemAdapter internal redeem;
    MockLUSD internal lusd;
    MockTroveManager internal tm;
    MockActivePool internal ap;

    /// @dev Deploys every contract at its fixture address. `harness` selects the stub-verifier pools.
    function _deployAll(bool harness) internal {
        vm.warp(T);
        deployCodeTo("MockLiquity.sol:MockLUSD", abi.encode(TM_A, SP_A, BO_A), LUSD_A);
        deployCodeTo("MockLiquity.sol:MockActivePool", AP_A);
        deployCodeTo("MockLiquity.sol:MockTroveManager", TM_A);
        vm.etch(SP_A, hex"00");
        vm.etch(BO_A, hex"00");
        lusd = MockLUSD(LUSD_A);
        ap = MockActivePool(payable(AP_A));
        tm = MockTroveManager(TM_A);
        ap.setTroveManager(TM_A);
        tm.init(lusd, ap, 2000e18);
        deployCodeTo(harness ? "PoolHarness.sol:ParnotePoolHarness" : "ParnotePool.sol:ParnotePool", P_ETH_A);
        deployCodeTo(
            harness ? "PoolHarness.sol:ParnotePoolLUSDHarness" : "ParnotePoolLUSD.sol:ParnotePoolLUSD",
            abi.encode(LUSD_A),
            P_LUSD_A
        );
        deployCodeTo("ParnoteEscrowSecp256k1.sol:ParnoteEscrowSecp256k1", abi.encode(P_ETH_A), ESC_ETH_A);
        deployCodeTo(
            "ParnoteEscrowSecp256k1LUSD.sol:ParnoteEscrowSecp256k1LUSD", abi.encode(P_LUSD_A, LUSD_A), ESC_LUSD_A
        );
        deployCodeTo("ParnoteBond.sol:ParnoteBond", abi.encode(P_ETH_A), BOND_A);
        deployCodeTo("ParnoteRedeemAdapter.sol:ParnoteRedeemAdapter", abi.encode(P_ETH_A, LUSD_A, TM_A, AP_A), REDEEM_A);
        pEth = ParnotePool(P_ETH_A);
        pLusd = ParnotePoolLUSD(P_LUSD_A);
        escEth = ParnoteEscrowSecp256k1(payable(ESC_ETH_A));
        escLusd = ParnoteEscrowSecp256k1LUSD(ESC_LUSD_A);
        bond = ParnoteBond(payable(BOND_A));
        redeem = ParnoteRedeemAdapter(payable(REDEEM_A));
        vm.label(P_ETH_A, "P_ETH");
        vm.label(P_LUSD_A, "P_LUSD");
        vm.label(ESC_ETH_A, "ESC_ETH");
        vm.label(ESC_LUSD_A, "ESC_LUSD");
        vm.label(BOND_A, "BOND");
        vm.label(REDEEM_A, "REDEEM");
        vm.label(LUSD_A, "LUSD");
    }

    // ------------------------------------------------------------ fixtures
    function _fx(string memory name) internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/", name, ".json"));
    }

    function _args(string memory j, string memory k) internal pure returns (IParnotePool.TransactArgs memory a) {
        uint256[] memory p = vm.parseJsonUintArray(j, string.concat(k, ".proof"));
        for (uint256 i; i < 8; ++i) {
            a.proof[i] = p[i];
        }
        a.root = vm.parseJsonUint(j, string.concat(k, ".root"));
        a.nf0 = vm.parseJsonUint(j, string.concat(k, ".nf0"));
        a.nf1 = vm.parseJsonUint(j, string.concat(k, ".nf1"));
        a.cm0 = vm.parseJsonUint(j, string.concat(k, ".cm0"));
        a.cm1 = vm.parseJsonUint(j, string.concat(k, ".cm1"));
        a.publicIn = uint64(vm.parseJsonUint(j, string.concat(k, ".publicIn")));
        a.publicOut = uint64(vm.parseJsonUint(j, string.concat(k, ".publicOut")));
        a.fee = uint64(vm.parseJsonUint(j, string.concat(k, ".fee")));
        a.rootIndex = uint16(vm.parseJsonUint(j, string.concat(k, ".rootIndex")));
        a.flags = uint8(vm.parseJsonUint(j, string.concat(k, ".flags")));
        a.recipient = vm.parseJsonAddress(j, string.concat(k, ".recipient"));
        a.feeRecipient = vm.parseJsonAddress(j, string.concat(k, ".feeRecipient"));
        a.adapterDataHash = vm.parseJsonBytes32(j, string.concat(k, ".adapterDataHash"));
        a.ct = vm.parseJsonBytes(j, string.concat(k, ".ct"));
    }

    function _u(string memory j, string memory k) internal pure returns (uint256) {
        return vm.parseJsonUint(j, k);
    }

    // ------------------------------------------------------------ stub args (harness pools)
    function _ct(uint256 seed) internal pure returns (bytes memory ct) {
        ct = new bytes(178);
        for (uint256 i; i < 178; ++i) {
            ct[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
    }

    /// @dev Stub-verifier args against the pool's current root with fresh nullifiers and commitments.
    function _stub(IParnotePool pool, uint256 seed, uint64 pin, uint64 pout, uint64 fee)
        internal
        view
        returns (IParnotePool.TransactArgs memory a)
    {
        a.root = pool.currentRoot();
        a.rootIndex = pool.rootHead();
        a.nf0 = uint256(keccak256(abi.encode("nf0", seed))) % R_BN254;
        a.nf1 = uint256(keccak256(abi.encode("nf1", seed))) % R_BN254;
        a.cm0 = uint256(keccak256(abi.encode("cm0", seed))) % R_BN254 | 1;
        a.cm1 = uint256(keccak256(abi.encode("cm1", seed))) % R_BN254 | 1;
        a.publicIn = pin;
        a.publicOut = pout;
        a.fee = fee;
        a.ct = _ct(seed);
    }

    function _code(bytes memory revertData) internal pure returns (uint16 code) {
        require(revertData.length == 36, "not a typed error");
        assembly {
            code := mload(add(revertData, 36))
        }
    }
}
