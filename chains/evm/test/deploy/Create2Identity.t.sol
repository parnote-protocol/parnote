// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployDeterministic} from "../../script/DeployDeterministic.s.sol";
import {MockLUSD, MockActivePool, MockTroveManager} from "../mocks/MockLiquity.sol";
import {LiquityMainnet} from "../../src/interfaces/ILiquity.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";

/// @notice EP-19, ES-23, EB-20: identical addresses and runtime code hashes of the shared ETH
/// contracts on chain ids 1, 11155111, 8453, 84532; L1-only LUSD deployment on 1 and 11155111.
contract Create2IdentityTest is Test {
    address internal constant PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes internal constant PROXY_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    uint256[4] internal chains = [uint256(1), 11_155_111, 8453, 84_532];

    function setUp() public {
        if (PROXY.code.length == 0) vm.etch(PROXY, PROXY_RUNTIME);
        vm.warp(1_800_000_000);
    }

    function test_SharedBytecodeIdentityOnFourChains() public {
        address[3] memory first;
        bytes32[3] memory hashes;
        for (uint256 i; i < 4; ++i) {
            uint256 snap = vm.snapshotState();
            vm.chainId(chains[i]);
            DeployDeterministic d = new DeployDeterministic();
            DeployDeterministic.Shared memory s = d.deployShared();
            address[3] memory a = [s.pool, s.escrow, s.bond];
            for (uint256 j; j < 3; ++j) {
                if (i == 0) {
                    first[j] = a[j];
                    hashes[j] = a[j].codehash;
                } else {
                    assertEq(a[j], first[j], "same address");
                    assertEq(a[j].codehash, hashes[j], "same runtime code hash");
                }
            }
            emit log_named_uint("chain id", chains[i]);
            emit log_named_address("  P[ETH]", s.pool);
            emit log_named_bytes32("  P[ETH] runtime keccak", s.pool.codehash);
            emit log_named_address("  ParnoteEscrowSecp256k1", s.escrow);
            emit log_named_bytes32("  ParnoteEscrowSecp256k1 runtime keccak", s.escrow.codehash);
            emit log_named_address("  ParnoteBond", s.bond);
            emit log_named_bytes32("  ParnoteBond runtime keccak", s.bond.codehash);
            vm.revertToState(snap);
        }
    }

    function test_L1LusdDeploymentMainnetPins() public {
        vm.chainId(1);
        DeployDeterministic d = new DeployDeterministic();
        DeployDeterministic.Shared memory s = d.deployShared();
        deployCodeTo(
            "MockLiquity.sol:MockLUSD",
            abi.encode(LiquityMainnet.TROVE_MANAGER, LiquityMainnet.STABILITY_POOL, LiquityMainnet.BORROWER_OPERATIONS),
            LiquityMainnet.LUSD
        );
        deployCodeTo("MockLiquity.sol:MockTroveManager", LiquityMainnet.TROVE_MANAGER);
        deployCodeTo("MockLiquity.sol:MockActivePool", LiquityMainnet.ACTIVE_POOL);
        // The redeem adapter constructor cross-checks TroveManager.activePool().
        MockTroveManager(LiquityMainnet.TROVE_MANAGER)
            .init(MockLUSD(LiquityMainnet.LUSD), MockActivePool(payable(LiquityMainnet.ACTIVE_POOL)), 2000e18);
        DeployDeterministic.L1Lusd memory l =
            d.deployL1Lusd(s.pool, LiquityMainnet.LUSD, LiquityMainnet.TROVE_MANAGER, LiquityMainnet.ACTIVE_POOL);
        assertEq(ParnoteEscrowSecp256k1LUSD(l.escrowLusd).TROVE_MANAGER(), LiquityMainnet.TROVE_MANAGER);
        emit log_named_address("P[LUSD]", l.poolLusd);
        emit log_named_bytes32("P[LUSD] runtime keccak", l.poolLusd.codehash);
        emit log_named_address("ParnoteEscrowSecp256k1LUSD", l.escrowLusd);
        emit log_named_bytes32("ParnoteEscrowSecp256k1LUSD runtime keccak", l.escrowLusd.codehash);
        emit log_named_address("ParnoteRedeemAdapter", l.redeem);
        emit log_named_bytes32("ParnoteRedeemAdapter runtime keccak", l.redeem.codehash);
    }

    function test_LusdDeploymentRefusedOnBase() public {
        vm.chainId(8453);
        DeployDeterministic d = new DeployDeterministic();
        vm.expectRevert("LUSD contracts are Ethereum L1 only");
        d.deployL1Lusd(address(1), address(2), address(3), address(4));
    }
}
