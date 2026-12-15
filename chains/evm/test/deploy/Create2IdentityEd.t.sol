// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployDeterministic} from "../../script/DeployDeterministic.s.sol";
import {MockLUSD, MockActivePool, MockTroveManager} from "../mocks/MockLiquity.sol";
import {LiquityMainnet} from "../../src/interfaces/ILiquity.sol";
import {ParnoteEscrowEd25519LUSD} from "../../src/escrow/ParnoteEscrowEd25519LUSD.sol";
import {Ed25519Constants} from "../../src/ed25519/Ed25519Constants.sol";

/// @notice EE-24 and 06-SPEC Section 7 group 6: the comb table and the ETH Ed25519 escrow have
/// the same CREATE2 address and runtime code hash on chain ids 1, 11155111, 8453, 84532, 42161
/// and 56; the RFQ router on 1, 8453, 42161 and 56 (and the testnets 11155111, 84532, 421614, 97).
/// The deploy script re-runs ST-1..ST-12 on every chain. The LUSD Ed25519 escrow is L1 only.
contract Create2IdentityEdTest is Test {
    address internal constant PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes internal constant PROXY_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    function setUp() public {
        if (PROXY.code.length == 0) vm.etch(PROXY, PROXY_RUNTIME);
        vm.warp(1_800_000_000);
    }

    function _check(uint256[] memory chains, bool logAll) internal {
        address[3] memory first;
        bytes32[3] memory hashes;
        for (uint256 i; i < chains.length; ++i) {
            uint256 snap = vm.snapshotState();
            vm.chainId(chains[i]);
            DeployDeterministic d = new DeployDeterministic();
            DeployDeterministic.Shared memory s = d.deployShared();
            DeployDeterministic.EdRfq memory e = d.deployEdRfq(s.pool);
            assertTrue(d.verifyEd(e.escrowEd), "ST-1..ST-12 on this chain");
            assertEq(e.table.codehash, Ed25519Constants.COMB_TABLE_CODEHASH);
            assertEq(e.table.code.length, 12_289);
            address[3] memory a = [e.table, e.escrowEd, e.rfq];
            for (uint256 j; j < 3; ++j) {
                if (i == 0) {
                    first[j] = a[j];
                    hashes[j] = a[j].codehash;
                } else {
                    assertEq(a[j], first[j], "same address");
                    assertEq(a[j].codehash, hashes[j], "same runtime code hash");
                }
            }
            if (logAll || i == 0) {
                emit log_named_uint("chain id", chains[i]);
                emit log_named_address("  ParnoteEd25519Table", e.table);
                emit log_named_bytes32("  ParnoteEd25519Table runtime keccak", e.table.codehash);
                emit log_named_address("  ParnoteEscrowEd25519", e.escrowEd);
                emit log_named_bytes32("  ParnoteEscrowEd25519 runtime keccak", e.escrowEd.codehash);
                emit log_named_address("  ParnoteRfqRouter", e.rfq);
                emit log_named_bytes32("  ParnoteRfqRouter runtime keccak", e.rfq.codehash);
            }
            vm.revertToState(snap);
        }
    }

    function test_EdEscrowAndTableIdentityOnSixChains() public {
        uint256[] memory c = new uint256[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = (1, 11_155_111, 8453, 84_532, 42_161, 56);
        _check(c, true);
    }

    function test_RfqRouterIdentityOnFourMainnetsAndTestnets() public {
        uint256[] memory c = new uint256[](8);
        (c[0], c[1], c[2], c[3]) = (1, 8453, 42_161, 56);
        (c[4], c[5], c[6], c[7]) = (11_155_111, 84_532, 421_614, 97);
        _check(c, false);
    }

    function test_L1LusdEdDeploymentMainnetPins() public {
        vm.chainId(1);
        DeployDeterministic d = new DeployDeterministic();
        DeployDeterministic.Shared memory s = d.deployShared();
        DeployDeterministic.EdRfq memory e = d.deployEdRfq(s.pool);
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
        address edl = d.deployL1LusdEd(l.poolLusd, LiquityMainnet.LUSD, e.table);
        assertEq(ParnoteEscrowEd25519LUSD(edl).TROVE_MANAGER(), LiquityMainnet.TROVE_MANAGER);
        assertEq(ParnoteEscrowEd25519LUSD(edl).TABLE(), e.table);
        emit log_named_address("ParnoteEscrowEd25519LUSD", edl);
        emit log_named_bytes32("ParnoteEscrowEd25519LUSD runtime keccak", edl.codehash);
    }

    function test_LusdEdDeploymentRefusedOnBase() public {
        vm.chainId(8453);
        DeployDeterministic d = new DeployDeterministic();
        vm.expectRevert("LUSD contracts are Ethereum L1 only");
        d.deployL1LusdEd(address(1), address(2), address(3));
    }
}
