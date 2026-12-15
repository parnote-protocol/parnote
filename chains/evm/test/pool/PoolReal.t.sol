// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ParnotePool} from "../../src/pool/ParnotePool.sol";
import {PoolCore} from "../../src/pool/PoolCore.sol";
import {Base} from "../utils/Base.sol";

/// @notice Real Groth16 proofs (DEVNET_TEST_ONLY key) through the production pools.
contract PoolRealTest is Base {
    string internal fxEth;
    string internal fxLusd;

    function setUp() public {
        _deployAll(false);
        fxEth = _fx("pool_eth");
        fxLusd = _fx("pool_lusd");
    }

    function _deposit() internal returns (IParnotePool.TransactArgs memory a) {
        a = _args(fxEth, ".deposit");
        vm.warp(_u(fxEth, ".deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        (uint64 leaf, uint256 root) = pEth.transact{value: uint256(a.publicIn) * GWEI}(a);
        assertEq(leaf, 0);
        assertEq(root, _u(fxEth, ".deposit.newRoot"), "EP-6 root parity with the reference tree");
    }

    /// EP-6, EP-16 and the full ETH lifecycle: deposit, private transfer, withdrawal with a bound fee.
    function test_EthLifecycle_RealProofs() public {
        _deposit();
        assertEq(pEth.trackedTvlGwei(), 2e9);
        assertEq(address(pEth).balance, 2 ether);

        IParnotePool.TransactArgs memory t = _args(fxEth, ".transfer");
        vm.warp(_u(fxEth, ".transfer.ts"));
        vm.prank(RECIPIENT);
        (uint64 leaf, uint256 root) = pEth.transact(t);
        assertEq(leaf, 2);
        assertEq(root, _u(fxEth, ".transfer.newRoot"));
        assertEq(pEth.rootHead(), 2);

        IParnotePool.TransactArgs memory w = _args(fxEth, ".withdraw");
        vm.warp(_u(fxEth, ".withdraw.ts"));
        vm.prank(address(0xbeef)); // A-4: any relayer
        pEth.transact(w);
        assertEq(RECIPIENT.balance, 1.4 ether);
        assertEq(FEE_RECIPIENT.balance, 0.1 ether);
        assertEq(pEth.trackedTvlGwei(), 0.5e9);
        assertEq(address(pEth).balance, 0.5 ether);
        assertEq(pEth.currentRoot(), _u(fxEth, ".withdraw.newRoot"));
        assertEq(pEth.nextLeafIndex(), 6);
        assertTrue(pEth.nullifierSpent(w.nf0) && pEth.nullifierSpent(w.nf1));
    }

    /// EP-12: the on-chain ext_hash equals the independent JS reference encoder.
    function test_EP12_ExtHashMatchesReference() public view {
        IParnotePool.TransactArgs memory a = _args(fxEth, ".withdraw");
        assertEq(pEth.computeExtHash(a, address(0xbeef)), _u(fxEth, ".withdraw.extHash"));
        IParnotePool.TransactArgs memory d = _args(fxEth, ".deposit");
        assertEq(pEth.computeExtHash(d, DEPOSITOR), _u(fxEth, ".deposit.extHash"));
        // A-2: a different depositor changes ext_hash.
        assertTrue(pEth.computeExtHash(d, RECIPIENT) != _u(fxEth, ".deposit.extHash"));
    }

    /// EP-13: one valid proof fails after a chain id change and at a second deployment address.
    function test_EP13_ChainIdAndAddressBinding() public {
        IParnotePool.TransactArgs memory a = _args(fxEth, ".deposit");
        vm.warp(_u(fxEth, ".deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.chainId(999);
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        pEth.transact{value: 2 ether}(a);
        vm.chainId(31_337);
        ParnotePool other = new ParnotePool();
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        other.transact{value: 2 ether}(a);
        vm.prank(DEPOSITOR);
        pEth.transact{value: 2 ether}(a);
    }

    /// A-2: a deposit proof prepared for one caller cannot be executed by another.
    function test_A2_DepositBindsCaller() public {
        IParnotePool.TransactArgs memory a = _args(fxEth, ".deposit");
        vm.deal(RECIPIENT, 10 ether);
        vm.prank(RECIPIENT);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500E)));
        pEth.transact{value: 2 ether}(a);
    }

    /// EP-8: replay of a spent proof reverts 0x500D.
    function test_EP8_ReplayRejected() public {
        IParnotePool.TransactArgs memory a = _deposit();
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x500D)));
        pEth.transact{value: 2 ether}(a);
    }

    /// EP-14: Groth16 rejects tampered proofs and inputs.
    function test_EP14_TamperedProofsRejected() public {
        IParnotePool.TransactArgs memory a = _args(fxEth, ".deposit");
        vm.deal(DEPOSITOR, 100 ether);
        uint256 snap = vm.snapshotState();
        // Swapped G2 limbs.
        IParnotePool.TransactArgs memory b = _args(fxEth, ".deposit");
        (b.proof[2], b.proof[3]) = (b.proof[3], b.proof[2]);
        _expectPool(b, 0x500E);
        // Un-negated A.
        b = _args(fxEth, ".deposit");
        b.proof[1] = P_BN254 - b.proof[1];
        _expectPool(b, 0x500E);
        // Infinity points.
        b = _args(fxEth, ".deposit");
        (b.proof[0], b.proof[1]) = (0, 0);
        _expectPool(b, 0x500E);
        b = _args(fxEth, ".deposit");
        (b.proof[6], b.proof[7]) = (0, 0);
        _expectPool(b, 0x500E);
        b = _args(fxEth, ".deposit");
        (b.proof[2], b.proof[3], b.proof[4], b.proof[5]) = (0, 0, 0, 0);
        _expectPool(b, 0x500E);
        // Coordinates >= P_BN254.
        b = _args(fxEth, ".deposit");
        b.proof[7] = b.proof[7] + P_BN254;
        _expectPool(b, 0x5009);
        // Single-bit input changes.
        b = _args(fxEth, ".deposit");
        b.cm0 ^= 1;
        _expectPool(b, 0x500E);
        b = _args(fxEth, ".deposit");
        b.ct[100] = bytes1(uint8(b.ct[100]) ^ 1);
        _expectPool(b, 0x500E);
        vm.revertToState(snap);
        vm.prank(DEPOSITOR);
        pEth.transact{value: 2 ether}(a);
    }

    function _expectPool(IParnotePool.TransactArgs memory b, uint16 code) internal {
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, code));
        pEth.transact{value: uint256(b.publicIn) * GWEI}(b);
    }

    /// EP-1: nf + R_BN254 is rejected as non-canonical before any nullifier read.
    function test_EP1_NonCanonicalNullifierAlias() public {
        IParnotePool.TransactArgs memory a = _deposit();
        a.nf0 += R_BN254;
        vm.prank(DEPOSITOR);
        vm.expectRevert(abi.encodeWithSelector(PoolCore.PoolError.selector, uint16(0x5009)));
        pEth.transact{value: 2 ether}(a);
    }

    /// EP-16: the sync accumulator recomputed from the Transact log preimage equals storage.
    function test_EP16_SyncAccumulatorFromLogs() public {
        IParnotePool.TransactArgs memory a = _args(fxEth, ".deposit");
        vm.warp(_u(fxEth, ".deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.recordLogs();
        vm.prank(DEPOSITOR);
        pEth.transact{value: 2 ether}(a);
        bytes32 acc =
            sha256(abi.encodePacked("parnote-sync-evm-v1", bytes32(0), uint8(1), a.cm0, a.cm1, a.nf0, a.nf1, a.ct));
        assertEq(pEth.syncAccumulator(), acc);
        assertEq(vm.getRecordedLogs().length, 1);
    }

    /// P[LUSD]: real-proof deposit via transact (approve) and withdrawal paying relayer fee in LUSD.
    function test_LusdLifecycle_RealProofs() public {
        IParnotePool.TransactArgs memory d = _args(fxLusd, ".deposit");
        lusd.mint(DEPOSITOR, 1000e18);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, 1000e18);
        vm.warp(_u(fxLusd, ".deposit.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(d);
        assertEq(lusd.balanceOf(P_LUSD_A), 1000e18);
        assertEq(pLusd.trackedTvlGwei(), 1000e9);

        IParnotePool.TransactArgs memory w = _args(fxLusd, ".withdraw");
        w.feeRecipient = FEE_RECIPIENT; // unbound fee (flags bit 0 clear): the submitter picks it
        vm.warp(_u(fxLusd, ".withdraw.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(w);
        assertEq(lusd.balanceOf(RECIPIENT), 500e18);
        assertEq(lusd.balanceOf(FEE_RECIPIENT), 100e18);
        assertEq(lusd.balanceOf(P_LUSD_A), 400e18);
        assertEq(pLusd.trackedTvlGwei(), 400e9);
    }

    /// P[LUSD] transactWithPermit with a real proof: a permit that fails (here: a signature for
    /// another owner, as after a front-run) is ignored and the existing allowance is used.
    function test_LusdTransactWithPermit_FailedPermitTolerated() public {
        (, uint256 pk) = makeAddrAndKey("someone-else");
        uint256 deadline = block.timestamp + 600;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, lusd.permitDigest(DEPOSITOR, P_LUSD_A, 1000e18, 0, deadline));
        IParnotePool.TransactArgs memory d = _args(fxLusd, ".deposit");
        lusd.mint(DEPOSITOR, 1000e18);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, 1000e18);
        vm.warp(_u(fxLusd, ".deposit.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transactWithPermit(d, deadline, v, r, s);
        assertEq(pLusd.trackedTvlGwei(), 1000e9);
        assertEq(lusd.balanceOf(P_LUSD_A), 1000e18);
    }

    /// The pool and the Solana program embed the same verifying key (960-byte SHA-256).
    function test_VkSha256MatchesCircuitKey() public view {
        assertEq(pEth.vkSha256(), 0x7af6dfd8df92c86e90214759290486dafa0b74d67aae6290eca0f3cfb401c791);
        assertEq(pLusd.vkSha256(), pEth.vkSha256());
        string memory vk =
            vm.readFile(string.concat(vm.projectRoot(), "/../../circuits/keys/devnet_test_only/verification_key.json"));
        bytes memory enc;
        enc = abi.encodePacked(vm.parseJsonUint(vk, ".vk_alpha_1[0]"), vm.parseJsonUint(vk, ".vk_alpha_1[1]"));
        string[3] memory g2 = ["vk_beta_2", "vk_gamma_2", "vk_delta_2"];
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat(".", g2[i]);
            enc = abi.encodePacked(
                enc,
                vm.parseJsonUint(vk, string.concat(k, "[0][1]")),
                vm.parseJsonUint(vk, string.concat(k, "[0][0]")),
                vm.parseJsonUint(vk, string.concat(k, "[1][1]")),
                vm.parseJsonUint(vk, string.concat(k, "[1][0]"))
            );
        }
        for (uint256 j; j < 8; ++j) {
            string memory k = string.concat(".IC[", vm.toString(j), "]");
            enc = abi.encodePacked(
                enc, vm.parseJsonUint(vk, string.concat(k, "[0]")), vm.parseJsonUint(vk, string.concat(k, "[1]"))
            );
        }
        assertEq(enc.length, 960);
        assertEq(sha256(enc), pEth.vkSha256());
    }
}
