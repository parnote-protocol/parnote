// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PoseidonBN254} from "../../src/crypto/PoseidonBN254.sol";
import {MerkleZeros} from "../../src/crypto/MerkleZeros.sol";
import {PoseidonRef} from "../utils/PoseidonRef.sol";
import {ParnotePoolHarness} from "../harness/PoolHarness.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";

contract PoseidonHost {
    function h(uint256 a, uint256 b) external pure returns (uint256) {
        return PoseidonBN254.hash2(a, b);
    }
}

/// @notice Poseidon2 byte-for-byte against spec/vectors/v3_test_vectors.json (circomlibjs-generated,
/// asserted on Solana Devnet) and differential fuzz against a plain-round reference.
contract PoseidonTest is Test {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    string internal v3;
    PoseidonHost internal host;

    function setUp() public {
        v3 = vm.readFile(string.concat(vm.projectRoot(), "/../../spec/vectors/v3_test_vectors.json"));
        host = new PoseidonHost();
    }

    function test_PoseidonVectors_t3() public view {
        uint256[5] memory idx = [uint256(4), 6, 7, 8, 11];
        for (uint256 i; i < idx.length; ++i) {
            string memory k = string.concat(".vectors[", vm.toString(idx[i]), "]");
            assertEq(vm.parseJsonString(v3, string.concat(k, ".family")), "poseidon");
            uint256 a =
                vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, ".input.inputs_be_hex[0]"))));
            uint256 b =
                vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, ".input.inputs_be_hex[1]"))));
            uint256 want =
                vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, ".expected.output_be_hex"))));
            assertEq(host.h(a, b), want);
            assertEq(PoseidonRef.hash2(a, b), want);
        }
    }

    /// ZEROS[1..32] equal the merkle_zeros vector; the 992-byte table holds ZEROS[1..31].
    function test_MerkleZerosVector() public pure {
        bytes memory z = MerkleZeros.table();
        assertEq(z.length, 992);
        uint256 prev = 0;
        for (uint256 l = 1; l <= 32; ++l) {
            uint256 cur = PoseidonRef.hash2(prev, prev);
            if (l < 32) {
                uint256 t;
                assembly {
                    t := mload(add(z, shl(5, l)))
                }
                assertEq(t, cur);
            }
            prev = cur;
        }
        assertEq(prev, MerkleZeros.ZERO_32);
        assertEq(MerkleZeros.ZERO_1, 0x2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864);
    }

    function test_MerkleZerosMatchV3Vector() public view {
        string memory k = ".vectors[40].expected.zeros_be_hex";
        bytes memory z = MerkleZeros.table();
        for (uint256 l = 1; l < 32; ++l) {
            uint256 want =
                vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, "[", vm.toString(l), "]"))));
            uint256 t;
            assembly {
                t := mload(add(z, shl(5, l)))
            }
            assertEq(t, want);
        }
        assertEq(
            MerkleZeros.ZERO_32, vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, "[32]"))))
        );
    }

    /// Differential fuzz: optimized (sparse, lazy) == plain reference for all canonical inputs.
    function testFuzz_PoseidonMatchesReference(uint256 a, uint256 b) public view {
        a = a % R;
        b = b % R;
        assertEq(host.h(a, b), PoseidonRef.hash2(a, b));
    }

    function test_PoseidonEdgeInputs() public view {
        uint256[4] memory e = [uint256(0), 1, R - 1, R - 2];
        for (uint256 i; i < 4; ++i) {
            for (uint256 j; j < 4; ++j) {
                assertEq(host.h(e[i], e[j]), PoseidonRef.hash2(e[i], e[j]));
            }
        }
    }

    /// merkle_insert vector family: the pool reproduces the shared Solana insert sequence.
    function test_MerkleInsertVector() public {
        vm.warp(1_800_000_000);
        ParnotePoolHarness p = new ParnotePoolHarness();
        string memory k = ".vectors[42]";
        assertEq(
            p.currentRoot(),
            vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(k, ".input.initial_root_be_hex"))))
        );
        for (uint256 i; i < 64; ++i) {
            string memory s = string.concat(k, ".expected.steps[", vm.toString(i), "]");
            if (!vm.keyExistsJson(v3, s)) break;
            IParnotePool.TransactArgs memory a;
            a.cm0 = vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(s, ".cm_0_be_hex"))));
            a.cm1 = vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(s, ".cm_1_be_hex"))));
            a.root = p.currentRoot();
            a.rootIndex = p.rootHead();
            a.nf0 = 2 * i + 1;
            a.nf1 = 2 * i + 2;
            a.ct = new bytes(178);
            vm.warp(block.timestamp + 1);
            (uint64 leaf, uint256 root) = p.transact(a);
            assertEq(leaf, vm.parseJsonUint(v3, string.concat(s, ".leaf_idx")));
            assertEq(
                root, vm.parseUint(string.concat("0x", vm.parseJsonString(v3, string.concat(s, ".new_root_be_hex"))))
            );
        }
    }
}
