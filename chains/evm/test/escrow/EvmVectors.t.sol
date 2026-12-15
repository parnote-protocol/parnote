// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {EscrowBase} from "../utils/EscrowBase.sol";

/// @notice Replays spec/vectors/evm_escrow_secp_v1_vectors.json against the escrow.
contract EvmVectorsTest is EscrowBase {
    string internal v;

    function setUp() public {
        _deployAll(true);
        v = vm.readFile(string.concat(vm.projectRoot(), "/../../spec/vectors/evm_escrow_secp_v1_vectors.json"));
    }

    function _k(string memory fam, uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".", fam, "[", vm.toString(i), "].", field);
    }

    function test_TermsHashOnFourChains() public view {
        for (uint256 i; i < 4; ++i) {
            bytes memory t = vm.parseJsonBytes(v, _k("terms_hash_evm", i, "terms_hex"));
            assertEq(t.length, 356);
            assertEq(escEth.termsHashOf(t), vm.parseJsonBytes32(v, _k("terms_hash_evm", i, "terms_hash")));
            assertEq(
                uint64(
                    bytes8(t[0]) | (bytes8(t[1]) >> 8) | (bytes8(t[2]) >> 16) | (bytes8(t[3]) >> 24)
                        | (bytes8(t[4]) >> 32) | (bytes8(t[5]) >> 40) | (bytes8(t[6]) >> 48) | (bytes8(t[7]) >> 56)
                ),
                vm.parseJsonUint(v, _k("terms_hash_evm", i, "host_chain_id"))
            );
        }
    }

    function test_TermsEncodingOpensAndRejections() public {
        bytes memory t = vm.parseJsonBytes(v, ".terms_evm.terms_hex");
        (, uint64 vault) = escEth.quote(t);
        vm.deal(address(this), 100 ether);
        escEth.openSwapPublic{value: uint256(vault) * 1e9}(t);
        for (uint256 i; i < 16; ++i) {
            string memory k = string.concat(".terms_evm.rejections[", vm.toString(i), "]");
            if (!vm.keyExistsJson(v, k)) break;
            bytes memory r = vm.parseJsonBytes(v, string.concat(k, ".terms_hex"));
            uint16 code = uint16(vm.parseJsonUint(v, string.concat(k, ".expected_error")));
            uint256 value;
            try escEth.quote(r) returns (uint64, uint64 vv) {
                value = uint256(vv) * 1e9;
            } catch {}
            vm.expectRevert(_err(code));
            escEth.openSwapPublic{value: value}(r);
        }
    }

    function test_InstanceIds() public view {
        for (uint256 i; i < 4; ++i) {
            uint256 cid = vm.parseJsonUint(v, _k("evm_instance_id", i, "chain_id"));
            address e = vm.parseJsonAddress(v, _k("evm_instance_id", i, "escrow"));
            assertEq(
                sha256(abi.encodePacked("parnote-evm-instance-v1", cid, e)),
                vm.parseJsonBytes32(v, _k("evm_instance_id", i, "evm_instance_id"))
            );
        }
        for (uint256 i; i < 2; ++i) {
            bytes memory g = vm.parseJsonBytes(v, _k("sol_instance_id", i, "genesis_hash_hex"));
            bytes memory p = vm.parseJsonBytes(v, _k("sol_instance_id", i, "escrow_program_id_hex"));
            assertEq(
                sha256(abi.encodePacked("parnote-sol-instance-v1", g, p)),
                vm.parseJsonBytes32(v, _k("sol_instance_id", i, "sol_instance_id"))
            );
        }
    }

    function test_MulBaseEqAndAddrOfPoint() public view {
        for (uint256 i; i < 7; ++i) {
            bytes32 u = vm.parseJsonBytes32(v, _k("mul_base_eq_evm", i, "u"));
            bool want = vm.parseJsonBool(v, _k("mul_base_eq_evm", i, "result"));
            if (want) {
                address a = vm.parseJsonAddress(v, _k("mul_base_eq_evm", i, "expected_address"));
                assertTrue(escEth.mulBaseEq(u, a));
                assertEq(a, vm.addr(uint256(u)));
            } else {
                assertFalse(escEth.mulBaseEq(u, vm.addr(1)));
            }
        }
        for (uint256 i; i < 3; ++i) {
            uint256 x = vm.parseJsonUint(v, _k("addr_of_point", i, "x"));
            uint256 y = vm.parseJsonUint(v, _k("addr_of_point", i, "y"));
            assertEq(
                address(uint160(uint256(keccak256(abi.encodePacked(x, y))))),
                vm.parseJsonAddress(v, _k("addr_of_point", i, "address"))
            );
        }
    }

    function test_FeeAndConservation() public view {
        for (uint256 i; i < 5; ++i) {
            uint256 p = vm.parseJsonUint(v, _k("fee_and_conservation", i, "payout_gwei"));
            uint256 f = vm.parseJsonUint(v, _k("fee_and_conservation", i, "deployer_fee_gwei"));
            uint256 vv = vm.parseJsonUint(v, _k("fee_and_conservation", i, "vault_required_gwei"));
            assertEq(f, (p * 5) / 10_000);
            if (!vm.parseJsonBool(v, _k("fee_and_conservation", i, "vault_fits_u64"))) {
                assertGt(vv, type(uint64).max);
            }
        }
    }

    function test_SwapCorePackingAndAlias() public view {
        for (uint256 i; i < 3; ++i) {
            uint256 w = vm.parseJsonUint(v, _k("swap_core_packing", i, "word"));
            assertEq(uint8(w), vm.parseJsonUint(v, _k("swap_core_packing", i, "status")));
            assertEq(uint8(w >> 8), vm.parseJsonUint(v, _k("swap_core_packing", i, "flags")));
            assertEq(uint40(w >> 16), vm.parseJsonUint(v, _k("swap_core_packing", i, "t_claim_deadline")));
            assertEq(uint40(w >> 56), vm.parseJsonUint(v, _k("swap_core_packing", i, "settled_at")));
        }
        assertEq(
            vm.parseJsonAddress(v, ".forced_deposit.alias[0].l2"), address(0x1111000000000000000000000000000000001111)
        );
        assertEq(
            vm.parseJsonAddress(v, ".forced_deposit.alias[1].l2"), address(0x1111000000000000000000000000000000001110)
        );
    }
}
