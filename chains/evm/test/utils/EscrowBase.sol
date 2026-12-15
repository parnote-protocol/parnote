// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {Base} from "./Base.sol";

/// @dev Terms builder and helpers shared by the escrow suites.
abstract contract EscrowBase is Base {
    uint256 internal constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    struct TF {
        uint64 host;
        bytes16 tag;
        address alice;
        address bob;
        uint256 uax;
        uint256 uay;
        uint256 ubx;
        uint256 uby;
        uint256 xonly;
        bytes16 aliceSalt;
        bytes16 bobSalt;
        uint64 hint;
        uint64 payout;
        uint64 stipend;
        uint64 target;
        uint64 t0;
        uint64 tReady;
        uint64 tTargetRefund;
        uint32 claimWindow;
        uint32 minConf;
        bytes32 network;
        uint32 integratorId;
    }

    uint256 internal constant UA = 0xA11CE;
    uint256 internal constant UB = 0xB0B;
    address internal alice = address(uint160(uint256(keccak256("alice"))));
    address internal bob = address(uint160(uint256(keccak256("bob"))));

    function _enc(TF memory f) internal pure returns (bytes memory) {
        bytes memory a = abi.encodePacked(f.host, f.tag, f.alice, f.bob, f.uax, f.uay, f.ubx, f.uby, f.xonly);
        bytes memory b = abi.encodePacked(
            f.aliceSalt, f.bobSalt, f.hint, f.payout, f.stipend, f.target, f.t0, f.tReady, f.tTargetRefund
        );
        return abi.encodePacked(a, b, f.claimWindow, f.minConf, f.network, f.integratorId);
    }

    function _defaults() internal returns (TF memory f) {
        Vm.Wallet memory wa = vm.createWallet(UA);
        Vm.Wallet memory wb = vm.createWallet(UB);
        Vm.Wallet memory wx = vm.createWallet(0xCAFE);
        f.host = uint64(block.chainid);
        f.tag = bytes16("bitcoin:tBTC");
        f.alice = alice;
        f.bob = bob;
        f.uax = wa.publicKeyX;
        f.uay = wa.publicKeyY;
        f.ubx = wb.publicKeyX;
        f.uby = wb.publicKeyY;
        f.xonly = wx.publicKeyX;
        f.aliceSalt = bytes16(keccak256("as"));
        f.bobSalt = bytes16(keccak256("bs"));
        f.hint = 100;
        f.payout = 1e9;
        f.stipend = 1e6;
        f.target = 1e8;
        f.t0 = uint64(block.timestamp + 3600);
        f.tReady = uint64(block.timestamp + 7200);
        f.claimWindow = 3600;
        f.tTargetRefund = f.tReady + f.claimWindow + 172_800;
        f.minConf = 1;
        f.network = keccak256("regtest");
        f.integratorId = 0;
    }

    function _vault(TF memory f) internal pure returns (uint256 fee, uint256 vault) {
        fee = (uint256(f.payout) * 5) / 10_000;
        vault = uint256(f.payout) + fee + f.stipend;
    }

    function _err(uint16 code) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(EscrowCoreSecp256k1.EscrowError.selector, code);
    }

    /// @dev Reference terms_hash encoder (02-SPEC Section 4).
    function _refHash(address escrow, bytes memory terms) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("parnote-secp-evm-v1", escrow, terms));
    }

    /// @dev Stub-verifier pool withdrawal args funding `escrow` (harness pool).
    function _fundArgs(IParnotePool pool, address escrow, uint256 seed, uint64 publicOut)
        internal
        view
        returns (IParnotePool.TransactArgs memory a)
    {
        a = _stub(pool, seed, 0, publicOut, 0);
        a.recipient = escrow;
    }

    function _modexp(uint256 b, uint256 e, uint256 m) internal view returns (uint256 r) {
        (bool ok, bytes memory out) =
            address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, m));
        require(ok, "modexp");
        r = abi.decode(out, (uint256));
    }
}
