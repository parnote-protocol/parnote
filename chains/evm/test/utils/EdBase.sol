// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {EscrowCoreEd25519} from "../../src/escrow/EscrowCoreEd25519.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {ParnoteEscrowEd25519LUSD} from "../../src/escrow/ParnoteEscrowEd25519LUSD.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {Ed25519Yul} from "../../src/ed25519/Ed25519Yul.sol";
import {Base} from "./Base.sol";

/// @dev Ed25519 escrow and RFQ router deployment at the fixture addresses of
/// tools/gen_fixtures.mjs, plus a 452-byte terms builder (04-SPEC Section 4).
abstract contract EdBase is Base {
    address internal constant ESC_ED_ETH_A = address(uint160(0x5000000000000000000000000000000000000007));
    address internal constant ESC_ED_LUSD_A = address(uint160(0x5000000000000000000000000000000000000008));
    address internal constant RFQ_A = address(uint160(0x5000000000000000000000000000000000000009));
    address internal constant ED_TABLE_A = address(uint160(0x500000000000000000000000000000000000000a));
    address internal constant TOKEN_A = address(uint160(0x500000000000000000000000000000000000000B));

    uint256 internal constant ED_P = Ed25519Yul.P;
    uint256 internal constant ED_L = Ed25519Yul.L;

    ParnoteEscrowEd25519 internal escEdEth;
    ParnoteEscrowEd25519LUSD internal escEdLusd;
    ParnoteRfqRouter internal rfq;

    /// @dev One affine point word pair per key, read from the real-proof fixture.
    struct Keys {
        uint256[8] pts; // S_a.x, S_a.y, S_b.x, S_b.y, U_a.x, U_a.y, U_b.x, U_b.y
        uint256[8] q; // cofactor witnesses in the same order
        bytes32 sa;
        bytes32 sb;
    }

    struct TE {
        uint64 host;
        bytes16 tag;
        address alice;
        address bob;
        uint256[8] pts;
        bytes16 aliceSalt;
        bytes16 bobSalt;
        uint64 hint;
        uint64 payout;
        uint64 stipend;
        uint64 target;
        uint64 t0;
        uint64 tReady;
        uint64 t2;
        uint32 claimWindow;
        uint32 minConf;
        bytes32 network;
        uint32 integratorId;
    }

    address internal ealice = address(uint160(uint256(keccak256("ed-alice"))));
    address internal ebob = address(uint160(uint256(keccak256("ed-bob"))));

    function _deployEd(bool harness) internal {
        _deployAll(harness);
        deployCodeTo("ParnoteEd25519Table.sol:ParnoteEd25519Table", ED_TABLE_A);
        deployCodeTo("ParnoteEscrowEd25519.sol:ParnoteEscrowEd25519", abi.encode(P_ETH_A, ED_TABLE_A), ESC_ED_ETH_A);
        deployCodeTo(
            "ParnoteEscrowEd25519LUSD.sol:ParnoteEscrowEd25519LUSD",
            abi.encode(P_LUSD_A, LUSD_A, ED_TABLE_A),
            ESC_ED_LUSD_A
        );
        deployCodeTo("ParnoteRfqRouter.sol:ParnoteRfqRouter", abi.encode(P_ETH_A), RFQ_A);
        escEdEth = ParnoteEscrowEd25519(payable(ESC_ED_ETH_A));
        escEdLusd = ParnoteEscrowEd25519LUSD(ESC_ED_LUSD_A);
        rfq = ParnoteRfqRouter(payable(RFQ_A));
        vm.label(ED_TABLE_A, "ED_TABLE");
        vm.label(ESC_ED_ETH_A, "ESC_ED_ETH");
        vm.label(ESC_ED_LUSD_A, "ESC_ED_LUSD");
        vm.label(RFQ_A, "RFQ");
    }

    // ------------------------------------------------------------ keys and terms
    function _word(bytes memory b, uint256 off) internal pure returns (uint256 v) {
        assembly {
            v := mload(add(add(b, 32), off))
        }
    }

    /// @dev Keys of fixture leg `leg` (".eth" or ".lusd") of escrow_ed.json.
    function _keys(string memory fx, string memory leg) internal pure returns (Keys memory k) {
        bytes memory t = vm.parseJsonBytes(fx, string.concat(leg, ".terms"));
        for (uint256 i; i < 8; ++i) {
            k.pts[i] = _word(t, 64 + 32 * i);
        }
        uint256[] memory q = vm.parseJsonUintArray(fx, string.concat(leg, ".q"));
        for (uint256 i; i < 8; ++i) {
            k.q[i] = q[i];
        }
        k.sa = vm.parseJsonBytes32(fx, string.concat(leg, ".sa"));
        k.sb = vm.parseJsonBytes32(fx, string.concat(leg, ".sb"));
    }

    function _encE(TE memory f) internal pure returns (bytes memory) {
        bytes memory a = abi.encodePacked(
            f.host,
            f.tag,
            f.alice,
            f.bob,
            abi.encodePacked(f.pts[0], f.pts[1], f.pts[2], f.pts[3], f.pts[4], f.pts[5], f.pts[6], f.pts[7])
        );
        bytes memory b =
            abi.encodePacked(f.aliceSalt, f.bobSalt, f.hint, f.payout, f.stipend, f.target, f.t0, f.tReady, f.t2);
        return abi.encodePacked(a, b, f.claimWindow, f.minConf, f.network, f.integratorId);
    }

    function _defaultsE(Keys memory k) internal view returns (TE memory f) {
        f.host = uint64(block.chainid);
        f.tag = bytes16("zephyr:tZPH");
        f.alice = ealice;
        f.bob = ebob;
        f.pts = k.pts;
        f.aliceSalt = bytes16(keccak256("eas"));
        f.bobSalt = bytes16(keccak256("ebs"));
        f.hint = 1000;
        f.payout = 1e9;
        f.stipend = 1e6;
        f.target = 1e12;
        f.t0 = uint64(block.timestamp + 3600);
        f.tReady = uint64(block.timestamp + 7200);
        f.claimWindow = 3600;
        f.t2 = f.tReady + f.claimWindow + 172_800;
        f.minConf = 10;
        f.network = keccak256("zephyr-testnet");
        f.integratorId = 0;
    }

    function _vaultE(TE memory f) internal pure returns (uint256 fee, uint256 vault) {
        fee = (uint256(f.payout) * 5) / 10_000;
        vault = uint256(f.payout) + fee + f.stipend;
    }

    function _errE(uint16 code) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(EscrowCoreEd25519.EscrowError.selector, code);
    }

    /// @dev Reference terms_hash encoder (04-SPEC Section 4).
    function _refHashE(address escrow, bytes memory terms) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("parnote-ed25519-evm-v1", escrow, terms));
    }

    function _errR(uint16 code) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ParnoteRfqRouter.RfqError.selector, code);
    }

    /// @dev Stub-verifier pool withdrawal args funding `to` (harness pool).
    function _fundArgsE(IParnotePool pool, address to, uint256 seed, uint64 publicOut)
        internal
        view
        returns (IParnotePool.TransactArgs memory a)
    {
        a = _stub(pool, seed, 0, publicOut, 0);
        a.recipient = to;
    }
}
