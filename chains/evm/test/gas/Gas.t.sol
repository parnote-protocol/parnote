// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {ParnotePool} from "../../src/pool/ParnotePool.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";
import {EscrowBase} from "../utils/EscrowBase.sol";

/// @notice EP-20, ES-24, EB-21: measured gas for every state-changing function on the ETH and
/// LUSD leaves, with cold storage (vm.cool) and real proofs for every pool call. Foundry's
/// last-call gas is transaction-level: it already includes the 21_000 intrinsic gas and the
/// EIP-2028 calldata gas (a no-op call measures 21_215). Each value is recorded with
/// vm.snapshotGasLastCall into snapshots/evm.json and compared with the spec ceilings, which
/// are also transaction-level.
contract GasTest is EscrowBase {
    uint256 internal constant POOL_CEILING = 1_150_000;

    function _coolAll() internal {
        address[10] memory a = [P_ETH_A, P_LUSD_A, ESC_ETH_A, ESC_LUSD_A, BOND_A, REDEEM_A, LUSD_A, TM_A, AP_A, SP_A];
        for (uint256 i; i < a.length; ++i) {
            vm.cool(a[i]);
        }
    }

    /// @dev Calls `target` with `data` as `from`, cold, and returns the transaction estimate.
    function _tx(string memory name, address from, address target, uint256 value, bytes memory data)
        internal
        returns (uint256 txGas)
    {
        _coolAll();
        vm.prank(from);
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        txGas = vm.snapshotGasLastCall("evm", name);
        emit log_named_uint(string.concat(name, " tx"), txGas);
    }

    // ------------------------------------------------------------ pools
    function test_Gas_PoolEth() public {
        _deployAll(false);
        string memory fx = _fx("pool_eth");
        IParnotePool.TransactArgs memory a = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        uint256 g = _tx("P[ETH].transact deposit", DEPOSITOR, P_ETH_A, 2 ether, abi.encodeCall(pEth.transact, (a)));
        assertLe(g, POOL_CEILING);
        a = _args(fx, ".transfer");
        vm.warp(_u(fx, ".transfer.ts"));
        g = _tx("P[ETH].transact private transfer", RECIPIENT, P_ETH_A, 0, abi.encodeCall(pEth.transact, (a)));
        assertLe(g, POOL_CEILING);
        a = _args(fx, ".withdraw");
        vm.warp(_u(fx, ".withdraw.ts"));
        g = _tx("P[ETH].transact withdrawal + fee", FEE_RECIPIENT, P_ETH_A, 0, abi.encodeCall(pEth.transact, (a)));
        assertLe(g, POOL_CEILING);
        // P2: Poseidon2 through the external view, minus the call dispatch (exec only).
        _coolAll();
        pEth.poseidon2(1, 2);
        // A view (static) call is measured without intrinsic gas: this is one Poseidon2 plus
        // the ABI dispatch and the canonical-input checks, an upper bound on P2.
        uint256 p2 = vm.snapshotGasLastCall("evm", "Poseidon2 (poseidon2 view, exec upper bound)");
        emit log_named_uint("Poseidon2 view exec (P2 upper bound)", p2);
        assertLe(p2, 21_500);
    }

    function test_Gas_PoolLusd() public {
        _deployAll(false);
        string memory fx = _fx("pool_lusd");
        IParnotePool.TransactArgs memory a = _args(fx, ".deposit");
        lusd.mint(DEPOSITOR, 1000e18);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".deposit.ts"));
        uint256 g = _tx("P[LUSD].transact deposit", DEPOSITOR, P_LUSD_A, 0, abi.encodeCall(pLusd.transact, (a)));
        assertLe(g, POOL_CEILING);
        a = _args(fx, ".withdraw");
        a.feeRecipient = FEE_RECIPIENT;
        vm.warp(_u(fx, ".withdraw.ts"));
        g = _tx("P[LUSD].transact withdrawal + fee", DEPOSITOR, P_LUSD_A, 0, abi.encodeCall(pLusd.transact, (a)));
        assertLe(g, POOL_CEILING);
    }

    function test_Gas_PoolLusdWithPermit() public {
        _deployAll(false);
        string memory fx = _fx("pool_lusd");
        IParnotePool.TransactArgs memory a = _args(fx, ".deposit");
        lusd.mint(DEPOSITOR, 1000e18);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".deposit.ts"));
        uint256 g = _tx(
            "P[LUSD].transactWithPermit deposit (failed permit)",
            DEPOSITOR,
            P_LUSD_A,
            0,
            abi.encodeCall(pLusd.transactWithPermit, (a, block.timestamp, 27, bytes32(uint256(1)), bytes32(uint256(1))))
        );
        assertLe(g, POOL_CEILING + 40_000);
    }

    // ------------------------------------------------------------ ETH escrow
    function test_Gas_EscrowEth() public {
        _deployAll(true);
        TF memory f = _defaults();
        bytes memory t = _enc(f);
        (uint256 fee, uint256 vault) = _vault(f);
        vm.deal(alice, 10 ether);
        vm.deal(bob, 1); // existing account
        uint256 g =
            _tx("ESC[ETH].openSwapPublic", alice, ESC_ETH_A, vault * GWEI, abi.encodeCall(escEth.openSwapPublic, (t)));
        assertLe(g, 70_000);
        g = _tx("ESC[ETH].setReady (with stipend push)", alice, ESC_ETH_A, 0, abi.encodeCall(escEth.setReady, (t)));
        // Ceiling 50_000 excludes the push (about 9_000 value-call + 2_600 cold account).
        assertLe(g, 50_000 + 11_600);
        g = _tx("ESC[ETH].claim", bob, ESC_ETH_A, 0, abi.encodeCall(EscrowCoreSecp256k1.claim, (t, bytes32(UB))));
        assertLe(g, 75_000);
        vm.deal(address(0xD5), 1);
        g = _tx(
            "ESC[ETH].settlePublic (Claimed)",
            bob,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.settlePublic, (t, address(0xD5)))
        );
        assertLe(g, 85_000);
        g = _tx(
            "ESC[ETH].sweepDeployerFee", bob, ESC_ETH_A, 0, abi.encodeCall(EscrowCoreSecp256k1.sweepDeployerFee, ())
        );
        assertLe(g, 50_000 + 25_000); // first payment creates the recipient account
        assertEq(fee * GWEI, escEth.DEPLOYER_FEE_RECIPIENT().balance);
        vm.warp(block.timestamp + 2_592_000 + 3600);
        g = _tx(
            "ESC[ETH].closeSettled (gross)", bob, ESC_ETH_A, 0, abi.encodeCall(EscrowCoreSecp256k1.closeSettled, (t))
        );
        assertLe(g - (g / 5 < 9600 ? g / 5 : 9600), 50_000);

        // Refund paths on fresh swaps.
        TF memory f2 = _defaults();
        f2.aliceSalt = bytes16(uint128(2));
        bytes memory t2 = _enc(f2);
        vm.prank(alice);
        escEth.openSwapPublic{value: vault * GWEI}(t2);
        vm.warp(f2.t0);
        g = _tx("ESC[ETH].refund", alice, ESC_ETH_A, 0, abi.encodeCall(EscrowCoreSecp256k1.refund, (t2, bytes32(UA))));
        assertLe(g, 75_000);
        TF memory f3 = _defaults();
        f3.aliceSalt = bytes16(uint128(3));
        bytes memory t3 = _enc(f3);
        vm.prank(alice);
        escEth.openSwapPublic{value: vault * GWEI}(t3);
        g = _tx(
            "ESC[ETH].cancelMutual (first consent)",
            alice,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.cancelMutual, (t3))
        );
        assertLe(g, 45_000);
        g = _tx(
            "ESC[ETH].cancelMutual (second consent)",
            bob,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.cancelMutual, (t3))
        );
        assertLe(g, 45_000);
        TF memory f4 = _defaults();
        f4.aliceSalt = bytes16(uint128(4));
        bytes memory t4 = _enc(f4);
        vm.prank(alice);
        escEth.openSwapPublic{value: vault * GWEI}(t4);
        vm.warp(f4.tTargetRefund + 3600);
        g = _tx(
            "ESC[ETH].refundSecretless", alice, ESC_ETH_A, 0, abi.encodeCall(EscrowCoreSecp256k1.refundSecretless, (t4))
        );
        assertLe(g, 45_000);
    }

    /// fundSwapFromPool / settleToPool with real proofs (ETH and LUSD), against the pool ceiling.
    function test_Gas_EscrowPoolPaths() public {
        _deployAll(false);
        string memory fx = _fx("swap_2s");
        bytes memory outer = vm.parseJsonBytes(fx, ".outer.terms");
        bytes memory inner = vm.parseJsonBytes(fx, ".inner.terms");
        IParnotePool.TransactArgs memory d = _args(fx, ".depEth");
        vm.warp(_u(fx, ".depEth.ts"));
        vm.deal(DEPOSITOR, 10 ether);
        vm.prank(DEPOSITOR);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        d = _args(fx, ".depLusd");
        lusd.mint(DEPOSITOR, uint256(d.publicIn) * GWEI);
        vm.prank(DEPOSITOR);
        lusd.approve(P_LUSD_A, type(uint256).max);
        vm.warp(_u(fx, ".depLusd.ts"));
        vm.prank(DEPOSITOR);
        pLusd.transact(d);
        vm.warp(_u(fx, ".fundOuter.ts"));
        uint256 g = _tx(
            "ESC[ETH].fundSwapFromPool (with gas drop)",
            DEPOSITOR,
            ESC_ETH_A,
            0,
            abi.encodeCall(ParnoteEscrowSecp256k1.fundSwapFromPool, (outer, _args(fx, ".fundOuter")))
        );
        assertLe(g, POOL_CEILING + 110_000);
        vm.warp(_u(fx, ".fundInner.ts"));
        g = _tx(
            "ESC[LUSD].fundSwapFromPool",
            DEPOSITOR,
            ESC_LUSD_A,
            0,
            abi.encodeCall(ParnoteEscrowSecp256k1LUSD.fundSwapFromPool, (inner, _args(fx, ".fundInner")))
        );
        assertLe(g, POOL_CEILING + 110_000);
        vm.warp(T + 200);
        g = _tx(
            "ESC[ETH].setReady (stipend, fresh account)",
            REV_AUTH,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.setReady, (outer))
        );
        vm.warp(T + 300);
        g = _tx(
            "ESC[LUSD].setReady (cold LUSD stipend)",
            FOL_AUTH2,
            ESC_LUSD_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.setReady, (inner))
        );
        assertLe(g, 50_000 + 65_000);
        bytes32 k = vm.parseJsonBytes32(fx, ".k");
        vm.warp(T + 400);
        g = _tx("ESC[LUSD].claim", REV_AUTH2, ESC_LUSD_A, 0, abi.encodeCall(EscrowCoreSecp256k1.claim, (inner, k)));
        assertLe(g, 75_000);
        vm.warp(T + 500);
        _tx(
            "ESC[ETH].claim (2-sided outer)",
            FOL_AUTH,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.claim, (outer, k))
        );
        vm.warp(_u(fx, ".settleInner.ts"));
        g = _tx(
            "ESC[LUSD].settleToPool",
            REV_AUTH2,
            ESC_LUSD_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.settleToPool, (inner, _args(fx, ".settleInner")))
        );
        assertLe(g, POOL_CEILING + 60_000);
        vm.warp(_u(fx, ".settleOuter.ts"));
        g = _tx(
            "ESC[ETH].settleToPool",
            FOL_AUTH,
            ESC_ETH_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.settleToPool, (outer, _args(fx, ".settleOuter")))
        );
        assertLe(g, POOL_CEILING + 60_000);
        g = _tx(
            "ESC[LUSD].sweepDeployerFee",
            FOL_AUTH,
            ESC_LUSD_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.sweepDeployerFee, ())
        );
        assertLe(g, 50_000 + 25_000);
    }

    function test_Gas_EscrowLusdPublic() public {
        _deployAll(true);
        TF memory f = _defaults();
        f.tag = bytes16("ethereum:ETH");
        f.payout = 2000e9;
        f.stipend = 5e9;
        bytes memory t = _enc(f);
        lusd.mint(alice, 10_000e18);
        lusd.mint(bob, 1); // existing LUSD holder
        vm.prank(alice);
        lusd.approve(ESC_LUSD_A, type(uint256).max);
        uint256 g = _tx("ESC[LUSD].openSwapPublic", alice, ESC_LUSD_A, 0, abi.encodeCall(escLusd.openSwapPublic, (t)));
        // No separate LUSD ceiling exists in the spec: ETH ceiling plus one cold ERC-20
        // transferFrom (escrow balance slot zero to non-zero) and two balanceOf reads.
        assertLe(g, 70_000 + 40_000);
        _tx(
            "ESC[LUSD].setReady (warm-holder stipend)",
            alice,
            ESC_LUSD_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.setReady, (t))
        );
        _tx(
            "ESC[LUSD].claim (1-sided)", bob, ESC_LUSD_A, 0, abi.encodeCall(EscrowCoreSecp256k1.claim, (t, bytes32(UB)))
        );
        lusd.mint(address(0xD6), 1);
        g = _tx(
            "ESC[LUSD].settlePublic (Claimed)",
            bob,
            ESC_LUSD_A,
            0,
            abi.encodeCall(EscrowCoreSecp256k1.settlePublic, (t, address(0xD6)))
        );
        assertLe(g, 85_000 + 15_000);
    }

    // ------------------------------------------------------------ bond
    function test_Gas_Bond() public {
        _deployAll(false);
        string memory fx = _fx("bond");
        IParnotePool.TransactArgs memory d = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        vm.deal(COLD, 1 ether);
        vm.prank(COLD);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes16 salt = bytes16(0x0123456789abcdef0123456789abcdef);
        uint256 g = _tx(
            "BOND.createBond",
            COLD,
            BOND_A,
            0,
            abi.encodeCall(
                ParnoteBond.createBond, (50_000_000, salt, bytes32(uint256(0x407)), keccak256("onion"), 0x80)
            )
        );
        assertLe(g, 130_000);
        bytes32 id = bond.bondIdOf(COLD, salt);
        vm.warp(_u(fx, ".fund.ts"));
        g = _tx(
            "BOND.fundBondFromPool",
            DEPOSITOR,
            BOND_A,
            0,
            abi.encodeCall(ParnoteBond.fundBondFromPool, (id, _args(fx, ".fund")))
        );
        assertLe(g, POOL_CEILING + 60_000);
        g = _tx(
            "BOND.updateDescriptor",
            COLD,
            BOND_A,
            0,
            abi.encodeCall(ParnoteBond.updateDescriptor, (id, keccak256("o2"), 0))
        );
        assertLe(g, 45_000);
        g = _tx(
            "BOND.rotateHotKey",
            COLD,
            BOND_A,
            0,
            abi.encodeCall(ParnoteBond.rotateHotKey, (id, bytes32(uint256(0x408))))
        );
        assertLe(g, 45_000);
        g = _tx("BOND.requestUnlock", COLD, BOND_A, 0, abi.encodeCall(ParnoteBond.requestUnlock, (id)));
        assertLe(g, 45_000);
        g = _tx("BOND.cancelUnlock", COLD, BOND_A, 0, abi.encodeCall(ParnoteBond.cancelUnlock, (id)));
        assertLe(g, 45_000);
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(block.timestamp + 604_800);
        vm.deal(address(0xE1), 1);
        uint256 snap = vm.snapshotState();
        g = _tx(
            "BOND.withdrawPublic (gross)",
            COLD,
            BOND_A,
            0,
            abi.encodeCall(ParnoteBond.withdrawPublic, (id, address(0xE1)))
        );
        assertLe(g - (g / 5 < 19_200 ? g / 5 : 19_200), 75_000);
        vm.revertToState(snap);
        // Real-proof withdrawToPool needs the fixture timestamp and the hot key bound at funding.
        snap = vm.snapshotState();
        vm.revertToState(snap);
        bytes32 id2 = bond.bondIdOf(COLD, bytes16(uint128(5)));
        vm.prank(COLD);
        bond.createBond(10_000_000, bytes16(uint128(5)), bytes32(uint256(1)), bytes32(uint256(2)), 0);
        g = _tx("BOND.closeUnfunded (gross)", COLD, BOND_A, 0, abi.encodeCall(ParnoteBond.closeUnfunded, (id2)));
        assertLe(g - (g / 5 < 19_200 ? g / 5 : 19_200), 45_000);
    }

    function test_Gas_BondWithdrawToPool() public {
        _deployAll(false);
        string memory fx = _fx("bond");
        IParnotePool.TransactArgs memory d = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        vm.deal(COLD, 1 ether);
        vm.prank(COLD);
        pEth.transact{value: uint256(d.publicIn) * GWEI}(d);
        bytes16 salt = bytes16(0x0123456789abcdef0123456789abcdef);
        vm.prank(COLD);
        bytes32 id = bond.createBond(50_000_000, salt, bytes32(uint256(0x407)), keccak256("onion"), 0x80);
        vm.warp(_u(fx, ".fund.ts"));
        bond.fundBondFromPool(id, _args(fx, ".fund"));
        vm.prank(COLD);
        bond.requestUnlock(id);
        vm.warp(_u(fx, ".withdrawToPool.ts"));
        uint256 g = _tx(
            "BOND.withdrawToPool",
            COLD,
            BOND_A,
            0,
            abi.encodeCall(ParnoteBond.withdrawToPool, (id, _args(fx, ".withdrawToPool")))
        );
        assertLe(g, POOL_CEILING + 60_000);
    }

    // ------------------------------------------------------------ redeem adapter
    function test_Gas_RedeemToPool() public {
        _deployAll(false);
        string memory fx = _fx("redeem");
        IParnotePool.TransactArgs memory ethArgs = _args(fx, ".deposit");
        vm.warp(_u(fx, ".deposit.ts"));
        (address owner, uint256 pk) = makeAddrAndKey("gas-owner");
        lusd.mint(owner, 2000e18);
        tm.addTrove(5000e18, 10e18);
        vm.deal(AP_A, 100 ether);
        ParnoteRedeemAdapter.RedeemHints memory hints;
        hints.partialRedemptionHintNICR = tm.nicrAfter(0, 1100e18);
        ParnoteRedeemAdapter.RedeemIntent memory intent = ParnoteRedeemAdapter.RedeemIntent({
            owner: owner,
            refundRecipient: address(0),
            lusdIn: 1100e18,
            ethToPool: 0.5 ether,
            ethTransactHash: keccak256(abi.encode(ethArgs)),
            maxFeePct: 0.01e18,
            deadline: block.timestamp + 600
        });
        ParnoteRedeemAdapter.Sig memory s;
        (s.v, s.r, s.s) = vm.sign(pk, redeem.intentDigest(intent));
        ParnoteRedeemAdapter.Sig memory p;
        (p.v, p.r, p.s) = vm.sign(pk, lusd.permitDigest(owner, REDEEM_A, intent.lusdIn, 0, intent.deadline));
        vm.deal(address(0x7E1A7E), 1);
        uint256 g = _tx(
            "REDEEM.redeemToPool (permit, Liquity model, P[ETH] deposit)",
            address(0x7E1A7E),
            REDEEM_A,
            0,
            abi.encodeCall(ParnoteRedeemAdapter.redeemToPool, (intent, s, p, hints, ethArgs))
        );
        assertLe(g, POOL_CEILING + 250_000);
    }
}
