// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {DeployDeterministic} from "../../script/DeployDeterministic.s.sol";

interface IOptimismPortal {
    function depositTransaction(address to, uint256 value, uint64 gasLimit, bool isCreation, bytes calldata data)
        external
        payable;
    function paused() external view returns (bool);
    function version() external view returns (string memory);
    function minimumGasLimit(uint64 byteCount) external pure returns (uint64);
}

/// @dev An L1 contract that forwards a forced deposit (its L2 sender is aliased).
contract L1Forwarder {
    function forward(IOptimismPortal portal, address to, uint64 gasLimit, bytes calldata data) external {
        portal.depositTransaction(to, 0, gasLimit, false, data);
    }
}

/// @notice Forced inclusion on Base through the live L1 OptimismPortal (01-SPEC Section 14.1,
/// 02-SPEC Section 11): an L1 EOA submits `claim` (300_000 L2 gas, SDK_FORCED_L2_GAS_LIMIT_ESCROW)
/// and `fundSwapFromPool` (1_400_000 L2 gas, SDK_FORCED_L2_GAS_LIMIT_POOL) to the canonical Base
/// escrow address. The portal accepts both and emits TransactionDeposited with the exact gas
/// limits and `from == msg.sender` (not aliased). Read-only fork; nothing is broadcast.
/// Run: forge test --match-path "test/fork/*" --fork-url <mainnet RPC> --fork-block-number 26635000
contract BaseForcedInclusionForkTest is Test {
    uint256 internal constant FORK_BLOCK = 26_635_000;
    IOptimismPortal internal constant PORTAL = IOptimismPortal(0x49048044D57e1C92A77f79988d21Fa8fAF74E97e);
    bytes32 internal constant DEPOSIT_TOPIC = keccak256("TransactionDeposited(address,address,uint256,bytes)");
    uint64 internal constant SDK_FORCED_L2_GAS_LIMIT_ESCROW = 300_000;
    uint64 internal constant SDK_FORCED_L2_GAS_LIMIT_POOL = 1_400_000;
    uint160 internal constant ALIAS_OFFSET = uint160(0x1111000000000000000000000000000000001111);

    address internal escrow;
    bytes internal terms;
    bool internal forked;

    modifier onlyFork() {
        if (!forked) vm.skip(true, "needs --fork-url <mainnet> --fork-block-number 26635000");
        _;
    }

    function setUp() public {
        forked = block.chainid == 1;
        if (!forked) return;
        require(block.number == FORK_BLOCK, "pin the fork with --fork-block-number 26635000");
        // The canonical ParnoteEscrowSecp256k1 address, identical on Base (CREATE2, Section 3.1).
        DeployDeterministic d = new DeployDeterministic();
        (, bytes memory escrowInit,) = d.sharedInitCodes();
        escrow = d.predict(sha256("parnote-evm-escrow-secp-v1"), escrowInit);
        terms = _terms(makeAddr("base-alice"), makeAddr("base-bob"));
        require(terms.length == 356, "terms");
    }

    /// @dev 356-byte terms of a Base-hosted swap (02-SPEC Section 4), u_a = 1, u_b = 2.
    function _terms(address alice, address bob) internal pure returns (bytes memory) {
        bytes memory a = abi.encodePacked(
            uint64(8453),
            bytes16("bitcoin:BTC"),
            alice,
            bob,
            uint256(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798),
            uint256(0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
            uint256(0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5),
            uint256(0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A),
            uint256(0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9)
        );
        bytes memory b = abi.encodePacked(
            bytes16("base-a"),
            bytes16("base-b"),
            uint64(900_000),
            uint64(1e9),
            uint64(1e6),
            uint64(1e6),
            uint64(2_000_000_000),
            uint64(2_000_003_600)
        );
        return abi.encodePacked(
            a, b, uint64(2_000_003_600 + 10_800 + 172_800), uint32(10_800), uint32(1), keccak256("btc"), uint32(0)
        );
    }

    function _claimData() internal view returns (bytes memory) {
        return abi.encodeCall(EscrowCoreSecp256k1.claim, (terms, bytes32(uint256(2))));
    }

    function _fundData() internal view returns (bytes memory) {
        IParnotePool.TransactArgs memory t;
        for (uint256 i; i < 8; ++i) {
            t.proof[i] = uint256(keccak256(abi.encode("proof", i))) >> 4;
        }
        t.root = 1;
        t.nf0 = 2;
        t.nf1 = 3;
        t.cm0 = 4;
        t.cm1 = 5;
        t.publicOut = 1_000_500_000 + 1_000_000;
        t.recipient = escrow;
        t.ct = new bytes(178);
        return abi.encodeCall(ParnoteEscrowSecp256k1.fundSwapFromPool, (terms, t));
    }

    /// @dev Asserts exactly one TransactionDeposited(from, to, version 0, opaqueData) for this call.
    function _assertDeposited(Vm.Log[] memory logs, address from, uint64 gasLimit, bytes memory data) internal view {
        uint256 seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != address(PORTAL) || logs[k].topics[0] != DEPOSIT_TOPIC) continue;
            ++seen;
            assertEq(logs[k].topics[1], bytes32(uint256(uint160(from))), "from");
            assertEq(logs[k].topics[2], bytes32(uint256(uint160(escrow))), "to");
            assertEq(uint256(logs[k].topics[3]), 0, "deposit version 0");
            bytes memory opaque = abi.decode(logs[k].data, (bytes));
            // opaqueData = mint (32) || value (32) || gasLimit (8) || isCreation (1) || data.
            assertEq(opaque, abi.encodePacked(uint256(0), uint256(0), gasLimit, false, data), "opaqueData");
        }
        assertEq(seen, 1, "one TransactionDeposited");
    }

    function test_Fork_PortalLive() public onlyFork {
        assertFalse(PORTAL.paused());
        emit log_named_string("OptimismPortal version", PORTAL.version());
        emit log_named_address("canonical ParnoteEscrowSecp256k1 (Base target)", escrow);
        emit log_named_uint("fork block", block.number);
        assertLe(PORTAL.minimumGasLimit(uint64(_claimData().length)), SDK_FORCED_L2_GAS_LIMIT_ESCROW);
        assertLe(PORTAL.minimumGasLimit(uint64(_fundData().length)), SDK_FORCED_L2_GAS_LIMIT_POOL);
    }

    function test_Fork_ForcedClaimFromEoa() public onlyFork {
        address user = makeAddr("l1-user-claim");
        vm.deal(user, 1 ether);
        bytes memory data = _claimData();
        vm.recordLogs();
        vm.prank(user, user);
        PORTAL.depositTransaction(escrow, 0, SDK_FORCED_L2_GAS_LIMIT_ESCROW, false, data);
        uint256 g = vm.lastCallGas().gasTotalUsed;
        _assertDeposited(vm.getRecordedLogs(), user, SDK_FORCED_L2_GAS_LIMIT_ESCROW, data);
        emit log_named_uint("L1 gas: depositTransaction(claim, 300_000)", g);
        emit log_named_uint("claim calldata bytes", data.length);
    }

    function test_Fork_ForcedFundSwapFromPoolFromEoa() public onlyFork {
        address user = makeAddr("l1-user-fund");
        vm.deal(user, 1 ether);
        bytes memory data = _fundData();
        vm.recordLogs();
        vm.prank(user, user);
        PORTAL.depositTransaction(escrow, 0, SDK_FORCED_L2_GAS_LIMIT_POOL, false, data);
        uint256 g = vm.lastCallGas().gasTotalUsed;
        _assertDeposited(vm.getRecordedLogs(), user, SDK_FORCED_L2_GAS_LIMIT_POOL, data);
        emit log_named_uint("L1 gas: depositTransaction(fundSwapFromPool, 1_400_000)", g);
        emit log_named_uint("fundSwapFromPool calldata bytes", data.length);
    }

    /// @notice Contrast case (01-SPEC Section 14.1 item 2): an L1 contract caller is aliased.
    function test_Fork_ContractCallerIsAliased() public onlyFork {
        L1Forwarder f = new L1Forwarder();
        bytes memory data = _claimData();
        vm.recordLogs();
        f.forward(PORTAL, escrow, SDK_FORCED_L2_GAS_LIMIT_ESCROW, data);
        address aliased;
        unchecked {
            aliased = address(uint160(address(f)) + ALIAS_OFFSET);
        }
        _assertDeposited(vm.getRecordedLogs(), aliased, SDK_FORCED_L2_GAS_LIMIT_ESCROW, data);
    }
}
