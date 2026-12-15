// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {Groth16Verifier} from "../crypto/Groth16Verifier.sol";
import {PoseidonBN254} from "../crypto/PoseidonBN254.sol";
import {MerkleZeros} from "../crypto/MerkleZeros.sol";

/// @title PoolCore
/// @notice Asset-agnostic core of the Parnote EVM shielded pool
/// (01-SPEC-EVM-POOL.md): depth-32 Poseidon tree with a single-write
/// frontier, 4096-entry root ring advanced on every insert, nullifier set, Groth16
/// verification with the shared circuit key, ext_hash, sync accumulator,
/// tracked TVL with a guarded-launch cap, and an EIP-1153 reentrancy lock.
/// @dev Leaves move value through three hooks: `_pull` (step 4, before step
/// 13), `_poolBalance` and `_push` (step 15). The entry point stays internal
/// so a leaf can expose it as `payable` (ETH) or non-payable (LUSD).
/// Storage layout (Section 5): slot 0 packed state, slot 1 syncAccumulator,
/// slot 2 nullifierSpent, slots 3..34 filledSubtrees, slots 35..4130 roots.
/// Leaves MUST NOT declare storage variables.
abstract contract PoolCore is Groth16Verifier {
    // ------------------------------------------------------------ constants
    uint256 internal constant R_BN254 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 internal constant GWEI = 1_000_000_000;
    uint256 internal constant TREE_CAPACITY = 1 << 32;
    uint256 internal constant ROOT_HISTORY_LEN = 4096;
    uint256 internal constant CT_LEN_TOTAL = 178;
    uint256 internal constant TVL_RAMP_S = 7_776_000;
    uint256 internal constant TVL_UNCAPPED = type(uint64).max;

    uint256 private constant SLOT_FILLED = 3;
    uint256 private constant SLOT_ROOTS = 35;

    // ASCII domain tags, left-aligned in a 32-byte word.
    uint256 private constant EXT_TAG = 0x7061726e6f74652d6578742d65766d2d76310000000000000000000000000000; // 18 B
    uint256 private constant CT_TAG = 0x7061726e6f74652d63742d65766d2d7631000000000000000000000000000000; // 17 B
    uint256 private constant SYNC_TAG = 0x7061726e6f74652d73796e632d65766d2d763100000000000000000000000000; // 19 B

    // Error codes (Section 6.2).
    uint16 internal constant E_CT_LENGTH = 0x5001;
    uint16 internal constant E_FLAGS = 0x5002;
    uint16 internal constant E_BOTH_IN_OUT = 0x5003;
    uint16 internal constant E_VALUE = 0x5004;
    uint16 internal constant E_RECIPIENT = 0x5005;
    uint16 internal constant E_FEE_RECIPIENT = 0x5006;
    uint16 internal constant E_RECIPIENT_NOT_CALLER = 0x5007;
    uint16 internal constant E_ADAPTER_HASH = 0x5008;
    uint16 internal constant E_NON_CANONICAL = 0x5009;
    uint16 internal constant E_DUP_NULLIFIER = 0x500A;
    uint16 internal constant E_COMMITMENT = 0x500B;
    uint16 internal constant E_UNKNOWN_ROOT = 0x500C;
    uint16 internal constant E_NULLIFIER_SPENT = 0x500D;
    uint16 internal constant E_TVL = 0x500F;
    uint16 internal constant E_TVL_CAP = 0x5010;
    uint16 internal constant E_SOLVENCY = 0x5011;
    uint16 internal constant E_PAYOUT = 0x5012;
    uint16 internal constant E_FEE_PAYOUT = 0x5013;
    uint16 internal constant E_REENTRANCY = 0x5014;
    /// @dev Constructor-only configuration failure of a leaf (LUSD pin).
    uint16 internal constant E_CONFIG = 0x5015;

    error PoolError(uint16 code);

    event Transact(
        uint64 leafIndex,
        bool inserted,
        uint256 nf0,
        uint256 nf1,
        uint256 cm0,
        uint256 cm1,
        uint256 newRoot,
        uint64 publicIn,
        uint64 publicOut,
        uint64 fee,
        bytes32 syncAccumulator,
        bytes ct
    );

    // ------------------------------------------------------------ storage
    /// @dev [0,64) tracked_tvl, [64,104) next_leaf_index, [104,120) root_head,
    /// [120,160) deploy_ts, [160,200) last_root_ts.
    uint256 internal _state; // slot 0
    /// @notice Running SHA-256 accumulator over every `Transact` event (Section 11).
    bytes32 public syncAccumulator; // slot 1
    mapping(uint256 nf => uint256 spent) internal _nullifierSpent; // slot 2
    uint256[32] internal _filledSubtrees; // slots 3..34
    uint256[4096] internal _roots; // slots 35..4130

    constructor() {
        // deploy_ts = now; last_root_ts = 0; the first insert writes roots[1] and keeps ZEROS[32] at roots[0].
        _state = block.timestamp << 120;
        _roots[0] = MerkleZeros.ZERO_32;
    }

    // ------------------------------------------------------------ hooks
    /// @dev Step 4: receive `amountBaseUnits` (zero when public_in == 0) from
    /// `msg.sender` and return the pool's live balance afterwards, which step
    /// 13 reuses for the solvency check.
    function _pull(uint256 amountBaseUnits) internal virtual returns (uint256 balanceAfter);

    /// @dev The pool's live asset balance in base units.
    function _poolBalance() internal view virtual returns (uint256);

    /// @dev Step 15: pay `amountBaseUnits` to `to`; revert `PoolError(errCode)` on failure.
    function _push(address to, uint256 amountBaseUnits, uint16 errCode) internal virtual;

    /// @dev TVL ramp bounds in pool units.
    function _tvlStart() internal pure virtual returns (uint256);
    function _tvlEnd() internal pure virtual returns (uint256);

    // ------------------------------------------------------------ lock
    function _lock() internal {
        uint256 l;
        assembly ("memory-safe") {
            l := tload(0)
        }
        if (l != 0) revert PoolError(E_REENTRANCY);
        assembly ("memory-safe") {
            tstore(0, 1)
        }
    }

    function _unlock() internal {
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    // ------------------------------------------------------------ transact
    /// @dev Steps 2..15 of Section 7.3. The caller holds the lock (step 1) and releases it (step 16).
    function _transactUnlocked(IParnotePool.TransactArgs calldata a)
        internal
        returns (uint64 leafIndex, uint256 newRoot)
    {
        // 2. Parse.
        if (a.ct.length != CT_LEN_TOTAL) revert PoolError(E_CT_LENGTH);
        // 3. Flags.
        uint256 flags = a.flags;
        if (flags & 0xFC != 0) revert PoolError(E_FLAGS);
        if (flags & 0x02 == 0 && a.adapterDataHash != bytes32(0)) revert PoolError(E_ADAPTER_HASH);
        // 4. Amounts and caller.
        uint256 pin = a.publicIn;
        uint256 pout = a.publicOut;
        uint256 fee = a.fee;
        if (pin != 0 && pout != 0) revert PoolError(E_BOTH_IN_OUT);
        uint256 bal = _pull(pin * GWEI);
        if (pout != 0) {
            address r = a.recipient;
            if (r == address(0) || r == address(this)) revert PoolError(E_RECIPIENT);
            if (flags & 0x02 != 0 && msg.sender != r) revert PoolError(E_RECIPIENT_NOT_CALLER);
        }
        if (fee != 0) {
            address fr = a.feeRecipient;
            if (fr == address(0) || fr == address(this)) revert PoolError(E_FEE_RECIPIENT);
        }
        // 5. Pack; 6. ext_hash.
        uint256 packed = pin | (pout << 64) | (fee << 128);
        uint256 ext = _extHash(a, msg.sender);
        // 7. Canonical inputs, before any nullifier read.
        if (a.root >= R_BN254 || a.nf0 >= R_BN254 || a.nf1 >= R_BN254 || a.cm0 >= R_BN254 || a.cm1 >= R_BN254) {
            revert PoolError(E_NON_CANONICAL);
        }
        // 8. Distinct nullifiers.
        if (a.nf0 == a.nf1) revert PoolError(E_DUP_NULLIFIER);
        // 9. Commitments vs capacity.
        uint256 s = _state;
        uint256 next = uint40(s >> 64);
        bool terminal = next == TREE_CAPACITY;
        if (terminal ? (a.cm0 != 0 || a.cm1 != 0) : (a.cm0 == 0 || a.cm1 == 0)) revert PoolError(E_COMMITMENT);
        // 10. Root lookup, O(1).
        {
            uint256 ri = a.rootIndex;
            uint256 root = a.root;
            if (ri >= ROOT_HISTORY_LEN || root == 0 || _roots[ri] != root) revert PoolError(E_UNKNOWN_ROOT);
        }
        // 11. Nullifiers unspent.
        if (_nullifierSpent[a.nf0] != 0 || _nullifierSpent[a.nf1] != 0) revert PoolError(E_NULLIFIER_SPENT);
        // 12. Groth16.
        {
            uint256 argsCd;
            assembly ("memory-safe") {
                argsCd := a
            }
            uint256 code = _verifyProof(argsCd, packed, ext);
            if (code != 0) revert PoolError(uint16(code));
        }
        // 13. TVL and solvency (uint256 widened; custom errors, never Panic).
        uint256 newTvl;
        {
            uint256 tracked = uint64(s);
            if (tracked + pin < pout + fee) revert PoolError(E_TVL);
            newTvl = tracked + pin - pout - fee;
            if (newTvl > tracked && newTvl > _capAt(s)) revert PoolError(E_TVL_CAP);
            if (bal < (tracked + pin) * GWEI) revert PoolError(E_SOLVENCY);
        }
        // 14. Effects.
        _nullifierSpent[a.nf0] = 1;
        _nullifierSpent[a.nf1] = 1;
        leafIndex = uint64(next);
        uint256 head = uint16(s >> 104);
        uint256 lastTs = uint40(s >> 160);
        if (terminal) {
            newRoot = _roots[head];
        } else {
            // EVM-P2-1: every insert advances the ring, so a root of an earlier
            // block in the same block.timestamp (sub-second L2 blocks) is never
            // overwritten. block.timestamp is only recorded, never compared.
            newRoot = _insertPair(next, a.cm0, a.cm1);
            head = (head + 1) & (ROOT_HISTORY_LEN - 1);
            lastTs = block.timestamp;
            _roots[head] = newRoot;
            next += 2;
        }
        bytes32 acc = _syncUpdate(a, !terminal);
        syncAccumulator = acc;
        _state = newTvl | (next << 64) | (head << 104) | (s & (uint256(type(uint40).max) << 120)) | (lastTs << 160);
        emit Transact(
            leafIndex, !terminal, a.nf0, a.nf1, a.cm0, a.cm1, newRoot, uint64(pin), uint64(pout), uint64(fee), acc, a.ct
        );
        // 15. Interactions.
        if (pout != 0) _push(a.recipient, pout * GWEI, E_PAYOUT);
        if (fee != 0) _push(a.feeRecipient, fee * GWEI, E_FEE_PAYOUT);
    }

    // ------------------------------------------------------------ internals
    /// @dev cap(now) in pool units (Section 16), evaluated against packed state `s`.
    function _capAt(uint256 s) internal view returns (uint256) {
        uint256 elapsed = block.timestamp - uint40(s >> 120);
        if (elapsed == 0) return _tvlStart();
        if (elapsed >= TVL_RAMP_S) return TVL_UNCAPPED;
        return _tvlStart() + ((_tvlEnd() - _tvlStart()) * elapsed) / TVL_RAMP_S;
    }

    /// @dev ext_hash of Section 8 (219-byte outer preimage, 195-byte inner).
    /// `a.ct` MUST be exactly 178 bytes.
    function _extHash(IParnotePool.TransactArgs calldata a, address caller) internal view returns (uint256 h) {
        bytes calldata ct = a.ct;
        uint256 flags = a.flags;
        uint256 pin = a.publicIn;
        uint256 pout = a.publicOut;
        uint256 fee = a.fee;
        address dep = pin != 0 ? caller : address(0);
        address rcp = pout != 0 ? a.recipient : address(0);
        address fr = flags & 0x01 != 0 ? a.feeRecipient : address(0);
        bytes32 adh = flags & 0x02 != 0 ? a.adapterDataHash : bytes32(0);
        assembly ("memory-safe") {
            let m := mload(0x40)
            // Inner: SHA256("parnote-ct-evm-v1" || ct_0 || ct_1).
            mstore(m, CT_TAG)
            calldatacopy(add(m, 17), ct.offset, 178)
            let ok := staticcall(gas(), 0x02, m, 195, 0x00, 0x20)
            let ctHash := mload(0x00)
            // Outer, written left to right; each MSTORE only clobbers bytes rewritten next.
            mstore(m, EXT_TAG)
            mstore(add(m, 18), chainid())
            mstore(add(m, 50), shl(96, address()))
            mstore8(add(m, 70), flags)
            mstore(add(m, 71), shl(96, dep))
            mstore(add(m, 91), shl(96, rcp))
            mstore(add(m, 111), shl(96, fr))
            mstore(add(m, 131), adh)
            mstore(add(m, 163), shl(192, pin))
            mstore(add(m, 171), shl(192, pout))
            mstore(add(m, 179), shl(192, fee))
            mstore(add(m, 187), ctHash)
            ok := and(ok, staticcall(gas(), 0x02, m, 219, 0x00, 0x20))
            if iszero(ok) { revert(0, 0) }
            // Truncate248_MSB.
            h := shr(8, mload(0x00))
        }
    }

    /// @dev acc' = SHA256("parnote-sync-evm-v1" || acc || inserted || cm0 || cm1 || nf0 || nf1 || ct) (358 bytes).
    function _syncUpdate(IParnotePool.TransactArgs calldata a, bool inserted) internal view returns (bytes32 acc) {
        bytes calldata ct = a.ct;
        bytes32 prev = syncAccumulator;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, SYNC_TAG)
            mstore(add(m, 19), prev)
            mstore8(add(m, 51), inserted)
            calldatacopy(add(m, 52), add(a, 0x160), 0x40) // cm0, cm1
            calldatacopy(add(m, 116), add(a, 0x120), 0x40) // nf0, nf1
            calldatacopy(add(m, 180), ct.offset, 178)
            if iszero(staticcall(gas(), 0x02, m, 358, 0x00, 0x20)) { revert(0, 0) }
            acc := mload(0x00)
        }
    }

    /// @dev Pair insert with a single-write frontier (Section 10.2): 32 hashes,
    /// at most one SSTORE into filledSubtrees, popcount(i) SLOADs.
    function _insertPair(uint256 next, uint256 cm0, uint256 cm1) internal returns (uint256 node) {
        bytes memory z = MerkleZeros.table();
        uint256 i = next >> 1;
        node = PoseidonBN254.hash2(cm0, cm1);
        bool wrote;
        for (uint256 lvl = 1; lvl < 32; ++lvl) {
            if ((i >> (lvl - 1)) & 1 == 1) {
                uint256 left;
                assembly ("memory-safe") {
                    left := sload(add(SLOT_FILLED, lvl))
                }
                node = PoseidonBN254.hash2(left, node);
            } else {
                if (!wrote) {
                    assembly ("memory-safe") {
                        sstore(add(SLOT_FILLED, lvl), node)
                    }
                    wrote = true;
                }
                uint256 zl;
                // The one inline assembly block of the pools without the "memory-safe"
                // annotation, kept on purpose although it only reads the allocated
                // table `z`. Annotating it lets via_ir move stack slots to memory in
                // P[ETH] and P[LUSD], which grows both runtimes by about 1.9 KB and
                // pushes P[LUSD] past the EIP-170 limit. The pools compile without
                // stack-to-memory spilling.
                assembly {
                    zl := mload(add(z, shl(5, lvl)))
                }
                node = PoseidonBN254.hash2(node, zl);
            }
        }
    }

    // ------------------------------------------------------------ views
    function currentRoot() external view returns (uint256) {
        return _roots[uint16(_state >> 104)];
    }

    function roots(uint256 index) external view returns (uint256) {
        return _roots[index];
    }

    function rootHead() external view returns (uint16) {
        return uint16(_state >> 104);
    }

    function lastRootTs() external view returns (uint40) {
        return uint40(_state >> 160);
    }

    function nextLeafIndex() external view returns (uint40) {
        return uint40(_state >> 64);
    }

    function trackedTvlGwei() external view returns (uint64) {
        return uint64(_state);
    }

    function deployTs() external view returns (uint40) {
        return uint40(_state >> 120);
    }

    function tvlCapGwei() external view returns (uint64) {
        return uint64(_capAt(_state));
    }

    function nullifierSpent(uint256 nf) external view returns (bool) {
        return _nullifierSpent[nf] != 0;
    }

    function filledSubtrees(uint256 level) external view returns (uint256) {
        return _filledSubtrees[level];
    }

    /// @notice Poseidon2(a, b); reverts 0x5009 unless both inputs are < R_BN254.
    function poseidon2(uint256 a, uint256 b) external pure returns (uint256) {
        if (a >= R_BN254 || b >= R_BN254) revert PoolError(E_NON_CANONICAL);
        return PoseidonBN254.hash2(a, b);
    }

    /// @notice ext_hash of `args` as if `caller` submitted it here; reverts 0x5001 unless `ct` is 178 bytes.
    function computeExtHash(IParnotePool.TransactArgs calldata args, address caller) external view returns (uint256) {
        if (args.ct.length != CT_LEN_TOTAL) revert PoolError(E_CT_LENGTH);
        return _extHash(args, caller);
    }

    function vkSha256() external pure returns (bytes32) {
        return VK_SHA256;
    }

    /// @notice The pool's live asset balance in base units (wei or LUSD base units).
    function poolBalance() external view returns (uint256) {
        return _poolBalance();
    }
}
