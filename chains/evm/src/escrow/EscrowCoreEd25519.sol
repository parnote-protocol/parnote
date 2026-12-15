// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {DeployerFeeConfig} from "../config/DeployerFeeConfig.sol";
import {Ed25519Yul} from "../ed25519/Ed25519Yul.sol";
import {Ed25519Constants} from "../ed25519/Ed25519Constants.sol";

/// @title EscrowCoreEd25519
/// @notice Asset-agnostic core of the Parnote EVM Ed25519 swap escrow
/// (04-SPEC-EVM-ESCROW-ED25519.md): 452-byte terms with affine points,
/// fork-safe terms_hash, the cofactor-witness opening check, the 1-sided
/// claim / refund / punish state machine, timelocks, `mulBaseEq` through the
/// shared `ParnoteEd25519Table`, 5 bps deployer-fee accrual and the EIP-1153
/// reentrancy lock.
/// @dev Leaves move value through `_pushPayout`, `_pushStipend`,
/// `_stipendMinGasleft` and `_depositToPool`, and validate addresses through
/// `_isForbiddenParty` and `_checkFeeRecipient`. Opening stays in the leaves
/// so they expose `payable` (ETH) or non-payable (LUSD) entry points.
/// Storage (Section 6): slot 0 swapCore, slot 1 revealedSecret, slot 2
/// accruedDeployerFeeWei. Transient: 0 lock, 1 EXPECT_POOL, 2 POOL_RECEIVED_WEI.
/// `claim`, `refund` and `punish` move no value and make no external call
/// other than EXTCODECOPY of the pinned table and SHA-256 (precompile 0x02).
abstract contract EscrowCoreEd25519 {
    // ------------------------------------------------------------ constants
    uint256 internal constant GWEI = 1_000_000_000;
    uint256 internal constant SWAP_TERMS_LEN = 452;
    uint256 internal constant MIN_CLAIM_WINDOW_S = 1200;
    uint256 internal constant MIN_REFUND_WINDOW_S = 86_400;
    uint256 internal constant RETENTION_S = 2_592_000;
    uint256 internal constant MAX_T2 = 0xFFFFFFFFFF;
    /// @dev ASCII "parnote-ed25519-evm-v1" (22 bytes), left-aligned.
    uint256 private constant TERMS_TAG = 0x7061726e6f74652d656432353531392d65766d2d763100000000000000000000;

    /// @notice Deployer fee in basis points (canonical build: 5).
    uint16 public constant DEPLOYER_FEE_BPS = DeployerFeeConfig.DEPLOYER_FEE_BPS;
    /// @notice Deployer fee recipient; fees are accrued and swept, never pushed during settlement.
    address public constant DEPLOYER_FEE_RECIPIENT = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;

    /// @notice The Parnote pool this escrow funds from and settles into.
    address public immutable POOL;
    /// @notice The shared `ParnoteEd25519Table` comb-table data contract.
    address public immutable TABLE;

    // Swap status values (equal to the Solana codes).
    uint256 internal constant S_OPEN = 1;
    uint256 internal constant S_READY = 2;
    uint256 internal constant S_CLAIMED = 3;
    uint256 internal constant S_REFUNDED = 4;
    uint256 internal constant S_PUNISHED = 5;
    uint256 internal constant S_CANCELLED = 6;
    // Swap flag bits (stored at [8, 16)).
    uint256 internal constant F_STIPEND_DISBURSED = 0x01;
    uint256 internal constant F_VAULT_SETTLED = 0x02;
    uint256 internal constant F_CANCEL_ALICE = 0x04;
    uint256 internal constant F_CANCEL_BOB = 0x08;

    // Error codes (Section 7.1).
    uint16 internal constant E_TERMS_LENGTH = 0x8001;
    uint16 internal constant E_TAG = 0x8002;
    uint16 internal constant E_AUTHORITY = 0x8003;
    uint16 internal constant E_POINT = 0x8004;
    uint16 internal constant E_WITNESS = 0x8005;
    uint16 internal constant E_AMOUNTS = 0x8006;
    uint16 internal constant E_TIMELOCKS = 0x8007;
    uint16 internal constant E_TARGET = 0x8008;
    uint16 internal constant E_SWAP_EXISTS = 0x8009;
    uint16 internal constant E_STATE = 0x800A;
    uint16 internal constant E_UNAUTHORIZED = 0x800B;
    uint16 internal constant E_TOO_EARLY = 0x800C;
    uint16 internal constant E_TOO_LATE = 0x800D;
    uint16 internal constant E_SECRET = 0x800E;
    uint16 internal constant E_VALUE = 0x800F;
    uint16 internal constant E_TRANSACT_ARGS = 0x8010;
    uint16 internal constant E_ALIAS = 0x8011;
    uint16 internal constant E_POOL_RECEIVE = 0x8012;
    uint16 internal constant E_UNEXPECTED_ETHER = 0x8013;
    uint16 internal constant E_PAYOUT = 0x8014;
    uint16 internal constant E_SETTLED = 0x8015;
    uint16 internal constant E_RETENTION = 0x8016;
    uint16 internal constant E_REENTRANCY = 0x8017;
    uint16 internal constant E_GAS = 0x8018;
    uint16 internal constant E_NOTHING_TO_SWEEP = 0x8019;
    uint16 internal constant E_SELF_TEST = 0x801A;

    error EscrowError(uint16 code);

    event SwapOpened(
        bytes32 indexed termsHash,
        address indexed aliceRefundAuth,
        address indexed bobClaimAuth,
        bool fromPool,
        bytes terms
    );
    event SwapReady(bytes32 indexed termsHash, uint40 tClaimDeadline, bool stipendDisbursed);
    event SwapClaimed(bytes32 indexed termsHash, bytes32 secret);
    event SwapRefunded(bytes32 indexed termsHash, bytes32 secret);
    event SwapPunished(bytes32 indexed termsHash);
    event SwapCancelConsent(bytes32 indexed termsHash, address indexed party);
    event SwapCancelled(bytes32 indexed termsHash);
    event SwapSettled(
        bytes32 indexed termsHash, uint8 status, address destination, uint64 winnerGwei, uint64 deployerFeeGwei
    );
    event SwapClosed(bytes32 indexed termsHash);
    event DeployerFeeSwept(uint256 amountWei);

    // ------------------------------------------------------------ storage
    /// @dev [0,8) status, [8,16) flags, [16,56) t_claim_deadline, [56,96) settled_at.
    mapping(bytes32 termsHash => uint256 word) internal _swapCore; // slot 0
    mapping(bytes32 termsHash => bytes32 secret) internal _revealedSecret; // slot 1
    /// @notice Accrued, unswept deployer fee in base units (wei on the ETH leaf).
    uint256 public accruedDeployerFeeWei; // slot 2

    /// @dev Build-time assertions (Section 3.1), the table pins of Section 14.2
    /// and the self-test ST-1..ST-12 of Section 3.2, all reverting 0x801A.
    /// Never reads msg.sender.
    constructor(address pool, address table) {
        address r = DEPLOYER_FEE_RECIPIENT;
        if (
            DEPLOYER_FEE_BPS > DeployerFeeConfig.MAX_DEPLOYER_FEE_BPS || r == address(0) || uint160(r) <= 0xffff
                || (uint160(r) >> 11) == (uint160(0x4200000000000000000000000000000000000000) >> 11) || r == pool
                || r == address(this) || r == table || uint160(pool) <= 0xffff || pool == address(this)
                || pool.code.length == 0 || pool == table
        ) revert EscrowError(E_SELF_TEST);
        if (!_selfTest(table)) revert EscrowError(E_SELF_TEST);
        POOL = pool;
        TABLE = table;
    }

    /// @dev Table pins and ST-1..ST-12 against `table` through the runtime functions.
    function _selfTest(address table) private view returns (bool) {
        if (
            table.code.length != Ed25519Yul.TABLE_RUNTIME_LEN || Ed25519Yul.firstCodeByte(table) != 0
                || table.codehash != Ed25519Constants.COMB_TABLE_CODEHASH
                || Ed25519Yul.tableSha256(table) != Ed25519Constants.COMB_TABLE_SHA256
        ) return false;
        uint256 l = Ed25519Yul.L;
        uint256 p = Ed25519Yul.P;
        uint256 bx = Ed25519Yul.BX;
        uint256 by = Ed25519Yul.BY;
        uint256 nbx = Ed25519Yul.NEG_BX;
        return Ed25519Yul.mulBaseEq(table, 1, bx, by) // ST-2
            && Ed25519Yul.mulBaseEq(table, 2, Ed25519Constants.X2, Ed25519Constants.Y2) // ST-3
            && Ed25519Yul.mulBaseEq(table, l - 1, nbx, by) // ST-4
            && Ed25519Yul.mulBaseEq(table, 1 << 252, Ed25519Constants.XH, Ed25519Constants.YH) // ST-5
            && !Ed25519Yul.mulBaseEq(table, 0, bx, by) // ST-6
            && !Ed25519Yul.mulBaseEq(table, l, bx, by) && !Ed25519Yul.mulBaseEq(table, l + 1, bx, by) // ST-7
            && !Ed25519Yul.mulBaseEq(table, 1, nbx, by) // ST-8
            && !Ed25519Yul.mulBaseEq(table, 1, 0, p - 1) && Ed25519Yul.pointCheckCode(0, p - 1, 0, p - 1) != 0 // ST-9
            && Ed25519Yul.pointCheckCode(nbx, Ed25519Yul.NEG_BY, Ed25519Constants.QBX, Ed25519Constants.QBY) != 0 // ST-10
            && Ed25519Yul.pointCheckCode(bx, by, Ed25519Constants.QBX, Ed25519Constants.QBY) == 0 // ST-11
            && Ed25519Yul.pointCheckCode(0, 1, 0, 1) != 0; // ST-12
    }

    // ------------------------------------------------------------ hooks
    /// @dev True if `a` may not be an authority or a public settlement destination.
    function _isForbiddenParty(address a) internal view virtual returns (bool) {
        return a == address(0) || a == address(this) || a == POOL || a == TABLE;
    }

    /// @dev Reverts 0x8011 if `fr` may not be a pool fee recipient of an
    /// escrow-submitted transact: this escrow, POOL and TABLE always, address(0) when fee > 0.
    function _checkFeeRecipient(address fr, uint256 fee) internal view virtual {
        if (fr == address(this) || fr == POOL || fr == TABLE || (fr == address(0) && fee != 0)) {
            revert EscrowError(E_ALIAS);
        }
    }

    /// @dev Pays `amountBase` to `to` forwarding all gas; returns false on failure.
    function _pushPayout(address to, uint256 amountBase) internal virtual returns (bool);

    /// @dev Pays the claim stipend with the leaf's fixed gas budget; returns false on failure.
    function _pushStipend(address to, uint256 amountBase) internal virtual returns (bool);

    /// @dev Minimum gasleft() before the stipend push.
    function _stipendMinGasleft() internal pure virtual returns (uint256);

    /// @dev Deposits `amountBase` into POOL with `args` (the escrow is the pool depositor).
    function _depositToPool(IParnotePool.TransactArgs calldata args, uint256 amountBase) internal virtual;

    // ------------------------------------------------------------ lock
    function _lock() internal {
        uint256 l;
        assembly ("memory-safe") {
            l := tload(0)
        }
        if (l != 0) revert EscrowError(E_REENTRANCY);
        assembly ("memory-safe") {
            tstore(0, 1)
        }
    }

    function _unlock() internal {
        assembly ("memory-safe") {
            tstore(0, 0)
        }
    }

    // ------------------------------------------------------------ terms (Section 4)
    /// @dev Big-endian word at byte `off` of `t` (bytes past the end read as calldata that follows).
    function _w(bytes calldata t, uint256 off) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := calldataload(add(t.offset, off))
        }
    }

    function _alice(bytes calldata t) internal pure returns (address) {
        return address(uint160(_w(t, 24) >> 96));
    }

    function _bob(bytes calldata t) internal pure returns (address) {
        return address(uint160(_w(t, 44) >> 96));
    }

    function _payout(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 360) >> 192;
    }

    function _stipend(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 368) >> 192;
    }

    function _t0(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 384) >> 192;
    }

    function _tReady(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 392) >> 192;
    }

    function _t2(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 400) >> 192;
    }

    function _claimWindow(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 408) >> 224;
    }

    /// @dev Deployer fee and vault size in pool units: F = floor(P * bps / 10_000), V = P + F + S.
    function _feeAndVault(bytes calldata t) internal pure returns (uint256 fee, uint256 vault) {
        uint256 p = _payout(t);
        fee = (p * DEPLOYER_FEE_BPS) / 10_000;
        vault = p + fee + _stipend(t);
    }

    /// @dev Amount rules (0x8006): payout_gwei > 0, target_amount > 0, vault_required <= 2^64 - 1.
    function _checkAmounts(bytes calldata t) internal pure returns (uint256 fee, uint256 vault) {
        (fee, vault) = _feeAndVault(t);
        if (_payout(t) == 0 || (_w(t, 376) >> 192) == 0 || vault > type(uint64).max) revert EscrowError(E_AMOUNTS);
    }

    /// @dev terms_hash = SHA256("parnote-ed25519-evm-v1" || address(this) || terms) (494 bytes). Reverts 0x8001.
    function _termsHash(bytes calldata t) internal view returns (bytes32 h) {
        if (t.length != SWAP_TERMS_LEN) revert EscrowError(E_TERMS_LENGTH);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, TERMS_TAG)
            mstore(add(m, 22), shl(96, address()))
            calldatacopy(add(m, 42), t.offset, 452)
            let ok := staticcall(gas(), 0x02, m, 494, m, 0x20)
            if iszero(and(ok, eq(returndatasize(), 0x20))) { revert(0, 0) }
            h := mload(m)
        }
    }

    /// @dev asset_chain_tag: non-empty printable (0x21..0x7E) prefix containing ':', then only 0x00 bytes.
    function _tagValid(uint256 tag) internal pure returns (bool) {
        uint256 len;
        bool colon;
        for (uint256 i; i < 16; ++i) {
            uint256 c = (tag >> (248 - 8 * i)) & 0xff;
            if (len == i && c != 0) {
                if (c < 0x21 || c > 0x7e) return false;
                if (c == 0x3a) colon = true;
                len = i + 1;
            } else if (c != 0) {
                return false;
            }
        }
        return len != 0 && colon;
    }

    /// @dev Reverts 0x8004 / 0x8005 unless the point at byte `off` of `t` passes pointCheck with witness q[i].
    function _checkPoint(bytes calldata t, uint256 off, uint256[8] calldata q, uint256 i) private pure {
        uint256 code = Ed25519Yul.pointCheckCode(_w(t, off), _w(t, off + 32), q[2 * i], q[2 * i + 1]);
        if (code != 0) revert EscrowError(uint16(code));
    }

    /// @dev Steps 1 to 3 of Section 8.1: every non-curve opening rule in field-group
    /// order, an unused terms_hash, then the four point checks and the two pair
    /// rules. Returns the hash and the vault size in pool units.
    function _validateOpen(bytes calldata t, uint256[8] calldata q) internal view returns (bytes32 h, uint256 vault) {
        h = _termsHash(t);
        // 0x8002 tag.
        if (!_tagValid(_w(t, 8) & (type(uint256).max << 128))) revert EscrowError(E_TAG);
        // 0x8003 authorities.
        if (_isForbiddenParty(_alice(t)) || _isForbiddenParty(_bob(t))) revert EscrowError(E_AUTHORITY);
        // 0x8006 amounts.
        (, vault) = _checkAmounts(t);
        // 0x8007 timelocks (uint256 arithmetic, no Panic).
        {
            uint256 t0 = _t0(t);
            uint256 tr = _tReady(t);
            uint256 t2 = _t2(t);
            uint256 cw = _claimWindow(t);
            if (
                !(block.timestamp < t0 && t0 <= tr) || t2 > MAX_T2 || tr + cw + MIN_REFUND_WINDOW_S > t2
                    || cw < MIN_CLAIM_WINDOW_S
            ) revert EscrowError(E_TIMELOCKS);
        }
        // 0x8008 host chain id and target parameters.
        if ((_w(t, 0) >> 192) != block.chainid || (_w(t, 412) >> 224) == 0 || _w(t, 416) == 0) {
            revert EscrowError(E_TARGET);
        }
        // 0x8009.
        if (_swapCore[h] != 0) revert EscrowError(E_SWAP_EXISTS);
        // 0x8004 / 0x8005: S_a, S_b, the S pair rule, U_a, U_b, the U pair rule.
        _checkPoint(t, 64, q, 0);
        _checkPoint(t, 128, q, 1);
        if (_w(t, 96) == _w(t, 160)) revert EscrowError(E_POINT);
        _checkPoint(t, 192, q, 2);
        _checkPoint(t, 256, q, 3);
        if (_w(t, 224) == _w(t, 288)) revert EscrowError(E_POINT);
    }

    /// @dev Writes status Open and emits SwapOpened.
    function _markOpen(bytes32 h, bytes calldata t, bool fromPool) internal {
        _swapCore[h] = S_OPEN;
        emit SwapOpened(h, _alice(t), _bob(t), fromPool, t);
    }

    /// @dev Validates the common fundSwapFromPool argument rules and returns a
    /// memory copy with flags = (flags & 0x01) | 0x02 and adapterDataHash = h.
    function _poolFundArgs(IParnotePool.TransactArgs calldata args, bytes32 h)
        internal
        view
        returns (IParnotePool.TransactArgs memory a)
    {
        if (args.publicIn != 0 || args.flags & 0xFC != 0 || args.recipient != address(this)) {
            revert EscrowError(E_TRANSACT_ARGS);
        }
        _checkFeeRecipient(args.feeRecipient, args.fee);
        a = args;
        a.flags = (args.flags & 0x01) | 0x02;
        a.adapterDataHash = h;
    }

    // ------------------------------------------------------------ transitions
    /// @notice Alice confirms the CryptoNote lock; starts the claim window and pushes the stipend.
    function setReady(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _alice(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        // EVM-P2-2 and T32-P2-1: either party's irrevocable cancel consent forbids the forward
        // transition (no stipend push once Bob has consented; Alice completes the cancel instead).
        if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);
        if (block.timestamp > _tReady(terms)) revert EscrowError(E_TOO_LATE);
        uint256 tcd = block.timestamp + _claimWindow(terms);
        w = (w & ~uint256(0xff) & ~(uint256(type(uint40).max) << 16)) | S_READY | (tcd << 16);
        bool disbursed;
        uint256 stipend = _stipend(terms);
        if (stipend != 0) {
            if (gasleft() < _stipendMinGasleft()) revert EscrowError(E_GAS);
            w |= F_STIPEND_DISBURSED << 8;
            _swapCore[h] = w;
            disbursed = _pushStipend(_bob(terms), stipend * GWEI);
            if (!disbursed) _swapCore[h] = w & ~(F_STIPEND_DISBURSED << 8);
        } else {
            _swapCore[h] = w;
        }
        emit SwapReady(h, uint40(tcd), disbursed);
        _unlock();
    }

    /// @notice Bob reveals s_b with s_b * B == S_b while Ready and before t_claim_deadline.
    function claim(bytes calldata terms, bytes32 sB) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _bob(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        // EVM-P2-2: Bob's irrevocable cancel consent forbids a claim.
        if (w & 0xff != S_READY || (w >> 8) & F_CANCEL_BOB != 0) revert EscrowError(E_STATE);
        if (block.timestamp >= uint40(w >> 16)) revert EscrowError(E_TOO_LATE);
        if (!Ed25519Yul.mulBaseEq(TABLE, uint256(sB), _w(terms, 128), _w(terms, 160))) revert EscrowError(E_SECRET);
        _revealedSecret[h] = sB;
        _swapCore[h] = (w & ~uint256(0xff)) | S_CLAIMED;
        emit SwapClaimed(h, sB);
        _unlock();
    }

    /// @notice Alice reveals s_a with s_a * B == S_a (Open from t0, or Ready from t_claim_deadline).
    /// No upper bound: valid after t2 until a punish lands.
    function refund(bytes calldata terms, bytes32 sA) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _alice(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        uint256 st = w & 0xff;
        if (st == S_OPEN) {
            if (block.timestamp < _t0(terms)) revert EscrowError(E_TOO_EARLY);
        } else if (st == S_READY) {
            if (block.timestamp < uint40(w >> 16)) revert EscrowError(E_TOO_EARLY);
        } else {
            revert EscrowError(E_STATE);
        }
        if (!Ed25519Yul.mulBaseEq(TABLE, uint256(sA), _w(terms, 64), _w(terms, 96))) revert EscrowError(E_SECRET);
        _revealedSecret[h] = sA;
        _swapCore[h] = (w & ~uint256(0xff)) | S_REFUNDED;
        emit SwapRefunded(h, sA);
        _unlock();
    }

    /// @notice Bob takes the vault of a swap still Open or Ready at t2. No secret is revealed.
    function punish(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _bob(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        uint256 st = w & 0xff;
        if (st != S_OPEN && st != S_READY) revert EscrowError(E_STATE);
        if (block.timestamp < _t2(terms)) revert EscrowError(E_TOO_EARLY);
        _swapCore[h] = (w & ~uint256(0xff)) | S_PUNISHED;
        emit SwapPunished(h);
        _unlock();
    }

    /// @notice Irrevocable cancel consent; Cancelled once both Alice and Bob consented.
    function cancelMutual(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        uint256 w = _swapCore[h];
        uint256 st = w & 0xff;
        if (st != S_OPEN && st != S_READY) revert EscrowError(E_STATE);
        address alice = _alice(terms);
        address bob = _bob(terms);
        if (msg.sender != alice && msg.sender != bob) revert EscrowError(E_UNAUTHORIZED);
        // Two independent checks: a self-swap (alice == bob) cancels in one call.
        if (msg.sender == alice) {
            w |= F_CANCEL_ALICE << 8;
            emit SwapCancelConsent(h, alice);
        }
        if (msg.sender == bob) {
            w |= F_CANCEL_BOB << 8;
            emit SwapCancelConsent(h, bob);
        }
        if ((w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) == (F_CANCEL_ALICE | F_CANCEL_BOB)) {
            w = (w & ~uint256(0xff)) | S_CANCELLED;
            _swapCore[h] = w;
            emit SwapCancelled(h);
        } else {
            _swapCore[h] = w;
        }
        _unlock();
    }

    /// @dev Common settlement checks and effects (Sections 8.6 and 9).
    function _settle(bytes calldata terms)
        internal
        returns (bytes32 h, uint256 st, uint256 winnerGwei, uint256 feeGwei)
    {
        h = _termsHash(terms);
        uint256 w = _swapCore[h];
        st = w & 0xff;
        if (st < S_CLAIMED || st > S_CANCELLED) revert EscrowError(E_STATE);
        if ((w >> 8) & F_VAULT_SETTLED != 0) revert EscrowError(E_SETTLED);
        bool bobWins = st == S_CLAIMED || st == S_PUNISHED;
        if (msg.sender != (bobWins ? _bob(terms) : _alice(terms))) revert EscrowError(E_UNAUTHORIZED);
        (uint256 fee,) = _feeAndVault(terms);
        uint256 sLeft = (w >> 8) & F_STIPEND_DISBURSED != 0 ? 0 : _stipend(terms);
        if (st == S_CLAIMED) {
            winnerGwei = _payout(terms) + sLeft;
            feeGwei = fee;
        } else {
            winnerGwei = _payout(terms) + fee + sLeft;
        }
        _swapCore[h] = (w & ~(uint256(type(uint40).max) << 56)) | (F_VAULT_SETTLED << 8) | (block.timestamp << 56);
        if (feeGwei != 0) accruedDeployerFeeWei += feeGwei * GWEI;
    }

    /// @notice The winner withdraws to a public `destination` (deadline-free, no secret).
    function settlePublic(bytes calldata terms, address destination) external {
        _lock();
        (bytes32 h, uint256 st, uint256 winnerGwei, uint256 feeGwei) = _settle(terms);
        if (_isForbiddenParty(destination)) revert EscrowError(E_ALIAS);
        emit SwapSettled(h, uint8(st), destination, uint64(winnerGwei), uint64(feeGwei));
        if (!_pushPayout(destination, winnerGwei * GWEI)) revert EscrowError(E_PAYOUT);
        _unlock();
    }

    /// @notice The winner deposits the payout into POOL with a proof that binds this escrow as depositor.
    function settleToPool(bytes calldata terms, IParnotePool.TransactArgs calldata args) external {
        _lock();
        (bytes32 h, uint256 st, uint256 winnerGwei, uint256 feeGwei) = _settle(terms);
        if (
            args.publicIn != winnerGwei || args.publicOut != 0 || args.flags & 0xFE != 0
                || args.adapterDataHash != bytes32(0)
        ) revert EscrowError(E_TRANSACT_ARGS);
        _checkFeeRecipient(args.feeRecipient, args.fee);
        emit SwapSettled(h, uint8(st), address(0), uint64(winnerGwei), uint64(feeGwei));
        _depositToPool(args, winnerGwei * GWEI);
        _unlock();
    }

    /// @notice Permissionless deletion 30 days after settlement (and not before t0).
    function closeSettled(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        uint256 w = _swapCore[h];
        if (
            (w >> 8) & F_VAULT_SETTLED == 0 || block.timestamp < uint256(uint40(w >> 56)) + RETENTION_S
                || block.timestamp < _t0(terms)
        ) revert EscrowError(E_RETENTION);
        delete _swapCore[h];
        delete _revealedSecret[h];
        emit SwapClosed(h);
        _unlock();
    }

    /// @notice Permissionless sweep of the accrued deployer fee to DEPLOYER_FEE_RECIPIENT.
    function sweepDeployerFee() external {
        _lock();
        uint256 amount = accruedDeployerFeeWei;
        if (amount == 0) revert EscrowError(E_NOTHING_TO_SWEEP);
        accruedDeployerFeeWei = 0;
        if (!_pushPayout(DEPLOYER_FEE_RECIPIENT, amount)) revert EscrowError(E_PAYOUT);
        emit DeployerFeeSwept(amount);
        _unlock();
    }

    // ------------------------------------------------------------ views
    function getSwap(bytes32 termsHash)
        external
        view
        returns (uint8 status, uint8 flags, uint40 tClaimDeadline, uint40 settledAt, bytes32 secret)
    {
        uint256 w = _swapCore[termsHash];
        return (uint8(w), uint8(w >> 8), uint40(w >> 16), uint40(w >> 56), _revealedSecret[termsHash]);
    }

    function termsHashOf(bytes calldata terms) external view returns (bytes32) {
        return _termsHash(terms);
    }

    /// @notice Deployer fee and vault size in pool units; reverts 0x8001 / 0x8006.
    function quote(bytes calldata terms) external pure returns (uint64 deployerFeeGwei, uint64 vaultRequiredGwei) {
        if (terms.length != SWAP_TERMS_LEN) revert EscrowError(E_TERMS_LENGTH);
        (uint256 fee, uint256 vault) = _checkAmounts(terms);
        return (uint64(fee), uint64(vault));
    }

    /// @notice True iff 1 <= s < L, x < P, y < P and (x, y) == s * B. Never call it with a real secret on a remote node.
    function mulBaseEq(bytes32 s, uint256 x, uint256 y) external view returns (bool) {
        return Ed25519Yul.mulBaseEq(TABLE, uint256(s), x, y);
    }

    /// @notice The opening check of Section 5.3 as a boolean (false where the internal check reverts).
    function pointCheck(uint256 x, uint256 y, uint256 qx, uint256 qy) external pure returns (bool) {
        return Ed25519Yul.pointCheckCode(x, y, qx, qy) == 0;
    }

    /// @notice SHA-256 of the 12_288 comb-table bytes read from TABLE.
    function combTableSha256() external view returns (bytes32) {
        return Ed25519Yul.tableSha256(TABLE);
    }
}
