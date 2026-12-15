// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool} from "../interfaces/IParnotePool.sol";
import {DeployerFeeConfig} from "../config/DeployerFeeConfig.sol";

/// @title EscrowCoreSecp256k1
/// @notice Asset-agnostic core of the Parnote EVM secp256k1 swap escrow
/// (02-SPEC-EVM-ESCROW-SECP256K1.md): 356-byte terms, fork-safe terms_hash,
/// the swap state machine, timelocks, `mulBaseEq` through `ecrecover`,
/// deployer-fee accrual and the EIP-1153 reentrancy lock.
/// @dev Leaves move value through the hooks `_pushPayout`, `_pushStipend`,
/// `_stipendMinGasleft`, `_depositToPool` and validate addresses through
/// `_isForbiddenParty` and `_checkFeeRecipient`. Opening stays in the leaves
/// so they expose `payable` (ETH) or non-payable (LUSD) entry points.
/// Storage (Section 5): slot 0 swapCore, slot 1 revealedSecret, slot 2
/// accruedDeployerFeeWei. Transient: 0 lock, 1 EXPECT_POOL, 2 POOL_RECEIVED_WEI.
abstract contract EscrowCoreSecp256k1 {
    // ------------------------------------------------------------ constants
    uint256 internal constant SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 internal constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant SECP_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 internal constant SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 internal constant GWEI = 1_000_000_000;
    uint256 internal constant SWAP_TERMS_LEN = 356;
    uint256 internal constant MIN_CLAIM_WINDOW_S = 1200;
    uint256 internal constant MIN_TARGET_REFUND_GAP_S = 86_400;
    uint256 internal constant SECRETLESS_REFUND_MARGIN_S = 3600;
    uint256 internal constant RETENTION_S = 2_592_000;
    /// @dev ASCII "parnote-secp-evm-v1" (19 bytes), left-aligned.
    uint256 private constant TERMS_TAG = 0x7061726e6f74652d736563702d65766d2d763100000000000000000000000000;

    /// @notice Deployer fee in basis points (canonical build: 5).
    uint16 public constant DEPLOYER_FEE_BPS = DeployerFeeConfig.DEPLOYER_FEE_BPS;
    /// @notice Deployer fee recipient; fees are accrued and swept, never pushed during settlement.
    address public constant DEPLOYER_FEE_RECIPIENT = DeployerFeeConfig.DEPLOYER_FEE_RECIPIENT;

    /// @notice The Parnote pool this escrow funds from and settles into.
    address public immutable POOL;

    // Swap status values.
    uint256 internal constant S_NONE = 0;
    uint256 internal constant S_OPEN = 1;
    uint256 internal constant S_READY = 2;
    uint256 internal constant S_CLAIMED = 3;
    uint256 internal constant S_REFUNDED = 4;
    uint256 internal constant S_CANCELLED = 5;
    // Swap flag bits (stored at [8, 16)).
    uint256 internal constant F_STIPEND_DISBURSED = 0x01;
    uint256 internal constant F_VAULT_SETTLED = 0x02;
    uint256 internal constant F_CANCEL_ALICE = 0x04;
    uint256 internal constant F_CANCEL_BOB = 0x08;

    // Error codes (Section 6.1).
    uint16 internal constant E_TERMS_LENGTH = 0x7001;
    uint16 internal constant E_TAG = 0x7002;
    uint16 internal constant E_AUTHORITY = 0x7003;
    uint16 internal constant E_POINT = 0x7004;
    uint16 internal constant E_XONLY = 0x7005;
    uint16 internal constant E_AMOUNTS = 0x7006;
    uint16 internal constant E_TIMELOCKS = 0x7007;
    uint16 internal constant E_TARGET = 0x7008;
    uint16 internal constant E_SWAP_EXISTS = 0x7009;
    uint16 internal constant E_STATE = 0x700A;
    uint16 internal constant E_UNAUTHORIZED = 0x700B;
    uint16 internal constant E_TOO_EARLY = 0x700C;
    uint16 internal constant E_TOO_LATE = 0x700D;
    uint16 internal constant E_SECRET = 0x700E;
    uint16 internal constant E_VALUE = 0x700F;
    uint16 internal constant E_TRANSACT_ARGS = 0x7010;
    uint16 internal constant E_ALIAS = 0x7011;
    uint16 internal constant E_POOL_RECEIVE = 0x7012;
    uint16 internal constant E_UNEXPECTED_ETHER = 0x7013;
    uint16 internal constant E_PAYOUT = 0x7014;
    uint16 internal constant E_SETTLED = 0x7015;
    uint16 internal constant E_RETENTION = 0x7016;
    uint16 internal constant E_REENTRANCY = 0x7017;
    uint16 internal constant E_GAS = 0x7018;
    uint16 internal constant E_NOTHING_TO_SWEEP = 0x7019;
    uint16 internal constant E_SELF_TEST = 0x701A;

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

    /// @dev Build-time assertions and the `ecrecover` self-test (Section 3.1). Never reads msg.sender.
    constructor(address pool) {
        address r = DEPLOYER_FEE_RECIPIENT;
        if (
            DEPLOYER_FEE_BPS > DeployerFeeConfig.MAX_DEPLOYER_FEE_BPS || r == address(0) || uint160(r) <= 0xffff
                || (uint160(r) >> 11) == (uint160(0x4200000000000000000000000000000000000000) >> 11) || r == pool
                || r == address(this) || uint160(pool) <= 0xffff || pool == address(this) || pool.code.length == 0
        ) revert EscrowError(E_SELF_TEST);
        if (
            !_mulBaseEq(1, 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf)
                || !_mulBaseEq(2, 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF)
        ) revert EscrowError(E_SELF_TEST);
        POOL = pool;
    }

    // ------------------------------------------------------------ hooks
    /// @dev True if `a` may not be an authority or a public settlement destination.
    function _isForbiddenParty(address a) internal view virtual returns (bool) {
        return a == address(0) || a == address(this) || a == POOL;
    }

    /// @dev Reverts 0x7011 if `fr` may not be a pool fee recipient of an
    /// escrow-submitted transact: this escrow and POOL always, address(0) when fee > 0.
    function _checkFeeRecipient(address fr, uint256 fee) internal view virtual {
        if (fr == address(this) || fr == POOL || (fr == address(0) && fee != 0)) revert EscrowError(E_ALIAS);
    }

    /// @dev Pays `amountBase` to `to` forwarding all gas; returns false on failure.
    function _pushPayout(address to, uint256 amountBase) internal virtual returns (bool);

    /// @dev Pays the claim stipend with the leaf's fixed gas budget; returns false on failure.
    function _pushStipend(address to, uint256 amountBase) internal virtual returns (bool);

    /// @dev Minimum gasleft() before the stipend push.
    function _stipendMinGasleft() internal pure virtual returns (uint256);

    /// @dev Deposits `amountBase` into POOL with `args` (escrow is the pool depositor).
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

    // ------------------------------------------------------------ terms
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
        return _w(t, 264) >> 192;
    }

    function _stipend(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 272) >> 192;
    }

    function _t0(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 288) >> 192;
    }

    function _tReady(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 296) >> 192;
    }

    function _tTargetRefund(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 304) >> 192;
    }

    function _claimWindow(bytes calldata t) internal pure returns (uint256) {
        return _w(t, 312) >> 224;
    }

    /// @dev addr(U) = low 160 bits of keccak256(x || y) for the point at byte `off`.
    function _pointAddr(bytes calldata t, uint256 off) internal pure returns (address a) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            calldatacopy(m, add(t.offset, off), 64)
            a := and(keccak256(m, 64), 0xffffffffffffffffffffffffffffffffffffffff)
        }
    }

    /// @dev Deployer fee and vault size in pool units: F = floor(P * bps / 10_000), V = P + F + S.
    function _feeAndVault(bytes calldata t) internal pure returns (uint256 fee, uint256 vault) {
        uint256 p = _payout(t);
        fee = (p * DEPLOYER_FEE_BPS) / 10_000;
        vault = p + fee + _stipend(t);
    }

    /// @dev Amount rules (0x7006): payout_gwei > 0, target_amount > 0, vault_required <= 2^64 - 1.
    function _checkAmounts(bytes calldata t) internal pure returns (uint256 fee, uint256 vault) {
        (fee, vault) = _feeAndVault(t);
        if (_payout(t) == 0 || (_w(t, 280) >> 192) == 0 || vault > type(uint64).max) revert EscrowError(E_AMOUNTS);
    }

    /// @dev terms_hash = SHA256("parnote-secp-evm-v1" || address(this) || terms) (395 bytes). Reverts 0x7001.
    function _termsHash(bytes calldata t) internal view returns (bytes32 h) {
        if (t.length != SWAP_TERMS_LEN) revert EscrowError(E_TERMS_LENGTH);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, TERMS_TAG)
            mstore(add(m, 19), shl(96, address()))
            calldatacopy(add(m, 39), t.offset, 356)
            if iszero(staticcall(gas(), 0x02, m, 395, 0x00, 0x20)) { revert(0, 0) }
            h := mload(0x00)
        }
    }

    /// @dev y^2 == x^3 + 7 (mod p) with 1 <= x < p and y < p.
    function _onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 || x >= SECP_P || y >= SECP_P) return false;
        return mulmod(y, y, SECP_P) == addmod(mulmod(mulmod(x, x, SECP_P), x, SECP_P), 7, SECP_P);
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

    /// @dev Validates every opening rule of Section 4 in field-group order and
    /// requires an unused terms_hash. Returns the hash and the vault size in pool units.
    function _validateOpen(bytes calldata t) internal view returns (bytes32 h, uint256 vault) {
        h = _termsHash(t);
        // 0x7002 tag.
        if (!_tagValid(_w(t, 8) & (type(uint256).max << 128))) revert EscrowError(E_TAG);
        // 0x7003 authorities.
        if (_isForbiddenParty(_alice(t)) || _isForbiddenParty(_bob(t))) revert EscrowError(E_AUTHORITY);
        // 0x7004 points.
        uint256 uax = _w(t, 64);
        uint256 ubx = _w(t, 128);
        if (!_onCurve(uax, _w(t, 96)) || !_onCurve(ubx, _w(t, 160)) || uax == ubx) revert EscrowError(E_POINT);
        // 0x7005 x-only refund key.
        {
            uint256 xo = _w(t, 192);
            if (xo == 0 || xo >= SECP_P || xo == uax || xo == ubx) revert EscrowError(E_XONLY);
        }
        // 0x7006 amounts.
        (, vault) = _checkAmounts(t);
        // 0x7007 timelocks (uint256 arithmetic, no Panic).
        {
            uint256 t0 = _t0(t);
            uint256 tr = _tReady(t);
            uint256 ttr = _tTargetRefund(t);
            uint256 cw = _claimWindow(t);
            if (
                !(block.timestamp < t0 && t0 < tr) || ttr < 500_000_000 || ttr > 0xFFFFFFFF
                    || ttr < tr + cw + MIN_TARGET_REFUND_GAP_S || cw < MIN_CLAIM_WINDOW_S
            ) revert EscrowError(E_TIMELOCKS);
        }
        // 0x7008 target parameters (host chain id, confirmations, network id).
        if ((_w(t, 0) >> 192) != block.chainid || (_w(t, 316) >> 224) == 0 || _w(t, 320) == 0) {
            revert EscrowError(E_TARGET);
        }
        if (_swapCore[h] != 0) revert EscrowError(E_SWAP_EXISTS);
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

    // ------------------------------------------------------------ mulBaseEq
    /// @dev True iff 1 <= u < N and ecrecover(0, v, G_x, s') == expected (Section 10.4).
    function _mulBaseEq(uint256 u, address expected) internal view returns (bool ok) {
        if (u == 0 || u >= SECP_N) return false;
        uint256 s = mulmod(u, SECP_GX, SECP_N);
        uint256 v = 27;
        if (s > SECP_HALF_N) {
            s = SECP_N - s;
            v = 28;
        }
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, 0)
            mstore(add(m, 0x20), v)
            mstore(add(m, 0x40), SECP_GX)
            mstore(add(m, 0x60), s)
            mstore(0x00, 0)
            let success := staticcall(gas(), 0x01, m, 0x80, 0x00, 0x20)
            let rec := mload(0x00)
            ok := and(and(success, eq(returndatasize(), 0x20)), and(iszero(iszero(rec)), eq(rec, expected)))
        }
    }

    // ------------------------------------------------------------ transitions
    /// @notice Alice confirms the counter-asset lock; starts the claim window and pushes the stipend.
    function setReady(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _alice(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        // EVM-P2-2 and T32-P2-1: either party's irrevocable cancel consent forbids the forward
        // transition (no stipend push once Bob has consented; Alice completes the cancel instead).
        if (w & 0xff != S_OPEN || (w >> 8) & (F_CANCEL_ALICE | F_CANCEL_BOB) != 0) revert EscrowError(E_STATE);
        if (block.timestamp >= _tReady(terms)) revert EscrowError(E_TOO_LATE);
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

    /// @notice Bob reveals u_b with u_b * G == U_b while Ready and before t_claim_deadline.
    function claim(bytes calldata terms, bytes32 uB) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _bob(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        // EVM-P2-2: Bob's irrevocable cancel consent forbids a claim.
        if (w & 0xff != S_READY || (w >> 8) & F_CANCEL_BOB != 0) revert EscrowError(E_STATE);
        if (block.timestamp >= uint40(w >> 16)) revert EscrowError(E_TOO_LATE);
        if (!_mulBaseEq(uint256(uB), _pointAddr(terms, 128))) revert EscrowError(E_SECRET);
        _revealedSecret[h] = uB;
        _swapCore[h] = (w & ~uint256(0xff)) | S_CLAIMED;
        emit SwapClaimed(h, uB);
        _unlock();
    }

    /// @notice Alice reveals u_a with u_a * G == U_a (Open after t0, or Ready after t_claim_deadline).
    function refund(bytes calldata terms, bytes32 uA) external {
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
        if (!_mulBaseEq(uint256(uA), _pointAddr(terms, 64))) revert EscrowError(E_SECRET);
        _revealedSecret[h] = uA;
        _swapCore[h] = (w & ~uint256(0xff)) | S_REFUNDED;
        emit SwapRefunded(h, uA);
        _unlock();
    }

    /// @notice Alice refunds without a secret after t_target_refund + 3_600.
    function refundSecretless(bytes calldata terms) external {
        _lock();
        bytes32 h = _termsHash(terms);
        if (msg.sender != _alice(terms)) revert EscrowError(E_UNAUTHORIZED);
        uint256 w = _swapCore[h];
        uint256 st = w & 0xff;
        if (st != S_OPEN && st != S_READY) revert EscrowError(E_STATE);
        if (block.timestamp < _tTargetRefund(terms) + SECRETLESS_REFUND_MARGIN_S) revert EscrowError(E_TOO_EARLY);
        _swapCore[h] = (w & ~uint256(0xff)) | S_REFUNDED;
        emit SwapRefunded(h, bytes32(0));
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

    /// @dev Common settlement checks and effects (Section 7.6, Section 8).
    function _settle(bytes calldata terms)
        internal
        returns (bytes32 h, uint256 st, uint256 winnerGwei, uint256 feeGwei)
    {
        h = _termsHash(terms);
        uint256 w = _swapCore[h];
        st = w & 0xff;
        if (st != S_CLAIMED && st != S_REFUNDED && st != S_CANCELLED) revert EscrowError(E_STATE);
        if ((w >> 8) & F_VAULT_SETTLED != 0) revert EscrowError(E_SETTLED);
        if (msg.sender != (st == S_CLAIMED ? _bob(terms) : _alice(terms))) revert EscrowError(E_UNAUTHORIZED);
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

    /// @notice Deployer fee and vault size in pool units; reverts 0x7001 / 0x7006.
    function quote(bytes calldata terms) external pure returns (uint64 deployerFeeGwei, uint64 vaultRequiredGwei) {
        if (terms.length != SWAP_TERMS_LEN) revert EscrowError(E_TERMS_LENGTH);
        (uint256 fee, uint256 vault) = _checkAmounts(terms);
        return (uint64(fee), uint64(vault));
    }

    function mulBaseEq(bytes32 u, address expected) external view returns (bool) {
        return _mulBaseEq(uint256(u), expected);
    }
}
