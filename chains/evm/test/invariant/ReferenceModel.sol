// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title ReferenceModel
/// @notice Independent shadow state machine of the Parnote EVM v1 protocol surface for
/// the Task 33 stateful differential fuzzer (spec/evm/01..06). It restates every rule
/// it checks (check order, error codes, fee math, timelocks, TVL ramp, sync accumulator,
/// bond and swap state machines) in plain Solidity and imports nothing from src/.
/// It also keeps an exact per-asset balance book (ETH, LUSD, RFQ test token) of every
/// tracked address, including griefer dust.
/// @dev Only the owning handler mutates it. Every predict* function returns the exact
/// revert data the production contract must return (empty for success); every apply*
/// function moves the model to the post-state of a successful call.
contract ReferenceModel {
    // ------------------------------------------------------------ constants (restated)
    uint256 internal constant GWEI = 1_000_000_000;
    uint256 internal constant RING = 4096;
    uint256 internal constant RAMP_S = 7_776_000;
    uint256 internal constant UNCAPPED = type(uint64).max;
    uint256 internal constant RETENTION_S = 2_592_000;
    uint256 internal constant SECRETLESS_MARGIN_S = 3600;
    uint256 internal constant MIN_BOND_GWEI = 10_000_000;

    uint256 public constant ETH = 0;
    uint256 public constant LUSD = 1;
    uint256 public constant TOK = 2;

    bytes4 public constant POOL_ERR = bytes4(keccak256("PoolError(uint16)"));
    bytes4 public constant ESC_ERR = bytes4(keccak256("EscrowError(uint16)"));
    bytes4 public constant BOND_ERR = bytes4(keccak256("BondError(uint16)"));
    bytes4 public constant REDEEM_ERR = bytes4(keccak256("RedeemError(uint16)"));
    bytes4 public constant RFQ_ERR = bytes4(keccak256("RfqError(uint16)"));

    // Escrow kinds.
    uint256 public constant K_SECP_ETH = 0;
    uint256 public constant K_SECP_LUSD = 1;
    uint256 public constant K_ED_ETH = 2;
    uint256 public constant K_ED_LUSD = 3;

    // Swap status values (secp: 5 = Cancelled; Ed25519: 5 = Punished, 6 = Cancelled).
    uint8 public constant S_NONE = 0;
    uint8 public constant S_OPEN = 1;
    uint8 public constant S_READY = 2;
    uint8 public constant S_CLAIMED = 3;
    uint8 public constant S_REFUNDED = 4;
    uint8 public constant S_PUNISHED_ED = 5;
    uint8 public constant F_STIPEND = 0x01;
    uint8 public constant F_SETTLED = 0x02;
    uint8 public constant F_CANCEL_ALICE = 0x04;
    uint8 public constant F_CANCEL_BOB = 0x08;

    // Bond states.
    uint8 public constant B_NONE = 0;
    uint8 public constant B_UNFUNDED = 1;
    uint8 public constant B_ACTIVE = 2;
    uint8 public constant B_UNLOCKING = 3;

    address public immutable owner;
    /// @notice Deployer fee in basis points of the build under test (5 canonical, 0 supported).
    uint256 public immutable feeBps;

    modifier onlyOwner() {
        require(msg.sender == owner, "model: owner only");
        _;
    }

    constructor(uint256 feeBps_) {
        owner = msg.sender;
        feeBps = feeBps_;
    }

    // ============================================================ balance book
    mapping(uint256 asset => mapping(address who => uint256 amount)) public bal;
    mapping(uint256 asset => mapping(address who => uint256 amount)) public dust;
    mapping(uint256 asset => uint256 amount) public supply;
    address[] internal _tracked;
    mapping(address who => bool) public isTracked;

    function track(address a) external onlyOwner {
        if (!isTracked[a]) {
            isTracked[a] = true;
            _tracked.push(a);
        }
    }

    function trackedCount() external view returns (uint256) {
        return _tracked.length;
    }

    function trackedAt(uint256 i) external view returns (address) {
        return _tracked[i];
    }

    /// @notice Records `amt` of `asset` created out of thin air for `to` (deal, mint, or a pre-existing balance).
    function inject(uint256 asset, address to, uint256 amt) external onlyOwner {
        bal[asset][to] += amt;
        supply[asset] += amt;
    }

    function move(uint256 asset, address from, address to, uint256 amt) external onlyOwner {
        _mv(asset, from, to, amt);
    }

    /// @notice A griefer transfer: value moves and is booked as dust of `to`.
    function grief(uint256 asset, address from, address to, uint256 amt) external onlyOwner {
        _mv(asset, from, to, amt);
        dust[asset][to] += amt;
    }

    function _mv(uint256 asset, address from, address to, uint256 amt) internal {
        if (amt == 0 || from == to) return;
        bal[asset][from] -= amt;
        bal[asset][to] += amt;
    }

    /// @notice Addresses whose incoming transfer of `asset` fails (a receiver that reverts on
    /// native value, or a recipient the LUSD token refuses). Configured by the handler.
    mapping(uint256 asset => mapping(address who => bool)) public rejects;

    function setRejects(uint256 asset, address who, bool r) external onlyOwner {
        rejects[asset][who] = r;
    }

    function _burn(uint256 asset, address from, uint256 amt) internal {
        bal[asset][from] -= amt;
        supply[asset] -= amt;
    }

    // ============================================================ pools
    struct PoolM {
        address addr;
        uint256 asset;
        uint256 tvlStart;
        uint256 tvlEnd;
        uint256 deployTs;
        uint256 tvl;
        uint256 next;
        uint256 head;
        bytes32 acc;
        uint256 inserts;
        uint256 deposits;
        uint256 withdrawals;
    }

    /// @notice One shielded transaction as the handler submits it (pool units).
    struct Tx {
        uint256 p;
        address from;
        address to;
        address feeTo;
        uint256 pin;
        uint256 pout;
        uint256 fee;
        uint256 root;
        uint256 rootIndex;
        uint256 nf0;
        uint256 nf1;
        uint256 cm0;
        uint256 cm1;
        uint8 flags;
        bool badProof;
        bool adapterCallerMismatch;
        bool wrongValue;
        bytes ct;
    }

    PoolM[2] internal _pools;
    mapping(uint256 p => mapping(uint256 slot => uint256 root)) public ring;
    mapping(uint256 p => mapping(uint256 nf => bool)) public spent;
    mapping(uint256 p => uint256[]) internal _spentList;
    /// @dev (slot, root) of every root overwritten by the ring wrap (insert number > 4096).
    mapping(uint256 p => uint256[]) internal _evictedSlot;
    mapping(uint256 p => uint256[]) internal _evictedRoot;

    function initPool(uint256 p, address a, uint256 asset, uint256 start, uint256 end, uint256 deployTs, uint256 root0)
        external
        onlyOwner
    {
        PoolM storage m = _pools[p];
        m.addr = a;
        m.asset = asset;
        m.tvlStart = start;
        m.tvlEnd = end;
        m.deployTs = deployTs;
        ring[p][0] = root0;
    }

    function pool(uint256 p) external view returns (PoolM memory) {
        return _pools[p];
    }

    function spentCount(uint256 p) external view returns (uint256) {
        return _spentList[p].length;
    }

    function spentAt(uint256 p, uint256 i) external view returns (uint256) {
        return _spentList[p][i];
    }

    function evictedCount(uint256 p) external view returns (uint256) {
        return _evictedRoot[p].length;
    }

    /// @notice The i-th root evicted from pool `p`'s ring and the slot it was evicted from.
    function evictedAt(uint256 p, uint256 i) external view returns (uint256 slot, uint256 root) {
        return (_evictedSlot[p][i], _evictedRoot[p][i]);
    }

    /// @notice Guarded-launch cap in pool units (01-SPEC Section 16).
    function capAt(uint256 p, uint256 ts) public view returns (uint256) {
        PoolM storage m = _pools[p];
        uint256 elapsed = ts - m.deployTs;
        if (elapsed == 0) return m.tvlStart;
        if (elapsed >= RAMP_S) return UNCAPPED;
        return m.tvlStart + ((m.tvlEnd - m.tvlStart) * elapsed) / RAMP_S;
    }

    function _poolErr(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(POOL_ERR, c);
    }

    /// @notice 01-SPEC Section 7.3 check order for the fault classes the handler generates.
    function predictTransact(Tx memory t, uint256 ts) public view returns (bytes memory) {
        PoolM storage m = _pools[t.p];
        if (t.wrongValue) return _poolErr(0x5004);
        if (t.pout != 0) {
            if (t.to == address(0) || t.to == m.addr) return _poolErr(0x5005);
            if (t.adapterCallerMismatch) return _poolErr(0x5007);
        }
        if (t.fee != 0 && (t.feeTo == address(0) || t.feeTo == m.addr)) return _poolErr(0x5006);
        if (t.nf0 == t.nf1) return _poolErr(0x500A);
        if (t.rootIndex >= RING || t.root == 0 || ring[t.p][t.rootIndex] != t.root) return _poolErr(0x500C);
        if (spent[t.p][t.nf0] || spent[t.p][t.nf1]) return _poolErr(0x500D);
        if (t.badProof) return _poolErr(0x500E);
        if (m.tvl + t.pin < t.pout + t.fee) return _poolErr(0x500F);
        uint256 newTvl = m.tvl + t.pin - t.pout - t.fee;
        if (newTvl > m.tvl && newTvl > capAt(t.p, ts)) return _poolErr(0x5010);
        // Step 15: the publicOut push, then the fee push.
        if (t.pout != 0 && rejects[m.asset][t.to]) return _poolErr(0x5012);
        if (t.fee != 0 && rejects[m.asset][t.feeTo]) return _poolErr(0x5013);
        return "";
    }

    /// @notice Post-state of a successful transact; `newRoot` is the root the pool reported.
    function applyTransact(Tx memory t, uint256 newRoot) public onlyOwner {
        _applyTransact(t, newRoot);
    }

    function _applyTransact(Tx memory t, uint256 newRoot) internal {
        PoolM storage m = _pools[t.p];
        spent[t.p][t.nf0] = true;
        spent[t.p][t.nf1] = true;
        _spentList[t.p].push(t.nf0);
        _spentList[t.p].push(t.nf1);
        m.tvl = m.tvl + t.pin - t.pout - t.fee;
        m.head = (m.head + 1) % RING;
        if (m.inserts + 1 >= RING) {
            // The ring is full: this insert overwrites the oldest root (the initial root on the 4096th).
            _evictedSlot[t.p].push(m.head);
            _evictedRoot[t.p].push(ring[t.p][m.head]);
        }
        ring[t.p][m.head] = newRoot;
        m.next += 2;
        m.inserts += 1;
        if (t.pin != 0) m.deposits += 1;
        if (t.pout != 0) m.withdrawals += 1;
        // acc' = SHA256("parnote-sync-evm-v1" || acc || inserted || cm0 || cm1 || nf0 || nf1 || ct).
        m.acc = sha256(abi.encodePacked("parnote-sync-evm-v1", m.acc, uint8(1), t.cm0, t.cm1, t.nf0, t.nf1, t.ct));
        uint256 a = m.asset;
        _mv(a, t.from, m.addr, t.pin * GWEI);
        _mv(a, m.addr, t.to, t.pout * GWEI);
        _mv(a, m.addr, t.feeTo, t.fee * GWEI);
    }

    // ============================================================ escrows
    struct SwapM {
        uint8 kind;
        bool fromPool;
        address alice;
        address bob;
        uint256 payout;
        uint256 stipend;
        uint256 fee;
        uint256 vault;
        uint256 t0;
        uint256 tReady;
        uint256 tEnd; // secp: t_target_refund; Ed25519: t2
        uint256 cw;
        uint8 status;
        uint8 flags;
        uint256 tcd;
        uint256 settledAt;
        bytes32 secret;
        bool closed;
        uint8 flagsAtReady;
        bool undisbursed; // Ready entered with a stipend whose push failed (F_STIPEND clear)
    }

    struct EscM {
        address addr;
        uint256 accrued;
        uint256 held;
        uint256 feesTotal;
        uint256 swept;
    }

    EscM[4] internal _escs;
    mapping(bytes32 h => SwapM) internal _swaps;
    mapping(uint256 kind => bytes32[]) internal _swapList;
    address public deployerFeeRecipient;

    function initEscrow(uint256 k, address a, address feeRecipient) external onlyOwner {
        _escs[k].addr = a;
        deployerFeeRecipient = feeRecipient;
    }

    function esc(uint256 k) external view returns (EscM memory) {
        return _escs[k];
    }

    function swap(bytes32 h) external view returns (SwapM memory) {
        return _swaps[h];
    }

    function swapCount(uint256 k) external view returns (uint256) {
        return _swapList[k].length;
    }

    function swapAt(uint256 k, uint256 i) external view returns (bytes32) {
        return _swapList[k][i];
    }

    function isEd(uint256 k) public pure returns (bool) {
        return k >= K_ED_ETH;
    }

    function assetOf(uint256 k) public pure returns (uint256) {
        return k % 2 == 1 ? LUSD : ETH;
    }

    function cancelledStatus(uint256 k) public pure returns (uint8) {
        return isEd(k) ? 6 : 5;
    }

    function feeOf(uint256 payout) public view returns (uint256) {
        return (payout * feeBps) / 10_000;
    }

    /// @notice terms_hash of the escrow family (02-SPEC Section 4, 04-SPEC Section 4).
    function termsHash(uint256 k, bytes memory terms) public view returns (bytes32) {
        if (isEd(k)) return sha256(abi.encodePacked("parnote-ed25519-evm-v1", _escs[k].addr, terms));
        return sha256(abi.encodePacked("parnote-secp-evm-v1", _escs[k].addr, terms));
    }

    function _escErr(uint256 k, uint8 low) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ESC_ERR, uint16((isEd(k) ? 0x8000 : 0x7000) | uint256(low)));
    }

    /// @notice The exact swap-core storage word of 02-SPEC / 04-SPEC Section 5:
    /// [0,8) status, [8,16) flags, [16,56) t_claim_deadline, [56,96) settled_at, all else zero.
    function swapWord(bytes32 h) external view returns (uint256) {
        SwapM storage w = _swaps[h];
        return uint256(w.status) | (uint256(w.flags) << 8) | (w.tcd << 16) | (w.settledAt << 56);
    }

    /// @notice A swap as specified by the handler before it is encoded into terms.
    struct SwapSpec {
        uint256 kind;
        address alice;
        address bob;
        uint256 payout;
        uint256 stipend;
        uint256 t0;
        uint256 tReady;
        uint256 tEnd;
        uint256 cw;
    }

    /// @dev _validateOpen order: the generated terms pass every static rule, so only the
    /// timelock rules (now < t0; secp t_target_refund <= 2^32 - 1; 0x07) and an existing
    /// terms_hash (0x09) can fail.
    function predictOpen(uint256 k, bytes32 h, uint256 ts, uint256 t0, uint256 tEnd)
        public
        view
        returns (bytes memory)
    {
        if (ts >= t0 || (!isEd(k) && tEnd > type(uint32).max)) return _escErr(k, 0x07);
        if (_swaps[h].status != S_NONE) return _escErr(k, 0x09);
        return "";
    }

    /// @notice Public opening: `vault * 10^9` base units move from `payer` to the escrow.
    function applyOpenPublic(bytes32 h, SwapSpec memory s, address payer) external onlyOwner {
        _register(h, s, false);
        EscM storage e = _escs[s.kind];
        uint256 v = _swaps[h].vault;
        _mv(assetOf(s.kind), payer, e.addr, v * GWEI);
        e.held += v;
    }

    /// @notice Shielded opening (fundSwapFromPool): order of checks after _validateOpen.
    function predictFund(uint256 k, bytes32 h, uint256 t0, uint256 tEnd, uint256 vault, Tx memory t, uint256 ts)
        external
        view
        returns (bytes memory r)
    {
        r = predictOpen(k, h, ts, t0, tEnd);
        if (r.length != 0) return r;
        if (assetOf(k) == ETH ? t.pout < vault : t.pout != vault) return _escErr(k, 0x10);
        if (t.feeTo == _escs[k].addr || t.feeTo == _pools[t.p].addr || (t.feeTo == address(0) && t.fee != 0)) {
            return _escErr(k, 0x11);
        }
        return predictTransact(t, ts);
    }

    function applyFund(bytes32 h, SwapSpec memory s, Tx memory t, uint256 newRoot) external onlyOwner {
        _register(h, s, true);
        _applyTransact(t, newRoot);
        EscM storage e = _escs[s.kind];
        uint256 v = _swaps[h].vault;
        e.held += v;
        _mv(assetOf(s.kind), e.addr, s.alice, (t.pout - v) * GWEI);
    }

    function _register(bytes32 h, SwapSpec memory s, bool fromPool) internal {
        SwapM storage w = _swaps[h];
        w.kind = uint8(s.kind);
        w.fromPool = fromPool;
        w.alice = s.alice;
        w.bob = s.bob;
        w.payout = s.payout;
        w.stipend = s.stipend;
        w.fee = feeOf(s.payout);
        w.vault = s.payout + w.fee + s.stipend;
        w.t0 = s.t0;
        w.tReady = s.tReady;
        w.tEnd = s.tEnd;
        w.cw = s.cw;
        w.status = S_OPEN;
        w.flags = 0;
        w.tcd = 0;
        w.settledAt = 0;
        w.secret = 0;
        w.closed = false;
        w.undisbursed = false;
        _swapList[s.kind].push(h);
    }

    function predictSetReady(bytes32 h, address caller, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (caller != w.alice) return _escErr(k, 0x0B);
        if (w.status != S_OPEN || (w.flags & (F_CANCEL_ALICE | F_CANCEL_BOB)) != 0) return _escErr(k, 0x0A);
        if (isEd(k) ? ts > w.tReady : ts >= w.tReady) return _escErr(k, 0x0D);
        return "";
    }

    /// @notice Ready. `delivered` is whether Bob's receiving side accepted the stipend push
    /// (an EOA always does; a rejecting receiver never does). A failed push leaves F_STIPEND
    /// clear and the stipend in the vault, so it is paid as s_left at settlement.
    function applySetReady(bytes32 h, uint256 ts, bool delivered) external onlyOwner {
        SwapM storage w = _swaps[h];
        w.flagsAtReady = w.flags;
        w.status = S_READY;
        w.tcd = ts + w.cw;
        if (w.stipend != 0 && !delivered) w.undisbursed = true;
        if (w.stipend != 0 && delivered) {
            w.flags |= F_STIPEND;
            EscM storage e = _escs[w.kind];
            e.held -= w.stipend;
            _mv(assetOf(w.kind), e.addr, w.bob, w.stipend * GWEI);
        }
    }

    function predictClaim(bytes32 h, address caller, bool secretOk, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (caller != w.bob) return _escErr(k, 0x0B);
        if (w.status != S_READY || (w.flags & F_CANCEL_BOB) != 0) return _escErr(k, 0x0A);
        if (ts >= w.tcd) return _escErr(k, 0x0D);
        if (!secretOk) return _escErr(k, 0x0E);
        return "";
    }

    function applyClaim(bytes32 h, bytes32 secret) external onlyOwner {
        _swaps[h].status = S_CLAIMED;
        _swaps[h].secret = secret;
    }

    function predictRefund(bytes32 h, address caller, bool secretOk, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (caller != w.alice) return _escErr(k, 0x0B);
        if (w.status == S_OPEN) {
            if (ts < w.t0) return _escErr(k, 0x0C);
        } else if (w.status == S_READY) {
            if (ts < w.tcd) return _escErr(k, 0x0C);
        } else {
            return _escErr(k, 0x0A);
        }
        if (!secretOk) return _escErr(k, 0x0E);
        return "";
    }

    function applyRefund(bytes32 h, bytes32 secret) external onlyOwner {
        _swaps[h].status = S_REFUNDED;
        _swaps[h].secret = secret;
    }

    /// @notice secp only: Alice refunds without a secret after t_target_refund + 3_600.
    function predictRefundSecretless(bytes32 h, address caller, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (caller != w.alice) return _escErr(k, 0x0B);
        if (w.status != S_OPEN && w.status != S_READY) return _escErr(k, 0x0A);
        if (ts < w.tEnd + SECRETLESS_MARGIN_S) return _escErr(k, 0x0C);
        return "";
    }

    function applyRefundSecretless(bytes32 h) external onlyOwner {
        _swaps[h].status = S_REFUNDED;
    }

    /// @notice Ed25519 only: Bob takes a swap still Open or Ready at t2.
    function predictPunish(bytes32 h, address caller, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (caller != w.bob) return _escErr(k, 0x0B);
        if (w.status != S_OPEN && w.status != S_READY) return _escErr(k, 0x0A);
        if (ts < w.tEnd) return _escErr(k, 0x0C);
        return "";
    }

    function applyPunish(bytes32 h) external onlyOwner {
        _swaps[h].status = S_PUNISHED_ED;
    }

    function predictCancel(bytes32 h, address caller) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        uint256 k = w.kind;
        if (w.status != S_OPEN && w.status != S_READY) return _escErr(k, 0x0A);
        if (caller != w.alice && caller != w.bob) return _escErr(k, 0x0B);
        return "";
    }

    function applyCancel(bytes32 h, address caller) external onlyOwner {
        SwapM storage w = _swaps[h];
        if (caller == w.alice) w.flags |= F_CANCEL_ALICE;
        if (caller == w.bob) w.flags |= F_CANCEL_BOB;
        if ((w.flags & (F_CANCEL_ALICE | F_CANCEL_BOB)) == (F_CANCEL_ALICE | F_CANCEL_BOB)) {
            w.status = cancelledStatus(w.kind);
        }
    }

    function _terminal(SwapM storage w) internal view returns (bool) {
        uint8 st = w.status;
        if (isEd(w.kind)) return st >= S_CLAIMED && st <= 6;
        return st == S_CLAIMED || st == S_REFUNDED || st == 5;
    }

    function _bobWins(SwapM storage w) internal view returns (bool) {
        return w.status == S_CLAIMED || (isEd(w.kind) && w.status == S_PUNISHED_ED);
    }

    function winnerOf(bytes32 h) external view returns (address) {
        SwapM storage w = _swaps[h];
        return _bobWins(w) ? w.bob : w.alice;
    }

    /// @notice (winner amount, deployer fee) in pool units; 02-SPEC Section 8, 04-SPEC Section 9.
    function settleAmounts(bytes32 h) public view returns (uint256 winner, uint256 fee) {
        SwapM storage w = _swaps[h];
        uint256 sLeft = (w.flags & F_STIPEND) != 0 ? 0 : w.stipend;
        if (w.status == S_CLAIMED) {
            winner = w.payout + sLeft;
            fee = w.fee;
        } else {
            winner = w.payout + w.fee + sLeft;
        }
    }

    function _predictSettleCommon(SwapM storage w, address caller) internal view returns (bytes memory) {
        uint256 k = w.kind;
        if (!_terminal(w)) return _escErr(k, 0x0A);
        if ((w.flags & F_SETTLED) != 0) return _escErr(k, 0x15);
        if (caller != (_bobWins(w) ? w.bob : w.alice)) return _escErr(k, 0x0B);
        return "";
    }

    function predictSettlePublic(bytes32 h, address caller, address dest, bool forbiddenDest)
        external
        view
        returns (bytes memory r)
    {
        SwapM storage w = _swaps[h];
        r = _predictSettleCommon(w, caller);
        if (r.length != 0) return r;
        if (forbiddenDest || dest == address(0)) return _escErr(w.kind, 0x11);
        if (rejects[assetOf(w.kind)][dest]) return _escErr(w.kind, 0x14);
        return "";
    }

    function predictSettleToPool(bytes32 h, address caller, Tx memory t, uint256 ts)
        external
        view
        returns (bytes memory r)
    {
        SwapM storage w = _swaps[h];
        r = _predictSettleCommon(w, caller);
        if (r.length != 0) return r;
        (uint256 winner,) = settleAmounts(h);
        if (t.pin != winner || t.pout != 0 || (t.flags & 0xFE) != 0) return _escErr(w.kind, 0x10);
        if (t.feeTo == _escs[w.kind].addr || t.feeTo == _pools[t.p].addr || (t.feeTo == address(0) && t.fee != 0)) {
            return _escErr(w.kind, 0x11);
        }
        return predictTransact(t, ts);
    }

    function _applySettleCommon(bytes32 h, uint256 ts) internal returns (uint256 winner) {
        SwapM storage w = _swaps[h];
        uint256 fee;
        (winner, fee) = settleAmounts(h);
        w.flags |= F_SETTLED;
        w.settledAt = ts;
        EscM storage e = _escs[w.kind];
        e.held -= winner + fee;
        if (fee != 0) {
            e.accrued += fee * GWEI;
            e.feesTotal += fee * GWEI;
        }
    }

    function applySettlePublic(bytes32 h, address dest, uint256 ts) external onlyOwner {
        uint256 winner = _applySettleCommon(h, ts);
        SwapM storage w = _swaps[h];
        _mv(assetOf(w.kind), _escs[w.kind].addr, dest, winner * GWEI);
    }

    function applySettleToPool(bytes32 h, Tx memory t, uint256 newRoot, uint256 ts) external onlyOwner {
        _applySettleCommon(h, ts);
        _applyTransact(t, newRoot);
    }

    function predictCloseSettled(bytes32 h, uint256 ts) external view returns (bytes memory) {
        SwapM storage w = _swaps[h];
        if ((w.flags & F_SETTLED) == 0 || ts < w.settledAt + RETENTION_S || ts < w.t0) return _escErr(w.kind, 0x16);
        return "";
    }

    function applyCloseSettled(bytes32 h) external onlyOwner {
        SwapM storage w = _swaps[h];
        w.status = S_NONE;
        w.flags = 0;
        w.tcd = 0;
        w.settledAt = 0;
        w.secret = 0;
        w.closed = true;
    }

    function predictSweep(uint256 k) external view returns (bytes memory) {
        if (_escs[k].accrued == 0) return _escErr(k, 0x19);
        return "";
    }

    function applySweep(uint256 k) external onlyOwner {
        EscM storage e = _escs[k];
        uint256 a = e.accrued;
        e.accrued = 0;
        e.swept += a;
        _mv(assetOf(k), e.addr, deployerFeeRecipient, a);
    }

    // ============================================================ bond
    struct BondM {
        uint8 state;
        uint64 bonded;
        address cold;
        bytes32 hot;
        bytes32 onion;
        uint64 mask;
        uint64 rev;
        uint40 fundedAt;
        uint40 unlockAt;
        uint40 updatedAt;
    }

    address public bondAddr;
    uint256 public totalBonded;
    uint256 public bondWithdrawals;
    mapping(bytes32 id => BondM) internal _bonds;
    bytes32[] internal _bondIds;
    mapping(bytes32 id => bool) internal _bondKnown;

    function initBond(address a) external onlyOwner {
        bondAddr = a;
    }

    function bond(bytes32 id) external view returns (BondM memory) {
        return _bonds[id];
    }

    function bondCount() external view returns (uint256) {
        return _bondIds.length;
    }

    function bondAt(uint256 i) external view returns (bytes32) {
        return _bondIds[i];
    }

    /// @notice 03-SPEC: 600 s on Sepolia and Base Sepolia, 604_800 s everywhere else.
    function bondDelay() public view returns (uint256) {
        return (block.chainid == 11_155_111 || block.chainid == 84_532) ? 600 : 604_800;
    }

    /// @notice bondId = SHA256("parnote-bond-evm-v1" || chainid || bond || cold || salt) (107 bytes).
    function bondIdOf(address cold, bytes16 salt) public view returns (bytes32) {
        return sha256(abi.encodePacked("parnote-bond-evm-v1", block.chainid, bondAddr, cold, salt));
    }

    function _bondErr(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(BOND_ERR, c);
    }

    function predictCreateBond(bytes32 id, uint256 amount, bytes32 hot, bytes32 onion)
        external
        view
        returns (bytes memory)
    {
        if (amount < MIN_BOND_GWEI || amount % MIN_BOND_GWEI != 0) return _bondErr(0x100A);
        if (hot == 0) return _bondErr(0x100B);
        if (onion == 0) return _bondErr(0x100C);
        if (_bonds[id].state != B_NONE) return _bondErr(0x1008);
        return "";
    }

    function applyCreateBond(bytes32 id, address cold, uint64 amount, bytes32 hot, bytes32 onion, uint64 mask)
        external
        onlyOwner
    {
        BondM storage b = _bonds[id];
        b.state = B_UNFUNDED;
        b.bonded = amount;
        b.cold = cold;
        b.hot = hot;
        b.onion = onion;
        b.mask = mask;
        b.rev = 1;
        b.fundedAt = 0;
        b.unlockAt = 0;
        b.updatedAt = 0;
        if (!_bondKnown[id]) {
            _bondKnown[id] = true;
            _bondIds.push(id);
        }
    }

    function predictFundBond(bytes32 id, Tx memory t, uint256 ts) external view returns (bytes memory) {
        BondM storage b = _bonds[id];
        if (b.state != B_UNFUNDED) return _bondErr(0x1009);
        if (t.pin != 0 || t.pout != b.bonded || (t.flags & 0xFC) != 0 || t.to != bondAddr) return _bondErr(0x100F);
        if (t.feeTo == bondAddr || t.feeTo == _pools[0].addr) return _bondErr(0x100E);
        return predictTransact(t, ts);
    }

    function applyFundBond(bytes32 id, Tx memory t, uint256 newRoot, uint256 ts) external onlyOwner {
        BondM storage b = _bonds[id];
        b.state = B_ACTIVE;
        b.fundedAt = uint40(ts);
        b.updatedAt = uint40(ts);
        totalBonded += b.bonded;
        _applyTransact(t, newRoot);
    }

    /// @notice _cold(): None first (0x1009), then the cold-authority caller rule (0x100B).
    function _predictCold(BondM storage b, address caller) internal view returns (bytes memory) {
        if (b.state == B_NONE) return _bondErr(0x1009);
        if (caller != b.cold) return _bondErr(0x100B);
        return "";
    }

    function predictUpdateDescriptor(bytes32 id, address caller, bytes32 onion) external view returns (bytes memory r) {
        BondM storage b = _bonds[id];
        r = _predictCold(b, caller);
        if (r.length != 0) return r;
        if (b.state != B_UNFUNDED && b.state != B_ACTIVE) return _bondErr(0x1009);
        if (onion == 0) return _bondErr(0x100C);
        return "";
    }

    function applyUpdateDescriptor(bytes32 id, bytes32 onion, uint64 mask, uint256 ts) external onlyOwner {
        BondM storage b = _bonds[id];
        b.rev += 1;
        b.updatedAt = uint40(ts);
        b.onion = onion;
        b.mask = mask;
    }

    function predictRotateHotKey(bytes32 id, address caller, bytes32 newHot) external view returns (bytes memory r) {
        BondM storage b = _bonds[id];
        r = _predictCold(b, caller);
        if (r.length != 0) return r;
        if (b.state != B_UNFUNDED && b.state != B_ACTIVE) return _bondErr(0x1009);
        if (newHot == 0 || newHot == b.hot) return _bondErr(0x100B);
        return "";
    }

    function applyRotateHotKey(bytes32 id, bytes32 newHot, uint256 ts) external onlyOwner {
        BondM storage b = _bonds[id];
        b.rev += 1;
        b.updatedAt = uint40(ts);
        b.hot = newHot;
    }

    function predictRequestUnlock(bytes32 id, address caller) external view returns (bytes memory r) {
        BondM storage b = _bonds[id];
        r = _predictCold(b, caller);
        if (r.length != 0) return r;
        if (b.state != B_ACTIVE) return _bondErr(0x1009);
        return "";
    }

    function applyRequestUnlock(bytes32 id, uint256 ts) external onlyOwner {
        _bonds[id].state = B_UNLOCKING;
        _bonds[id].unlockAt = uint40(ts);
    }

    function predictCancelUnlock(bytes32 id, address caller) external view returns (bytes memory r) {
        BondM storage b = _bonds[id];
        r = _predictCold(b, caller);
        if (r.length != 0) return r;
        if (b.state != B_UNLOCKING) return _bondErr(0x1009);
        return "";
    }

    function applyCancelUnlock(bytes32 id, uint256 ts) external onlyOwner {
        BondM storage b = _bonds[id];
        b.state = B_ACTIVE;
        b.fundedAt = uint40(ts);
        b.unlockAt = 0;
    }

    function _predictWithdrawCommon(BondM storage b, address caller, uint256 ts)
        internal
        view
        returns (bytes memory r)
    {
        r = _predictCold(b, caller);
        if (r.length != 0) return r;
        if (b.state != B_UNLOCKING) return _bondErr(0x1009);
        if (ts < uint256(b.unlockAt) + bondDelay()) return _bondErr(0x1011);
        return "";
    }

    function predictWithdrawPublic(bytes32 id, address caller, address dest, uint256 ts)
        external
        view
        returns (bytes memory r)
    {
        r = _predictWithdrawCommon(_bonds[id], caller, ts);
        if (r.length != 0) return r;
        if (dest == address(0) || dest == bondAddr || dest == _pools[0].addr) return _bondErr(0x100E);
        if (rejects[ETH][dest]) return _bondErr(0x1014);
        return "";
    }

    function predictWithdrawToPool(bytes32 id, address caller, Tx memory t, uint256 ts)
        external
        view
        returns (bytes memory r)
    {
        BondM storage b = _bonds[id];
        r = _predictWithdrawCommon(b, caller, ts);
        if (r.length != 0) return r;
        if (t.pin != b.bonded || t.pout != 0 || (t.flags & 0xFE) != 0) return _bondErr(0x100F);
        if (t.feeTo == bondAddr || t.feeTo == _pools[0].addr) return _bondErr(0x100E);
        return predictTransact(t, ts);
    }

    function _deleteBond(bytes32 id) internal returns (uint256 bonded) {
        BondM storage b = _bonds[id];
        bonded = b.bonded;
        if (b.state == B_ACTIVE || b.state == B_UNLOCKING) totalBonded -= bonded;
        delete _bonds[id];
    }

    function applyWithdrawPublic(bytes32 id, address dest) external onlyOwner {
        uint256 bonded = _deleteBond(id);
        bondWithdrawals += 1;
        _mv(ETH, bondAddr, dest, bonded * GWEI);
    }

    function applyWithdrawToPool(bytes32 id, Tx memory t, uint256 newRoot) external onlyOwner {
        _deleteBond(id);
        bondWithdrawals += 1;
        _applyTransact(t, newRoot);
    }

    function predictCloseUnfunded(bytes32 id, address caller) external view returns (bytes memory) {
        BondM storage b = _bonds[id];
        if (b.state != B_UNFUNDED) return _bondErr(0x1009);
        if (caller != b.cold) return _bondErr(0x100B);
        return "";
    }

    function applyCloseUnfunded(bytes32 id) external onlyOwner {
        _deleteBond(id);
    }

    // ============================================================ RFQ router
    address public rfqAddr;
    uint256 public rfqAccrued;
    uint256 public rfqSwept;
    mapping(address signer => mapping(uint256 nonce => bool)) public nonceUsed;

    function initRfq(address a) external onlyOwner {
        rfqAddr = a;
    }

    function _rfqErr(uint16 c) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RFQ_ERR, c);
    }

    /// @notice 06-SPEC Section 2: (net wei, gross gwei, fee gwei), floor fee on the native leg.
    function rfqFeeMath(uint256 netGwei) public view returns (uint256 netWei, uint256 grossGwei, uint256 feeGwei) {
        feeGwei = (netGwei * feeBps) / 10_000;
        grossGwei = netGwei + feeGwei;
        netWei = netGwei * GWEI;
    }

    /// @notice Generic fill outcome for the fault classes the handler generates, in router check order.
    struct Fill {
        bool expired;
        bool badFiller;
        bool badSig;
        address signer;
        uint256 nonce;
        bool badRecipient;
        bool wrongValue;
        bool poolFeeRecipientBad;
        bool bindingBad; // poolArgs (token-to-pool) or adapterDataHash (pool-to-token) not the signed binding
        bool recipientRejects; // the native recipient refuses the payment
    }

    function predictFill(Fill memory f, bool tokenToNative) external view returns (bytes memory) {
        if (f.expired) return _rfqErr(0xA002);
        if (tokenToNative) {
            if (f.badFiller) return _rfqErr(0xA003);
            if (f.badRecipient) return _rfqErr(0xA007);
            if (f.bindingBad) return _rfqErr(0xA00B);
            if (f.poolFeeRecipientBad) return _rfqErr(0xA007);
            if (f.wrongValue) return _rfqErr(0xA00A);
            if (f.badSig) return _rfqErr(0xA004);
            if (nonceUsed[f.signer][f.nonce]) return _rfqErr(0xA005);
            if (f.recipientRejects) return _rfqErr(0xA00E);
        } else {
            if (f.badFiller) return _rfqErr(0xA003);
            if (f.badRecipient) return _rfqErr(0xA007);
            if (f.badSig) return _rfqErr(0xA004);
            if (nonceUsed[f.signer][f.nonce]) return _rfqErr(0xA005);
            if (f.poolFeeRecipientBad) return _rfqErr(0xA007);
            if (f.bindingBad) return _rfqErr(0xA00B);
            if (f.wrongValue) return _rfqErr(0xA00A);
        }
        return "";
    }

    function useNonce(address signer, uint256 nonce) external onlyOwner {
        nonceUsed[signer][nonce] = true;
    }

    /// @dev Every (signer, nonce) pair the handler ever submitted or probed, used or not.
    address[] internal _nonceSigner;
    uint256[] internal _nonceValue;
    mapping(address signer => mapping(uint256 nonce => bool)) internal _nonceLogged;

    function logNonce(address signer, uint256 nonce) external onlyOwner {
        if (!_nonceLogged[signer][nonce]) {
            _nonceLogged[signer][nonce] = true;
            _nonceSigner.push(signer);
            _nonceValue.push(nonce);
        }
    }

    function nonceLogCount() external view returns (uint256) {
        return _nonceSigner.length;
    }

    function nonceLogAt(uint256 i) external view returns (address, uint256) {
        return (_nonceSigner[i], _nonceValue[i]);
    }

    function predictCancelNonce(address signer, uint256 nonce) external view returns (bytes memory) {
        if (nonceUsed[signer][nonce]) return _rfqErr(0xA005);
        return "";
    }

    /// @notice Token-to-native fill: tokens taker -> filler, net -> recipient, fee accrued.
    function applyTokenToNative(
        address taker,
        address filler,
        address recipient,
        uint256 tokenAmount,
        uint256 netGwei,
        uint256 nonce
    ) external onlyOwner {
        (uint256 netWei,, uint256 feeGwei) = rfqFeeMath(netGwei);
        nonceUsed[taker][nonce] = true;
        _mv(TOK, taker, filler, tokenAmount);
        _mv(ETH, filler, rfqAddr, netWei + feeGwei * GWEI);
        _mv(ETH, rfqAddr, recipient, netWei);
        rfqAccrued += feeGwei * GWEI;
    }

    function applyTokenToPool(
        address taker,
        address filler,
        uint256 tokenAmount,
        uint256 nonce,
        Tx memory t,
        uint256 newRoot
    ) external onlyOwner {
        (uint256 netWei,, uint256 feeGwei) = rfqFeeMath(t.pin);
        nonceUsed[taker][nonce] = true;
        _mv(TOK, taker, filler, tokenAmount);
        _mv(ETH, filler, rfqAddr, netWei + feeGwei * GWEI);
        rfqAccrued += feeGwei * GWEI;
        _applyTransact(t, newRoot);
    }

    /// @notice Native-to-token fill: tokens maker -> recipient, net -> maker, fee accrued.
    function applyNativeToToken(
        address maker,
        address payer,
        address recipient,
        uint256 tokenAmount,
        uint256 netGwei,
        uint256 nonce
    ) external onlyOwner {
        (uint256 netWei,, uint256 feeGwei) = rfqFeeMath(netGwei);
        nonceUsed[maker][nonce] = true;
        _mv(TOK, maker, recipient, tokenAmount);
        _mv(ETH, payer, rfqAddr, netWei + feeGwei * GWEI);
        _mv(ETH, rfqAddr, maker, netWei);
        rfqAccrued += feeGwei * GWEI;
    }

    function applyPoolToToken(
        address maker,
        address recipient,
        uint256 tokenAmount,
        uint256 netGwei,
        uint256 nonce,
        Tx memory t,
        uint256 newRoot
    ) external onlyOwner {
        (uint256 netWei,, uint256 feeGwei) = rfqFeeMath(netGwei);
        nonceUsed[maker][nonce] = true;
        _applyTransact(t, newRoot);
        _mv(TOK, maker, recipient, tokenAmount);
        _mv(ETH, rfqAddr, maker, netWei);
        rfqAccrued += feeGwei * GWEI;
    }

    function predictRfqSweep() external view returns (bytes memory) {
        if (rfqAccrued == 0) return _rfqErr(0xA010);
        return "";
    }

    function applyRfqSweep() external onlyOwner {
        uint256 a = rfqAccrued;
        rfqAccrued = 0;
        rfqSwept += a;
        _mv(ETH, rfqAddr, deployerFeeRecipient, a);
    }

    // ============================================================ LUSD redeem adapter
    address public redeemAddr;
    uint256 public redeems;

    function initRedeem(address a) external onlyOwner {
        redeemAddr = a;
    }

    /// @notice Liquity v1 redemption arithmetic for one fully redeemed trove (debt = 200e18 + x).
    /// Returns the collateral sent by ActivePool net of the redemption fee.
    function redemptionEth(uint256 x, uint256 price, uint256 rate) public pure returns (uint256 total, uint256 net) {
        total = (x * 1e18) / price;
        uint256 fee = (total * rate) / 1e18;
        net = total - fee;
    }

    struct Redeem {
        bool expired;
        bool badSig;
        bool insufficient;
        bool forbiddenRefund; // refundRecipient is a Liquity core address
        bool hashTampered; // the submitted ethArgs are not the signed ethTransactHash
        bool incomplete; // a partial redemption leaves unburned LUSD and refundRecipient == 0
        address owner_;
        address refundTo;
        address activePool;
        address relayer;
        uint256 lusdIn;
        uint256 burned;
        uint256 ethReceived;
        uint256 ethToPool;
    }

    function predictRedeem(Redeem memory r, Tx memory t, uint256 ts) external view returns (bytes memory) {
        if (r.expired) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9001));
        if (r.forbiddenRefund) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9002));
        if (r.hashTampered) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9004));
        if (r.badSig) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9003));
        if (r.incomplete) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9005));
        if (r.insufficient) return abi.encodeWithSelector(REDEEM_ERR, uint16(0x9006));
        return predictTransact(t, ts);
    }

    function applyRedeem(Redeem memory r, Tx memory t, uint256 newRoot) external onlyOwner {
        _mv(LUSD, r.owner_, redeemAddr, r.lusdIn);
        _burn(LUSD, redeemAddr, r.burned);
        _mv(LUSD, redeemAddr, r.refundTo, r.lusdIn - r.burned);
        _mv(ETH, r.activePool, redeemAddr, r.ethReceived);
        _applyTransact(t, newRoot);
        _mv(ETH, redeemAddr, r.relayer, r.ethReceived - r.ethToPool);
        redeems += 1;
    }
}
