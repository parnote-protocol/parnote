// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @notice Test-only model of Liquity v1 `LUSDToken`: 18 decimals, EIP-2612
/// permit, recipient guard (no transfer to 0, the token, TroveManager,
/// StabilityPool or BorrowerOperations), and finite-allowance transferFrom
/// (Liquity has no infinite-allowance shortcut).
contract MockLUSD {
    string public constant name = "LUSD Stablecoin";
    string public constant symbol = "LUSD";
    uint8 public constant decimals = 18;
    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    address public immutable troveManagerAddress;
    address public immutable stabilityPoolAddress;
    address public immutable borrowerOperationsAddress;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;
    /// @dev Test knob: make `transfer` to this address consume all gas (stipend tests).
    address public gasBurner;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(address tm, address sp, address bo) {
        troveManagerAddress = tm;
        stabilityPoolAddress = sp;
        borrowerOperationsAddress = bo;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function permitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator(),
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline))
            )
        );
    }

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(address from, uint256 amount) external {
        require(msg.sender == troveManagerAddress, "LUSD: caller is not TroveManager");
        balanceOf[from] -= amount;
        totalSupply -= amount;
        emit Transfer(from, address(0), amount);
    }

    function setGasBurner(address a) external {
        gasBurner = a;
    }

    function _requireValidRecipient(address to) internal view {
        require(
            to != address(0) && to != address(this),
            "LUSD: Cannot transfer tokens directly to the LUSD token contract or the zero address"
        );
        require(
            to != stabilityPoolAddress && to != troveManagerAddress && to != borrowerOperationsAddress,
            "LUSD: Cannot transfer tokens directly to the StabilityPool, TroveManager or BorrowerOps"
        );
    }

    function _transfer(address from, address to, uint256 amount) internal {
        if (to == gasBurner && gasBurner != address(0)) {
            while (true) {}
        }
        require(balanceOf[from] >= amount, "ERC20: transfer amount exceeds balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _requireValidRecipient(to);
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        _requireValidRecipient(to);
        _transfer(from, to, amount);
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "ERC20: transfer amount exceeds allowance");
        allowance[from][msg.sender] = a - amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function permit(address owner, address spender, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        require(deadline >= block.timestamp, "LUSD: expired deadline");
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator(),
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, amount, nonces[owner]++, deadline))
            )
        );
        address rec = ecrecover(digest, v, r, s);
        require(rec == owner, "LUSD: invalid signature");
        allowance[owner][spender] = amount;
        emit Approval(owner, spender, amount);
    }
}

/// @notice Test-only Liquity v1 `ActivePool`: holds collateral ETH and sends it on TroveManager's order.
contract MockActivePool {
    address public troveManager;

    function setTroveManager(address tm) external {
        require(troveManager == address(0), "set once");
        troveManager = tm;
    }

    function sendETH(address to, uint256 amount) external {
        require(msg.sender == troveManager, "ActivePool: caller is not TroveManager");
        (bool ok,) = to.call{value: amount}("");
        require(ok, "ActivePool: sending ETH failed");
    }

    receive() external payable {}
}

/// @notice Test-only model of Liquity v1 `TroveManager.redeemCollateral`:
/// troves are redeemed in list order; a partial redemption that would leave
/// net debt below MIN_NET_DEBT, or whose NICR hint is stale, is cancelled
/// and ends the loop (the unredeemed LUSD stays with the redeemer); the
/// redemption fee (0.5% floor plus a test-set base rate) is taken in ETH.
contract MockTroveManager {
    uint256 public constant DECIMAL_PRECISION = 1e18;
    uint256 public constant NICR_PRECISION = 1e20;
    uint256 public constant LUSD_GAS_COMPENSATION = 200e18;
    uint256 public constant MIN_NET_DEBT = 1800e18;
    uint256 public constant REDEMPTION_FEE_FLOOR = 5e15;

    MockLUSD public lusd;
    MockActivePool public activePool;
    uint256 public price; // ETH/USD, 18 decimals
    uint256 public baseRate; // added to the 0.5% floor

    struct Trove {
        uint256 debt;
        uint256 coll;
    }

    Trove[] public troves;

    function init(MockLUSD l, MockActivePool ap, uint256 price_) external {
        require(address(lusd) == address(0), "init once");
        lusd = l;
        activePool = ap;
        price = price_;
    }

    function setPrice(uint256 p) external {
        price = p;
    }

    function setBaseRate(uint256 r) external {
        baseRate = r;
    }

    function clearTroves() external {
        delete troves;
    }

    function addTrove(uint256 debt, uint256 coll) external {
        troves.push(Trove(debt, coll));
    }

    function troveCount() external view returns (uint256) {
        return troves.length;
    }

    /// @notice The NICR the redemption would leave on trove `i` after redeeming `amount`.
    function nicrAfter(uint256 i, uint256 amount) external view returns (uint256) {
        Trove memory t = troves[i];
        uint256 eth = (amount * DECIMAL_PRECISION) / price;
        return ((t.coll - eth) * NICR_PRECISION) / (t.debt - amount);
    }

    function redeemCollateral(
        uint256 lusdAmount,
        address,
        address,
        address,
        uint256 partialRedemptionHintNICR,
        uint256 maxIterations,
        uint256 maxFeePercentage
    ) external {
        require(
            maxFeePercentage >= REDEMPTION_FEE_FLOOR && maxFeePercentage <= DECIMAL_PRECISION,
            "Max fee percentage must be between 0.5% and 100%"
        );
        require(lusdAmount > 0, "TroveManager: Amount must be greater than zero");
        require(
            lusd.balanceOf(msg.sender) >= lusdAmount,
            "TroveManager: Requested redemption amount must be <= user's LUSD token balance"
        );
        uint256 remaining = lusdAmount;
        uint256 totalLusd;
        uint256 totalEth;
        uint256 iter;
        for (uint256 i; i < troves.length && remaining > 0; ++i) {
            if (maxIterations != 0 && iter == maxIterations) break;
            ++iter;
            Trove storage t = troves[i];
            if (t.debt == 0) continue;
            uint256 redeemable = t.debt - LUSD_GAS_COMPENSATION;
            uint256 lot = remaining < redeemable ? remaining : redeemable;
            uint256 eth = (lot * DECIMAL_PRECISION) / price;
            uint256 newDebt = t.debt - lot;
            if (newDebt == LUSD_GAS_COMPENSATION) {
                t.debt = 0;
                t.coll -= eth;
            } else {
                uint256 newNicr = ((t.coll - eth) * NICR_PRECISION) / newDebt;
                if (newNicr != partialRedemptionHintNICR || newDebt - LUSD_GAS_COMPENSATION < MIN_NET_DEBT) {
                    break; // cancelledPartial
                }
                t.debt = newDebt;
                t.coll -= eth;
            }
            remaining -= lot;
            totalLusd += lot;
            totalEth += eth;
        }
        require(totalLusd > 0, "TroveManager: Unable to redeem any amount");
        uint256 rate = REDEMPTION_FEE_FLOOR + baseRate;
        if (rate > DECIMAL_PRECISION) rate = DECIMAL_PRECISION;
        uint256 fee = (totalEth * rate) / DECIMAL_PRECISION;
        require((fee * DECIMAL_PRECISION) / totalEth <= maxFeePercentage, "Fee exceeded provided maximum");
        lusd.burn(msg.sender, totalLusd);
        activePool.sendETH(msg.sender, totalEth - fee);
    }
}
