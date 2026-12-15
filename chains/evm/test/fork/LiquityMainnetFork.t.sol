// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {IParnotePool} from "../../src/interfaces/IParnotePool.sol";
import {ILUSDToken, LiquityMainnet} from "../../src/interfaces/ILiquity.sol";
import {ParnotePool} from "../../src/pool/ParnotePool.sol";
import {ParnotePoolLUSD} from "../../src/pool/ParnotePoolLUSD.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";

interface ILiquityPriceFeed {
    function fetchPrice() external returns (uint256);
}

interface ILiquityHintHelpers {
    function getRedemptionHints(uint256 lusdAmount, uint256 price, uint256 maxIterations)
        external
        view
        returns (address firstRedemptionHint, uint256 partialRedemptionHintNICR, uint256 truncatedLUSDamount);
    function getApproxHint(uint256 cr, uint256 numTrials, uint256 inputRandomSeed)
        external
        view
        returns (address hintAddress, uint256 diff, uint256 latestRandomSeed);
}

interface ILiquitySortedTroves {
    function getPrev(address id) external view returns (address);
    function findInsertPosition(uint256 nicr, address prevId, address nextId) external view returns (address, address);
}

interface ILiquityTroveManager {
    function getEntireDebtAndColl(address borrower)
        external
        view
        returns (uint256 debt, uint256 coll, uint256 pendingLUSDDebtReward, uint256 pendingETHReward);
    function getTroveStatus(address borrower) external view returns (uint256);
    function activePool() external view returns (address);
}

interface ILUSDPermit {
    function domainSeparator() external view returns (bytes32);
    function nonces(address owner) external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

/// @notice Live Ethereum mainnet fork (read-only, nothing is broadcast): P[ETH], P[LUSD],
/// ParnoteEscrowSecp256k1LUSD and ParnoteRedeemAdapter deployed against the canonical
/// Liquity v1 contracts, real Groth16 proofs bound to chain id 1 (test/fixtures/fork_mainnet.json).
/// Run: forge test --match-path "test/fork/*" --fork-url <mainnet RPC> --fork-block-number 26635000
/// Without a mainnet fork every test is skipped; the offline gate excludes test/fork/.
contract LiquityMainnetForkTest is Test {
    uint256 internal constant FORK_BLOCK = 26_635_000;
    uint256 internal constant GWEI = 1e9;
    address internal constant HINT_HELPERS = 0xE84251b93D9524E0d2e621Ba7dc7cb3579F997C0;
    address internal constant SORTED_TROVES = 0x8FdD3fbFEb32b28fb73555518f8b361bCeA741A6;
    address internal constant PRICE_FEED = 0x4c517D4e2C851CA76d7eC94B805269Df0f2201De;
    uint256 internal constant LUSD_GAS_COMPENSATION = 200e18;
    uint256 internal constant MIN_NET_DEBT = 1800e18;
    bytes32 internal constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    address internal constant LUSD = LiquityMainnet.LUSD;
    address internal constant TM = LiquityMainnet.TROVE_MANAGER;
    address internal constant AP = LiquityMainnet.ACTIVE_POOL;

    string internal fx;
    address internal pEthA;
    address internal pLusdA;
    address internal escLusdA;
    address internal redeemA;
    address internal owner;
    uint256 internal ownerSk;
    address internal relayer = address(0x7E1A7E0001);
    bool internal forked;

    modifier onlyFork() {
        if (!forked) vm.skip(true, "needs --fork-url <mainnet> --fork-block-number 26635000");
        _;
    }

    function setUp() public {
        forked = block.chainid == 1;
        if (!forked) return;
        require(block.number == FORK_BLOCK, "pin the fork with --fork-block-number 26635000");
        _loadFixture();
        _deployAgainstLiquity();
    }

    function _loadFixture() internal {
        fx = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/fork_mainnet.json"));
        require(vm.parseJsonUint(fx, ".fork.chainId") == 1, "fixture chain id");
        pEthA = vm.parseJsonAddress(fx, ".fork.addresses.P_ETH");
        pLusdA = vm.parseJsonAddress(fx, ".fork.addresses.P_LUSD");
        escLusdA = vm.parseJsonAddress(fx, ".fork.addresses.ESC_LUSD");
        redeemA = vm.parseJsonAddress(fx, ".fork.addresses.REDEEM");
        ownerSk = vm.parseJsonUint(fx, ".fork.lusdOwnerSk");
        owner = vm.addr(ownerSk);
        require(owner == vm.parseJsonAddress(fx, ".fork.lusdOwner"), "owner key");
    }

    /// @dev Every constructor runs its chain id 1 pins against the live Liquity contracts.
    function _deployAgainstLiquity() internal {
        deployCodeTo("ParnotePool.sol:ParnotePool", pEthA);
        deployCodeTo("ParnotePoolLUSD.sol:ParnotePoolLUSD", abi.encode(LUSD), pLusdA);
        deployCodeTo("ParnoteEscrowSecp256k1LUSD.sol:ParnoteEscrowSecp256k1LUSD", abi.encode(pLusdA, LUSD), escLusdA);
        deployCodeTo("ParnoteRedeemAdapter.sol:ParnoteRedeemAdapter", abi.encode(pEthA, LUSD, TM, AP), redeemA);
        vm.label(LUSD, "LUSD");
        vm.label(TM, "TroveManager");
        vm.label(AP, "ActivePool");
    }

    // ------------------------------------------------------------ fixtures
    function _args(string memory k) internal view returns (IParnotePool.TransactArgs memory a) {
        uint256[] memory p = vm.parseJsonUintArray(fx, string.concat(k, ".proof"));
        for (uint256 i; i < 8; ++i) {
            a.proof[i] = p[i];
        }
        a.root = vm.parseJsonUint(fx, string.concat(k, ".root"));
        a.nf0 = vm.parseJsonUint(fx, string.concat(k, ".nf0"));
        a.nf1 = vm.parseJsonUint(fx, string.concat(k, ".nf1"));
        a.cm0 = vm.parseJsonUint(fx, string.concat(k, ".cm0"));
        a.cm1 = vm.parseJsonUint(fx, string.concat(k, ".cm1"));
        a.publicIn = uint64(vm.parseJsonUint(fx, string.concat(k, ".publicIn")));
        a.publicOut = uint64(vm.parseJsonUint(fx, string.concat(k, ".publicOut")));
        a.fee = uint64(vm.parseJsonUint(fx, string.concat(k, ".fee")));
        a.rootIndex = uint16(vm.parseJsonUint(fx, string.concat(k, ".rootIndex")));
        a.flags = uint8(vm.parseJsonUint(fx, string.concat(k, ".flags")));
        a.recipient = vm.parseJsonAddress(fx, string.concat(k, ".recipient"));
        a.feeRecipient = vm.parseJsonAddress(fx, string.concat(k, ".feeRecipient"));
        a.adapterDataHash = vm.parseJsonBytes32(fx, string.concat(k, ".adapterDataHash"));
        a.ct = vm.parseJsonBytes(fx, string.concat(k, ".ct"));
    }

    function _gas() internal view returns (uint256) {
        return vm.lastCallGas().gasTotalUsed;
    }

    // ------------------------------------------------------------ P[LUSD] with real LUSD
    function test_Fork_Pins() public onlyFork {
        assertEq(ParnotePoolLUSD(pLusdA).LUSD(), LUSD);
        ParnoteEscrowSecp256k1LUSD e = ParnoteEscrowSecp256k1LUSD(escLusdA);
        assertEq(e.TROVE_MANAGER(), LiquityMainnet.TROVE_MANAGER);
        assertEq(e.STABILITY_POOL(), LiquityMainnet.STABILITY_POOL);
        assertEq(e.BORROWER_OPERATIONS(), LiquityMainnet.BORROWER_OPERATIONS);
        assertEq(ILUSDToken(LUSD).allowance(escLusdA, pLusdA), type(uint256).max);
        ParnoteRedeemAdapter r = ParnoteRedeemAdapter(payable(redeemA));
        assertEq(r.ACTIVE_POOL(), AP);
        assertEq(ILiquityTroveManager(TM).activePool(), AP, "P3.5 activePool cross-check holds on mainnet");
        assertEq(r.STABILITY_POOL(), LiquityMainnet.STABILITY_POOL);
        emit log_named_uint("fork block", block.number);
        emit log_named_uint("fork timestamp", block.timestamp);
    }

    function test_Fork_PoolLusd_TransactRealLusd() public onlyFork {
        IParnotePool.TransactArgs memory a = _args(".lusdDeposit");
        uint256 amount = uint256(a.publicIn) * GWEI;
        deal(LUSD, owner, amount);
        vm.prank(owner);
        ILUSDToken(LUSD).approve(pLusdA, amount);
        vm.prank(owner);
        (uint64 leaf, uint256 newRoot) = ParnotePoolLUSD(pLusdA).transact(a);
        emit log_named_uint("P[LUSD].transact gas (real proof, real LUSD)", _gas());
        assertEq(leaf, 0);
        assertEq(newRoot, ParnotePoolLUSD(pLusdA).currentRoot());
        assertEq(ILUSDToken(LUSD).balanceOf(pLusdA), amount);
        assertEq(ILUSDToken(LUSD).balanceOf(owner), 0);
        assertEq(ParnotePoolLUSD(pLusdA).trackedTvlGwei(), a.publicIn);
        assertEq(ParnotePoolLUSD(pLusdA).poolBalance(), amount);
        assertTrue(ParnotePoolLUSD(pLusdA).nullifierSpent(a.nf0));
        assertEq(ILUSDToken(LUSD).allowance(owner, pLusdA), 0, "LUSD decrements the allowance");
    }

    function test_Fork_PoolLusd_TransactWithPermitRealLusd() public onlyFork {
        IParnotePool.TransactArgs memory a = _args(".lusdDeposit");
        uint256 amount = uint256(a.publicIn) * GWEI;
        deal(LUSD, owner, amount);
        uint256 deadline = block.timestamp + 600;
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                ILUSDPermit(LUSD).domainSeparator(),
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, pLusdA, amount, ILUSDPermit(LUSD).nonces(owner), deadline))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerSk, digest);
        vm.prank(owner);
        ParnotePoolLUSD(pLusdA).transactWithPermit(a, deadline, v, r, s);
        emit log_named_uint("P[LUSD].transactWithPermit gas (real proof, real LUSD permit)", _gas());
        assertEq(ILUSDPermit(LUSD).nonces(owner), 1, "the real LUSD permit was consumed");
        assertEq(ILUSDToken(LUSD).balanceOf(pLusdA), amount);
        assertEq(ParnotePoolLUSD(pLusdA).trackedTvlGwei(), a.publicIn);
    }

    /// @dev 356-byte terms of an L1 LUSD swap (02-SPEC Section 4), u_a = 1, u_b = 2.
    function _escrowTerms(address alice, address bob, uint64 payout, uint64 stipend)
        internal
        view
        returns (bytes memory)
    {
        uint64 tr = uint64(block.timestamp + 7200);
        bytes memory a = abi.encodePacked(
            uint64(1),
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
            bytes16("fork-a"),
            bytes16("fork-b"),
            uint64(900_000),
            payout,
            stipend,
            uint64(1e6),
            uint64(block.timestamp + 3600),
            tr
        );
        return abi.encodePacked(
            a, b, uint64(tr + 3600 + 172_800), uint32(3600), uint32(1), keccak256("bitcoin-mainnet"), uint32(0)
        );
    }

    /// @notice ParnoteEscrowSecp256k1LUSD on real LUSD: open (exact pull), setReady with the
    /// cold in-kind stipend push, claim, settlePublic and the fee sweep, all in real LUSD.
    function test_Fork_EscrowLusd_SwapRealLusd() public onlyFork {
        ParnoteEscrowSecp256k1LUSD e = ParnoteEscrowSecp256k1LUSD(escLusdA);
        address alice = makeAddr("fork-alice");
        address bob = makeAddr("fork-bob");
        uint64 payout = 2000e9;
        uint64 stipend = 5e9;
        bytes memory terms = _escrowTerms(alice, bob, payout, stipend);
        (uint64 fee, uint64 vault) = e.quote(terms);
        deal(LUSD, alice, uint256(vault) * GWEI);
        vm.prank(alice);
        ILUSDToken(LUSD).approve(escLusdA, type(uint256).max);
        vm.prank(alice);
        e.openSwapPublic(terms);
        emit log_named_uint("ESC_SECP[LUSD].openSwapPublic gas (real LUSD)", _gas());
        vm.prank(alice);
        e.setReady(terms);
        emit log_named_uint("ESC_SECP[LUSD].setReady gas (cold real-LUSD stipend push)", _gas());
        assertEq(ILUSDToken(LUSD).balanceOf(bob), uint256(stipend) * GWEI, "stipend paid in LUSD");
        vm.prank(bob);
        e.claim(terms, bytes32(uint256(2)));
        emit log_named_uint("ESC_SECP[LUSD].claim gas", _gas());
        vm.prank(bob);
        e.settlePublic(terms, bob);
        emit log_named_uint("ESC_SECP[LUSD].settlePublic gas (real LUSD)", _gas());
        assertEq(ILUSDToken(LUSD).balanceOf(bob), (uint256(payout) + stipend) * GWEI);
        assertEq(e.accruedDeployerFeeWei(), uint256(fee) * GWEI);
        address fr = e.DEPLOYER_FEE_RECIPIENT();
        uint256 fr0 = ILUSDToken(LUSD).balanceOf(fr);
        e.sweepDeployerFee();
        assertEq(ILUSDToken(LUSD).balanceOf(fr) - fr0, uint256(fee) * GWEI);
        assertEq(ILUSDToken(LUSD).balanceOf(escLusdA), 0, "zero dust");
    }

    // ------------------------------------------------------------ redeem adapter
    function _intent(uint256 lusdIn, address refundRecipient, uint256 maxFeePct, IParnotePool.TransactArgs memory ea)
        internal
        view
        returns (ParnoteRedeemAdapter.RedeemIntent memory i)
    {
        i.owner = owner;
        i.refundRecipient = refundRecipient;
        i.lusdIn = lusdIn;
        i.ethToPool = uint256(ea.publicIn) * GWEI;
        i.ethTransactHash = keccak256(abi.encode(ea));
        i.maxFeePct = maxFeePct;
        i.deadline = block.timestamp + 600;
    }

    function _sign(ParnoteRedeemAdapter.RedeemIntent memory i)
        internal
        view
        returns (ParnoteRedeemAdapter.Sig memory sig)
    {
        bytes32 d = ParnoteRedeemAdapter(payable(redeemA)).intentDigest(i);
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(ownerSk, d);
        sig.v = v;
        sig.r = r;
        sig.s = ss;
    }

    function _hints(uint256 lusdIn, uint256 price)
        internal
        view
        returns (ParnoteRedeemAdapter.RedeemHints memory h, uint256 truncated)
    {
        address first;
        uint256 nicr;
        (first, nicr, truncated) = ILiquityHintHelpers(HINT_HELPERS).getRedemptionHints(lusdIn, price, 0);
        h.firstRedemptionHint = first;
        h.partialRedemptionHintNICR = nicr;
        if (nicr != 0) {
            (address upper, address lower) = _insertPosition(nicr);
            h.upperPartialRedemptionHint = upper;
            h.lowerPartialRedemptionHint = lower;
        }
    }

    function _insertPosition(uint256 nicr) internal view returns (address upper, address lower) {
        (address approx,,) = ILiquityHintHelpers(HINT_HELPERS).getApproxHint(nicr, 50, 42);
        (upper, lower) = ILiquitySortedTroves(SORTED_TROVES).findInsertPosition(nicr, approx, approx);
    }

    function _redeem(
        ParnoteRedeemAdapter.RedeemIntent memory i,
        ParnoteRedeemAdapter.Sig memory s,
        ParnoteRedeemAdapter.RedeemHints memory h,
        IParnotePool.TransactArgs memory ea
    ) internal {
        ParnoteRedeemAdapter.Sig memory noPermit;
        vm.prank(relayer);
        ParnoteRedeemAdapter(payable(redeemA)).redeemToPool(i, s, noPermit, h, ea);
    }

    /// @notice A real TroveManager.redeemCollateral burns all LUSD; ActivePool pays ETH to the
    /// adapter, which deposits exactly ethToPool into P[ETH] with a real proof that binds it
    /// as depositor, and pays the surplus to the relayer.
    function test_Fork_Redeem_FullBurnRealProofToPool() public onlyFork {
        IParnotePool.TransactArgs memory ea = _args(".redeemDeposit");
        uint256 lusdIn = 1000e18;
        uint256 price = ILiquityPriceFeed(PRICE_FEED).fetchPrice();
        (ParnoteRedeemAdapter.RedeemHints memory h, uint256 truncated) = _hints(lusdIn, price);
        assertEq(truncated, lusdIn, "no truncation for this size");
        ParnoteRedeemAdapter.RedeemIntent memory i = _intent(lusdIn, address(0), 0.05e18, ea);
        ParnoteRedeemAdapter.Sig memory s = _sign(i);
        deal(LUSD, owner, lusdIn);
        vm.prank(owner);
        ILUSDToken(LUSD).approve(redeemA, lusdIn);
        uint256 supply0 = ILUSDPermit(LUSD).totalSupply();
        vm.recordLogs();
        _redeem(i, s, h, ea);
        emit log_named_uint("ParnoteRedeemAdapter.redeemToPool gas (full burn, real proof)", _gas());
        emit log_named_uint("ETH/USD price used by Liquity (1e18)", price);
        assertEq(supply0 - ILUSDPermit(LUSD).totalSupply(), lusdIn, "LUSD fully burned");
        assertEq(pEthA.balance, i.ethToPool);
        assertEq(ParnotePool(pEthA).trackedTvlGwei(), ea.publicIn);
        assertTrue(ParnotePool(pEthA).nullifierSpent(ea.nf0));
        assertEq(redeemA.balance, 0);
        assertEq(ILUSDToken(LUSD).balanceOf(redeemA), 0);
        uint256 surplus = relayer.balance;
        assertGt(surplus, 0, "relayer earns the ETH surplus");
        emit log_named_uint("relayer surplus (wei)", surplus);
        _checkEvent(lusdIn, i.ethToPool, surplus);
    }

    /// @notice 05-SPEC Section 6 step 10: Liquity cancels a partial redemption that would
    /// leave the next trove below MIN_NET_DEBT, so only the first trove's net debt burns.
    /// The unburned LUSD returns to refundRecipient in the same transaction.
    function test_Fork_Redeem_MinNetDebtTruncationRefundsUnburned() public onlyFork {
        IParnotePool.TransactArgs memory ea = _args(".redeemDeposit");
        uint256 price = ILiquityPriceFeed(PRICE_FEED).fetchPrice();
        (ParnoteRedeemAdapter.RedeemHints memory probe,) = _hints(1e18, price);
        address first = probe.firstRedemptionHint;
        address second = ILiquitySortedTroves(SORTED_TROVES).getPrev(first);
        (uint256 d1,,,) = ILiquityTroveManager(TM).getEntireDebtAndColl(first);
        (uint256 d2,,,) = ILiquityTroveManager(TM).getEntireDebtAndColl(second);
        uint256 net1 = d1 - LUSD_GAS_COMPENSATION;
        uint256 net2 = d2 - LUSD_GAS_COMPENSATION;
        require(net2 > MIN_NET_DEBT + 1000e18, "second trove too small at this block");
        // Fully redeem the first trove, then ask for a partial that would leave 1,000 LUSD of net debt.
        uint256 lusdIn = net1 + (net2 - 1000e18);
        (ParnoteRedeemAdapter.RedeemHints memory h, uint256 truncated) = _hints(lusdIn, price);
        assertEq(h.firstRedemptionHint, first);
        assertEq(truncated, net1 + (net2 - MIN_NET_DEBT), "HintHelpers caps the partial at MIN_NET_DEBT");
        address refundTo = address(0xFEFE0001);
        ParnoteRedeemAdapter.RedeemIntent memory i = _intent(lusdIn, refundTo, 0.2e18, ea);
        ParnoteRedeemAdapter.Sig memory s = _sign(i);
        deal(LUSD, owner, lusdIn);
        vm.prank(owner);
        ILUSDToken(LUSD).approve(redeemA, lusdIn);
        uint256 supply0 = ILUSDPermit(LUSD).totalSupply();
        vm.recordLogs();
        _redeem(i, s, h, ea);
        emit log_named_uint("ParnoteRedeemAdapter.redeemToPool gas (MIN_NET_DEBT truncation, real proof)", _gas());
        // The owner's LUSD burned is net1 (= lusdIn - refund); closing the first trove also burns
        // its 200 LUSD gas compensation from Liquity's gas pool, so the supply falls by net1 + 200.
        uint256 burned = lusdIn - ILUSDToken(LUSD).balanceOf(address(0xFEFE0001));
        assertEq(burned, net1, "only the first trove was redeemed");
        assertEq(supply0 - ILUSDPermit(LUSD).totalSupply(), net1 + LUSD_GAS_COMPENSATION, "plus the gas pool burn");
        assertEq(ILUSDToken(LUSD).balanceOf(refundTo), lusdIn - net1, "unburned LUSD refunded");
        assertEq(ILUSDToken(LUSD).balanceOf(redeemA), 0);
        assertEq(ILiquityTroveManager(TM).getTroveStatus(first), 4, "closedByRedemption");
        (uint256 d2After,,,) = ILiquityTroveManager(TM).getEntireDebtAndColl(second);
        assertEq(d2After, d2, "the cancelled partial left the second trove untouched");
        assertEq(pEthA.balance, i.ethToPool);
        assertEq(ParnotePool(pEthA).trackedTvlGwei(), ea.publicIn);
        assertEq(redeemA.balance, 0);
        emit log_named_uint("LUSD burned", burned);
        emit log_named_uint("LUSD refunded", lusdIn - net1);
        _checkEvent(burned, i.ethToPool, relayer.balance);
    }

    /// @dev Returns the data of the single RedeemedToPool log after checking its indexed topics.
    function _redeemedLog() internal returns (bytes memory data) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 topic = keccak256("RedeemedToPool(address,uint256,uint256,uint256,address)");
        uint256 seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != redeemA || logs[k].topics[0] != topic) continue;
            assertEq(logs[k].topics[1], bytes32(uint256(uint160(owner))));
            assertEq(logs[k].topics[2], bytes32(uint256(uint160(relayer))));
            data = logs[k].data;
            ++seen;
        }
        assertEq(seen, 1, "one RedeemedToPool");
    }

    function _checkEvent(uint256 burned, uint256 ethToPool, uint256 surplus) internal {
        bytes memory data = _redeemedLog();
        assertEq(data, abi.encode(burned, ethToPool, surplus), "RedeemedToPool data");
    }
}
