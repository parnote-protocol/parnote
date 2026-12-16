// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IParnotePool, IParnotePoolLUSD} from "../../src/interfaces/IParnotePool.sol";
import {EscrowCoreSecp256k1} from "../../src/escrow/EscrowCoreSecp256k1.sol";
import {EscrowCoreEd25519} from "../../src/escrow/EscrowCoreEd25519.sol";
import {ParnoteEscrowSecp256k1} from "../../src/escrow/ParnoteEscrowSecp256k1.sol";
import {ParnoteEscrowSecp256k1LUSD} from "../../src/escrow/ParnoteEscrowSecp256k1LUSD.sol";
import {ParnoteEd25519Table} from "../../src/ed25519/ParnoteEd25519Table.sol";
import {ParnoteEscrowEd25519} from "../../src/escrow/ParnoteEscrowEd25519.sol";
import {ParnoteEscrowEd25519LUSD} from "../../src/escrow/ParnoteEscrowEd25519LUSD.sol";
import {ParnoteBond} from "../../src/bond/ParnoteBond.sol";
import {ParnoteRedeemAdapter} from "../../src/adapters/ParnoteRedeemAdapter.sol";
import {ParnoteRfqRouter} from "../../src/rfq/ParnoteRfqRouter.sol";
import {ParnotePoolHarness, ParnotePoolLUSDHarness, BAD_PROOF} from "../harness/PoolHarness.sol";
import {MockLUSD, MockActivePool, MockTroveManager} from "../mocks/MockLiquity.sol";
import {MockToken, ForceSender} from "../mocks/MockTokens.sol";
import {ReferenceModel} from "./ReferenceModel.sol";

/// @dev The cheatcodes this suite uses, at the hevm address. Every one of them is
/// implemented by both Foundry and Medusa (crytic/medusa); nothing else is called.
/// `load` only reads the escrows' swap-core storage word (spec Section 5 layout).
/// `etch` is deliberately not used: under Medusa 1.5.1 two etched contracts executed in
/// one transaction hit `invalid jump destination`.
interface IHevm {
    function warp(uint256 newTimestamp) external;
    function deal(address who, uint256 newBalance) external;
    function prank(address sender) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
    function chainId(uint256 newChainId) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}

/// @notice A receiver that refuses every native transfer (it has code, so the push really fails).
/// It is a valid escrow Bob, pool recipient, settlement destination, bond exit recipient and
/// RFQ recipient: every push of native value to it must take the target's failure path.
contract RejectingReceiver {
    receive() external payable {
        revert("rejecting receiver");
    }

    fallback() external payable {
        revert("rejecting receiver");
    }
}

/// @notice Malicious receiver: on every incoming native transfer it re-enters an armed
/// target once and records whether the re-entry succeeded. It never reverts on receipt.
contract ReentrantActor {
    address public immutable owner;
    address public target;
    bytes public data;
    bool public armed;
    uint256 public attempts;
    uint256 public successes;
    bytes public lastRet;

    constructor() {
        owner = msg.sender;
    }

    function arm(address t, bytes calldata d) external {
        require(msg.sender == owner, "actor: owner only");
        target = t;
        data = d;
        armed = true;
    }

    function disarm() external {
        require(msg.sender == owner, "actor: owner only");
        armed = false;
    }

    /// @notice Calls `t` with `d` as this actor (used as a relayer); returns the raw outcome.
    function execute(address t, bytes calldata d) external returns (bool ok, bytes memory ret) {
        require(msg.sender == owner, "actor: owner only");
        (ok, ret) = t.call(d);
    }

    receive() external payable {
        if (armed) {
            armed = false;
            attempts += 1;
            (bool ok, bytes memory ret) = target.call(data);
            if (ok) successes += 1;
            lastRet = ret;
        }
    }
}

/// @title ParnoteInvariantHandler
/// @notice Stage B stateful differential handler over the full EVM v1 surface: both
/// pools (stub-verifier harnesses), the four escrows, the Ed25519 table, the bond
/// registry, the LUSD redeem adapter (Liquity mocks) and the RFQ router (mock token).
/// Every action is bounded and realistic: the handler asks `ReferenceModel` for the
/// exact expected outcome (success, or the exact typed revert), executes the call
/// with a low-level call, records any unexpected revert, unexpected success or wrong
/// revert data, applies the model on success, and then compares every tracked
/// balance and scalar state against the model.
/// @dev Failures are sticky (`failBits`, `firstFailure`) so both Foundry `StdInvariant`
/// and Medusa `property_*` checks see them. The handler never reverts: every action runs
/// its body in a self-call (`action` modifier) and turns any revert of that body (a
/// helper view, a return-data decode, a model update, a cheatcode) into a sticky failure
/// of the action's family. A reverting top-level call would roll back `failBits` under
/// Medusa and lose the violation. The Foundry suite still runs with fail_on_revert = true
/// as a second net. The system is deployed with
/// `new` (Liquity mocks included) under a chain id other than 1, so the same handler
/// deploys under Foundry (31337) and Medusa (1).
contract ParnoteInvariantHandler {
    IHevm internal constant hevm = IHevm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    // ------------------------------------------------------------ constants
    uint256 internal constant GWEI = 1e9;
    uint256 internal constant R_BN254 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 internal constant T_START = 1_800_000_000;
    uint256 internal constant EXPECTED_FEE_BPS = 5;
    uint256 internal constant PRICE = 2000e18;
    uint256 internal constant REDEMPTION_RATE = 5e15;
    uint256 internal constant ETH = 0;
    uint256 internal constant LUSD_ASSET = 1;
    uint256 internal constant TOK = 2;

    /// Failure families, one per invariant of ParnoteInvariants.t.sol.
    uint256 public constant F_SOLVENCY = 1;
    uint256 public constant F_NULLIFIER = 2;
    uint256 public constant F_TVL = 4;
    uint256 public constant F_ESCROW = 8;
    uint256 public constant F_BOND = 16;
    uint256 public constant F_ADAPTER = 32;

    // Liquity StabilityPool and BorrowerOperations stand-ins (LUSD refuses them as recipients; no code needed).
    address internal constant SP_A = 0x66017D22b0f8556afDd19FC67041899Eb65a21bb;
    address internal constant BO_A = 0x24179CD81c9e782A4096035f7eC97fB8B783e007;

    // Actors (EOAs without code).
    address internal constant ALICE = address(uint160(uint256(keccak256("parnote-t33-alice"))));
    address internal constant BOB = address(uint160(uint256(keccak256("parnote-t33-bob"))));
    address internal constant STRANGER = address(uint160(uint256(keccak256("parnote-t33-stranger"))));
    address internal constant DEST = address(uint160(uint256(keccak256("parnote-t33-settle-destination"))));
    address internal constant WSINK = address(uint160(uint256(keccak256("parnote-t33-withdraw-sink"))));
    address internal constant FEE_SINK = address(uint160(uint256(keccak256("parnote-t33-relayer-fee-sink"))));
    address internal constant COLD_A = address(uint160(uint256(keccak256("parnote-t33-cold-a"))));
    address internal constant COLD_B = address(uint160(uint256(keccak256("parnote-t33-cold-b"))));
    address internal constant BOND_DEST = address(uint160(uint256(keccak256("parnote-t33-bond-destination"))));
    address internal constant RFQ_RECIP = address(uint160(uint256(keccak256("parnote-t33-rfq-recipient"))));
    address internal constant REFUND_TO = address(uint160(uint256(keccak256("parnote-t33-lusd-refund"))));
    address internal constant RELAYER = address(uint160(uint256(keccak256("parnote-t33-relayer"))));

    // Signing keys (DEVNET_TEST_ONLY scalars).
    uint256 internal constant TAKER_KEY = 0x7a4e0001;
    uint256 internal constant MAKER_KEY = 0x3a4e0002;
    uint256 internal constant OWNER_KEY = 0x0b1e0003;
    uint256 internal constant WRONG_KEY = 0xbad0004;

    // secp256k1 swap keys: U_a = 0xA11CE * G, U_b = 0xB0B * G, x-only refund key = 0xCAFE * G.
    uint256 internal constant UA = 0xA11CE;
    uint256 internal constant UB = 0xB0B;
    uint256 internal constant UA_X = 0xa64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102;
    uint256 internal constant UA_Y = 0xe7af12d6e07238e7d5f5f6e9d6a529833a30f7385075fd74029db8009a5ace9a;
    uint256 internal constant UB_X = 0x5d45cb81aa765d69ca52e3869491ecf0e8fdf6a63d64e65b5213647ee4973ae5;
    uint256 internal constant UB_Y = 0xa4a4a32b51a76d77773517e7c103a7dcfdab36fe3cafa2bdb17f82b12fd019db;
    uint256 internal constant XONLY = 0xfd36a0a17d8af5e97e75083e9607dee24f03356908077b1987270a20aa3eea62;

    // Ed25519 swap keys (test/fixtures/escrow_ed.json, leg "eth"): s_a, s_b, S_a, S_b, U_a, U_b, witnesses.
    bytes32 internal constant SA = 0x005a000000000000000000000000000000000000000000000000000000000001;
    bytes32 internal constant SB = 0x005b000000000000000000000000000000000000000000000000000000000002;

    // EIP-712 type hashes restated from 05-SPEC and 06-SPEC.
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant T2N_TYPEHASH = keccak256(
        "TokenToNativeOrder(address taker,address maker,address recipient,address token,uint256 tokenAmount,uint64 nativeNetGwei,bytes32 poolArgsHash,uint64 deadline,uint256 nonce,uint32 integratorId)"
    );
    bytes32 internal constant N2T_TYPEHASH = keccak256(
        "NativeToTokenQuote(address maker,address taker,address token,uint256 tokenAmount,uint64 nativeNetGwei,uint64 deadline,uint256 nonce,uint32 integratorId)"
    );
    bytes32 internal constant REDEEM_TYPEHASH = keccak256(
        "RedeemIntent(address owner,address refundRecipient,uint256 lusdIn,uint256 ethToPool,bytes32 ethTransactHash,uint256 maxFeePct,uint256 deadline)"
    );
    bytes32 internal constant POOL_TO_TOKEN_TAG = keccak256("parnote-rfq-pool-to-token-v1");

    // ------------------------------------------------------------ system
    ReferenceModel public model;
    ParnotePoolHarness public pEth;
    ParnotePoolLUSDHarness public pLusd;
    ParnoteEscrowSecp256k1 public escSecpEth;
    ParnoteEscrowSecp256k1LUSD public escSecpLusd;
    ParnoteEd25519Table public edTable;
    ParnoteEscrowEd25519 public escEdEth;
    ParnoteEscrowEd25519LUSD public escEdLusd;
    ParnoteBond public bondReg;
    ParnoteRedeemAdapter public redeem;
    ParnoteRfqRouter public rfq;
    MockLUSD public lusd;
    MockToken public token;
    ReentrantActor public actor;
    RejectingReceiver public rejector;
    address public taker;
    address public maker;
    address public owner;
    address public deployerFeeRecipient;
    address public LUSD_A;
    address public TM_A;
    address public AP_A;

    // ------------------------------------------------------------ handler state
    uint256 public failBits;
    uint256 public failCount;
    string public firstFailure;
    uint256 public lastTs;
    uint256 internal _nonce;
    uint256 internal _rfqNonce;
    mapping(bytes32 h => bytes terms) internal _terms;
    /// @dev True only while an action body runs in its guarded self-call.
    bool internal _inAction;

    /// @notice Hits per action key (keccak256 of the action name): successful transitions
    /// and correctly rejected adversarial attempts.
    mapping(bytes32 key => uint256 hits) public actionHits;
    string[] internal _actionNames;

    event Violation(uint256 family, string reason);

    constructor() {
        // Medusa runs on chain id 1, where the LUSD pool, the LUSD escrows and the redeem adapter
        // pin the canonical Liquity v1 addresses at construction. The system is deployed under
        // chain id 31337 instead; every later chain id read (terms host, EIP-712 domains, bond
        // delay) happens at call time on both the protocol and the model side.
        if (block.chainid == 1) hevm.chainId(31_337);
        if (block.timestamp < T_START) hevm.warp(T_START);
        lastTs = block.timestamp;
        model = new ReferenceModel(EXPECTED_FEE_BPS);
        _deployLiquity();
        pEth = new ParnotePoolHarness();
        pLusd = new ParnotePoolLUSDHarness(LUSD_A);
        escSecpEth = new ParnoteEscrowSecp256k1(address(pEth));
        escSecpLusd = new ParnoteEscrowSecp256k1LUSD(address(pLusd), LUSD_A);
        edTable = new ParnoteEd25519Table();
        escEdEth = new ParnoteEscrowEd25519(address(pEth), address(edTable));
        escEdLusd = new ParnoteEscrowEd25519LUSD(address(pLusd), LUSD_A, address(edTable));
        bondReg = new ParnoteBond(address(pEth));
        redeem = new ParnoteRedeemAdapter(address(pEth), LUSD_A, TM_A, AP_A);
        rfq = new ParnoteRfqRouter(address(pEth));
        token = new MockToken(18);
        actor = new ReentrantActor();
        rejector = new RejectingReceiver();
        taker = hevm.addr(TAKER_KEY);
        maker = hevm.addr(MAKER_KEY);
        owner = hevm.addr(OWNER_KEY);
        deployerFeeRecipient = escSecpEth.DEPLOYER_FEE_RECIPIENT();
        _initModel();
        lusd.approve(address(pLusd), type(uint256).max);
        lusd.approve(address(escSecpLusd), type(uint256).max);
        lusd.approve(address(escEdLusd), type(uint256).max);
        _registerActions();
        _checkStep();
    }

    function _deployLiquity() internal {
        MockTroveManager t = new MockTroveManager();
        MockActivePool a = new MockActivePool();
        MockLUSD l = new MockLUSD(address(t), SP_A, BO_A);
        (LUSD_A, TM_A, AP_A) = (address(l), address(t), address(a));
        lusd = l;
        a.setTroveManager(TM_A);
        t.init(l, a, PRICE);
    }

    function _initModel() internal {
        ReferenceModel m = model;
        if (escSecpEth.DEPLOYER_FEE_BPS() != EXPECTED_FEE_BPS || rfq.DEPLOYER_FEE_BPS() != EXPECTED_FEE_BPS) {
            _fail(F_ESCROW, "build: DEPLOYER_FEE_BPS differs from the model");
        }
        m.initPool(0, address(pEth), ETH, 10_000_000_000, 1_000_000_000_000, block.timestamp, pEth.roots(0));
        m.initPool(1, address(pLusd), LUSD_ASSET, 25_000 * GWEI, 2_500_000 * GWEI, block.timestamp, pLusd.roots(0));
        m.initEscrow(0, address(escSecpEth), deployerFeeRecipient);
        m.initEscrow(1, address(escSecpLusd), deployerFeeRecipient);
        m.initEscrow(2, address(escEdEth), deployerFeeRecipient);
        m.initEscrow(3, address(escEdLusd), deployerFeeRecipient);
        m.initBond(address(bondReg));
        m.initRfq(address(rfq));
        m.initRedeem(address(redeem));
        address[34] memory list = [
            address(pEth),
            address(pLusd),
            address(escSecpEth),
            address(escSecpLusd),
            address(escEdEth),
            address(escEdLusd),
            address(edTable),
            address(bondReg),
            address(redeem),
            address(rfq),
            LUSD_A,
            TM_A,
            AP_A,
            address(token),
            address(actor),
            address(rejector),
            address(this),
            address(m),
            ALICE,
            BOB,
            STRANGER,
            DEST,
            WSINK,
            FEE_SINK,
            COLD_A,
            COLD_B,
            BOND_DEST,
            RFQ_RECIP,
            REFUND_TO,
            RELAYER,
            taker,
            maker,
            owner,
            deployerFeeRecipient
        ];
        for (uint256 i; i < list.length; ++i) {
            m.track(list[i]);
            if (list[i].balance != 0) m.inject(ETH, list[i], list[i].balance);
        }
        // Who refuses which incoming transfer: the rejecting receiver refuses native value;
        // LUSD refuses the zero address, itself and the three Liquity core contracts.
        m.setRejects(ETH, address(rejector), true);
        m.setRejects(LUSD_ASSET, address(0), true);
        m.setRejects(LUSD_ASSET, LUSD_A, true);
        m.setRejects(LUSD_ASSET, TM_A, true);
        m.setRejects(LUSD_ASSET, SP_A, true);
        m.setRejects(LUSD_ASSET, BO_A, true);
    }

    // ============================================================ bookkeeping
    function _registerActions() internal {
        _actionNames.push("pool.deposit");
        _actionNames.push("pool.withdraw");
        _actionNames.push("pool.transfer");
        _actionNames.push("pool.historicRoot");
        _actionNames.push("pool.capEdgeAccepted");
        _actionNames.push("pool.capEdgeRejected");
        _actionNames.push("pool.reject.dupNullifier");
        _actionNames.push("pool.reject.replayNf1");
        _actionNames.push("pool.reject.replayNf0");
        _actionNames.push("pool.reject.unknownRoot");
        _actionNames.push("pool.reject.badProof");
        _actionNames.push("pool.reject.overdraw");
        _actionNames.push("pool.reject.adapterCaller");
        _actionNames.push("pool.reject.wrongValue");
        _actionNames.push("pool.reentryBlocked");
        _actionNames.push("pool.reject.lusdValue");
        _actionNames.push("pool.reject.payoutFailed");
        _actionNames.push("pool.reject.feePayoutFailed");
        _actionNames.push("pool.reject.liquityRecipient");
        _actionNames.push("pool.permitDeposit");
        _actionNames.push("pool.permitFrontRun");
        _actionNames.push("pool.reject.permitZeroIn");
        _actionNames.push("pool.reject.permitNoAllowance");
        _actionNames.push("esc.openPublic");
        _actionNames.push("esc.fundFromPool");
        _actionNames.push("esc.setReady");
        _actionNames.push("esc.claim");
        _actionNames.push("esc.refund");
        _actionNames.push("esc.refundSecretless");
        _actionNames.push("esc.punish");
        _actionNames.push("esc.cancelConsent");
        _actionNames.push("esc.cancelled");
        _actionNames.push("esc.settlePublic");
        _actionNames.push("esc.settleToPool");
        _actionNames.push("esc.closeSettled");
        _actionNames.push("esc.sweep");
        _actionNames.push("esc.reject.setReadyAfterCancel");
        _actionNames.push("esc.reject.wrongSigner");
        _actionNames.push("esc.reject.wrongSecret");
        _actionNames.push("esc.reject.timelock");
        _actionNames.push("esc.reject.duplicateOpen");
        _actionNames.push("esc.reentryBlocked");
        _actionNames.push("esc.stipendPushFailed");
        _actionNames.push("esc.stipendReentrantBob");
        _actionNames.push("esc.sLeft.claimed");
        _actionNames.push("esc.sLeft.refunded");
        _actionNames.push("esc.sLeft.punished");
        _actionNames.push("esc.sLeft.cancelled");
        _actionNames.push("esc.reject.payoutFailed");
        _actionNames.push("esc.reject.liquityDest");
        _actionNames.push("bond.create");
        _actionNames.push("bond.fund");
        _actionNames.push("bond.updateDescriptor");
        _actionNames.push("bond.rotateHotKey");
        _actionNames.push("bond.requestUnlock");
        _actionNames.push("bond.cancelUnlock");
        _actionNames.push("bond.withdrawPublic");
        _actionNames.push("bond.withdrawToPool");
        _actionNames.push("bond.closeUnfunded");
        _actionNames.push("bond.reject.early");
        _actionNames.push("bond.reject.hotKey");
        _actionNames.push("bond.reentryBlocked");
        _actionNames.push("bond.reject.payoutFailed");
        _actionNames.push("redeem.toPool");
        _actionNames.push("redeem.lusdRefund");
        _actionNames.push("redeem.reentryBlocked");
        _actionNames.push("redeem.reject.forbiddenRefund");
        _actionNames.push("redeem.reject.incomplete");
        _actionNames.push("redeem.reject.txHashTampered");
        _actionNames.push("rfq.tokenToNative");
        _actionNames.push("rfq.tokenToPool");
        _actionNames.push("rfq.nativeToToken");
        _actionNames.push("rfq.poolToToken");
        _actionNames.push("rfq.reentryBlocked");
        _actionNames.push("rfq.cancelNonce");
        _actionNames.push("rfq.sweep");
        _actionNames.push("rfq.zeroFeeRecipient");
        _actionNames.push("rfq.nonZeroFeeRecipient");
        _actionNames.push("rfq.reject.poolArgsTampered");
        _actionNames.push("rfq.reject.adapterDataTampered");
        _actionNames.push("rfq.reject.nativeTransferFailed");
        _actionNames.push("grief.eth");
        _actionNames.push("grief.lusd");
        _actionNames.push("grief.directEthRejected");
        _actionNames.push("time.warpEdge");
        _actionNames.push("time.warpLong");
    }

    function actionCount() external view returns (uint256) {
        return _actionNames.length;
    }

    function actionNameAt(uint256 i) external view returns (string memory) {
        return _actionNames[i];
    }

    function hitsOf(string memory name) public view returns (uint256) {
        return actionHits[keccak256(bytes(name))];
    }

    function _hit(string memory name) internal {
        actionHits[keccak256(bytes(name))] += 1;
    }

    /// @notice The invariant of ParnoteInvariants.t.sol that owns failure family `family`.
    function familyName(uint256 family) public pure returns (string memory) {
        if (family == F_SOLVENCY) return "invariant_solvency_and_conservation";
        if (family == F_NULLIFIER) return "invariant_nullifier_monotonicity";
        if (family == F_TVL) return "invariant_tvl_cap_and_ramp";
        if (family == F_ESCROW) return "invariant_escrow_state_machine";
        if (family == F_BOND) return "invariant_bond_timelock_and_permissions";
        return "invariant_adapter_and_rfq_no_stuck_funds";
    }

    function _fail(uint256 family, string memory why) internal {
        if (failBits == 0) firstFailure = string.concat(familyName(family), ": ", why);
        failBits |= family;
        failCount += 1;
        emit Violation(family, why);
    }

    /// @dev Runs the action body in a self-call. The outer frame (the fuzzer's call) never
    /// reverts: a revert of the body rolls back the body's protocol and model effects
    /// together and is recorded as a sticky failure of `fam`, so neither Medusa nor
    /// Foundry can lose a violation to a rolled-back transaction. The inner frame is
    /// recognised by msg.sender == this while `_inAction` is set by the outer frame.
    modifier action(uint256 fam, string memory name) {
        if (msg.sender == address(this) && _inAction) {
            _begin();
            _;
            _end();
        } else {
            _inAction = true;
            (bool ok, bytes memory ret) = address(this).call(msg.data);
            _inAction = false;
            if (!ok) _fail(fam, string.concat(name, ": handler body reverted, data ", _hex4(ret)));
        }
    }

    /// @dev The first 4 bytes of `b` in hex ("none" if shorter), for failure messages.
    function _hex4(bytes memory b) internal pure returns (string memory) {
        if (b.length < 4) return "none";
        bytes memory o = new bytes(10);
        bytes16 digits = "0123456789abcdef";
        o[0] = "0";
        o[1] = "x";
        for (uint256 i; i < 4; ++i) {
            o[2 + 2 * i] = digits[uint8(b[i]) >> 4];
            o[3 + 2 * i] = digits[uint8(b[i]) & 15];
        }
        return string(o);
    }

    /// @dev Time never runs backwards between actions (Medusa may start a sequence earlier).
    function _begin() internal {
        if (block.timestamp < lastTs) hevm.warp(lastTs);
        lastTs = block.timestamp;
    }

    function _end() internal {
        lastTs = block.timestamp;
        _checkStep();
    }

    function _warpTo(uint256 t) internal {
        if (t > block.timestamp) {
            hevm.warp(t);
            lastTs = t;
        }
    }

    /// @dev Compares a call outcome with the model expectation. Returns true iff the
    /// model expected success and the call succeeded.
    function _expect(uint256 fam, string memory what, bytes memory exp, bool ok, bytes memory ret)
        internal
        returns (bool)
    {
        if (exp.length == 0) {
            if (!ok) _fail(fam, string.concat(what, ": unexpected revert"));
            return ok;
        }
        if (ok) {
            _fail(fam, string.concat(what, ": unexpected success"));
        } else if (keccak256(ret) != keccak256(exp)) {
            _fail(fam, string.concat(what, ": wrong revert data"));
        }
        return false;
    }

    /// @dev A re-entry attempt made during the last call must have hit the target's lock.
    function _checkReentry(uint256 before, uint256 fam, bytes memory lockErr, string memory key) internal {
        if (actor.attempts() == before) return;
        if (keccak256(actor.lastRet()) != keccak256(lockErr)) {
            _fail(fam, string.concat(key, ": re-entry not stopped by the lock"));
        } else {
            _hit(key);
        }
    }

    function _err(string memory sig, uint16 code) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(bytes4(keccak256(bytes(sig))), code);
    }

    function _fundSelf(uint256 asset, uint256 amt) internal {
        if (amt == 0) return;
        if (asset == ETH) {
            hevm.deal(address(this), address(this).balance + amt);
        } else if (asset == LUSD_ASSET) {
            lusd.mint(address(this), amt);
        } else {
            token.mint(address(this), amt);
        }
        model.inject(asset, address(this), amt);
    }

    function _mintTo(uint256 asset, address to, uint256 amt) internal {
        if (asset == LUSD_ASSET) lusd.mint(to, amt);
        else token.mint(to, amt);
        model.inject(asset, to, amt);
    }

    function _callAs(address who, address target, bytes memory data) internal returns (bool ok, bytes memory ret) {
        hevm.prank(who);
        (ok, ret) = target.call(data);
    }

    // ============================================================ pool helpers
    function _poolAddr(uint256 p) internal view returns (address) {
        return p == 0 ? address(pEth) : address(pLusd);
    }

    function _ct(uint256 n) internal pure returns (bytes memory ct) {
        ct = new bytes(178);
        for (uint256 i; i < 5; ++i) {
            bytes32 w = keccak256(abi.encode("parnote-t33-ct", n, i));
            assembly ("memory-safe") {
                mstore(add(add(ct, 32), mul(i, 32)), w)
            }
        }
        bytes32 last = keccak256(abi.encode("parnote-t33-ct", n, uint256(5)));
        assembly ("memory-safe") {
            mstore(add(add(ct, 32), 146), last)
        }
    }

    /// @dev A fresh shielded transaction against the model's current root and head.
    function _tx(uint256 p, address from, address to, address feeTo, uint256 pin, uint256 pout, uint256 fee)
        internal
        returns (ReferenceModel.Tx memory t)
    {
        uint256 n = ++_nonce;
        uint256 head = model.pool(p).head;
        t.p = p;
        t.from = from;
        t.to = to;
        t.feeTo = feeTo;
        t.pin = pin;
        t.pout = pout;
        t.fee = fee;
        t.rootIndex = head;
        t.root = model.ring(p, head);
        t.nf0 = uint256(keccak256(abi.encode("parnote-t33-nf0", n))) % R_BN254;
        t.nf1 = uint256(keccak256(abi.encode("parnote-t33-nf1", n))) % R_BN254;
        t.cm0 = (uint256(keccak256(abi.encode("parnote-t33-cm0", n))) % (R_BN254 - 1)) | 1;
        t.cm1 = (uint256(keccak256(abi.encode("parnote-t33-cm1", n))) % (R_BN254 - 1)) | 1;
        t.ct = _ct(n);
    }

    function _args(ReferenceModel.Tx memory t) internal pure returns (IParnotePool.TransactArgs memory a) {
        a.proof[0] = t.badProof ? BAD_PROOF : 1;
        a.proof[1] = 2;
        a.root = t.root;
        a.nf0 = t.nf0;
        a.nf1 = t.nf1;
        a.cm0 = t.cm0;
        a.cm1 = t.cm1;
        a.publicIn = uint64(t.pin);
        a.publicOut = uint64(t.pout);
        a.fee = uint64(t.fee);
        a.rootIndex = uint16(t.rootIndex);
        a.flags = t.flags;
        a.recipient = t.to;
        a.feeRecipient = t.feeTo;
        a.ct = t.ct;
    }

    /// @dev Direct pool call from this handler (depositor = handler).
    function _poolCall(ReferenceModel.Tx memory t) internal returns (bool ok, bytes memory ret) {
        IParnotePool.TransactArgs memory a = _args(t);
        if ((t.flags & 0x02) != 0) a.adapterDataHash = keccak256("parnote-t33-adapter");
        uint256 value = t.p == 0 ? t.pin * GWEI : 0;
        if (t.wrongValue) value += GWEI;
        if (t.p == 0) _fundSelf(ETH, value);
        else _fundSelf(LUSD_ASSET, t.pin * GWEI);
        (ok, ret) = _poolAddr(t.p).call{value: value}(abi.encodeCall(IParnotePool.transact, (a)));
    }

    /// @dev Predict, execute, compare, apply. Returns true on an expected success.
    function _transact(ReferenceModel.Tx memory t, uint256 fam, string memory what) internal returns (bool) {
        bytes memory exp = model.predictTransact(t, block.timestamp);
        uint256 prevHead = model.pool(t.p).head;
        (bool ok, bytes memory ret) = _poolCall(t);
        if (!_expect(fam, what, exp, ok, ret)) return false;
        return _afterTransact(t, fam, what, prevHead, ret);
    }

    /// @dev Applies a successful direct pool call: exact 64-byte return data (no decode can
    /// revert), the returned leaf index equals the model's, then the model update and the
    /// post-insert checks.
    function _afterTransact(
        ReferenceModel.Tx memory t,
        uint256 fam,
        string memory what,
        uint256 prevHead,
        bytes memory ret
    ) internal returns (bool) {
        if (ret.length != 64) {
            _fail(fam, string.concat(what, ": malformed transact return data"));
            return false;
        }
        (uint256 leaf, uint256 newRoot) = abi.decode(ret, (uint256, uint256));
        if (leaf != model.pool(t.p).next) {
            _fail(F_NULLIFIER, string.concat(what, ": returned leaf index differs from the model"));
        }
        model.applyTransact(t, newRoot);
        _checkInsert(t, prevHead, newRoot);
        return true;
    }

    /// @dev Post-insert checks: both nullifiers spent, the ring advanced by one slot and
    /// the previous slot still holds its root.
    function _checkInsert(ReferenceModel.Tx memory t, uint256 prevHead, uint256 newRoot) internal {
        IParnotePool pl = IParnotePool(_poolAddr(t.p));
        if (!pl.nullifierSpent(t.nf0) || !pl.nullifierSpent(t.nf1)) _fail(F_NULLIFIER, "insert: nullifier not spent");
        if (pl.currentRoot() != newRoot || newRoot == model.ring(t.p, prevHead)) {
            _fail(F_NULLIFIER, "insert: root not advanced");
        }
        if (pl.roots(prevHead) != model.ring(t.p, prevHead)) _fail(F_NULLIFIER, "insert: previous ring slot lost");
    }

    /// @dev Deposits `pin` pool units from the handler (liquidity for a later withdrawal).
    function _deposit(uint256 p, uint256 pin, string memory what) internal returns (bool) {
        ReferenceModel.Tx memory t = _tx(p, address(this), address(0), address(0), pin, 0, 0);
        return _transact(t, F_TVL, what);
    }

    // ============================================================ pool actions
    function poolDeposit(uint256 which, uint256 amtSeed, uint256 feeSeed) external action(F_TVL, "poolDeposit") {
        uint256 p = which % 2;
        uint256 pin = 1 + amtSeed % (p == 0 ? 3e9 : 5e12);
        uint256 fee = feeSeed % 4 == 0 ? (feeSeed >> 8) % (pin + 1) : 0;
        ReferenceModel.Tx memory t = _tx(p, address(this), address(0), fee != 0 ? FEE_SINK : address(0), pin, 0, fee);
        bytes memory exp = model.predictTransact(t, block.timestamp);
        if (_transact(t, F_TVL, "poolDeposit")) _hit("pool.deposit");
        else if (exp.length != 0) _hit("pool.capEdgeRejected");
    }

    /// @notice Shielded withdrawal to an EOA sink, to the re-entrant actor (P[ETH]), or to a
    /// refusing recipient: the rejecting receiver on P[ETH], the Liquity StabilityPool or
    /// BorrowerOperations (refused by LUSD) on P[LUSD]; the failed push must revert 0x5012.
    /// A non-zero relayer fee may likewise go to a refusing fee recipient (0x5013).
    function poolWithdraw(uint256 which, uint256 amtSeed, uint256 feeSeed, uint256 mode)
        external
        action(F_TVL, "poolWithdraw")
    {
        uint256 p = which % 2;
        uint256 tvl = model.pool(p).tvl;
        if (tvl == 0) {
            _deposit(p, 1 + amtSeed % 1e9, "poolWithdraw.seed");
            tvl = model.pool(p).tvl;
        }
        uint256 pout = tvl == 0 ? 0 : 1 + amtSeed % tvl;
        uint256 fee = feeSeed % 3 == 0 ? (feeSeed >> 8) % (tvl - pout + 1) : 0;
        bool reenter = p == 0 && mode % 4 == 0;
        address to = WSINK;
        if (reenter) to = address(actor);
        else if (mode % 8 == 2) to = p == 0 ? address(rejector) : ((mode >> 3) % 2 == 0 ? SP_A : BO_A);
        address feeTo = address(0);
        if (fee != 0) feeTo = (feeSeed >> 4) % 4 == 3 ? (p == 0 ? address(rejector) : SP_A) : FEE_SINK;
        ReferenceModel.Tx memory t = _tx(p, address(this), to, feeTo, 0, pout, fee);
        if (reenter) {
            ReferenceModel.Tx memory inner = _tx(p, address(actor), address(0), address(0), 0, 0, 0);
            actor.arm(address(pEth), abi.encodeCall(IParnotePool.transact, (_args(inner))));
        }
        uint256 before = actor.attempts();
        bytes memory exp = model.predictTransact(t, block.timestamp);
        if (_transact(t, F_TVL, "poolWithdraw")) {
            _hit(pout == 0 ? "pool.transfer" : "pool.withdraw");
            if (reenter) _checkReentry(before, F_SOLVENCY, _err("PoolError(uint16)", 0x5014), "pool.reentryBlocked");
        } else if (keccak256(exp) == keccak256(_err("PoolError(uint16)", 0x5012))) {
            _hit(p == 0 ? "pool.reject.payoutFailed" : "pool.reject.liquityRecipient");
        } else if (keccak256(exp) == keccak256(_err("PoolError(uint16)", 0x5013))) {
            _hit("pool.reject.feePayoutFailed");
        }
        if (reenter) actor.disarm();
    }

    function poolTransfer(uint256 which, uint256 rootSel) external action(F_NULLIFIER, "poolTransfer") {
        uint256 p = which % 2;
        ReferenceModel.Tx memory t = _tx(p, address(this), address(0), address(0), 0, 0, 0);
        ReferenceModel.PoolM memory m = model.pool(p);
        // After a ring wrap (more than 4,095 inserts) a root evicted from its slot must be refused.
        bool evicted = rootSel % 4 == 3 && model.evictedCount(p) != 0;
        bool historic = !evicted && rootSel % 2 == 1 && m.inserts > 1;
        if (evicted) {
            (t.rootIndex, t.root) = model.evictedAt(p, (rootSel >> 8) % model.evictedCount(p));
        } else if (historic) {
            uint256 back = 1 + (rootSel >> 8) % (m.inserts < 4095 ? m.inserts : 4095);
            t.rootIndex = (m.head + 4096 - back) % 4096;
            t.root = model.ring(p, t.rootIndex);
        }
        bytes memory exp = model.predictTransact(t, block.timestamp);
        if (_transact(t, F_NULLIFIER, "poolTransfer")) {
            _hit(historic ? "pool.historicRoot" : "pool.transfer");
        } else if (evicted && keccak256(exp) == keccak256(_err("PoolError(uint16)", 0x500C))) {
            _hit("ring.evictedRootRejected");
        }
    }

    /// @notice Deposit exactly at the guarded-launch cap edge: cap - 1, cap, cap + 1.
    function poolDepositCapEdge(uint256 which, uint256 edge) external action(F_TVL, "poolDepositCapEdge") {
        uint256 p = which % 2;
        uint256 cap = model.capAt(p, block.timestamp);
        uint256 tvl = model.pool(p).tvl;
        if (cap < type(uint64).max && cap > tvl + 1) {
            uint256 target = cap + (edge % 3) - 1;
            ReferenceModel.Tx memory t = _tx(p, address(this), address(0), address(0), target - tvl, 0, 0);
            bytes memory exp = model.predictTransact(t, block.timestamp);
            if (_transact(t, F_TVL, "poolDepositCapEdge")) _hit("pool.capEdgeAccepted");
            else if (exp.length != 0) _hit("pool.capEdgeRejected");
        }
    }

    /// @notice Adversarial pool calls: duplicate nullifiers, a replayed nf1 or nf0, unknown or
    /// stale roots, invalid proofs, overdraws, adapter-binding violations, a wrong msg.value on
    /// P[ETH], and any msg.value attached to the non-payable P[LUSD] (empty revert data).
    function poolAdversarial(uint256 which, uint256 kind, uint256 seed)
        external
        action(F_NULLIFIER, "poolAdversarial")
    {
        uint256 p = which % 2;
        kind = kind % 9;
        if (kind == 7 && p == 1) {
            _lusdPoolWithValue(seed);
            return;
        }
        ReferenceModel.Tx memory t = _tx(p, address(this), address(0), address(0), 0, 0, 0);
        string memory key;
        if (kind == 0) {
            t.nf1 = t.nf0;
            key = "pool.reject.dupNullifier";
        } else if (kind == 1 || kind == 8) {
            uint256 n = model.spentCount(p);
            if (n == 0) {
                _deposit(p, 1 + seed % 1e6, "poolAdversarial.seed");
                n = model.spentCount(p);
            }
            if (n == 0) {
                return;
            }
            if (kind == 1) {
                t.nf1 = model.spentAt(p, seed % n);
                key = "pool.reject.replayNf1";
            } else {
                t.nf0 = model.spentAt(p, seed % n);
                key = "pool.reject.replayNf0";
            }
        } else if (kind == 2) {
            t.root = (uint256(keccak256(abi.encode("parnote-t33-stale", seed))) % (R_BN254 - 1)) + 1;
            key = "pool.reject.unknownRoot";
        } else if (kind == 3) {
            t.rootIndex = (t.rootIndex + 1 + seed % 4095) % 4096;
            key = "pool.reject.unknownRoot";
        } else if (kind == 4) {
            t.badProof = true;
            key = "pool.reject.badProof";
        } else if (kind == 5) {
            t.pout = model.pool(p).tvl + 1 + seed % 1e9;
            t.to = WSINK;
            key = "pool.reject.overdraw";
        } else if (kind == 6) {
            t.pout = 1;
            t.to = WSINK;
            t.flags = 0x02;
            t.adapterCallerMismatch = true;
            key = "pool.reject.adapterCaller";
        } else {
            t.pin = 1 + seed % 1e6;
            t.wrongValue = true;
            key = "pool.reject.wrongValue";
        }
        bytes memory exp = model.predictTransact(t, block.timestamp);
        if (exp.length == 0) {
            // A rotated root index can land on a live slot; the call then simply succeeds.
            if (_transact(t, F_NULLIFIER, "poolAdversarial")) _hit("pool.transfer");
        } else if (!_transact(t, F_NULLIFIER, key)) {
            _hit(key);
        }
    }

    /// @dev P[LUSD].transact is non-payable: any attached msg.value reverts with empty data.
    function _lusdPoolWithValue(uint256 seed) internal {
        ReferenceModel.Tx memory t = _tx(1, address(this), address(0), address(0), 0, 0, 0);
        uint256 value = 1 + seed % 1e15;
        _fundSelf(ETH, value);
        (bool ok, bytes memory ret) =
            address(pLusd).call{value: value}(abi.encodeCall(IParnotePool.transact, (_args(t))));
        if (ok) {
            _fail(F_NULLIFIER, "poolAdversarial: P[LUSD] accepted msg.value");
        } else if (ret.length != 0) {
            _fail(F_NULLIFIER, "poolAdversarial: P[LUSD] msg.value: wrong revert data");
        } else {
            _hit("pool.reject.lusdValue");
        }
    }

    /// @notice P[LUSD] transactWithPermit by a key-holding depositor: a valid permit (mode 0),
    /// a zero publicIn (mode 1, 0x5004 before the permit), an invalid permit with no allowance
    /// (mode 2, 0x5004 at the pull) and a permit front-run straight to LUSD (mode 3: the
    /// tolerant permit call fails, the allowance is in place, the deposit lands).
    function poolPermit(uint256 amtSeed, uint256 mode) external action(F_TVL, "poolPermit") {
        mode = mode % 4;
        address dep = owner;
        uint256 pin = mode == 1 ? 0 : 1 + amtSeed % 5e12;
        if (pin != 0) _mintTo(LUSD_ASSET, dep, pin * GWEI);
        _callAs(dep, LUSD_A, abi.encodeCall(MockLUSD.approve, (address(pLusd), 0)));
        ReferenceModel.Tx memory t = _tx(1, dep, address(0), address(0), pin, 0, 0);
        t.wrongValue = mode == 1 || mode == 2;
        uint256 deadline = block.timestamp + 600;
        bytes32 digest = lusd.permitDigest(dep, address(pLusd), pin * GWEI, lusd.nonces(dep), deadline);
        (uint8 v, bytes32 rr, bytes32 ss) = hevm.sign(mode == 2 ? WRONG_KEY : OWNER_KEY, digest);
        if (mode == 3) lusd.permit(dep, address(pLusd), pin * GWEI, deadline, v, rr, ss);
        bytes memory exp = model.predictTransact(t, block.timestamp);
        uint256 prevHead = model.pool(1).head;
        (bool ok, bytes memory ret) = _callAs(
            dep, address(pLusd), abi.encodeCall(IParnotePoolLUSD.transactWithPermit, (_args(t), deadline, v, rr, ss))
        );
        if (_expect(F_TVL, "poolPermit", exp, ok, ret)) {
            if (_afterTransact(t, F_TVL, "poolPermit", prevHead, ret)) {
                _hit(mode == 3 ? "pool.permitFrontRun" : "pool.permitDeposit");
            }
        } else if (keccak256(exp) == keccak256(_err("PoolError(uint16)", 0x5004))) {
            _hit(mode == 1 ? "pool.reject.permitZeroIn" : "pool.reject.permitNoAllowance");
        }
    }

    // ============================================================ escrow helpers
    function _escAddr(uint256 k) internal view returns (address) {
        if (k == 0) return address(escSecpEth);
        if (k == 1) return address(escSecpLusd);
        if (k == 2) return address(escEdEth);
        return address(escEdLusd);
    }

    function _q() internal pure returns (uint256[8] memory q) {
        q[0] = 0x50fd8b78ab3b0fbe4d3b897a01cd6b1cd8e7d65fc78720f7aa8038f406221819;
        q[1] = 0x6c9ee0b1cb2000b7efb21cffe37d42ef91ee0f486be6278a21fb6aae75d6ec44;
        q[2] = 0x26ce5f77f080e5f0beea74a4612bc9540652c2d0465b67bfcb98d0eeb7c9a108;
        q[3] = 0x5bdfb50d9daeb0c32100eeedc49b1a032fad82047c15a6174ec644977292ac37;
        q[4] = 0x7aa334565ca04ff218c1e6a5e76e194c76c7bb07b3de54c438f37fb67b8322ba;
        q[5] = 0x15a710830fcb1fcbd54ebda0d4532997d03c67b2c13f48029d1a8a1d79c97ec4;
        q[6] = 0x17f1c5a14b963c4c4e5aee81a2f7759210425955d13d9ead09fb2c59c6e14e6c;
        q[7] = 0x53364f76afa2492b606a7b932830a97bd30cd5e3a5c05c1ad2a686e2ee26683d;
    }

    function _edPoints() internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint256(0x3e94c4456c0b5c8d72cd2aa58d504a706d75aaf6cde0edbb36c1a1d8a530b557),
            uint256(0x2b75dbf33c1bd0b2ae548992da4483ab4b213b4d726977e0e81d83928be9e105),
            uint256(0x76de64909dc39d27e0b3aa180b8387d8f3c0c456110f8a0b20a739a200b31271),
            uint256(0x6ebcc76f9f078527d6a6bd23bcbfbf068005015fe1f577911cab9cee639a4b14),
            uint256(0x1b0b525b187b17a5ead8c6413a1d34eab97f6178d49dbe5f13e7e79a17ba6788),
            uint256(0x0be85e3ce69a319d071ec98ccac30723290bc2dc3745bace31318ec1b893975a),
            uint256(0x0c2e6fe5906cb1d707fb4b0de10380925705a8a35cfca3fde2a817e7b040319b),
            uint256(0x133cdc026a4c36cb0d15224784f18bf9296d13490eb9d2108d45fdbbe594cff4)
        );
    }

    /// @dev A valid swap specification relative to now. Bob is an EOA for 6 of 8 seeds, else a
    /// contract: the rejecting receiver (refuses the stipend push) or the re-entrant actor.
    function _spec(uint256 k, uint256 seed) internal view returns (ReferenceModel.SwapSpec memory s) {
        s.kind = k;
        s.alice = ALICE;
        uint256 bobSel = (seed >> 176) % 8;
        s.bob = bobSel == 6 ? address(rejector) : (bobSel == 7 ? address(actor) : BOB);
        s.payout = 1 + seed % (k % 2 == 0 ? 2e9 : 5e12);
        s.stipend = (seed >> 64) % 3 == 0 ? 0 : 1 + (seed >> 72) % 1e7;
        s.t0 = block.timestamp + 1 + (seed >> 96) % 7200;
        s.tReady = s.t0 + (k >= 2 ? 0 : 1) + (seed >> 112) % 7200;
        s.cw = 1200 + (seed >> 128) % 3600;
        s.tEnd = s.tReady + s.cw + 86_400 + (seed >> 144) % 86_400;
    }

    /// @dev 356-byte secp256k1 terms (02-SPEC Section 4) or 452-byte Ed25519 terms (04-SPEC Section 4).
    function _encode(ReferenceModel.SwapSpec memory s, bytes16 salt) internal view returns (bytes memory) {
        if (s.kind >= 2) {
            bytes memory a =
                abi.encodePacked(uint64(block.chainid), bytes16("zephyr:tZPH"), s.alice, s.bob, _edPoints());
            bytes memory b = abi.encodePacked(
                salt,
                bytes16(keccak256("parnote-t33-ed-bob-salt")),
                uint64(1000),
                uint64(s.payout),
                uint64(s.stipend),
                uint64(1e12),
                uint64(s.t0),
                uint64(s.tReady),
                uint64(s.tEnd)
            );
            return abi.encodePacked(a, b, uint32(s.cw), uint32(10), keccak256("zephyr-testnet"), uint32(0));
        }
        bytes memory c = abi.encodePacked(
            uint64(block.chainid), bytes16("bitcoin:tBTC"), s.alice, s.bob, UA_X, UA_Y, UB_X, UB_Y, XONLY
        );
        bytes memory d = abi.encodePacked(
            salt,
            bytes16(keccak256("parnote-t33-secp-bob-salt")),
            uint64(100),
            uint64(s.payout),
            uint64(s.stipend),
            uint64(1e8),
            uint64(s.t0),
            uint64(s.tReady),
            uint64(s.tEnd)
        );
        return abi.encodePacked(c, d, uint32(s.cw), uint32(1), keccak256("regtest"), uint32(0));
    }

    function _escErr(uint256 k, uint8 low) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(
            bytes4(keccak256("EscrowError(uint16)")), uint16((k >= 2 ? 0x8000 : 0x7000) | uint256(low))
        );
    }

    function _secretFor(uint256 k, bool bobSide, bool good) internal pure returns (bytes32) {
        bytes32 s = k >= 2 ? (bobSide ? SB : SA) : bytes32(bobSide ? UB : UA);
        return good ? s : bytes32(uint256(s) + 1);
    }

    /// @dev Picks a swap of kind `k`, preferring one whose status bit is in `mask` and whose
    /// settled flag matches `settled` (0 any, 1 unsettled, 2 settled).
    function _pick(uint256 k, uint256 seed, uint256 mask, uint256 settled) internal view returns (bool, bytes32) {
        uint256 n = model.swapCount(k);
        if (n == 0) return (false, bytes32(0));
        uint256 start = seed % n;
        for (uint256 j; j < n; ++j) {
            bytes32 h = model.swapAt(k, (start + j) % n);
            ReferenceModel.SwapM memory w = model.swap(h);
            if ((mask >> w.status) & 1 == 0) continue;
            bool isSettled = (w.flags & 0x02) != 0;
            if (settled == 1 && isSettled) continue;
            if (settled == 2 && !isSettled) continue;
            return (true, h);
        }
        return (true, model.swapAt(k, start));
    }

    function _checkSwap(uint256 k, bytes32 h) internal {
        (uint8 st, uint8 fl, uint40 tcd, uint40 settledAt, bytes32 secret) =
            ParnoteEscrowSecp256k1(payable(_escAddr(k))).getSwap(h);
        ReferenceModel.SwapM memory w = model.swap(h);
        if (st != w.status || fl != w.flags || tcd != w.tcd || settledAt != w.settledAt || secret != w.secret) {
            _fail(F_ESCROW, "escrow: swap word differs from the model");
        }
        if (_rawSwapWord(k, h) != model.swapWord(h)) {
            _fail(F_ESCROW, "escrow: raw swap-core word differs from the model");
        }
    }

    /// @dev The escrow's swap-core storage word (slot 0 mapping, 02-SPEC / 04-SPEC Section 5),
    /// read raw so that bits outside the getSwap fields are checked too.
    function _rawSwapWord(uint256 k, bytes32 h) internal view returns (uint256) {
        return uint256(hevm.load(_escAddr(k), keccak256(abi.encode(h, uint256(0)))));
    }

    // ============================================================ escrow transitions
    function _openPublic(uint256 k, uint256 seed, bool wrongValue) internal returns (bool, bytes32) {
        return _openSpec(_spec(k, seed), wrongValue);
    }

    function _openSpec(ReferenceModel.SwapSpec memory s, bool wrongValue) internal returns (bool, bytes32) {
        uint256 k = s.kind;
        bytes memory terms = _encode(s, bytes16(uint128(++_nonce)));
        bytes32 h = model.termsHash(k, terms);
        uint256 amt = (s.payout + model.feeOf(s.payout) + s.stipend) * GWEI;
        bytes memory exp = model.predictOpen(k, h, block.timestamp, s.t0, s.tEnd);
        if (wrongValue && exp.length == 0) exp = _escErr(k, 0x0F);
        bool ok;
        bytes memory ret;
        address e = _escAddr(k);
        if (k % 2 == 0) {
            uint256 value = wrongValue ? amt + 1 : amt;
            _fundSelf(ETH, value);
            bytes memory data = k == 0
                ? abi.encodeCall(ParnoteEscrowSecp256k1.openSwapPublic, (terms))
                : abi.encodeCall(ParnoteEscrowEd25519.openSwapPublic, (terms, _q()));
            (ok, ret) = e.call{value: value}(data);
        } else {
            _fundSelf(LUSD_ASSET, amt);
            if (wrongValue) lusd.approve(e, amt - 1);
            bytes memory data = k == 1
                ? abi.encodeCall(ParnoteEscrowSecp256k1LUSD.openSwapPublic, (terms))
                : abi.encodeCall(ParnoteEscrowEd25519LUSD.openSwapPublic, (terms, _q()));
            (ok, ret) = e.call(data);
            if (wrongValue) lusd.approve(e, type(uint256).max);
        }
        if (!_expect(F_ESCROW, "escOpenPublic", exp, ok, ret)) return (false, h);
        if (ret.length != 32 || bytes32(ret) != h) _fail(F_ESCROW, "escOpenPublic: terms_hash differs from the model");
        _terms[h] = terms;
        model.applyOpenPublic(h, s, address(this));
        _checkSwap(k, h);
        _hit("esc.openPublic");
        return (true, h);
    }

    function _fundFromPool(uint256 k, uint256 seed, uint256 mode) internal returns (bool, bytes32) {
        ReferenceModel.SwapSpec memory s = _spec(k, seed);
        bytes memory terms = _encode(s, bytes16(uint128(++_nonce)));
        bytes32 h = model.termsHash(k, terms);
        uint256 vault = s.payout + model.feeOf(s.payout) + s.stipend;
        uint256 p = k % 2;
        uint256 pout = vault;
        if (p == 0 && mode % 2 == 1) pout += (seed >> 160) % 1e7; // gas drop to Alice
        if ((mode >> 1) % 8 == 0) pout = p == 0 ? vault - 1 : vault + 1; // 0x10 argument rule
        uint256 fee = (mode >> 4) % 2 == 1 ? 1 + (seed >> 200) % 1e6 : 0;
        _deposit(p, pout + fee, "escFundFromPool.liquidity");
        ReferenceModel.Tx memory t = _tx(p, address(0), _escAddr(k), fee != 0 ? FEE_SINK : address(0), 0, pout, fee);
        t.flags = uint8((mode >> 5) % 2);
        bytes memory exp = model.predictFund(k, h, s.t0, s.tEnd, vault, t, block.timestamp);
        IParnotePool.TransactArgs memory a = _args(t);
        bytes memory data = k < 2
            ? abi.encodeCall(ParnoteEscrowSecp256k1.fundSwapFromPool, (terms, a))
            : abi.encodeCall(ParnoteEscrowEd25519.fundSwapFromPool, (terms, _q(), a));
        uint256 prevHead = model.pool(p).head;
        (bool ok, bytes memory ret) = _escAddr(k).call(data);
        if (!_expect(F_ESCROW, "escFundFromPool", exp, ok, ret)) return (false, h);
        if (ret.length != 32 || bytes32(ret) != h) {
            _fail(F_ESCROW, "escFundFromPool: terms_hash differs from the model");
        }
        uint256 newRoot = IParnotePool(_poolAddr(p)).currentRoot();
        _terms[h] = terms;
        model.applyFund(h, s, t, newRoot);
        _checkInsert(t, prevHead, newRoot);
        _checkSwap(k, h);
        _hit("esc.fundFromPool");
        return (true, h);
    }

    /// @dev setReady with Bob's receiving side modelled: an EOA (or the disarmed actor) accepts
    /// the stipend push; the rejecting receiver refuses native value, and on the LUSD leaves its
    /// LUSD receive is made to fail with MockLUSD's gas-burner knob, scoped to this one call.
    /// An armed actor Bob re-enters the escrow from the stipend push; whether its receive fits
    /// the push gas is observed from the actor itself (attempts), never from the escrow. A
    /// failed push must leave F_STIPEND clear and the stipend in the vault (paid as s_left).
    function _setReady(uint256 k, bytes32 h, address caller) internal returns (bool) {
        bytes memory exp = model.predictSetReady(h, caller, block.timestamp);
        ReferenceModel.SwapM memory w = model.swap(h);
        bool lusdLeaf = k % 2 == 1;
        bool refuses = w.bob == address(rejector);
        bool armedBob = w.bob == address(actor) && !lusdLeaf && w.stipend != 0;
        if (refuses && lusdLeaf) lusd.setGasBurner(address(rejector));
        if (armedBob) actor.arm(_escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.sweepDeployerFee, ()));
        uint256 before = actor.attempts();
        (bool ok, bytes memory ret) =
            _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.setReady, (_terms[h])));
        if (refuses && lusdLeaf) lusd.setGasBurner(address(0));
        bool delivered = !refuses && (!armedBob || actor.attempts() != before);
        if (armedBob) actor.disarm();
        bool done = _expect(F_ESCROW, "escSetReady", exp, ok, ret);
        if (done) {
            model.applySetReady(h, block.timestamp, delivered);
            _hit("esc.setReady");
            if (w.stipend != 0 && !delivered) _hit("esc.stipendPushFailed");
            if (armedBob) {
                _hit("esc.stipendReentrantBob");
                _checkReentry(before, F_ESCROW, _escErr(k, 0x17), "esc.reentryBlocked");
            }
        } else if (exp.length != 0) {
            _rejectHit(k, exp, w.status == 1 && (w.flags & 0x0C) != 0);
        }
        _checkSwap(k, h);
        return done;
    }

    /// @dev Classifies a correctly rejected escrow attempt for the action-hit table.
    function _rejectHit(uint256 k, bytes memory exp, bool afterCancel) internal {
        if (afterCancel && keccak256(exp) == keccak256(_escErr(k, 0x0A))) {
            _hit("esc.reject.setReadyAfterCancel");
        } else if (keccak256(exp) == keccak256(_escErr(k, 0x0B))) {
            _hit("esc.reject.wrongSigner");
        } else if (keccak256(exp) == keccak256(_escErr(k, 0x0E))) {
            _hit("esc.reject.wrongSecret");
        } else if (keccak256(exp) == keccak256(_escErr(k, 0x0C)) || keccak256(exp) == keccak256(_escErr(k, 0x0D))) {
            _hit("esc.reject.timelock");
        }
    }

    function _claim(uint256 k, bytes32 h, address caller, bool good) internal returns (bool) {
        bytes32 secret = _secretFor(k, true, good);
        bytes memory exp = model.predictClaim(h, caller, good, block.timestamp);
        (bool ok, bytes memory ret) =
            _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.claim, (_terms[h], secret)));
        bool done = _expect(F_ESCROW, "escClaim", exp, ok, ret);
        if (done) {
            model.applyClaim(h, secret);
            _hit("esc.claim");
        } else if (exp.length != 0) {
            _rejectHit(k, exp, false);
        }
        _checkSwap(k, h);
        return done;
    }

    /// @dev Destinations: an EOA, the re-entrant actor, the escrow or its pool (0x11), the
    /// rejecting receiver (a failed ETH push reverts 0x14; LUSD to a contract lands), and on
    /// the LUSD leaves the Liquity StabilityPool or BorrowerOperations (forbidden, 0x11).
    function _settlePublic(uint256 k, bytes32 h, address caller, uint256 destSel) internal returns (bool) {
        destSel = destSel % 8;
        address dest = DEST;
        if (destSel == 1) dest = address(actor);
        else if (destSel == 2) dest = _escAddr(k);
        else if (destSel == 3) dest = _poolAddr(k % 2);
        else if (destSel == 4) dest = address(rejector);
        else if (destSel == 5 && k % 2 == 1) dest = uint256(h) % 2 == 0 ? SP_A : BO_A;
        bool liquity = dest == SP_A || dest == BO_A;
        bool forbidden = destSel == 2 || destSel == 3 || liquity;
        bool reenter = destSel == 1 && k % 2 == 0;
        if (reenter) actor.arm(_escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.sweepDeployerFee, ()));
        uint256 before = actor.attempts();
        bytes memory exp = model.predictSettlePublic(h, caller, dest, forbidden);
        (bool ok, bytes memory ret) =
            _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.settlePublic, (_terms[h], dest)));
        bool done = _expect(F_ESCROW, "escSettlePublic", exp, ok, ret);
        if (done) {
            model.applySettlePublic(h, dest, block.timestamp);
            _hit("esc.settlePublic");
            _sLeftHit(h);
            if (reenter) _checkReentry(before, F_ESCROW, _escErr(k, 0x17), "esc.reentryBlocked");
        } else if (keccak256(exp) == keccak256(_escErr(k, 0x14))) {
            _hit("esc.reject.payoutFailed");
        } else if (liquity && keccak256(exp) == keccak256(_escErr(k, 0x11))) {
            _hit("esc.reject.liquityDest");
        } else if (exp.length != 0) {
            _rejectHit(k, exp, false);
        }
        if (reenter) actor.disarm();
        _checkSwap(k, h);
        return done;
    }

    /// @dev Settlement of a swap whose stipend push failed at setReady pays s_left to the winner.
    function _sLeftHit(bytes32 h) internal {
        ReferenceModel.SwapM memory w = model.swap(h);
        if (!w.undisbursed) return;
        if (w.status == 3) _hit("esc.sLeft.claimed");
        else if (w.status == 4) _hit("esc.sLeft.refunded");
        else if (w.status == model.cancelledStatus(w.kind)) _hit("esc.sLeft.cancelled");
        else _hit("esc.sLeft.punished");
    }

    function _refund(uint256 k, bytes32 h, address caller, bool good) internal returns (bool done) {
        bytes32 secret = _secretFor(k, false, good);
        bytes memory exp = model.predictRefund(h, caller, good, block.timestamp);
        (bool ok, bytes memory ret) =
            _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.refund, (_terms[h], secret)));
        done = _expect(F_ESCROW, "escRefund", exp, ok, ret);
        if (done) {
            model.applyRefund(h, secret);
            _hit("esc.refund");
        } else if (exp.length != 0) {
            _rejectHit(k, exp, false);
        }
        _checkSwap(k, h);
    }

    /// @dev secp kinds: refundSecretless; Ed25519 kinds: punish (both after the long timelock).
    function _punishOrSecretless(uint256 k, bytes32 h, address caller) internal returns (bool done) {
        bool ed = k >= 2;
        bytes memory exp = ed
            ? model.predictPunish(h, caller, block.timestamp)
            : model.predictRefundSecretless(h, caller, block.timestamp);
        bytes memory data = ed
            ? abi.encodeCall(EscrowCoreEd25519.punish, (_terms[h]))
            : abi.encodeCall(EscrowCoreSecp256k1.refundSecretless, (_terms[h]));
        (bool ok, bytes memory ret) = _callAs(caller, _escAddr(k), data);
        done = _expect(F_ESCROW, ed ? "escPunish" : "escRefundSecretless", exp, ok, ret);
        if (done) {
            if (ed) model.applyPunish(h);
            else model.applyRefundSecretless(h);
            _hit(ed ? "esc.punish" : "esc.refundSecretless");
        } else if (exp.length != 0) {
            _rejectHit(k, exp, false);
        }
        _checkSwap(k, h);
    }

    // ============================================================ escrow actions
    function escOpenPublic(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escOpenPublic") {
        _openPublic(kSeed % 4, seed, mode % 8 == 0);
    }

    function escFundFromPool(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escFundFromPool") {
        _fundFromPool(kSeed % 4, seed, mode);
    }

    /// @notice Re-opening live terms: 0x09, or 0x07 once t0 has passed.
    function escDuplicateOpen(uint256 kSeed, uint256 seed) external action(F_ESCROW, "escDuplicateOpen") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 0x7E, 0);
        if (found && !model.swap(h).closed) {
            ReferenceModel.SwapM memory w = model.swap(h);
            bytes memory exp = model.predictOpen(k, h, block.timestamp, w.t0, w.tEnd);
            bytes memory data;
            if (k % 2 == 0) {
                uint256 value = w.vault * GWEI;
                _fundSelf(ETH, value);
                data = k == 0
                    ? abi.encodeCall(ParnoteEscrowSecp256k1.openSwapPublic, (_terms[h]))
                    : abi.encodeCall(ParnoteEscrowEd25519.openSwapPublic, (_terms[h], _q()));
                (bool ok, bytes memory ret) = _escAddr(k).call{value: value}(data);
                if (!_expect(F_ESCROW, "escDuplicateOpen", exp, ok, ret)) _hit("esc.reject.duplicateOpen");
            } else {
                _fundSelf(LUSD_ASSET, w.vault * GWEI);
                data = k == 1
                    ? abi.encodeCall(ParnoteEscrowSecp256k1LUSD.openSwapPublic, (_terms[h]))
                    : abi.encodeCall(ParnoteEscrowEd25519LUSD.openSwapPublic, (_terms[h], _q()));
                (bool ok, bytes memory ret) = _escAddr(k).call(data);
                if (!_expect(F_ESCROW, "escDuplicateOpen", exp, ok, ret)) _hit("esc.reject.duplicateOpen");
            }
            _checkSwap(k, h);
        }
    }

    function escSetReady(uint256 kSeed, uint256 seed, uint256 callerSel) external action(F_ESCROW, "escSetReady") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 1 << 1, 1);
        if (found) _setReady(k, h, callerSel % 5 == 4 ? STRANGER : (callerSel % 5 == 3 ? BOB : ALICE));
    }

    /// @notice Adversarial: a partial (Bob or Alice) or full cancel consent, then setReady (T32-P2-1).
    function escSetReadyAfterCancel(uint256 kSeed, uint256 seed, uint256 who)
        external
        action(F_ESCROW, "escSetReadyAfterCancel")
    {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 1 << 1, 1);
        if (!found || model.swap(h).status != 1) (found, h) = _openPublic(k, seed, false);
        if (found && model.swap(h).status == 1) {
            who = who % 3;
            if (who != 1) _cancel(k, h, model.swap(h).bob);
            if (who != 0) _cancel(k, h, ALICE);
            _setReady(k, h, ALICE);
        }
    }

    function escClaim(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escClaim") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 1 << 2, 1);
        if (found) _claim(k, h, mode % 5 == 4 ? STRANGER : model.swap(h).bob, mode % 4 != 3);
    }

    function escRefund(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escRefund") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, (1 << 1) | (1 << 2), 1);
        if (found) _refund(k, h, mode % 5 == 4 ? BOB : ALICE, mode % 4 != 3);
    }

    /// @notice secp kinds: refundSecretless; Ed25519 kinds: punish (both after the long timelock).
    function escRefundSecretlessOrPunish(uint256 kSeed, uint256 seed, uint256 mode)
        external
        action(F_ESCROW, "escRefundSecretlessOrPunish")
    {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, (1 << 1) | (1 << 2), 1);
        if (found) _punishOrSecretless(k, h, mode % 4 == 3 ? STRANGER : (k >= 2 ? model.swap(h).bob : ALICE));
    }

    function _cancel(uint256 k, bytes32 h, address caller) internal returns (bool done) {
        bytes memory exp = model.predictCancel(h, caller);
        (bool ok, bytes memory ret) =
            _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.cancelMutual, (_terms[h])));
        done = _expect(F_ESCROW, "escCancel", exp, ok, ret);
        if (done) {
            model.applyCancel(h, caller);
            _hit(model.swap(h).status == model.cancelledStatus(k) ? "esc.cancelled" : "esc.cancelConsent");
        } else if (exp.length != 0) {
            _rejectHit(k, exp, false);
        }
        _checkSwap(k, h);
    }

    function escCancel(uint256 kSeed, uint256 seed, uint256 who) external action(F_ESCROW, "escCancel") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, (1 << 1) | (1 << 2), 1);
        if (found) _cancel(k, h, who % 5 == 4 ? STRANGER : (who % 2 == 0 ? ALICE : model.swap(h).bob));
    }

    function escSettlePublic(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escSettlePublic") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 0x78, 1);
        if (found) _settlePublic(k, h, mode % 7 == 6 ? STRANGER : model.winnerOf(h), mode >> 3);
    }

    function escSettleToPool(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escSettleToPool") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 0x78, 1);
        if (found) {
            uint256 p = k % 2;
            (uint256 winner,) = model.settleAmounts(h);
            uint256 fee = mode % 3 == 1 ? (mode >> 8) % (winner + 1) : 0;
            address feeTo = fee != 0 ? FEE_SINK : address(0);
            ReferenceModel.Tx memory t =
                _tx(p, _escAddr(k), address(0), feeTo, mode % 11 == 10 ? winner + 1 : winner, 0, fee);
            t.flags = uint8((mode >> 2) % 2);
            address caller = mode % 13 == 12 ? STRANGER : model.winnerOf(h);
            bytes memory exp = model.predictSettleToPool(h, caller, t, block.timestamp);
            uint256 prevHead = model.pool(p).head;
            (bool ok, bytes memory ret) =
                _callAs(caller, _escAddr(k), abi.encodeCall(EscrowCoreSecp256k1.settleToPool, (_terms[h], _args(t))));
            if (_expect(F_ESCROW, "escSettleToPool", exp, ok, ret)) {
                uint256 newRoot = IParnotePool(_poolAddr(p)).currentRoot();
                model.applySettleToPool(h, t, newRoot, block.timestamp);
                _checkInsert(t, prevHead, newRoot);
                _hit("esc.settleToPool");
                _sLeftHit(h);
            } else if (exp.length != 0) {
                _rejectHit(k, exp, false);
            }
            _checkSwap(k, h);
        }
    }

    function escCloseSettled(uint256 kSeed, uint256 seed) external action(F_ESCROW, "escCloseSettled") {
        uint256 k = kSeed % 4;
        (bool found, bytes32 h) = _pick(k, seed, 0x7F, 2);
        if (found) {
            bytes memory exp = model.predictCloseSettled(h, block.timestamp);
            (bool ok, bytes memory ret) =
                _escAddr(k).call(abi.encodeCall(EscrowCoreSecp256k1.closeSettled, (_terms[h])));
            if (_expect(F_ESCROW, "escCloseSettled", exp, ok, ret)) {
                model.applyCloseSettled(h);
                _hit("esc.closeSettled");
            }
            _checkSwap(k, h);
        }
    }

    function escSweep(uint256 kSeed) external action(F_ESCROW, "escSweep") {
        uint256 k = kSeed % 4;
        bytes memory exp = model.predictSweep(k);
        (bool ok, bytes memory ret) = _escAddr(k).call(abi.encodeCall(EscrowCoreSecp256k1.sweepDeployerFee, ()));
        if (_expect(F_ESCROW, "escSweep", exp, ok, ret)) {
            model.applySweep(k);
            _hit("esc.sweep");
        }
    }

    /// @notice Scenario: open (public or shielded), setReady, claim, settle (exercises the 5 bps fee path).
    function escClaimFlow(uint256 kSeed, uint256 seed, uint256 mode) external action(F_ESCROW, "escClaimFlow") {
        uint256 k = kSeed % 4;
        (bool done, bytes32 h) = mode % 2 == 0 ? _openPublic(k, seed, false) : _fundFromPool(k, seed, mode | 2);
        if (done) {
            address bob = model.swap(h).bob;
            _warpTo(model.swap(h).tReady - 1);
            if (_setReady(k, h, ALICE) && _claim(k, h, bob, true)) _settlePublic(k, h, bob, mode >> 4);
        }
    }

    /// @notice Scenario: a swap with a non-zero stipend whose Bob refuses the stipend push (the
    /// rejecting receiver, or an armed re-entrant actor on the ETH leaves), setReady (F_STIPEND
    /// must stay clear), then one terminal path (claim; refund after t_claim_deadline; punish
    /// or secretless refund after the long timelock; mutual cancel) and a public settlement,
    /// which must pay s_left to the winner (02-SPEC Section 8, 04-SPEC Section 9).
    function escStipendFailFlow(uint256 kSeed, uint256 seed, uint256 mode)
        external
        action(F_ESCROW, "escStipendFailFlow")
    {
        uint256 k = kSeed % 4;
        ReferenceModel.SwapSpec memory s = _spec(k, seed);
        s.bob = (mode >> 2) % 2 == 1 && k % 2 == 0 ? address(actor) : address(rejector);
        if (s.stipend == 0) s.stipend = 1 + (seed >> 200) % 1e7;
        (bool done, bytes32 h) = _openSpec(s, false);
        if (!done) return;
        _warpTo(s.tReady - 1);
        if (!_setReady(k, h, ALICE)) return;
        ReferenceModel.SwapM memory w = model.swap(h);
        uint256 path = mode % 4;
        if (path == 0) {
            done = _claim(k, h, s.bob, true);
        } else if (path == 1) {
            _warpTo(w.tcd);
            done = _refund(k, h, ALICE, true);
        } else if (path == 2) {
            _warpTo(k >= 2 ? w.tEnd : w.tEnd + 3600);
            done = _punishOrSecretless(k, h, k >= 2 ? s.bob : ALICE);
        } else {
            done = _cancel(k, h, s.bob) && _cancel(k, h, ALICE);
        }
        if (done) _settlePublic(k, h, model.winnerOf(h), 0);
    }

    // ============================================================ bond helpers
    function _pickBond(uint256 seed, uint8 want) internal view returns (bool, bytes32) {
        uint256 n = model.bondCount();
        if (n == 0) return (false, bytes32(0));
        uint256 start = seed % n;
        for (uint256 j; j < n; ++j) {
            bytes32 id = model.bondAt((start + j) % n);
            if (model.bond(id).state == want) return (true, id);
        }
        return (true, model.bondAt(start));
    }

    function _bondCaller(bytes32 id, uint256 sel) internal view returns (address) {
        ReferenceModel.BondM memory b = model.bond(id);
        sel = sel % 6;
        if (sel == 4) return address(uint160(uint256(b.hot))); // the hot key holds no authority
        if (sel == 5) return STRANGER;
        return b.cold == address(0) ? COLD_A : b.cold;
    }

    function _checkBond(bytes32 id) internal {
        (
            uint8 st,
            uint64 bonded,
            address cold,
            bytes32 hot,
            bytes32 onion,
            uint64 mask,
            uint64 rev,
            uint40 fundedAt,
            uint40 unlockAt,
            uint40 updatedAt
        ) = bondReg.getBond(id);
        ReferenceModel.BondM memory b = model.bond(id);
        if (
            st != b.state || bonded != b.bonded || cold != b.cold || hot != b.hot || onion != b.onion || mask != b.mask
                || rev != b.rev || fundedAt != b.fundedAt || unlockAt != b.unlockAt || updatedAt != b.updatedAt
        ) _fail(F_BOND, "bond: record differs from the model");
    }

    function _bondReject(bytes memory exp, address caller, bytes32 id) internal {
        if (keccak256(exp) == keccak256(abi.encodeWithSelector(bytes4(keccak256("BondError(uint16)")), uint16(0x1011))))
        {
            _hit("bond.reject.early");
        } else if (caller == address(uint160(uint256(model.bond(id).hot)))) {
            _hit("bond.reject.hotKey");
        }
    }

    function _createBond(address cold, uint256 mult, bytes16 salt, uint256 mode) internal returns (bool, bytes32) {
        uint256 amount = (mult % 21) * 10_000_000;
        if (mode % 16 == 15) amount += 1;
        bytes32 hot = mode % 16 == 14 ? bytes32(0) : keccak256(abi.encode("parnote-t33-hot", ++_nonce));
        bytes32 onion = mode % 16 == 13 ? bytes32(0) : keccak256(abi.encode("parnote-t33-onion", _nonce));
        uint64 mask = uint64(mode >> 8);
        bytes32 id = model.bondIdOf(cold, salt);
        try bondReg.bondIdOf(cold, salt) returns (bytes32 onChain) {
            if (onChain != id) _fail(F_BOND, "bond: bondId differs from the model");
        } catch {
            _fail(F_BOND, "bond: bondIdOf reverted");
        }
        bytes memory exp = model.predictCreateBond(id, amount, hot, onion);
        (bool ok, bytes memory ret) = _callAs(
            cold, address(bondReg), abi.encodeCall(ParnoteBond.createBond, (uint64(amount), salt, hot, onion, mask))
        );
        if (!_expect(F_BOND, "bondCreate", exp, ok, ret)) return (false, id);
        if (ret.length != 32 || bytes32(ret) != id) _fail(F_BOND, "bondCreate: id differs from the model");
        model.applyCreateBond(id, cold, uint64(amount), hot, onion, mask);
        _hit("bond.create");
        _checkBond(id);
        return (true, id);
    }

    function _fundBond(bytes32 id, uint256 mode) internal returns (bool) {
        ReferenceModel.BondM memory b = model.bond(id);
        uint256 bonded = b.bonded;
        uint256 fee = mode % 4 == 1 ? 1 + (mode >> 8) % 1e6 : 0;
        uint256 pout = mode % 9 == 8 ? bonded + 1 : bonded;
        _deposit(0, pout + fee, "bondFund.liquidity");
        ReferenceModel.Tx memory t =
            _tx(0, address(0), address(bondReg), fee != 0 ? FEE_SINK : address(0), 0, pout, fee);
        t.flags = uint8((mode >> 2) % 2);
        bytes memory exp = model.predictFundBond(id, t, block.timestamp);
        uint256 prevHead = model.pool(0).head;
        (bool ok, bytes memory ret) =
            address(bondReg).call(abi.encodeCall(ParnoteBond.fundBondFromPool, (id, _args(t))));
        bool done = _expect(F_BOND, "bondFund", exp, ok, ret);
        if (done) {
            uint256 newRoot = pEth.currentRoot();
            model.applyFundBond(id, t, newRoot, block.timestamp);
            _checkInsert(t, prevHead, newRoot);
            _hit("bond.fund");
        }
        _checkBond(id);
        return done;
    }

    function _requestUnlock(bytes32 id, address caller) internal returns (bool done) {
        bytes memory exp = model.predictRequestUnlock(id, caller);
        (bool ok, bytes memory ret) = _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.requestUnlock, (id)));
        done = _expect(F_BOND, "bondRequestUnlock", exp, ok, ret);
        if (done) {
            model.applyRequestUnlock(id, block.timestamp);
            _hit("bond.requestUnlock");
        } else if (exp.length != 0) {
            _bondReject(exp, caller, id);
        }
        _checkBond(id);
    }

    function _withdrawPublic(bytes32 id, address caller, uint256 destSel) internal returns (bool done) {
        destSel = destSel % 6;
        address dest = BOND_DEST;
        if (destSel == 1) dest = address(actor);
        else if (destSel == 2) dest = address(bondReg);
        else if (destSel == 3) dest = address(pEth);
        else if (destSel == 4) dest = address(rejector); // the exit push fails: 0x1014
        bool reenter = destSel == 1;
        if (reenter) {
            actor.arm(
                address(bondReg),
                abi.encodeCall(
                    ParnoteBond.createBond,
                    (uint64(10_000_000), bytes16(uint128(++_nonce)), bytes32(uint256(1)), bytes32(uint256(2)), 0)
                )
            );
        }
        uint256 before = actor.attempts();
        bytes memory exp = model.predictWithdrawPublic(id, caller, dest, block.timestamp);
        (bool ok, bytes memory ret) =
            _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.withdrawPublic, (id, dest)));
        done = _expect(F_BOND, "bondWithdrawPublic", exp, ok, ret);
        if (done) {
            model.applyWithdrawPublic(id, dest);
            _hit("bond.withdrawPublic");
            if (reenter) _checkReentry(before, F_BOND, _err("BondError(uint16)", 0x1015), "bond.reentryBlocked");
        } else if (keccak256(exp) == keccak256(_err("BondError(uint16)", 0x1014))) {
            _hit("bond.reject.payoutFailed");
        } else if (exp.length != 0) {
            _bondReject(exp, caller, id);
        }
        if (reenter) actor.disarm();
        _checkBond(id);
    }

    // ============================================================ bond actions
    function bondCreate(uint256 coldSel, uint256 mult, uint256 saltSeed, uint256 mode)
        external
        action(F_BOND, "bondCreate")
    {
        _createBond(coldSel % 2 == 0 ? COLD_A : COLD_B, mult, bytes16(uint128(saltSeed % 6)), mode);
    }

    function bondFund(uint256 seed, uint256 mode) external action(F_BOND, "bondFund") {
        (bool found, bytes32 id) = _pickBond(seed, 1);
        if (found) _fundBond(id, mode);
    }

    function bondUpdateDescriptor(uint256 seed, uint256 callerSel, uint256 mode)
        external
        action(F_BOND, "bondUpdateDescriptor")
    {
        (bool found, bytes32 id) = _pickBond(seed, uint8(1 + mode % 2));
        if (found) {
            address caller = _bondCaller(id, callerSel);
            bytes32 onion = mode % 7 == 6 ? bytes32(0) : keccak256(abi.encode("parnote-t33-onion2", ++_nonce));
            uint64 mask = uint64(mode >> 64);
            bytes memory exp = model.predictUpdateDescriptor(id, caller, onion);
            (bool ok, bytes memory ret) =
                _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.updateDescriptor, (id, onion, mask)));
            if (_expect(F_BOND, "bondUpdateDescriptor", exp, ok, ret)) {
                model.applyUpdateDescriptor(id, onion, mask, block.timestamp);
                _hit("bond.updateDescriptor");
            } else if (exp.length != 0) {
                _bondReject(exp, caller, id);
            }
            _checkBond(id);
        }
    }

    function bondRotateHotKey(uint256 seed, uint256 callerSel, uint256 mode)
        external
        action(F_BOND, "bondRotateHotKey")
    {
        (bool found, bytes32 id) = _pickBond(seed, uint8(1 + mode % 2));
        if (found) {
            address caller = _bondCaller(id, callerSel);
            bytes32 newHot = mode % 5 == 4
                ? model.bond(id).hot
                : (mode % 5 == 3 ? bytes32(0) : keccak256(abi.encode("parnote-t33-hot2", ++_nonce)));
            bytes memory exp = model.predictRotateHotKey(id, caller, newHot);
            (bool ok, bytes memory ret) =
                _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.rotateHotKey, (id, newHot)));
            if (_expect(F_BOND, "bondRotateHotKey", exp, ok, ret)) {
                model.applyRotateHotKey(id, newHot, block.timestamp);
                _hit("bond.rotateHotKey");
            } else if (exp.length != 0) {
                _bondReject(exp, caller, id);
            }
            _checkBond(id);
        }
    }

    function bondRequestUnlock(uint256 seed, uint256 callerSel) external action(F_BOND, "bondRequestUnlock") {
        (bool found, bytes32 id) = _pickBond(seed, 2);
        if (found) _requestUnlock(id, _bondCaller(id, callerSel));
    }

    function bondCancelUnlock(uint256 seed, uint256 callerSel) external action(F_BOND, "bondCancelUnlock") {
        (bool found, bytes32 id) = _pickBond(seed, 3);
        if (found) {
            address caller = _bondCaller(id, callerSel);
            bytes memory exp = model.predictCancelUnlock(id, caller);
            (bool ok, bytes memory ret) =
                _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.cancelUnlock, (id)));
            if (_expect(F_BOND, "bondCancelUnlock", exp, ok, ret)) {
                model.applyCancelUnlock(id, block.timestamp);
                _hit("bond.cancelUnlock");
            } else if (exp.length != 0) {
                _bondReject(exp, caller, id);
            }
            _checkBond(id);
        }
    }

    function bondWithdrawPublic(uint256 seed, uint256 callerSel, uint256 destSel)
        external
        action(F_BOND, "bondWithdrawPublic")
    {
        (bool found, bytes32 id) = _pickBond(seed, 3);
        if (found) _withdrawPublic(id, _bondCaller(id, callerSel), destSel);
    }

    function bondWithdrawToPool(uint256 seed, uint256 callerSel, uint256 mode)
        external
        action(F_BOND, "bondWithdrawToPool")
    {
        (bool found, bytes32 id) = _pickBond(seed, 3);
        if (found) {
            address caller = _bondCaller(id, callerSel);
            uint256 bonded = model.bond(id).bonded;
            uint256 fee = mode % 4 == 1 ? (mode >> 8) % (bonded + 1) : 0;
            ReferenceModel.Tx memory t = _tx(
                0,
                address(bondReg),
                address(0),
                fee != 0 ? FEE_SINK : address(0),
                mode % 9 == 8 ? bonded + 1 : bonded,
                0,
                fee
            );
            t.flags = uint8((mode >> 2) % 2);
            bytes memory exp = model.predictWithdrawToPool(id, caller, t, block.timestamp);
            uint256 prevHead = model.pool(0).head;
            (bool ok, bytes memory ret) =
                _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.withdrawToPool, (id, _args(t))));
            if (_expect(F_BOND, "bondWithdrawToPool", exp, ok, ret)) {
                uint256 newRoot = pEth.currentRoot();
                model.applyWithdrawToPool(id, t, newRoot);
                _checkInsert(t, prevHead, newRoot);
                _hit("bond.withdrawToPool");
            } else if (exp.length != 0) {
                _bondReject(exp, caller, id);
            }
            _checkBond(id);
        }
    }

    function bondCloseUnfunded(uint256 seed, uint256 callerSel) external action(F_BOND, "bondCloseUnfunded") {
        (bool found, bytes32 id) = _pickBond(seed, 1);
        if (found) {
            address caller = _bondCaller(id, callerSel);
            bytes memory exp = model.predictCloseUnfunded(id, caller);
            (bool ok, bytes memory ret) =
                _callAs(caller, address(bondReg), abi.encodeCall(ParnoteBond.closeUnfunded, (id)));
            if (_expect(F_BOND, "bondCloseUnfunded", exp, ok, ret)) {
                model.applyCloseUnfunded(id);
                _hit("bond.closeUnfunded");
            } else if (exp.length != 0) {
                _bondReject(exp, caller, id);
            }
            _checkBond(id);
        }
    }

    /// @notice Scenario: an Unlocking bond (created, funded and unlocked here if none exists),
    /// time moved to the exact unbonding edge (delay - 1, delay, delay + 1), then withdrawPublic.
    function bondWithdrawEdge(uint256 seed, uint256 edge, uint256 destSel) external action(F_BOND, "bondWithdrawEdge") {
        (bool found, bytes32 id) = _pickBond(seed, 3);
        if (!found || model.bond(id).state != 3) {
            (found, id) = _createBond(seed % 2 == 0 ? COLD_A : COLD_B, 1 + seed % 20, bytes16(uint128(++_nonce)), 0);
            found = found && _fundBond(id, 0) && _requestUnlock(id, model.bond(id).cold);
        }
        if (found && model.bond(id).state == 3) {
            _warpTo(uint256(model.bond(id).unlockAt) + model.bondDelay() + (edge % 3) - 1);
            _withdrawPublic(id, model.bond(id).cold, destSel % 3 == 0 ? 0 : destSel);
        }
    }

    // ============================================================ RFQ
    function _rfqDomain() internal view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("ParnoteRfqRouter"), keccak256("1"), block.chainid, address(rfq))
        );
    }

    function _sig(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = hevm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _orderDigest(ParnoteRfqRouter.TokenToNativeOrder memory o) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            abi.encode(
                T2N_TYPEHASH,
                o.taker,
                o.maker,
                o.recipient,
                o.token,
                o.tokenAmount,
                o.nativeNetGwei,
                o.poolArgsHash,
                o.deadline,
                o.nonce,
                o.integratorId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _rfqDomain(), sh));
    }

    function _quoteDigest(ParnoteRfqRouter.NativeToTokenQuote memory q) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            abi.encode(
                N2T_TYPEHASH,
                q.maker,
                q.taker,
                q.token,
                q.tokenAmount,
                q.nativeNetGwei,
                q.deadline,
                q.nonce,
                q.integratorId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _rfqDomain(), sh));
    }

    /// @dev Next order nonce; every 7th draw replays the previous one (0xA005).
    function _nextRfqNonce(uint256 mode) internal returns (uint256) {
        if (mode % 7 == 6 && _rfqNonce != 0) return _rfqNonce;
        _rfqNonce += 1 + mode % 300;
        return _rfqNonce;
    }

    function _order(uint256 amtSeed, uint256 netSeed, uint256 mode)
        internal
        returns (ParnoteRfqRouter.TokenToNativeOrder memory o, ReferenceModel.Fill memory f)
    {
        o.taker = taker;
        o.maker = mode % 11 == 10 ? maker : address(0);
        o.token = address(token);
        o.tokenAmount = 1 + amtSeed % 1e24;
        o.nativeNetGwei = uint64(1 + netSeed % 5e9);
        o.deadline = uint64(mode % 13 == 12 ? block.timestamp - 1 : block.timestamp + 600);
        o.nonce = _nextRfqNonce(mode >> 4);
        o.integratorId = uint32(mode >> 32);
        f.expired = mode % 13 == 12;
        f.badFiller = mode % 11 == 10;
        f.signer = taker;
        f.nonce = o.nonce;
        f.badSig = mode % 17 == 16;
        f.wrongValue = mode % 19 == 18;
        _mintTo(TOK, taker, o.tokenAmount);
        _callAs(taker, address(token), abi.encodeCall(MockToken.approve, (address(rfq), o.tokenAmount)));
    }

    function rfqTokenToNative(uint256 amtSeed, uint256 netSeed, uint256 mode)
        external
        action(F_ADAPTER, "rfqTokenToNative")
    {
        (ParnoteRfqRouter.TokenToNativeOrder memory o, ReferenceModel.Fill memory f) = _order(amtSeed, netSeed, mode);
        uint256 recSel = (mode >> 40) % 5;
        o.recipient = recSel == 1 ? address(actor) : (recSel == 2 ? address(rfq) : RFQ_RECIP);
        if (recSel == 3) o.recipient = address(rejector);
        f.badRecipient = recSel == 2;
        f.recipientRejects = recSel == 3;
        bool reenter = recSel == 1;
        uint256 actorNonce = uint256(keccak256(abi.encode("parnote-t33-actor-nonce", ++_nonce)));
        if (reenter) actor.arm(address(rfq), abi.encodeCall(ParnoteRfqRouter.cancelNonce, (actorNonce)));
        uint256 before = actor.attempts();
        bytes memory sig = _sig(f.badSig ? WRONG_KEY : TAKER_KEY, _orderDigest(o));
        (,, uint256 feeGwei) = model.rfqFeeMath(o.nativeNetGwei);
        uint256 value = (uint256(o.nativeNetGwei) + feeGwei) * GWEI + (f.wrongValue ? 1 : 0);
        _fundSelf(ETH, value);
        bytes memory exp = model.predictFill(f, true);
        (bool ok, bytes memory ret) =
            address(rfq).call{value: value}(abi.encodeCall(ParnoteRfqRouter.fillTokenToNative, (o, sig, "")));
        if (_expect(F_ADAPTER, "rfqTokenToNative", exp, ok, ret)) {
            model.applyTokenToNative(taker, address(this), o.recipient, o.tokenAmount, o.nativeNetGwei, o.nonce);
            _hit("rfq.tokenToNative");
            if (reenter) _checkReentry(before, F_ADAPTER, _err("RfqError(uint16)", 0xA001), "rfq.reentryBlocked");
        } else if (keccak256(exp) == keccak256(_err("RfqError(uint16)", 0xA00E))) {
            _hit("rfq.reject.nativeTransferFailed");
        }
        if (reenter) actor.disarm();
        model.logNonce(address(actor), actorNonce);
        if (rfq.isNonceUsed(address(actor), actorNonce)) _fail(F_ADAPTER, "rfq: re-entrant cancelNonce landed");
        _checkNonce(taker, o.nonce);
    }

    function rfqTokenToPool(uint256 amtSeed, uint256 netSeed, uint256 mode)
        external
        action(F_ADAPTER, "rfqTokenToPool")
    {
        (ParnoteRfqRouter.TokenToNativeOrder memory o, ReferenceModel.Fill memory f) = _order(amtSeed, netSeed, mode);
        uint256 feeSel = (mode >> 40) % 4;
        uint256 poolFee = feeSel == 1 || feeSel == 3 ? 1 + (amtSeed >> 128) % o.nativeNetGwei : 0;
        if (poolFee > o.nativeNetGwei) poolFee = o.nativeNetGwei;
        address feeTo = feeSel == 1 ? FEE_SINK : address(0);
        f.poolFeeRecipientBad = feeSel == 3;
        ReferenceModel.Tx memory t = _tx(0, address(rfq), address(0), feeTo, o.nativeNetGwei, 0, poolFee);
        t.flags = uint8((mode >> 44) % 2);
        IParnotePool.TransactArgs memory a = _args(t);
        o.poolArgsHash = keccak256(abi.encode(a));
        bytes memory sig = _sig(f.badSig ? WRONG_KEY : TAKER_KEY, _orderDigest(o));
        // Tampered binding: the taker validly signed poolArgsHash, the filler submits other poolArgs.
        f.bindingBad = (mode >> 48) % 5 == 4;
        if (f.bindingBad) a.nf0 = (a.nf0 + 1) % R_BN254;
        (,, uint256 feeGwei) = model.rfqFeeMath(o.nativeNetGwei);
        uint256 value = (uint256(o.nativeNetGwei) + feeGwei) * GWEI + (f.wrongValue ? 1 : 0);
        _fundSelf(ETH, value);
        bytes memory exp = model.predictFill(f, true);
        if (exp.length == 0) exp = model.predictTransact(t, block.timestamp);
        uint256 prevHead = model.pool(0).head;
        (bool ok, bytes memory ret) =
            address(rfq).call{value: value}(abi.encodeCall(ParnoteRfqRouter.fillTokenToPool, (o, sig, "", a)));
        if (_expect(F_ADAPTER, "rfqTokenToPool", exp, ok, ret)) {
            uint256 newRoot = pEth.currentRoot();
            model.applyTokenToPool(taker, address(this), o.tokenAmount, o.nonce, t, newRoot);
            _checkInsert(t, prevHead, newRoot);
            _hit("rfq.tokenToPool");
            _hit(feeTo == address(0) ? "rfq.zeroFeeRecipient" : "rfq.nonZeroFeeRecipient");
        } else if (keccak256(exp) == keccak256(_err("RfqError(uint16)", 0xA00B))) {
            _hit("rfq.reject.poolArgsTampered");
        }
        _checkNonce(taker, o.nonce);
    }

    function _quote(uint256 amtSeed, uint256 netSeed, uint256 mode)
        internal
        returns (ParnoteRfqRouter.NativeToTokenQuote memory q, ReferenceModel.Fill memory f, address recipient)
    {
        q.maker = maker;
        q.taker = mode % 11 == 10 ? taker : address(0);
        q.token = address(token);
        q.tokenAmount = 1 + amtSeed % 1e24;
        q.nativeNetGwei = uint64(1 + netSeed % 5e9);
        q.deadline = uint64(mode % 13 == 12 ? block.timestamp - 1 : block.timestamp + 600);
        q.nonce = _nextRfqNonce(mode >> 4);
        q.integratorId = uint32(mode >> 32);
        recipient = (mode >> 40) % 6 == 5 ? maker : RFQ_RECIP;
        f.expired = mode % 13 == 12;
        f.badFiller = mode % 11 == 10;
        f.badRecipient = recipient == maker;
        f.signer = maker;
        f.nonce = q.nonce;
        f.badSig = mode % 17 == 16;
        _mintTo(TOK, maker, q.tokenAmount);
        _callAs(maker, address(token), abi.encodeCall(MockToken.approve, (address(rfq), q.tokenAmount)));
    }

    function rfqNativeToToken(uint256 amtSeed, uint256 netSeed, uint256 mode)
        external
        action(F_ADAPTER, "rfqNativeToToken")
    {
        (ParnoteRfqRouter.NativeToTokenQuote memory q, ReferenceModel.Fill memory f, address recipient) =
            _quote(amtSeed, netSeed, mode);
        f.wrongValue = mode % 19 == 18;
        bytes memory sig = _sig(f.badSig ? WRONG_KEY : MAKER_KEY, _quoteDigest(q));
        (,, uint256 feeGwei) = model.rfqFeeMath(q.nativeNetGwei);
        uint256 value = (uint256(q.nativeNetGwei) + feeGwei) * GWEI + (f.wrongValue ? 1 : 0);
        _fundSelf(ETH, value);
        bytes memory exp = model.predictFill(f, false);
        (bool ok, bytes memory ret) =
            address(rfq).call{value: value}(abi.encodeCall(ParnoteRfqRouter.fillNativeToToken, (q, sig, recipient)));
        if (_expect(F_ADAPTER, "rfqNativeToToken", exp, ok, ret)) {
            model.applyNativeToToken(maker, address(this), recipient, q.tokenAmount, q.nativeNetGwei, q.nonce);
            _hit("rfq.nativeToToken");
        }
        _checkNonce(maker, q.nonce);
    }

    function rfqPoolToToken(uint256 amtSeed, uint256 netSeed, uint256 mode)
        external
        action(F_ADAPTER, "rfqPoolToToken")
    {
        (ParnoteRfqRouter.NativeToTokenQuote memory q, ReferenceModel.Fill memory f, address recipient) =
            _quote(amtSeed, netSeed, mode);
        (,, uint256 feeGwei) = model.rfqFeeMath(q.nativeNetGwei);
        uint256 gross = uint256(q.nativeNetGwei) + feeGwei;
        uint256 feeSel = (mode >> 44) % 4;
        uint256 poolFee = feeSel == 1 || feeSel == 3 ? 1 + (amtSeed >> 128) % 1e6 : 0;
        address feeTo = feeSel == 1 ? FEE_SINK : address(0);
        f.poolFeeRecipientBad = feeSel == 3;
        _deposit(0, gross + poolFee, "rfqPoolToToken.liquidity");
        ReferenceModel.Tx memory t = _tx(0, address(0), address(rfq), feeTo, 0, gross, poolFee);
        t.flags = uint8(0x02 | ((mode >> 46) % 2));
        bytes32 digest = _quoteDigest(q);
        IParnotePool.TransactArgs memory a = _args(t);
        a.adapterDataHash = keccak256(abi.encode(POOL_TO_TOKEN_TAG, digest, recipient));
        // Tampered binding: a valid maker signature, but adapterDataHash binds another recipient.
        f.bindingBad = (mode >> 48) % 5 == 4;
        if (f.bindingBad) a.adapterDataHash = keccak256(abi.encode(POOL_TO_TOKEN_TAG, digest, STRANGER));
        bytes memory sig = _sig(f.badSig ? WRONG_KEY : MAKER_KEY, digest);
        bytes memory exp = model.predictFill(f, false);
        if (exp.length == 0) exp = model.predictTransact(t, block.timestamp);
        uint256 prevHead = model.pool(0).head;
        (bool ok, bytes memory ret) =
            address(rfq).call(abi.encodeCall(ParnoteRfqRouter.fillPoolToToken, (q, sig, recipient, a)));
        if (_expect(F_ADAPTER, "rfqPoolToToken", exp, ok, ret)) {
            uint256 newRoot = pEth.currentRoot();
            model.applyPoolToToken(maker, recipient, q.tokenAmount, q.nativeNetGwei, q.nonce, t, newRoot);
            _checkInsert(t, prevHead, newRoot);
            _hit("rfq.poolToToken");
            _hit(feeTo == address(0) ? "rfq.zeroFeeRecipient" : "rfq.nonZeroFeeRecipient");
        } else if (keccak256(exp) == keccak256(_err("RfqError(uint16)", 0xA00B))) {
            _hit("rfq.reject.adapterDataTampered");
        }
        _checkNonce(maker, q.nonce);
    }

    function rfqCancelNonce(uint256 signerSel, uint256 nonceSeed) external action(F_ADAPTER, "rfqCancelNonce") {
        address signer = signerSel % 2 == 0 ? taker : maker;
        uint256 nonce = nonceSeed % 3 == 0 ? _rfqNonce + 1 : (_rfqNonce == 0 ? 1 : 1 + nonceSeed % _rfqNonce);
        bytes memory exp = model.predictCancelNonce(signer, nonce);
        (bool ok, bytes memory ret) =
            _callAs(signer, address(rfq), abi.encodeCall(ParnoteRfqRouter.cancelNonce, (nonce)));
        if (_expect(F_ADAPTER, "rfqCancelNonce", exp, ok, ret)) {
            model.useNonce(signer, nonce);
            _hit("rfq.cancelNonce");
        }
        _checkNonce(signer, nonce);
    }

    function rfqSweep() external action(F_ADAPTER, "rfqSweep") {
        bytes memory exp = model.predictRfqSweep();
        (bool ok, bytes memory ret) = address(rfq).call(abi.encodeCall(ParnoteRfqRouter.sweepDeployerFee, ()));
        if (_expect(F_ADAPTER, "rfqSweep", exp, ok, ret)) {
            model.applyRfqSweep();
            _hit("rfq.sweep");
        }
    }

    function _checkNonce(address signer, uint256 nonce) internal {
        model.logNonce(signer, nonce);
        if (rfq.isNonceUsed(signer, nonce) != model.nonceUsed(signer, nonce)) {
            _fail(F_ADAPTER, "rfq: nonce bitmap differs from the model");
        }
    }

    // ============================================================ LUSD redeem adapter
    function _redeemDigest(ParnoteRedeemAdapter.RedeemIntent memory it) internal view returns (bytes32) {
        bytes32 dom = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256("ParnoteRedeemAdapter"), keccak256("1"), block.chainid, address(redeem)
            )
        );
        bytes32 sh = keccak256(
            abi.encode(
                REDEEM_TYPEHASH,
                it.owner,
                it.refundRecipient,
                it.lusdIn,
                it.ethToPool,
                it.ethTransactHash,
                it.maxFeePct,
                it.deadline
            )
        );
        return keccak256(abi.encodePacked(hex"1901", dom, sh));
    }

    /// @notice Liquity redemption into P[ETH]: a fully redeemed trove, optionally followed by
    /// a cancelled partial (MIN_NET_DEBT truncation, unburned LUSD refunded), relayed by an
    /// EOA or by the re-entrant actor (surplus callback re-enters the adapter). Negative
    /// selectors: a Liquity core refund recipient (0x9002), ethArgs other than the signed
    /// ethTransactHash (0x9004), and a truncated partial with refundRecipient == 0 (0x9005).
    function redeemToPool(uint256 xSeed, uint256 mode) external action(F_ADAPTER, "redeemToPool") {
        ReferenceModel.Redeem memory r;
        uint256 x = 1e18 + xSeed % 5000e18;
        uint256 sel = (mode >> 12) % 6;
        bool partialTrove = mode % 3 == 1 || sel == 3;
        uint256 y = partialTrove ? 1e18 + (xSeed >> 128) % 100e18 : 0;
        MockTroveManager tmm = MockTroveManager(TM_A);
        tmm.clearTroves();
        (uint256 total, uint256 net) = model.redemptionEth(x, PRICE, REDEMPTION_RATE);
        tmm.addTrove(200e18 + x, total + 1 ether);
        if (partialTrove) tmm.addTrove(10_000e18, 50 ether);
        hevm.deal(AP_A, AP_A.balance + total);
        model.inject(ETH, AP_A, total);
        r.owner_ = owner;
        r.refundTo = partialTrove || mode % 5 == 0 ? REFUND_TO : address(0);
        if (sel == 1 || sel == 2) {
            r.refundTo = sel == 1 ? SP_A : BO_A;
            r.forbiddenRefund = true;
        } else if (sel == 3) {
            r.refundTo = address(0);
            r.incomplete = true;
        }
        r.hashTampered = sel == 4;
        r.activePool = AP_A;
        r.lusdIn = x + y;
        r.burned = x;
        r.ethReceived = net;
        r.expired = mode % 11 == 10;
        r.badSig = mode % 13 == 12;
        r.insufficient = mode % 7 == 6;
        uint256 slack = (xSeed >> 64) % 1000;
        uint256 netGwei = net / GWEI;
        r.ethToPool = r.insufficient ? (netGwei + 1) * GWEI : (netGwei > slack ? netGwei - slack : netGwei) * GWEI;
        _mintTo(LUSD_ASSET, owner, r.lusdIn);
        _callAs(owner, LUSD_A, abi.encodeCall(MockLUSD.approve, (address(redeem), r.lusdIn)));
        ReferenceModel.Tx memory t = _tx(0, address(redeem), address(0), address(0), r.ethToPool / GWEI, 0, 0);
        IParnotePool.TransactArgs memory a = _args(t);
        ParnoteRedeemAdapter.RedeemIntent memory it = ParnoteRedeemAdapter.RedeemIntent({
            owner: owner,
            refundRecipient: r.refundTo,
            lusdIn: r.lusdIn,
            ethToPool: r.ethToPool,
            ethTransactHash: keccak256(abi.encode(a)),
            maxFeePct: 1e16,
            deadline: r.expired ? block.timestamp - 1 : block.timestamp + 600
        });
        (uint8 v, bytes32 rr, bytes32 ss) = hevm.sign(r.badSig ? WRONG_KEY : OWNER_KEY, _redeemDigest(it));
        if (r.hashTampered) a.nf0 = (a.nf0 + 1) % R_BN254;
        ParnoteRedeemAdapter.Sig memory noPermit;
        ParnoteRedeemAdapter.RedeemHints memory hints;
        bytes memory data = abi.encodeCall(
            ParnoteRedeemAdapter.redeemToPool, (it, ParnoteRedeemAdapter.Sig(v, rr, ss), noPermit, hints, a)
        );
        bool viaActor = (mode >> 8) % 3 == 0;
        r.relayer = viaActor ? address(actor) : RELAYER;
        bool ok;
        bytes memory ret;
        uint256 before = actor.attempts();
        bytes memory exp = model.predictRedeem(r, t, block.timestamp);
        uint256 prevHead = model.pool(0).head;
        if (viaActor) {
            actor.arm(address(redeem), data);
            (ok, ret) = actor.execute(address(redeem), data);
            actor.disarm();
        } else {
            (ok, ret) = _callAs(RELAYER, address(redeem), data);
        }
        if (_expect(F_ADAPTER, "redeemToPool", exp, ok, ret)) {
            uint256 newRoot = pEth.currentRoot();
            model.applyRedeem(r, t, newRoot);
            _checkInsert(t, prevHead, newRoot);
            _hit("redeem.toPool");
            if (y != 0) _hit("redeem.lusdRefund");
            if (viaActor) {
                _checkReentry(before, F_ADAPTER, _err("RedeemError(uint16)", 0x9009), "redeem.reentryBlocked");
            }
        } else if (keccak256(exp) == keccak256(_err("RedeemError(uint16)", 0x9002))) {
            _hit("redeem.reject.forbiddenRefund");
        } else if (keccak256(exp) == keccak256(_err("RedeemError(uint16)", 0x9004))) {
            _hit("redeem.reject.txHashTampered");
        } else if (keccak256(exp) == keccak256(_err("RedeemError(uint16)", 0x9005))) {
            _hit("redeem.reject.incomplete");
        }
    }

    // ============================================================ griefers and time
    function _griefTarget(uint256 sel) internal view returns (address) {
        sel = sel % 9;
        if (sel < 2) return _poolAddr(sel);
        if (sel < 6) return _escAddr(sel - 2);
        if (sel == 6) return address(bondReg);
        if (sel == 7) return address(rfq);
        return address(redeem);
    }

    /// @notice Force-sends ETH (SELFDESTRUCT, no receive hook) to any protocol contract.
    function griefEth(uint256 sel, uint256 amtSeed) external action(F_SOLVENCY, "griefEth") {
        address target = _griefTarget(sel);
        uint256 amt = 1 + amtSeed % 1e18;
        _fundSelf(ETH, amt);
        new ForceSender{value: amt}(payable(target));
        model.grief(ETH, address(this), target, amt);
        _hit("grief.eth");
    }

    /// @notice Transfers LUSD directly to any protocol contract.
    function griefLusd(uint256 sel, uint256 amtSeed) external action(F_SOLVENCY, "griefLusd") {
        address target = _griefTarget(sel);
        uint256 amt = 1 + amtSeed % 1e21;
        _fundSelf(LUSD_ASSET, amt);
        if (!lusd.transfer(target, amt)) _fail(F_SOLVENCY, "grief: LUSD transfer failed");
        model.grief(LUSD_ASSET, address(this), target, amt);
        _hit("grief.lusd");
    }

    /// @notice A plain ETH transfer outside the expected window must be refused with the typed error.
    function griefDirectEth(uint256 sel, uint256 amtSeed) external action(F_SOLVENCY, "griefDirectEth") {
        address target = _griefTarget(sel);
        uint256 amt = 1 + amtSeed % 1e18;
        _fundSelf(ETH, amt);
        bytes memory exp;
        if (target == address(escSecpEth)) exp = _escErr(0, 0x13);
        else if (target == address(escEdEth)) exp = _escErr(2, 0x13);
        else if (target == address(bondReg)) exp = abi.encodeWithSignature("BondError(uint16)", uint16(0x1013));
        else if (target == address(rfq)) exp = abi.encodeWithSignature("RfqError(uint16)", uint16(0xA00D));
        else if (target == address(redeem)) exp = abi.encodeWithSignature("RedeemError(uint16)", uint16(0x9007));
        (bool ok, bytes memory ret) = target.call{value: amt}("");
        if (ok) {
            _fail(F_SOLVENCY, "grief: direct ETH transfer accepted");
        } else if (keccak256(ret) != keccak256(exp)) {
            _fail(F_SOLVENCY, "grief: direct ETH transfer: wrong revert data");
        } else {
            _hit("grief.directEthRejected");
        }
    }

    function warpBy(uint256 dt) external action(F_SOLVENCY, "warpBy") {
        _warpTo(block.timestamp + 1 + dt % 3 days);
    }

    function warpLong(uint256 dt) external action(F_SOLVENCY, "warpLong") {
        _warpTo(block.timestamp + 1 days + dt % 60 days);
        _hit("time.warpLong");
    }

    /// @notice Moves time to an exact boundary (t - 1, t, t + 1) of a live swap, bond or the TVL ramp.
    function warpEdge(uint256 sel, uint256 seed, uint256 edge) external action(F_SOLVENCY, "warpEdge") {
        sel = sel % 8;
        uint256 target;
        if (sel < 5) {
            uint256 k = seed % 4;
            (bool found, bytes32 h) = _pick(k, seed >> 8, 0x7F, 0);
            if (found) {
                ReferenceModel.SwapM memory w = model.swap(h);
                if (sel == 0) target = w.t0;
                else if (sel == 1) target = w.tReady;
                else if (sel == 2) target = w.tcd;
                else if (sel == 3) target = w.tEnd + (k >= 2 ? 0 : 3600);
                else target = w.settledAt == 0 ? 0 : w.settledAt + 2_592_000;
            }
        } else if (sel == 5) {
            (bool found, bytes32 id) = _pickBond(seed, 3);
            if (found && model.bond(id).state == 3) target = uint256(model.bond(id).unlockAt) + model.bondDelay();
        } else {
            target = model.pool(sel % 2).deployTs + 7_776_000;
        }
        if (target != 0 && target + (edge % 3) > block.timestamp + 1) {
            _warpTo(target + (edge % 3) - 1);
            _hit("time.warpEdge");
        }
    }

    // ============================================================ checks
    /// @dev Step-level differential check after every action.
    function _checkStep() internal {
        (bool ok, string memory why) = checkBalances();
        if (!ok) _fail(F_SOLVENCY, why);
        (ok, why) = checkPoolScalars();
        if (!ok) _fail(F_NULLIFIER, why);
        (ok, why) = checkTvl();
        if (!ok) _fail(F_TVL, why);
        (ok, why) = checkEscrowScalars();
        if (!ok) _fail(F_ESCROW, why);
        if (bondReg.totalBondedGwei() != model.totalBonded()) {
            _fail(F_BOND, "bond: totalBondedGwei differs from the model");
        }
        (ok, why) = checkAdapterFunds();
        if (!ok) _fail(F_ADAPTER, why);
    }

    function _lusdBal(address a) internal view returns (uint256) {
        return lusd.balanceOf(a);
    }

    /// @notice Exact ETH, LUSD and token balance of every tracked address and exact conservation.
    function checkBalances() public view returns (bool, string memory) {
        ReferenceModel m = model;
        uint256 n = m.trackedCount();
        uint256 sumEth;
        uint256 sumLusd;
        uint256 sumTok;
        for (uint256 i; i < n; ++i) {
            address a = m.trackedAt(i);
            uint256 e = a.balance;
            uint256 l = _lusdBal(a);
            uint256 t = token.balanceOfMap(a);
            if (e != m.bal(ETH, a)) return (false, "solvency: ETH balance differs from the model");
            if (l != m.bal(LUSD_ASSET, a)) return (false, "solvency: LUSD balance differs from the model");
            if (t != m.bal(TOK, a)) return (false, "solvency: token balance differs from the model");
            sumEth += e;
            sumLusd += l;
            sumTok += t;
        }
        if (sumEth != m.supply(ETH)) return (false, "conservation: ETH not conserved");
        if (sumLusd != m.supply(LUSD_ASSET) || lusd.totalSupply() != sumLusd) {
            return (false, "conservation: LUSD not conserved");
        }
        if (sumTok != m.supply(TOK)) return (false, "conservation: token not conserved");
        return (true, "");
    }

    /// @notice Each pool holds exactly tracked TVL plus griefer dust; each escrow exactly its
    /// live vaults plus accrued fee plus dust; the bond exactly total bonded plus dust.
    function checkBacking() public view returns (bool, string memory) {
        ReferenceModel m = model;
        for (uint256 p; p < 2; ++p) {
            address a = _poolAddr(p);
            uint256 asset = p == 0 ? ETH : LUSD_ASSET;
            uint256 live = p == 0 ? a.balance : _lusdBal(a);
            if (live != m.pool(p).tvl * GWEI + m.dust(asset, a)) return (false, "solvency: pool backing not exact");
            if (live < uint256(IParnotePool(a).trackedTvlGwei()) * GWEI) return (false, "solvency: pool insolvent");
        }
        for (uint256 k; k < 4; ++k) {
            address a = _escAddr(k);
            uint256 asset = k % 2 == 0 ? ETH : LUSD_ASSET;
            uint256 live = asset == ETH ? a.balance : _lusdBal(a);
            ReferenceModel.EscM memory e = m.esc(k);
            if (live != e.held * GWEI + e.accrued + m.dust(asset, a)) {
                return (false, "solvency: escrow backing not exact");
            }
        }
        if (address(bondReg).balance != m.totalBonded() * GWEI + m.dust(ETH, address(bondReg))) {
            return (false, "solvency: bond backing not exact");
        }
        return (true, "");
    }

    /// @notice Pool scalar state: next leaf index, ring head, current root and sync accumulator.
    function checkPoolScalars() public view returns (bool, string memory) {
        for (uint256 p; p < 2; ++p) {
            IParnotePool pl = IParnotePool(_poolAddr(p));
            ReferenceModel.PoolM memory m = model.pool(p);
            if (pl.nextLeafIndex() != m.next || pl.rootHead() != m.head) return (false, "pool: leaf index or head");
            if (pl.currentRoot() != model.ring(p, m.head)) return (false, "pool: current root");
            if (pl.syncAccumulator() != m.acc) return (false, "pool: sync accumulator");
        }
        return (true, "");
    }

    /// @notice Tracked TVL, cap formula and the cap bound (deposits only ever raise TVL up to the cap).
    function checkTvl() public view returns (bool, string memory) {
        for (uint256 p; p < 2; ++p) {
            IParnotePool pl = IParnotePool(_poolAddr(p));
            uint256 cap = model.capAt(p, block.timestamp);
            if (pl.trackedTvlGwei() != model.pool(p).tvl) return (false, "tvl: tracked TVL differs from the model");
            if (pl.tvlCapGwei() != cap) return (false, "tvl: cap differs from the ramp formula");
            if (pl.trackedTvlGwei() > cap) return (false, "tvl: tracked TVL above the active cap");
            if (pl.deployTs() != model.pool(p).deployTs) return (false, "tvl: deploy timestamp");
        }
        return (true, "");
    }

    function checkEscrowScalars() public view returns (bool, string memory) {
        for (uint256 k; k < 4; ++k) {
            ReferenceModel.EscM memory e = model.esc(k);
            if (ParnoteEscrowSecp256k1(payable(_escAddr(k))).accruedDeployerFeeWei() != e.accrued) {
                return (false, "escrow: accrued deployer fee differs from the model");
            }
            if (e.accrued + e.swept != e.feesTotal) return (false, "escrow: fee not conserved");
        }
        return (true, "");
    }

    /// @notice Every recorded nullifier is still spent and every written ring slot still holds its root.
    function checkNullifiers() public view returns (bool, string memory) {
        for (uint256 p; p < 2; ++p) {
            IParnotePool pl = IParnotePool(_poolAddr(p));
            uint256 n = model.spentCount(p);
            for (uint256 i; i < n; ++i) {
                if (!pl.nullifierSpent(model.spentAt(p, i))) {
                    return (false, "nullifier: a spent nullifier was unspent");
                }
            }
            uint256 written = model.pool(p).inserts + 1;
            if (written > 4096) written = 4096;
            for (uint256 s; s < written; ++s) {
                if (pl.roots(s) != model.ring(p, s)) {
                    return (false, "nullifier: root ring slot differs from the model");
                }
            }
        }
        return checkPoolScalars();
    }

    /// @notice Every swap matches the model, closed swaps hold nothing, Ready was only ever
    /// entered without a cancel consent, and fee accounting is exact.
    function checkEscrows() public view returns (bool, string memory) {
        for (uint256 k; k < 4; ++k) {
            ParnoteEscrowSecp256k1 e = ParnoteEscrowSecp256k1(payable(_escAddr(k)));
            uint256 n = model.swapCount(k);
            for (uint256 i; i < n; ++i) {
                bytes32 h = model.swapAt(k, i);
                (uint8 st, uint8 fl, uint40 tcd, uint40 settledAt, bytes32 secret) = e.getSwap(h);
                ReferenceModel.SwapM memory w = model.swap(h);
                if (st != w.status || fl != w.flags || tcd != w.tcd || settledAt != w.settledAt || secret != w.secret) {
                    return (false, "escrow: swap word differs from the model");
                }
                if (w.closed && (st != 0 || fl != 0 || secret != 0)) return (false, "escrow: closed swap not empty");
                if (st >= 2 && (w.flagsAtReady & 0x0C) != 0) {
                    return (false, "escrow: Ready entered after a cancel consent");
                }
                if (st == 3 && secret != _secretFor(k, true, true)) return (false, "escrow: claim secret");
                if (_rawSwapWord(k, h) != model.swapWord(h)) {
                    return (false, "escrow: raw swap-core word differs from the model");
                }
                if (e.termsHashOf(_terms[h]) != h) return (false, "escrow: termsHashOf differs from the model");
                (uint64 feeGwei, uint64 vaultGwei) = e.quote(_terms[h]);
                if (feeGwei != w.fee || vaultGwei != w.vault) return (false, "escrow: quote differs from the model");
                if (w.undisbursed && (fl & 0x01) != 0) return (false, "escrow: failed stipend push marked disbursed");
            }
        }
        (bool ok, string memory why) = checkEscrowScalars();
        if (!ok) return (ok, why);
        if (
            deployerFeeRecipient.balance != model.esc(0).swept + model.esc(2).swept + model.rfqSwept()
                || _lusdBal(deployerFeeRecipient) != model.esc(1).swept + model.esc(3).swept
        ) return (false, "escrow: swept fees do not match the fee recipient balance");
        return (true, "");
    }

    /// @notice Every bond matches the model and the total equals the sum over Active and Unlocking bonds.
    function checkBonds() public view returns (bool, string memory) {
        uint256 n = model.bondCount();
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            bytes32 id = model.bondAt(i);
            ReferenceModel.BondM memory b = model.bond(id);
            (
                uint8 st,
                uint64 bonded,
                address cold,
                bytes32 hot,
                bytes32 onion,
                uint64 mask,
                uint64 rev,
                uint40 fundedAt,
                uint40 unlockAt,
                uint40 updatedAt
            ) = bondReg.getBond(id);
            if (st != b.state || bonded != b.bonded || cold != b.cold || hot != b.hot) {
                return (false, "bond: record differs from the model");
            }
            if (onion != b.onion || mask != b.mask || rev != b.rev) {
                return (false, "bond: descriptor differs from the model");
            }
            if (fundedAt != b.fundedAt || unlockAt != b.unlockAt || updatedAt != b.updatedAt) {
                return (false, "bond: timestamps differ from the model");
            }
            if (st == 2 || st == 3) sum += bonded;
            if (st == 3 && bondReg.withdrawableAt(id) != uint256(unlockAt) + model.bondDelay()) {
                return (false, "bond: withdrawableAt differs from the unbonding delay");
            }
        }
        if (bondReg.totalBondedGwei() != sum || sum != model.totalBonded()) return (false, "bond: total bonded");
        if (bondReg.unbondingDelayS() != model.bondDelay()) return (false, "bond: unbonding delay");
        return (true, "");
    }

    /// @notice Global adapter check: no retained funds (below) and the full RFQ nonce history,
    /// every (signer, nonce) pair ever submitted or probed, equals the on-chain bitmap.
    function checkAdapters() public view returns (bool, string memory) {
        (bool ok, string memory why) = checkAdapterFunds();
        if (!ok) return (ok, why);
        ReferenceModel m = model;
        uint256 n = m.nonceLogCount();
        for (uint256 i; i < n; ++i) {
            (address signer, uint256 nonce) = m.nonceLogAt(i);
            if (rfq.isNonceUsed(signer, nonce) != m.nonceUsed(signer, nonce)) {
                return (false, "adapter: RFQ nonce history differs from the model");
            }
        }
        return (true, "");
    }

    /// @notice The redeem adapter and the RFQ router never retain user funds and re-entry never
    /// lands (checked after every action; each RFQ action also checks its own nonce).
    function checkAdapterFunds() public view returns (bool, string memory) {
        ReferenceModel m = model;
        address ra = address(redeem);
        if (ra.balance != m.dust(ETH, ra) || _lusdBal(ra) != m.dust(LUSD_ASSET, ra)) {
            return (false, "adapter: redeem adapter retains funds");
        }
        address qa = address(rfq);
        if (qa.balance != m.rfqAccrued() + m.dust(ETH, qa)) return (false, "adapter: RFQ router native balance");
        if (rfq.accruedDeployerFeeWei() != m.rfqAccrued()) return (false, "adapter: RFQ accrued fee");
        if (token.balanceOfMap(qa) != 0 || _lusdBal(qa) != m.dust(LUSD_ASSET, qa)) {
            return (false, "adapter: RFQ router retains tokens");
        }
        if (actor.successes() != 0) return (false, "adapter: a re-entrant call landed");
        return (true, "");
    }
}
