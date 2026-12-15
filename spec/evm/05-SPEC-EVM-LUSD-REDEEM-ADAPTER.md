# 05 - EVM LUSD Redemption Adapter Specification (ParnoteRedeemAdapter.sol)

- **Status:** DRAFT (Ethereum L1 optional exit module, pre-freeze audit input)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/ParnoteRedeemAdapter.sol` (immutable, stateless, zero storage, no owner, no pause)
- **Target:** Ethereum Mainnet (`1`) and Sepolia (`11155111`, against mock Liquity contracts). NOT deployed on Base L2.
- **Depends on:** `ParnotePool` (`P[ETH]`, `01-SPEC-EVM-POOL.md`), `LUSD` (`0x5f98805A4E8be255a32880FDeC7F6728C6568bA0`), Liquity v1 `TroveManager` (`0xA39739EF8b0231DbFA0DcdA07d7e29faAbCf4bb2`), Liquity v1 `ActivePool` (`0xDf9Eb223bAFBE5c5271415C75aeCD68C21fE3D7F`).

---

## 1. Scope and Purpose

`ParnoteRedeemAdapter` provides a trustless, maker-free, zero-public-ETH exit path from `P[LUSD]` back into `P[ETH]` on Ethereum L1 using Liquity v1's stateless `TroveManager.redeemCollateral(...)`:

1. A user holding shielded `LUSD` in `P[LUSD]` withdraws `lusdIn` to a fresh ephemeral EOA (`owner`) via a normal relayed `ParnotePoolLUSD.transact(...)` (fee paid in `LUSD`).
2. Off-chain, `owner` signs:
   - an EIP-2612 `LUSD.permit` authorizing `ParnoteRedeemAdapter` to spend `lusdIn`,
   - an EIP-712 `RedeemIntent` binding `(owner, lusdIn, ethToPool, ethTransactHash, maxFeePct, deadline)`, and
   - a pre-generated `P[ETH]` Groth16 deposit proof with `publicIn = ethToPool / 10^9` and `depositor = address(ParnoteRedeemAdapter)`.
3. Any relayer submits `redeemToPool(...)` on Ethereum L1, paying L1 gas and supplying live unsigned Liquity redemption hints (`first`, `upper`, `lower`, `partialNICR`, `maxIter`).
4. The adapter pulls `lusdIn` from `owner`, calls `TroveManager.redeemCollateral(...)`, refunds any `unburned` LUSD (if Liquity v1 `MIN_NET_DEBT` truncation occurs while `ethReceived >= ethToPool`) to `intent.refundRecipient` so `LUSD.balanceOf(address(this)) == lusdBalBefore`, deposits exact `ethToPool` wei into `P[ETH]`, and sends the remaining ETH surplus (`ethReceived - ethToPool`) to `msg.sender` as the relayer's fee.

**No minting adapter:** Liquity v1 minting (`openTrove`) is inherently stateful (creates ongoing debt with liquidation and redemption risk) and MUST NEVER be exposed through a shared adapter contract.

---

## 2. Contract Properties and Security Invariants

1. **Zero persistent storage & single-use proof:** No storage slots. Every `P[ETH].transact(ethArgs)` call unconditionally spends two unique nullifiers (`nf0`, `nf1`) in `P[ETH].nullifierSpent` (replaying the same `ethArgs` reverts `0x500D`), and `P[ETH]` rule A-2 binds `depositor = address(ParnoteRedeemAdapter)` in `ext_hash`, so an executed `RedeemIntent` can never be replayed even if `owner` later receives more LUSD.
2. **EIP-1153 transient locks:** Slot `0` is the reentrancy lock (`tstore(0, 1)` on entry, reverting `0x9009` if already `1`; `tstore(0, 0)` on normal exit). Slot `1` is `EXPECT_ACTIVE_POOL` (`1` only across Step 9 `redeemCollateral`).
3. **One-way coupling:** Neither `P[ETH]`, `P[LUSD]`, `ParnoteBond`, nor any escrow knows `ParnoteRedeemAdapter` exists.
4. **Strict `receive()`:** Reverts `0x9007` unless `msg.sender == ACTIVE_POOL && tload(1) == 1`.
5. **No stranded LUSD:** `LUSD` is never withdrawn directly from `P[LUSD]` to the adapter (which would allow anyone to front-run and strand funds). Withdrawal always lands on the user's ephemeral `owner` EOA first and is pulled only under `owner`'s EIP-712 `RedeemIntent`.
6. **Delta-exact LUSD & Liquity `MIN_NET_DEBT` truncation handling:** Pre-existing LUSD/ETH donations never brick the adapter (all accounting uses `lusdBalBefore` / `ethBalBefore` deltas). If Liquity v1 `MIN_NET_DEBT` (`1,800 LUSD`) partial truncation leaves `unburned = LUSD.balanceOf(address(this)) - lusdBalBefore > 0`, the adapter either reverts `0x9005` (if `intent.refundRecipient == address(0)` or `ethReceived < intent.ethToPool`) or refunds `unburned` to `intent.refundRecipient` (when `ethReceived >= intent.ethToPool`), preserving `LUSD.balanceOf(address(this)) == lusdBalBefore`.
7. **Forbidden opcodes/keywords:** `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`.

---

## 3. Immutables and EIP-712 Domain

Constructor parameters (immutable):
- `P_ETH` (`address`): `ParnotePool` (`P[ETH]`)
- `LUSD` (`address`): Liquity v1 `LUSDToken` (`0x5f98805A4E8be255a32880FDeC7F6728C6568bA0` on mainnet)
- `TROVE_MANAGER` (`address`): Liquity v1 `TroveManager` (`0xA39739EF8b0231DbFA0DcdA07d7e29faAbCf4bb2` on mainnet)
- `ACTIVE_POOL` (`address`): Liquity v1 `ActivePool` (`0xDf9Eb223bAFBE5c5271415C75aeCD68C21fE3D7F` on mainnet)

Constructor checks (revert `0x900A`): all four addresses non-zero with `code.length > 0` and pairwise distinct (`P_ETH` is none of `LUSD`, `TROVE_MANAGER`, `ACTIVE_POOL`), `TROVE_MANAGER.activePool() == ACTIVE_POOL` whenever that getter answers with a 32-byte word (Liquity v1 exposes it), `IERC20Metadata(LUSD).decimals() == 18`, and `if (block.chainid == 1)` require exact equality with the four canonical mainnet addresses above (mock addresses permitted only on Sepolia). Also caches Liquity's `STABILITY_POOL` and `BORROWER_OPERATIONS` from `LUSD` for `refundRecipient` validation.

EIP-712 domain separator (computed dynamically using `block.chainid` and `address(this)`, exposed via EIP-5267 `eip712Domain()`):
- `name = "ParnoteRedeemAdapter"`
- `version = "1"`
- `chainId = block.chainid`
- `verifyingContract = address(this)`

Typehash:
```text
REDEEM_INTENT_TYPEHASH = keccak256(
    "RedeemIntent(address owner,address refundRecipient,uint256 lusdIn,uint256 ethToPool,bytes32 ethTransactHash,uint256 maxFeePct,uint256 deadline)"
)
```

---

## 4. ABI and Error Codes

```solidity
interface IParnoteRedeemAdapter {
    error RedeemError(uint16 code);

    struct RedeemIntent {
        address owner;            // ephemeral EOA holding withdrawn LUSD
        address refundRecipient;  // optional recipient for unburned LUSD on MIN_NET_DEBT truncation (address(0) = require 100% burn)
        uint256 lusdIn;           // exact LUSD base units to pull (> 0)
        uint256 ethToPool;        // exact wei deposited into P[ETH] (> 0, multiple of 10^9)
        bytes32 ethTransactHash;  // keccak256(abi.encode(ethArgs))
        uint256 maxFeePct;        // Liquity _maxFeePercentage (1e18 scale, 0.005e18 <= maxFeePct <= 1e18)
        uint256 deadline;         // block.timestamp <= deadline
    }

    struct RedeemHints {
        address firstRedemptionHint;
        address upperPartialRedemptionHint;
        address lowerPartialRedemptionHint;
        uint256 partialRedemptionHintNICR;
        uint256 maxIterations;
    }

    struct Sig {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    event RedeemedToPool(
        address indexed owner,
        uint256 lusdBurned,
        uint256 ethToPool,
        uint256 relayerSurplusWei,
        address indexed relayer
    );

    function redeemToPool(
        RedeemIntent calldata intent,
        Sig calldata intentSig,
        Sig calldata permitSig,
        RedeemHints calldata hints,
        IParnotePool.TransactArgs calldata ethArgs
    ) external;
}
```

| Code | Name | Condition |
| :--- | :--- | :--- |
| `0x9001` | `Expired` | `block.timestamp > intent.deadline` |
| `0x9002` | `InvalidIntent` | `owner == address(0)` or `address(this)`, invalid `refundRecipient`, `lusdIn == 0`, `ethToPool == 0`, `ethToPool % 10^9 != 0`, `maxFeePct` outside `[0.005e18, 1e18]`, or `ethArgs` fails canonical deposit-only profile |
| `0x9003` | `InvalidSignature` | EIP-712 `ecrecover` is `address(0)`, does not match `intent.owner`, `v` not in `{27, 28}`, or `s > SECP_HALF_N` |
| `0x9004` | `TransactHashMismatch` | `keccak256(abi.encode(ethArgs)) != intent.ethTransactHash` |
| `0x9005` | `IncompleteRedemption` | Pull balance delta mismatch, or unburned LUSD remains with `refundRecipient == address(0)` |
| `0x9006` | `InsufficientEthReceived` | `ethReceived < intent.ethToPool` |
| `0x9007` | `UnexpectedEther` | `receive()` called by `msg.sender != ACTIVE_POOL` or outside `EXPECT_ACTIVE_POOL == 1` |
| `0x9008` | `RelayerPayoutFailed` | Surplus ETH transfer to `msg.sender` reverted |
| `0x9009` | `Reentrancy` | Transient lock already held |
| `0x900A` | `InvalidConfig` | Constructor check failed |

---

## 5. Execution Flow of `redeemToPool`

1. Acquire transient reentrancy lock (`tstore(0, 1)`, revert `0x9009` if set).
2. Validate `block.timestamp <= intent.deadline` (`0x9001`).
3. Validate (`0x9002`):
   - `intent.owner != address(0)` and `intent.owner != address(this)`;
   - if `intent.refundRecipient != address(0)`, it is not `LUSD`, `TROVE_MANAGER`, `STABILITY_POOL`, `BORROWER_OPERATIONS`, `P_ETH`, or `address(this)`;
   - `intent.lusdIn > 0`, `intent.ethToPool > 0`, `intent.ethToPool % 10^9 == 0`;
   - `0.005e18 <= intent.maxFeePct <= 1e18`;
   - canonical `P[ETH]` deposit-only profile: `uint256(ethArgs.publicIn) * 10^9 == intent.ethToPool`, `ethArgs.publicOut == 0`, `ethArgs.fee == 0`, `ethArgs.flags == 0`, `ethArgs.adapterDataHash == bytes32(0)`, `ethArgs.recipient == address(0)`.
4. Validate `keccak256(abi.encode(ethArgs)) == intent.ethTransactHash` (`0x9004`).
5. Verify EIP-712 signature `intentSig` over `intent`: require `intentSig.v in {27, 28}`, `uint256(intentSig.s) <= SECP_HALF_N`, `recovered != address(0)`, and `recovered == intent.owner` (`0x9003`).
6. If `permitSig.r != bytes32(0)`: execute `try ILUSD(LUSD).permit(intent.owner, address(this), intent.lusdIn, intent.deadline, permitSig.v, permitSig.r, permitSig.s) {} catch {}` (tolerant of front-run permit).
7. Record `lusdBalBefore = LUSD.balanceOf(address(this))` and pull `intent.lusdIn` via `SafeERC20.safeTransferFrom(LUSD, intent.owner, address(this), intent.lusdIn)`. Require `lusdBalAfterPull >= lusdBalBefore && lusdBalAfterPull - lusdBalBefore == intent.lusdIn` with `lusdBalAfterPull = LUSD.balanceOf(address(this))` (`0x9005`, never `Panic(0x11)` on a shrinking balance).
8. Record `ethBalBefore = address(this).balance`.
9. Set transient `EXPECT_ACTIVE_POOL = 1`, call `ITroveManager(TROVE_MANAGER).redeemCollateral(intent.lusdIn, hints.firstRedemptionHint, hints.upperPartialRedemptionHint, hints.lowerPartialRedemptionHint, hints.partialRedemptionHintNICR, hints.maxIterations, intent.maxFeePct)`, then clear `EXPECT_ACTIVE_POOL = 0`.
10. Compute `lusdBalAfter = LUSD.balanceOf(address(this))`. Require `lusdBalAfter >= lusdBalBefore && lusdBalAfter <= lusdBalBefore + intent.lusdIn` (`0x9005`). Let `unburned = lusdBalAfter - lusdBalBefore`. If `unburned > 0`: require `intent.refundRecipient != address(0)` (`0x9005`) and transfer `unburned` LUSD to `intent.refundRecipient` via `SafeERC20.safeTransfer`. Require `LUSD.balanceOf(address(this)) == lusdBalBefore` (`0x9005`).
11. Compute `ethReceived = address(this).balance - ethBalBefore`. Require `ethReceived >= intent.ethToPool` (`0x9006`).
12. Call `IParnotePool(P_ETH).transact{value: intent.ethToPool}(ethArgs)`.
13. Compute `surplus = ethReceived - intent.ethToPool`. If `surplus > 0`, push `surplus` wei to `msg.sender` with all gas (revert `0x9008` on failure).
14. Emit `RedeemedToPool(intent.owner, intent.lusdIn - unburned, intent.ethToPool, surplus, msg.sender)`.
15. Release transient reentrancy lock (`tstore(0, 0)`).

---

## 6. SDK Rules and Operational Notes

- **Short deadline:** Because `ethToPool` is fixed at signing while ETH/USD moves, the relayer holds a short free option on ETH price until `intent.deadline`. SDKs SHOULD set `deadline <= now + 600` (10 minutes).
- **Slippage & fee margin:** SDKs compute expected ETH output using Liquity's `HintHelpers.getRedemptionHints` + `TroveManager.getRedemptionRateWithDecay`, deduct Liquity's redemption fee (`>= 0.5%`), deduct estimated L1 gas (`~1.2M..1.6M` gas for redeem + `P[ETH]` deposit), and set `ethToPool` slightly below expected net output so relayers have an incentive to include promptly.
- **Zero-trust hints:** Hints are unsigned; a malicious relayer supplying bad hints causes Liquity or the adapter (`0x9005` / `0x9006`) to revert atomically without moving `owner`'s funds.
- **Permit parameters & ephemeral `owner`:** `LUSD.permit` MUST be signed with exact `value == intent.lusdIn` (never `type(uint256).max`), `spender == address(ParnoteRedeemAdapter)`, and `deadline == intent.deadline`. Never reuse `owner` across multiple intents, and never sign a replacement intent before the prior intent's `deadline` has passed or `owner`'s LUSD has moved.
- **Liquity `truncatedLUSDamount`:** SDKs MUST inspect `truncatedLUSDamount` returned by `HintHelpers.getRedemptionHints` so `lusdIn` aligns with Liquity's `MIN_NET_DEBT` (`1,800 LUSD`) boundary (and MAY set `refundRecipient` to recover any partial-redemption remainder).
- **Verification invariants (`RA-1`..`RA-10`):** Mainnet fork tests against live Liquity v1 `TroveManager` + `ParnotePool`, stale-hint revert (`0x9005`), `MIN_NET_DEBT` partial-truncation refund to `refundRecipient`, under-delivery revert (`0x9006`), front-run `permit` resilience, expired intent (`0x9001`), high-S / zero-address signature rejection (`0x9003`), unauthorized `receive()` revert (`0x9007`), reentrancy (`0x9009`), and zero-delta balance preservation (`lusdBalAfter == lusdBalBefore`, `ethBalAfter == ethBalBefore` even under pre-existing donations).
