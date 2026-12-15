# Parnote v2.3 EVM: `ParnoteEscrowSecp256k1.sol` Specification

- **Status:** DRAFT (EVM port, pre-freeze audit input)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/ParnoteEscrowSecp256k1.sol` (immutable, no proxy, no owner, no pause)
- **Targets:** Ethereum Mainnet (`1`), Sepolia (`11155111`), Base Mainnet (`8453`), Base Sepolia (`84532`), one shared bytecode
- **Depends on:** `ParnotePool` (`01-SPEC-EVM-POOL.md`), referred to below as `POOL`
- **Counter-assets:** `bitcoin:*` and `litecoin:*` through Taproot Key Handover (1-sided, Section 9); `solana:SOL`, `ethereum:ETH`, `base:ETH` through a second Parnote secp256k1 escrow (2-sided, Section 10)

## 1. Scope

The contract escrows native ETH for atomic swaps. One 32-byte secp256k1 scalar is revealed on `claim` (`u_b`) or on `refund` (`u_a`). The contract verifies `u * G == U` with one `ecrecover` call.

- **1-sided mode:** the revealed scalar is a Taproot key share. `claim(u_b)` hands Alice the BTC or LTC output; `refund(u_a)` hands it back to Bob.
- **2-sided mode:** the same scalar unlocks two Parnote escrows on two chains (EVM and Solana, or Ethereum and Base).

Entry and settlement work both unshielded (`openSwapPublic`, `settlePublic`) and shielded (`fundSwapFromPool`, `settleToPool`).

There is no `punish`. Alice has a non-expiring timeout `refund`, and a secretless fallback after `t_target_refund + 3_600`.

## 2. Constants

### 2.1 On-Chain

| Name | Value |
| :--- | :--- |
| `SECP_P` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F` |
| `SECP_N` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141` |
| `SECP_HALF_N` | `0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0` |
| `SECP_GX` | `0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798` |
| `SECP_GY` | `0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8` |
| `GWEI` | `1_000_000_000` wei |
| `SWAP_TERMS_LEN` | `356` bytes |
| `TERMS_TAG_EVM` | ASCII `parnote-secp-evm-v1` (19 bytes) |
| `INSTANCE_TAG_EVM` | ASCII `parnote-evm-instance-v1` (23 bytes) |
| `MIN_CLAIM_WINDOW_S` | `1_200` |
| `MIN_TARGET_REFUND_GAP_S` | `86_400` (24 h on-chain floor) |
| `SECRETLESS_REFUND_MARGIN_S` | `3_600` |
| `RETENTION_S` | `2_592_000` (30 days after `settled_at`) |
| `MAX_DEPLOYER_FEE_BPS` | `200` |
| `DEPLOYER_FEE_BPS` | compile-time constant in `0..=200`; canonical build `5` |
| `DEPLOYER_FEE_RECIPIENT` | compile-time constant address, identical on all chains |
| `STIPEND_PUSH_GAS` | `30_000` |
| `STIPEND_PUSH_MIN_GASLEFT` | `80_000` |
| `POOL` | constructor immutable; identical on all chains (Section 3.1) |
| Precompiles used | `0x01` (ecrecover), `0x02` (SHA-256) |

All times use `block.timestamp`. `block.number` and `tx.origin` are never read.

### 2.2 Off-Chain (SDK, Normative)

| Name | Value | Use |
| :--- | :--- | :--- |
| `SDK_TARGET_REFUND_GAP_POLICY_S` | `172_800` (48 h) | minimum gap in every quote (Sections 9.4, 10.3, 11.2) |
| `SDK_CLAIM_CUTOFF_S` / `SDK_CLAIM_RETRY_CUTOFF_S` | `600` / `120` | L1-hosted claim broadcast |
| `SDK_CLAIM_CUTOFF_BASE_S` | `5_400` | Base-hosted initial claim broadcast to the sequencer |
| `SDK_FORCE_ESCALATE_BASE_S` | `4_500` | latest moment to start L1 forced inclusion |
| `SDK_FORCE_INCLUDE_CUTOFF_BASE_S` | `3_600` | latest L1 block timestamp of the forced claim |
| `SDK_MIN_CLAIM_WINDOW_L1_S` | `1_800` (LTC), `3_600` (BTC and 2-sided) | default `claim_window`, escrow on L1 |
| `SDK_MIN_CLAIM_WINDOW_BASE_S` | `10_800` | default `claim_window`, escrow on Base |
| `SDK_REFUND_START_DELAY_S` | `60` | after `t_claim_deadline` at `finalized` |
| `SDK_MTP_FUTURE_MARGIN_S` | `7_200` | BTC and LTC median-time-past margin |
| `BASE_SEQ_WINDOW_S` | `54_000` | worst-case sequencer withholding (3,600 L1 blocks with >=20% missed-slot margin) |
| `BASE_MAX_SEQ_DRIFT_S` | `1_800` | worst-case L2 time minus L1 origin time (design bound) |
| `SOLANA_HALT_BUDGET_S` | `68_400` | 19 h, the longest historical halt |
| `ADAPTER_ID` | `"escrow-secp256k1"` | key derivation |
| Key-derivation roles | `5` (Alice), `6` (Bob) | Section 9.2 |
| `SECP_KEY_TAG`, `SECP_POK_TAG` | `parnote-secp-key-v1`, `parnote-secp-pok-v1` | unchanged from Solana |

## 3. Contract Properties

1. Immutable. No admin key, no pause, no upgrade path, no configurable parameter.
2. Forbidden in source and Yul: `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`.
3. Authorization is by `msg.sender` only. No signatures over messages are verified.
4. `claim`, `refund` and `refundSecretless` move no ETH and make no external call except the precompiles (Section 7.4).
5. The deployer fee is accrued in storage and swept separately. Settlement never calls `DEPLOYER_FEE_RECIPIENT` (Section 8).
6. Every amount is in gwei. Every wei transfer is `gwei * 10^9`.

### 3.1 Build and Deployment

- Compiler settings as in `01-SPEC-EVM-POOL.md` Section 4.1.
- Deployed with `CREATE2` through `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `SHA256("parnote-evm-escrow-secp-v1")`, constructor argument `POOL`. The pool address is identical on all chains, so the init code, the escrow address and the runtime bytecode (including the immutable) are identical too.
- Build-time assertions:
  - `DEPLOYER_FEE_BPS <= 200`;
  - `DEPLOYER_FEE_RECIPIENT != address(0)`;
  - `DEPLOYER_FEE_RECIPIENT` is not in `0x01..0xffff`, not an OP-Stack predeploy (`0x4200...` range), and not the pool, the escrow or the bond address.
- **Constructor self-test** (reverts `0x701A` on failure), which proves that the chain's `ecrecover` accepts a zero digest and both parities:
  - `mulBaseEq(1, 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf)` exercises the low-S branch (`v = 27`);
  - `mulBaseEq(2, 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF)` exercises the high-S branch (`v = 28`).
- **Pool check** (reverts `0x701A`): `POOL` is not in `0x00..0xffff`, is not the escrow itself and has code (`POOL.code.length != 0`).
- The constructor MUST NOT read `msg.sender`.

### 3.2 Instance Identifier

```text
EVM_INSTANCE_ID = SHA256("parnote-evm-instance-v1" || uint256_be(chainid) || escrow_address[20])     // 75-byte preimage
```

It replaces `escrow_program_id[32]` in every off-chain derivation of Section 9, and it identifies an EVM leg in `target_network_id` (Section 10.2). It is computed off chain.

## 4. `SwapTermsSecp256k1Evm` (356 Bytes, Big-Endian Integers)

Passed as `bytes calldata terms` of exactly 356 bytes to every function.

| Offset | Length | Field | Type | On-chain rule at opening |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `host_chain_id` | `u64` | MUST equal `block.chainid` at opening (`0x7008`) |
| `8` | `16` | `asset_chain_tag` | bytes | Non-empty printable ASCII (`0x21..=0x7E`) containing `:`, followed only by `0x00` bytes (`0x7002`) |
| `24` | `20` | `alice_refund_auth` | address | Not `address(0)`, `address(this)` or `POOL` (`0x7003`) |
| `44` | `20` | `bob_claim_auth` | address | Not `address(0)`, `address(this)` or `POOL` (`0x7003`) |
| `64` | `64` | `U_a` | `x[32] \|\| y[32]` | `1 <= x < SECP_P`, `y < SECP_P`, `y^2 == x^3 + 7 (mod SECP_P)` (`0x7004`) |
| `128` | `64` | `U_b` | `x[32] \|\| y[32]` | Same curve check; `U_b.x != U_a.x` (so `U_a != +/- U_b`) (`0x7004`) |
| `192` | `32` | `bob_refund_xonly` | bytes32 | `1 <= x < SECP_P`, `!= U_a.x`, `!= U_b.x` (`0x7005`) |
| `224` | `16` | `alice_salt` | bytes16 | none |
| `240` | `16` | `bob_salt` | bytes16 | none |
| `256` | `8` | `target_height_hint` | `u64` | none |
| `264` | `8` | `payout_gwei` | `u64` | `> 0` (`0x7006`) |
| `272` | `8` | `claim_stipend_gwei` | `u64` | any |
| `280` | `8` | `target_amount` | `u64` | `> 0` (`0x7006`) |
| `288` | `8` | `t0` | `u64` | `block.timestamp < t0 < t_ready_deadline` (`0x7007`) |
| `296` | `8` | `t_ready_deadline` | `u64` | see `t0` (`0x7007`) |
| `304` | `8` | `t_target_refund` | `u64` | `500_000_000 <= t <= 0xFFFFFFFF` and `uint256(t) >= uint256(t_ready_deadline) + uint256(claim_window) + 86_400` (`0x7007`) |
| `312` | `4` | `claim_window` | `u32` | `>= 1_200` (`0x7007`) |
| `316` | `4` | `target_min_conf` | `u32` | `>= 1` (`0x7008`) |
| `320` | `32` | `target_network_id` | bytes32 | non-zero (`0x7008`) |
| `352` | `4` | `integrator_id` | `u32` | none (`0` = none; opaque attribution bound in `terms_hash`) |

Derived values (widening all `uint64` additions to `uint256` before range checks so custom errors fire instead of Solidity `Panic(0x11)`):

```text
terms_hash     = SHA256("parnote-secp-evm-v1" || address(this)[20] || terms[356])   // 395-byte preimage
addr(U)        = address(uint160(uint256(keccak256(U.x || U.y))))
deployer_fee   = floor(uint256(payout_gwei) * DEPLOYER_FEE_BPS / 10_000)            // gwei
vault_required = uint256(payout_gwei) + deployer_fee + uint256(claim_stipend_gwei)  // MUST be <= 2^64 - 1 (0x7006)
```

Differences from the Solana 312-byte terms:

- `host_chain_id` (8 bytes) is carried inside `terms` and checked against `block.chainid` at opening (`openSwapPublic` and `fundSwapFromPool`), rather than hashed dynamically from `block.chainid` on every call. This blocks cross-chain replay at opening while ensuring that an already-open swap cannot be permanently stranded if a chain split changes `block.chainid` mid-swap.
- Keys are affine and are curve-checked on chain. The check costs about 100 gas, and `ecrecover` binds an address derived from both coordinates.
- Authorities are 20-byte addresses.
- Integers are big-endian.
- Amounts are in gwei.
- The SEC1 compressed form needed off chain is `(0x02 | (y & 1)) || x`.

`terms_hash` binds `host_chain_id` (inside `terms`) and `address(this)`. The same swap terms therefore cannot be replayed across L1, Base or any other deployment, and the tag differs from Solana's `parnote-secp-v02`.

## 5. Storage Layout

| Slot | Name | Type |
| ---: | :--- | :--- |
| `0` | `swapCore` | `mapping(bytes32 termsHash => uint256)` |
| `1` | `revealedSecret` | `mapping(bytes32 termsHash => bytes32)` |
| `2` | `accruedDeployerFeeWei` | `uint256` |

`swapCore` word:

| Bits | Field | Notes |
| :--- | :--- | :--- |
| `[0, 8)` | `status` | `0 None`, `1 Open`, `2 Ready`, `3 Claimed`, `4 Refunded`, `5 Cancelled` |
| `[8, 16)` | `flags` | `0x01 STIPEND_DISBURSED`, `0x02 VAULT_SETTLED`, `0x04 CANCEL_ALICE`, `0x08 CANCEL_BOB` |
| `[16, 56)` | `t_claim_deadline` | `uint40`; `0` until `setReady` |
| `[56, 96)` | `settled_at` | `uint40`; `0` until settlement |
| `[96, 256)` | reserved | zero |

Transient storage: slot `0` reentrancy lock, slot `1` `EXPECT_POOL` flag, slot `2` `POOL_RECEIVED_WEI`.

**Storage-light design.** The Solana program stores 448 bytes per swap. On EVM that would cost over 300k gas, so the contract stores one word plus the revealed scalar.

- The terms travel in calldata on every call and are authenticated by `terms_hash`.
- The full terms are emitted once in `SwapOpened`.
- The revealed scalar is written to storage as well as to a log. A counterparty can read it with `eth_call` or `eth_getStorageAt` from any node, without a log index.

Solana status codes map as `Open 0 -> 1`, `Ready 1 -> 2`, `Claimed 2 -> 3`, `Refunded 3 -> 4`, `Cancelled 5 -> 5`. `Unfunded` does not exist (Section 7.2).

## 6. ABI

```solidity
interface IParnoteEscrowSecp256k1 {
    error EscrowError(uint16 code);

    event SwapOpened(bytes32 indexed termsHash, address indexed aliceRefundAuth,
                     address indexed bobClaimAuth, bool fromPool, bytes terms);
    event SwapReady(bytes32 indexed termsHash, uint40 tClaimDeadline, bool stipendDisbursed);
    event SwapClaimed(bytes32 indexed termsHash, bytes32 secret);
    event SwapRefunded(bytes32 indexed termsHash, bytes32 secret);       // zero if secretless
    event SwapCancelConsent(bytes32 indexed termsHash, address indexed party);
    event SwapCancelled(bytes32 indexed termsHash);
    event SwapSettled(bytes32 indexed termsHash, uint8 status, address destination,
                      uint64 winnerGwei, uint64 deployerFeeGwei);        // destination 0 = pool
    event SwapClosed(bytes32 indexed termsHash);
    event DeployerFeeSwept(uint256 amountWei);

    function openSwapPublic(bytes calldata terms) external payable returns (bytes32 termsHash);
    function fundSwapFromPool(bytes calldata terms, IParnotePool.TransactArgs calldata args)
        external returns (bytes32 termsHash);
    function setReady(bytes calldata terms) external;
    function claim(bytes calldata terms, bytes32 uB) external;
    function refund(bytes calldata terms, bytes32 uA) external;
    function refundSecretless(bytes calldata terms) external;
    function cancelMutual(bytes calldata terms) external;
    function settlePublic(bytes calldata terms, address destination) external;
    function settleToPool(bytes calldata terms, IParnotePool.TransactArgs calldata args) external;
    function closeSettled(bytes calldata terms) external;
    function sweepDeployerFee() external;
    receive() external payable;

    function getSwap(bytes32 termsHash) external view
        returns (uint8 status, uint8 flags, uint40 tClaimDeadline, uint40 settledAt, bytes32 secret);
    function termsHashOf(bytes calldata terms) external view returns (bytes32);
    function quote(bytes calldata terms) external pure
        returns (uint64 deployerFeeGwei, uint64 vaultRequiredGwei);
    function mulBaseEq(bytes32 u, address expected) external view returns (bool);
    function accruedDeployerFeeWei() external view returns (uint256);
    function POOL() external view returns (address);
    function DEPLOYER_FEE_BPS() external view returns (uint16);
    function DEPLOYER_FEE_RECIPIENT() external view returns (address);
}
```

With `T = (uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes)`, the canonical signatures are:

`openSwapPublic(bytes)`, `fundSwapFromPool(bytes,T)`, `setReady(bytes)`, `claim(bytes,bytes32)`, `refund(bytes,bytes32)`, `refundSecretless(bytes)`, `cancelMutual(bytes)`, `settlePublic(bytes,address)`, `settleToPool(bytes,T)`, `closeSettled(bytes)`, `sweepDeployerFee()`, `getSwap(bytes32)`, `termsHashOf(bytes)`, `quote(bytes)`, `mulBaseEq(bytes32,address)`, `EscrowError(uint16)`.

Selectors and event topics are `keccak256` of these strings. They are generated and pinned in `vectors/evm_abi_v1.json` and are not hand-transcribed here.

### 6.1 Error Codes

| Code | Name | Code | Name |
| :--- | :--- | :--- | :--- |
| `0x7001` | `InvalidTermsLength` | `0x700E` | `InvalidSecret` |
| `0x7002` | `InvalidAssetChainTag` | `0x700F` | `ValueMismatch` |
| `0x7003` | `InvalidAuthority` | `0x7010` | `InvalidTransactArgs` |
| `0x7004` | `InvalidPoint` | `0x7011` | `ForbiddenAlias` |
| `0x7005` | `InvalidRefundXonly` | `0x7012` | `PoolReceiveMismatch` |
| `0x7006` | `InvalidAmounts` | `0x7013` | `UnexpectedEther` |
| `0x7007` | `InvalidTimelocks` | `0x7014` | `PayoutFailed` |
| `0x7008` | `InvalidTargetParams` | `0x7015` | `AlreadySettled` |
| `0x7009` | `SwapExists` | `0x7016` | `RetentionNotElapsed` |
| `0x700A` | `InvalidState` | `0x7017` | `Reentrancy` |
| `0x700B` | `Unauthorized` | `0x7018` | `InsufficientGas` |
| `0x700C` | `TooEarly` | `0x7019` | `NothingToSweep` |
| `0x700D` | `TooLate` | `0x701A` | `SelfTestFailed` |

`0x7026` is reserved (Solana `RestartDetected`, removed by `SECP-D15`) and is never returned.

## 7. Functions

Every function except the views and `receive` takes the reentrancy lock (`tstore(0, 1)`, reverting `0x7017` if already `1`) on entry and clears it (`tstore(0, 0)`) on normal exit so multiple calls in the same transaction succeed. Every function except `sweepDeployerFee`, `getSwap`, `mulBaseEq`, `accruedDeployerFeeWei`, immutable getters and `receive` (including `termsHashOf` and `quote`) requires `terms.length == 356` (`0x7001`) and recomputes `terms_hash`. `quote` applies the same `0x7006` amount rules as opening (`payout_gwei > 0`, `target_amount > 0`, `vault_required <= 2^64 - 1`). "Alice" means `alice_refund_auth` and "Bob" means `bob_claim_auth`.

### 7.1 `openSwapPublic(terms)` payable

1. Validate every rule of Section 4. The error codes are `0x7002` to `0x7008` by field group: tag, authorities, points, x-only key, amounts, timelocks, target parameters.
2. Require `swapCore[terms_hash] == 0` (`0x7009`).
3. Require `msg.value == vault_required * 10^9` (`0x700F`).
4. Write `status = Open`. Emit `SwapOpened(..., fromPool = false, terms)`.

Any caller may fund. A third party that front-runs with the same terms donates its own ETH to the same swap. The victim's transaction reverts and keeps its value.

### 7.2 `fundSwapFromPool(terms, args)`

Single-transaction shielded opening. The Solana `create_swap`, `fund_swap_from_pool` and `close_unfunded` split is a packet-size artefact and has no EVM counterpart.

1. Steps 1 and 2 of Section 7.1.
2. Require all of the following, else `0x7010` (`0x7011` for the alias check):
   - `args.publicIn == 0`;
   - `args.publicOut >= vault_required`;
   - `args.flags & 0xFC == 0`;
   - `args.recipient == address(this)`;
   - `args.feeRecipient` is neither `address(this)` nor `POOL`, and is not `address(0)` when `args.fee > 0`.
3. Copy `args` to memory. Set `flags = (flags & 0x01) | 0x02` and `adapterDataHash = terms_hash`. The escrow supplies the hash; the caller cannot substitute it.
4. Write `status = Open` and emit `SwapOpened(..., fromPool = true, terms)`.
5. Set `EXPECT_POOL = 1` and `POOL_RECEIVED_WEI = 0`, call `POOL.transact(args)` with zero value, then set `EXPECT_POOL = 0`, read `POOL_RECEIVED_WEI` and reset it to `0`, so no transient value survives the call. Any pool revert bubbles up.
6. Require `POOL_RECEIVED_WEI == args.publicOut * 10^9` (`0x7012`).
7. **Gas drop:** `drop = args.publicOut - vault_required`. If `drop > 0`, push `drop * 10^9` wei to Alice with all gas, and revert `0x7014` on failure. Alice enters with shielded funds and a fresh authority address that has no ETH for `setReady`, `refund` or settlement. EVM has no separate fee payer. The drop is bound by the proof through `public_out`.

`receive()` reverts `0x7013` unless `msg.sender == POOL && EXPECT_POOL == 1`. When accepted, it adds `msg.value` to `POOL_RECEIVED_WEI`. A plain pool withdrawal addressed to the escrow, or any direct transfer, therefore reverts at the sender.

Security properties:

- The proof binds `recipient = escrow`, `adapter_data_hash = terms_hash` and `public_out`.
- Pool rule A-1 makes the withdrawal executable only by the escrow. A copied proof cannot be landed at the pool directly, and it cannot be attached to other terms.
- The call carries no secret, so a failed pool call (stale root, TVL, nullifier race) costs only a retry.

### 7.3 `setReady(terms)`

Requirements: caller is Alice (`0x700B`), `status == Open` and both `CANCEL_ALICE` and `CANCEL_BOB` clear (`0x700A`, `EVM-P2-2`, `T32-P2-1`), `block.timestamp < t_ready_deadline` (`0x700D`).

Effects: `status = Ready`, `t_claim_deadline = block.timestamp + claim_window`.

Stipend push, when `claim_stipend_gwei > 0`:

1. Require `gasleft() >= 80_000` (`0x7018`).
2. Set `STIPEND_DISBURSED`.
3. `call` Bob with `claim_stipend_gwei * 10^9` wei and exactly `30_000` gas, copying no return data. The call carries value, so the EVM adds its `2_300` gas call stipend: Bob's code runs with `32_300` gas.
4. On failure, clear `STIPEND_DISBURSED` and continue.

The gas floor stops Alice from forcing the push to fail by under-supplying gas. An undisbursed stipend stays escrowed and is paid at settlement (Section 8).

Emit `SwapReady`.

### 7.4 `claim(terms, uB)`, `refund(terms, uA)`, `refundSecretless(terms)`

| Function | Caller | State and time condition | Effect |
| :--- | :--- | :--- | :--- |
| `claim` | Bob | `Ready && !CANCEL_BOB && block.timestamp < t_claim_deadline` | require `mulBaseEq(uB, addr(U_b))` (`0x700E`); `revealedSecret = uB`; `status = Claimed` |
| `refund` | Alice | `(Open && block.timestamp >= t0) \|\| (Ready && block.timestamp >= t_claim_deadline)` | require `mulBaseEq(uA, addr(U_a))`; `revealedSecret = uA`; `status = Refunded` |
| `refundSecretless` | Alice | `(Open \|\| Ready) && block.timestamp >= t_target_refund + 3_600` | `revealedSecret` stays zero; `status = Refunded` |

- Errors: `0x700B` (caller), `0x700A` (state; for `claim` also Bob's own cancel consent), `0x700C` or `0x700D` (time), `0x700E` (secret). The consent check precedes the time and secret checks.
- `settled_at` stays `0`, no ETH moves, and there is no external call other than precompiles `0x01` and `0x02`.
- `claim` and `refund` are mutually exclusive in time for a `Ready` swap. There is no upper bound on `refund`.

**Atomicity rule for secrets.** A reverted EVM transaction still publishes its calldata. The secret-bearing calls therefore depend only on the swap word, the clock and the caller. No pool state, no payee and no third-party contract can make them revert. Settlement is separate and has no deadline.

**No restart gate (port of `SECP-D15`).** If a reorg removes a `claim` after `u_b` became public, Bob can claim again while `block.timestamp < t_claim_deadline`.

### 7.5 `cancelMutual(terms)`

- Requirements: `status` is `Open` or `Ready` (`0x700A`); caller is Alice or Bob (`0x700B`).
- Effect: use two independent `if` checks (not `else if`) so that if `msg.sender == Alice`, set `CANCEL_ALICE` and emit `SwapCancelConsent(terms_hash, Alice)`, and if `msg.sender == Bob`, set `CANCEL_BOB` and emit `SwapCancelConsent(terms_hash, Bob)` (so a self-swap with `alice_refund_auth == bob_claim_auth` cancels in one call instead of deadlocking). When both bits are set, `status = Cancelled` and `SwapCancelled` is emitted.
- Consent is not revocable. It is equivalent to handing the counterparty a signature.
- **On-chain consent guards (`EVM-P2-2`, `T32-P2-1`):** consent forbids a forward transition with `0x700A`: `CANCEL_ALICE` or `CANCEL_BOB` blocks `setReady`, and `CANCEL_BOB` blocks `claim`. Bob's consent in `Open` therefore also blocks `setReady`, so the stipend is never pushed to a Bob who has already abandoned the swap; Alice completes the cancel with her own `cancelMutual` and recovers `payout + fee + stipend` in full at settlement. Alice's consent alone does not block `claim`. `refund` is deliberately not guarded: Alice's consent never takes away her timeout exit, so a Bob who withholds his consent cannot hold her vault.
- SDK rules (the first and third are also enforced on chain; refunding after her own consent is allowed and reveals `u_a` as any refund does):
  - after consenting, Bob MUST NEVER broadcast `claim`;
  - after broadcasting `claim`, Bob MUST NEVER consent;
  - after consenting, Alice MUST NEVER call `setReady`;
  - once Bob's consent is visible in `Open`, Alice does not call `setReady` (it reverts `0x700A`) and consents herself to complete the cancel.

### 7.6 `settlePublic(terms, destination)` and `settleToPool(terms, args)`

Common requirements:

- `status` is `Claimed`, `Refunded` or `Cancelled` (`0x700A`);
- `VAULT_SETTLED` is clear (`0x7015`);
- the caller is the winner (`0x700B`): Bob on `Claimed`, Alice on `Refunded` or `Cancelled`.

Common effects, before any external call:

- set `VAULT_SETTLED` and `settled_at = block.timestamp`;
- if `status == Claimed && deployer_fee > 0`, add `deployer_fee * 10^9` to `accruedDeployerFeeWei`;
- emit `SwapSettled`.

Amounts are in Section 8.

- **`settlePublic`:** `destination` MUST NOT be `address(0)`, `address(this)` or `POOL` (`0x7011`). Push `winner_gwei * 10^9` wei with all gas; revert `0x7014` on failure. Nothing changes on a revert, and the winner retries with another destination.
- **`settleToPool`:**
  - require `args.publicIn == winner_gwei`, `args.publicOut == 0`, `args.flags & 0xFE == 0` and `args.adapterDataHash == 0`, else `0x7010`;
  - require `args.feeRecipient` to be neither `address(this)` nor `POOL`, and not `address(0)` when `args.fee > 0`, else `0x7011`;
  - call `POOL.transact{value: winner_gwei * 10^9}(args)`.
  - The escrow is the pool depositor (`msg.sender` of the pool call), and it is bound in the proof.
  - A pool revert reverts the settlement, and the winner retries with a fresh proof.
  - The winner check is mandatory: the proof alone does not identify the swap.

Both functions are deadline-free and carry no secret.

### 7.7 `closeSettled(terms)`

Permissionless. Requirements, else `0x7016`:

- `VAULT_SETTLED` is set;
- `block.timestamp >= settled_at + 2_592_000`;
- `block.timestamp >= t0`.

Effects: delete `swapCore[terms_hash]` and `revealedSecret[terms_hash]`, then emit `SwapClosed`.

The `t0` condition makes re-opening the same terms impossible afterwards, because opening requires `block.timestamp < t0`. There is no early close. EVM has no rent to return, and an early delete would allow the same terms to be re-opened.

### 7.8 `sweepDeployerFee()`

Permissionless. Requirements: `accruedDeployerFeeWei > 0` (`0x7019`).

Effects: set the accrual to zero, push the amount to `DEPLOYER_FEE_RECIPIENT` with all gas, revert `0x7014` on failure (the accrual is restored by the revert), and emit `DeployerFeeSwept`.

## 8. Fees and Zero-Dust Accounting

With `P = payout_gwei`, `S = claim_stipend_gwei`, `F = floor(P * DEPLOYER_FEE_BPS / 10_000)`, `V = P + F + S`, and `S_left = S` if `STIPEND_DISBURSED` is clear, else `0`:

| Terminal status | Winner | `winner_gwei` | Fee accrued |
| :--- | :--- | :--- | :--- |
| `Claimed` | Bob | `P + S_left` | `F` |
| `Refunded` | Alice | `P + F + S_left` | `0` |
| `Cancelled` | Alice | `P + F + S_left` | `0` |

- **Conservation identity:** `(S - S_left) + winner_gwei + fee_accrued == V` in every row. All terms are whole gwei, so no wei of dust is created or stranded.
- **Fee schedule:**
  - 1-sided `BTC` and `LTC` swaps: one escrow leg, `5 bps` at the canonical setting, charged on top of `P` and paid only on `Claimed`.
  - 2-sided `SOL <-> ETH`, `SOL <-> Base` and `ETH <-> Base` swaps: two escrow legs, `5 bps` on each leg's payout. The total is `10 bps` when the Solana leg is built with the same `5 bps`.
- **Non-blocking fee:** settlement performs a storage addition only. A reverting, gas-burning or reentrant fee recipient cannot delay or fail any winner settlement. It can only fail `sweepDeployerFee`, which changes nothing.
- **Force-sent ETH** is never accounted and stays trapped. `sweepDeployerFee` sends the accrual, never the balance.

## 9. 1-Sided Mode: Taproot Key Handover (BTC, LTC)

The target-chain protocol is that of `ESCROW_SECP256K1.md` Section 8, with `terms_hash` and `EVM_INSTANCE_ID` substituted. It is restated here so that this document is self-contained.

### 9.1 Lock Output

- **Internal key:** `P = KeyAgg([U_a, U_b])` (BIP327, fixed order, compressed keys from Section 4, no tweaks).
- **Single Tapleaf** (leaf version `0xc0`): `<32-byte terms_hash> OP_DROP <CScriptNum(t_target_refund)> OP_CHECKLOCKTIMEVERIFY OP_DROP <bob_refund_xonly> OP_CHECKSIG`.
- **Minimal `CScriptNum`:**
  - `500_000_000..=0x7FFFFFFF` is the 4-byte push `0x04 || le32(t)`;
  - `0x80000000..=0xFFFFFFFF` is the 5-byte push `0x05 || le32(t) || 0x00`.
- **Output key:** `Q = P_even + H_TapTweak(x(P) || tapleaf_hash) * G`. `scriptPubKey = 0x51 0x20 || x(Q)`.
- Bob locks exactly `target_amount` (SDK floor `10_000` sats or litoshis).
- Alice rebuilds the script, checks the UTXO (`>= target_min_conf` confirmations, exact amount, unique outpoint), then calls `setReady`.

Because `terms_hash` contains the chain id and the escrow address, a lock output is bound to exactly one escrow instance on one chain.

### 9.2 Deterministic Key Derivation

**EVM authorities:** BIP32 secp256k1, `alice_refund_auth = m/44'/60'/20558'/5'/i'`, `bob_claim_auth = m/44'/60'/20558'/6'/i'`. Authorities SHOULD be fresh EOAs (Section 11.1).

**Target-chain secrets**, with `seed_X` as in `MIRROR_AND_REGISTRY.md` Section 8.2:

```text
ctx(role, label, salt) = "parnote-secp-key-v1" || u8(16) || "escrow-secp256k1" || u32_be(role)
                      || u8(len(label)) || label || EVM_INSTANCE_ID[32]
                      || asset_chain_tag[16] || target_network_id[32] || salt[16]
k_ctr = HMAC-SHA256(key = seed_X, data = ctx || u8(ctr)),  ctr = 0..255;  x = first k_ctr with 1 <= k_ctr < SECP_N
```

| Secret | `role` | `label` | `salt` | Public value in terms |
| :--- | :--- | :--- | :--- | :--- |
| `u_a` | `5` | `"u_a"` | `alice_salt` | `U_a = u_a * G` |
| `u_b` | `6` | `"u_b"` | `bob_salt` | `U_b = u_b * G` |
| `bob_refund_sk` | `6` | `"bob_refund"` | `bob_salt` | `bob_refund_xonly = x(bob_refund_sk * G)` |

Before signing any terms, each party checks:

- its own public values, byte for byte;
- that both points are on the curve;
- `x(U_a) != x(U_b)`;
- that the x-only key differs from both.

Each party also verifies the counterparty's proof of knowledge:

```text
msg = H_tag("parnote-secp-pok-v1", role || asset_chain_tag || target_network_id || EVM_INSTANCE_ID
            || alice_salt || bob_salt || SEC1(U_a) || SEC1(U_b) || bob_refund_xonly)
```

The proof is a BIP340 signature under `x(U_self)`. The role byte is `0x01` for Alice and `0x02` for Bob.

### 9.3 Taproot Key Reconstruction

1. `P = a_1 * U_a + a_2 * U_b` (BIP327 coefficients; `a_2 = 1`), `P != O`.
2. `g = 1` if `P` has even `y`, else `g = N - 1`.
3. `t = int(H_TapTweak(x(P) || tapleaf_hash))`, `t < N`; `Q = g * P + t * G != O`.
4. `d_Q = (g * (a_1 * u_a + a_2 * u_b) + t) mod N`, `d_Q != 0`, `x(d_Q * G) == x(Q)`.
5. BIP340 signing negates `d_Q` itself when `Q` has odd `y`. The parity is never applied twice.

The recovering party fails closed unless all of the following hold:

- a non-zero revealed scalar `r` satisfies `1 <= r < N` and `r * G == counterparty_U` exactly;
- the rebuilt `scriptPubKey` equals the output being spent;
- for a CLTV sweep, `x(bob_refund_sk * G) == bob_refund_xonly`.

### 9.4 Paths

- **Happy path.** Bob calls `claim(u_b)` under Section 11.3. Alice reads `u_b` from `revealedSecret`, from `SwapClaimed`, or from the L1 deposit calldata of a forced claim. She computes `d_Q` and sweeps through the key path with full RBF freedom. Her sweep MUST confirm before wall clock `t_target_refund - 7_200`.
- **Timeout path.** Alice calls `refund(u_a)` under Section 11.4. Bob reads `u_a` and sweeps back through the key path at once.
- **Secretless and cancelled paths.** If `u_a` is lost, or Alice chooses not to reveal it, she calls `refundSecretless` after `t_target_refund + 3_600` (and in `Cancelled`, `revealedSecret` is also zero). In both cases Bob recovers any locked target output through the CLTV leaf (`nLockTime = t_target_refund`, `nSequence = 0xFFFFFFFE`) once the target chain's median time past exceeds `t_target_refund`.

The three clocks (host-chain `block.timestamp`, target-chain MTP, target-chain confirmations) are independent. After any `Refunded` transition Alice holds no path to the output, so a clock lag only delays Bob.

### 9.5 Sweep Transactions and Networks

Version 2, one input, one output (P2TR or P2WPKH), no annex, `SIGHASH_DEFAULT`.

| Path | `nSequence` | `nLockTime` | Witness | `vsize` (P2TR / P2WPKH output) |
| :--- | :--- | :--- | :--- | :--- |
| Key path | `0xFFFFFFFD` | `0` | `[sig64]` | `111` / `99` |
| Script path (CLTV) | `0xFFFFFFFE` | `t_target_refund` | `[sig64, leaf_script, control_block]` | `139` / `127` |

- **Weight:** `4 * base + 68` (key path), `4 * base + 178` (script path, 4-byte `CScriptNum`) or `4 * base + 179` (5-byte), with `base = 94` (P2TR output) or `82` (P2WPKH output) and `vsize = ceil(weight / 4)`. Both `CScriptNum` lengths give `139` / `127`.
- **Signature:** 64-byte BIP340 over the BIP341 `TapSighash` of the single input (`spend_type = 0` for the key path; `spend_type = 2` with `tapleaf_hash`, `key_version = 0x00`, `codesep_pos = 0xFFFFFFFF` for the script path).
- **Control block:** `(0xc0 | parity(Q)) || x(P)` (33 bytes, single leaf, empty Merkle path).
- **Fee rule:** the SDK refuses a sweep unless `fee_rate >= 1` sat/vB, `fee = fee_rate * vsize`, and the output stays at or above the dust floor (`330` for P2TR, `294` for P2WPKH).
- Production signing uses fresh `aux_rand`; vectors use `aux_rand = [0; 32]`.

In 1-sided mode `target_network_id` is the target chain's genesis block hash in display order (`getblockhash 0`). The lock output `0x51 0x20 || x(Q)` is shown as a BIP350 Bech32m address with the row's HRP. Mainnet rows stay disabled in SDK releases until this adapter is frozen and audited.

| `asset_chain_tag` | Network | `target_network_id` (display order) | HRP | Enabled |
| :--- | :--- | :--- | :--- | :--- |
| `bitcoin:BTC` | mainnet | `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f` | `bc` | no |
| `bitcoin:tBTC` | testnet3 | `000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943` | `tb` | yes |
| `bitcoin:tBTC` | testnet4 | `00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043` | `tb` | yes |
| `bitcoin:tBTC` | regtest | `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206` | `bcrt` | yes |
| `bitcoin:sBTC` | signet | `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6` | `tb` | yes |
| `litecoin:LTC` | mainnet | `12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2` | `ltc` | no |
| `litecoin:tLTC` | testnet4 | `4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0` | `tltc` | yes |
| `litecoin:tLTC` | regtest | `530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9` | `rltc` | yes |

## 10. 2-Sided Mode: Two Parnote Escrows, One Scalar

### 10.1 Roles and Legs

A 2-sided swap (`SOL <-> ETH`, `SOL <-> Base`, `ETH <-> Base`) consists of two escrow legs on two chains. An EVM leg is this contract. A Solana leg is the unchanged `parnote-escrow-secp256k1` program. Neither contract knows about 2-sided mode: it is an SDK convention over the terms of Section 4 and needs no on-chain change on either chain.

The **Revealer** derives one scalar `k` with `K = k * G`. The **Follower** never knows `k` before it is published.

| | Outer leg | Inner leg |
| :--- | :--- | :--- |
| Funder (`alice_refund_auth`) | Revealer | Follower |
| Claimer (`bob_claim_auth`) | Follower | Revealer |
| `U_a` | Revealer's refund key | Follower's refund key |
| `U_b` | `K` | `K` |
| Opened | first | second |
| `setReady` | first | second |
| `claim(k)` | second (Follower) | first (Revealer) |
| Claim deadline | later | earlier |

- The Revealer's `claim(k)` on the inner leg publishes `k`. The Follower then calls `claim(k)` on the outer leg with the same 32 bytes.
- The two `u_a` scalars are inert: no asset depends on them. A `refund(u_a)` is safe to broadcast as soon as its on-chain condition holds at `finalized`.
- There is no Taproot output and no CLTV. `bob_refund_xonly` and `t_target_refund` keep their on-chain rules but have no target-chain meaning.

### 10.2 Leg Terms

Each leg uses the terms layout of its chain: 356 bytes here, 316 bytes on Solana (little-endian, SEC1 compressed keys, 32-byte authorities, lamports, `integrator_id`). The 2-sided field assignment is the same on both.

| Field | Value in 2-sided mode |
| :--- | :--- |
| `asset_chain_tag` | the counter-leg asset: `solana:SOL`, `ethereum:ETH`, `ethereum:LUSD` or `base:ETH`. The same tags are used on test networks; `target_network_id` separates them. |
| `target_network_id` | instance identifier of the counter-leg escrow: `EVM_INSTANCE_ID` (Section 3.2) or `SOL_INSTANCE_ID` (below) |
| `alice_refund_auth`, `bob_claim_auth` | funder and claimer of this leg (Section 10.1) |
| `U_a` | the funder's refund key for this leg |
| `U_b` | `K`, identical on both legs |
| `bob_refund_xonly` | derived by this leg's claimer as in Section 9.2; unused |
| `alice_salt`, `bob_salt` | fresh 16-byte salts of the funder and of the claimer |
| `target_height_hint` | finalized height (block number or slot) of the counter chain at quote time |
| `payout_gwei` | this leg's payout (lamports on a Solana leg) |
| `claim_stipend_gwei` | gas money for the claimer on this chain (Section 11.1) |
| `target_amount` | the counter-leg payout in its `10^-9` unit (gwei or lamports) |
| `target_min_conf` | `1`. The counter leg is accepted at `finalized` only. |
| `t0`, `t_ready_deadline`, `claim_window`, `t_target_refund` | Section 10.3 |

```text
SOL_INSTANCE_ID = SHA256("parnote-sol-instance-v1" || genesis_hash[32] || escrow_program_id[32])     // 87-byte preimage
```

`genesis_hash` is the raw 32 bytes of the cluster's `getGenesisHash`. The tag is 23 bytes, like `INSTANCE_TAG_EVM`. This identifier is defined by this document (open item `EVM-SECP-O2`).

**Key derivation.** Section 9.2 applies per leg. The instance field of `ctx` is `EVM_INSTANCE_ID` for an EVM leg and `escrow_program_id` for a Solana leg (unchanged Solana derivation).

| Value | Derived by | `role`, `label`, `salt`, leg context |
| :--- | :--- | :--- |
| `k` | Revealer | `6`, `"u_b"`, `bob_salt` of the inner leg, inner leg |
| `u_a` (outer) | Revealer | `5`, `"u_a"`, `alice_salt` of the outer leg, outer leg |
| `u_a` (inner) | Follower | `5`, `"u_a"`, `alice_salt` of the inner leg, inner leg |
| `bob_refund_xonly` (outer) | Follower | `6`, `"bob_refund"`, `bob_salt` of the outer leg, outer leg |
| `bob_refund_xonly` (inner) | Revealer | `6`, `"bob_refund"`, `bob_salt` of the inner leg, inner leg |

- `k` is single-use. A new negotiation always draws new salts.
- An EVM leg carries `K` as `x[32] || y[32]`; a Solana leg carries `(0x02 | (y & 1)) || x`. Both parties MUST check that the two encodings are the same point.
- **Proofs of knowledge** (Section 9.2 message, per leg): the Revealer proves `K` (role byte `0x02`, inner leg) and the outer `U_a` (`0x01`, outer leg). The Follower proves the inner `U_a` (`0x01`, inner leg). No proof exists for `U_b` of the outer leg, because the Follower does not know `k`; the inner-leg proof covers the same point.
- **Leg identity.** Both terms byte strings and both `terms_hash` values are fixed at negotiation, before the first lock. A party acts only on a leg whose on-chain `terms_hash` equals the negotiated value. There is no on-chain cross-reference between the legs; the link is `K` plus this off-chain check.

### 10.3 Timelocks and Stagger

Notation: `t_cd(X)` is the on-chain `t_claim_deadline` of leg `X`. `D(X) = t_ready_deadline(X) + claim_window(X)` is its static upper bound; `t_cd(X) < D(X)` always holds because `setReady` requires `block.timestamp < t_ready_deadline`.

**Rule 2S-1 (stagger).** The Follower signs `setReady(inner)` only if the outer leg is `Ready` at `finalized` and

```text
t_cd(outer) >= D(inner) + STAGGER(outer chain, inner chain)
STAGGER(o, i) = VIS(i) + LAND(o)
```

The comparison uses one finalized on-chain value and terms fields only. No clock is read.

| Chain | `VIS`: latest wall-clock visibility of an event with chain timestamp `< T`, relative to `T` | `LAND`: budget to land a claim |
| :--- | :--- | :--- |
| Ethereum L1 | `0` | `7_200` |
| Base | `54_000` (`BASE_SEQ_WINDOW_S`) | `7_200` (`SDK_CLAIM_CUTOFF_BASE_S + BASE_MAX_SEQ_DRIFT_S`) |
| Solana | `68_400` (`SOLANA_HALT_BUDGET_S`) | `69_000` (`SOLANA_HALT_BUDGET_S + SDK_CLAIM_CUTOFF_S`) |

| Outer chain | Inner chain | `STAGGER` (s) | SDK default role assignment |
| :--- | :--- | ---: | :--- |
| Ethereum L1 | Ethereum L1 (`ETH <-> LUSD`) | `7_200` | symmetric (quote fixes Revealer) |
| Base | Ethereum L1 (`ETH` or `LUSD`) | `7_200` | default for `ETH/LUSD <-> Base` |
| Ethereum L1 (`ETH` or `LUSD`) | Base | `61_200` | |
| Solana | Ethereum L1 (`ETH` or `LUSD`) | `69_000` | default for `SOL <-> ETH/LUSD` |
| Ethereum L1 (`ETH` or `LUSD`) | Solana | `75_600` | |
| Base | Solana | `75_600` | default for `SOL <-> Base` |
| Solana | Base | `123_000` | |

The quote fixes who is the Revealer. The default is the assignment with the smaller stagger: the Revealer is the party that funds the outer chain of the default row.

**Rule 2S-2 (quote construction).** With `t_quote` the quote timestamp, `SDK_2S_OUTER_SLACK_S = 3_600` and `SDK_2S_READY_SLACK_S = 1_800`:

```text
t0(outer)               >= t_quote + 3_600
t_ready_deadline(outer) >= t0(outer) + 3_600
t0(inner)               >= t_ready_deadline(outer) + 1_800
t_ready_deadline(inner) >= t0(inner) + 1_800
claim_window(inner)     >= SDK default of the inner chain (3_600 on L1 and Solana, 10_800 on Base)
claim_window(outer)     >= D(inner) - t_quote + STAGGER(outer chain, inner chain)
t_target_refund(X)      >= D(X) + 172_800                       for both legs
```

- The `claim_window(outer)` bound makes Rule 2S-1 satisfiable for every `setReady(outer)` that executes at a chain timestamp `>= t_quote`. It is a liveness rule. Safety rests on Rule 2S-1 alone.
- `SDK_TARGET_REFUND_GAP_POLICY_S` applies to both legs unchanged. In 2-sided mode it only positions `refundSecretless` after every scalar path, and one validator serves both modes.
- Both parties MUST reject a quote that violates any line before signing or locking.

### 10.4 `mulBaseEq` and Cross-Chain Scalar Equivalence

```text
mulBaseEq(u, expected):
  1. require 1 <= u < SECP_N                               else return false
  2. s = mulmod(u, SECP_GX, SECP_N)                        // never 0
  3. if s <= SECP_HALF_N: (s', v) = (s, 27)   else: (s', v) = (SECP_N - s, 28)
  4. staticcall 0x01 with digest = 0, v, r = SECP_GX, s = s'   // 128-byte input
     require success and returndatasize == 32              else return false
  5. return recovered != address(0) && recovered == expected
```

With digest `0` and `r = G_x`, recovery returns `r^-1 * (s' * R)`, where `R = G` for `v = 27` (`G_y` is even) and `R = -G` for `v = 28`. That is exactly `u * G`. The precompile does not require low `S`; the normalization mirrors the Solana program so that both parity branches are exercised by the constructor self-test.

| Step | Solana `mul_base_eq` | EVM `mulBaseEq` |
| :--- | :--- | :--- |
| Scalar range | `1 <= u < N` | same |
| `s = u * G_x mod N` | 4 x 4 limb multiply, 3 folds, carry check | `mulmod` |
| Recovery | `sol_secp256k1_recover(0, v in {0, 1}, G_x, s')`, 64-byte point | `ecrecover(0, v in {27, 28}, G_x, s')`, 20-byte address |
| Comparison | `x` and parity against SEC1 `U` | address against `addr(U)`, with `U` curve-checked at opening |

For every canonical `k`, both functions accept `(k, K)` and reject every other scalar, up to a 160-bit address collision on the EVM side. One 32-byte value therefore unlocks both legs.

### 10.5 Lock Ordering

| Step | Actor | Action | Precondition (all at `finalized` on the named chain) |
| ---: | :--- | :--- | :--- |
| 1 | Revealer | open the outer leg (`openSwapPublic` or `fundSwapFromPool`; `open_swap_public` or `create_swap` + `fund_swap_from_pool` on Solana) | quote valid (Rule 2S-2) |
| 2 | Follower | open the inner leg | outer leg `Open` with the negotiated `terms_hash` |
| 3 | Revealer | `setReady(outer)` | inner leg `Open` with the negotiated `terms_hash` |
| 4 | Follower | `setReady(inner)` | outer leg `Ready`; Rule 2S-1; forced-path funding if the outer leg is on Base (Section 11.1) |
| 5 | Revealer | `claim(inner, k)` under Section 11.3 | inner leg `Ready` |
| 6 | Follower | `claim(outer, k)` | `k` observed from any source and `k * G == K` checked locally |
| 7 | both | `settlePublic` or `settleToPool` on the leg each party won | terminal status |

- The order of steps 3 and 4 is forced. The outer leg MUST be `Ready` before the inner leg can be claimed, otherwise the Follower cannot use `k`.
- On a Solana leg only status `Open` (`0`) counts as locked; `Unfunded` (`7`) does not.
- Step 6 has no cutoff: `k` is already public. The Follower broadcasts at once and retries until the claim is `finalized`. Sources of `k` are `revealedSecret` or `SwapClaimed`, `EscrowState.revealed_secret`, a pending or reverted transaction's calldata, L1 deposit calldata (Section 11.6) and Base batch data.
- `cancelMutual` rules, in addition to Section 7.5:
  - after signing `setReady(inner)` the Follower MUST NEVER consent on the outer leg;
  - after consenting on the outer leg the Follower MUST NEVER sign `setReady(inner)`;
  - the Follower consents on the outer leg only after the inner leg is terminal and not `Claimed` at `finalized`;
  - after the first broadcast of `claim(inner, k)` the Revealer MUST NEVER consent on the inner leg.

### 10.6 Deterministic State-Based Settlement

Every decision is a function of the two finalized swap words, the two finalized clocks (`now_fin`, Section 11.5) and the terms. Mempool contents and local timers never authorize a risk-entering step.

| Outer | Inner | Revealer | Follower |
| :--- | :--- | :--- | :--- |
| `None` | `None` | step 1 | wait |
| `Open` | `None` | wait; `refund(outer)` once `now_fin >= t0(outer)` | step 2 |
| `Open` | `Open` | step 3 while `now_head < t_ready_deadline(outer)`; else `refund(outer)` | wait; `refund(inner)` once `now_fin >= t0(inner)` |
| `Ready` | `Open` | wait | step 4 if Rule 2S-1 holds and `now_head < t_ready_deadline(inner)`; else `refund(inner)` once `now_fin >= t0(inner)` |
| `Ready` | `Ready` | step 5 | watch every source of `k` |
| `Ready` | `Ready`, `now_fin >= t_cd(inner) + 60` | no claim can land; wait for `t_cd(outer)` | `refund(inner)` (Section 11.4) |
| `Ready` | `Claimed`, or `k` observed anywhere | settle the inner leg | step 6 |
| `Claimed` | `Claimed` | settle | settle |
| `Ready` | `Refunded` or `Cancelled` | `refund(outer)` once `now_fin >= t_cd(outer) + 60` | settle the inner leg |
| `Refunded` or `Cancelled` | not `Claimed` | settle the outer leg | refund or settle the inner leg |

Fault states, unreachable while the budgets of Section 10.3 and the cutoffs of Section 11.3 hold:

| Outer | Inner | Meaning |
| :--- | :--- | :--- |
| `Refunded` | `Claimed` | the Follower did not land `claim(outer, k)` before `t_cd(outer)`; the Revealer holds both payouts |
| `Claimed` | `Refunded` | the Revealer's `claim(inner, k)` leaked `k` but did not land before `t_cd(inner)`; the Follower holds both payouts |

Settlement itself (`settlePublic`, `settleToPool`, and the Solana `settle_*`) is deadline-free, carries no secret and is decided by the terminal status alone.

### 10.7 Fees

- Each leg charges `F = floor(P * DEPLOYER_FEE_BPS / 10_000)` on top of its own payout `P`, accrued only when that leg ends `Claimed`.
- Canonical builds use `5 bps` on every leg. A completed 2-sided swap pays `5 bps` of the outer payout (funded by the Revealer) plus `5 bps` of the inner payout (funded by the Follower): `10 bps` combined.
- A refunded or cancelled leg pays `0`.
- Before signing, the SDK MUST read `DEPLOYER_FEE_BPS()` on an EVM leg and the pinned build configuration of a Solana leg, and MUST reject a leg that is not `5 bps`.
- Example: `P = 1_000_000_000` gwei gives `F = 500_000` gwei. `P < 2_000` gwei gives `F = 0`.

### 10.8 Shielded Entry and Exit

Each leg independently supports shielded entry (`fundSwapFromPool`; `create_swap` + `fund_swap_from_pool` on Solana) and shielded exit (`settleToPool`). Section 7.2 and Section 7.6 apply unchanged. A failed pool call never carries `k`.

## 11. Off-Chain SDK Lifecycle

Every SDK, wallet daemon and maker MUST implement this section. Each rule is a fixed bound. "Bob" also means the Revealer on the inner leg, and "Alice" also means the funder of any leg.

### 11.1 Authorities, Accounts and Gas

1. Authorities SHOULD be fresh single-swap EOAs derived as in Section 9.2. The nonce sequence of an authority then contains this swap's calls only.
2. **Base-hosted legs.** In v1, `bob_claim_auth` MUST be a plain EOA whose private key can sign both L2 transactions and L1 `OptimismPortal.depositTransaction` calls directly (so `msg.sender` is unchanged on L2 and `claim_stipend_gwei` is directly spendable on L2). ERC-4337 accounts, EIP-7702 delegated accounts, L2-only contract wallets and L1-aliased contract addresses MUST NOT be used as `bob_claim_auth` on Base in v1.
3. Authorities SHOULD NOT carry an EIP-7702 delegation during a swap.
4. **Funder gas.** Public entry uses the funder's own ETH. Shielded entry uses the gas drop of Section 7.2.
5. **Claimer gas.** `claim_stipend_gwei` SHOULD cover the CI gas ceilings of `claim` plus `settlePublic` (Section 12.3) at twice the base fee at quote time.
6. **Forced-path funding.** Before the initial `claim` broadcast on a Base-hosted leg, `bob_claim_auth` MUST hold L1 ETH for `SDK_FORCED_L1_GAS = 200_000` gas at four times the current L1 base fee. The stipend cannot provide this because it is paid on L2. An SDK MUST refuse a deadline-bound role on Base without this funding.

### 11.2 Quote Validation and Timelock Policy

Before signing any transaction or locking any asset, each party MUST check:

1. the chain id, the escrow address and `keccak256(runtime code)` against the pinned values; `DEPLOYER_FEE_BPS() == 5`;
2. `termsHashOf(terms)` against a local recomputation;
3. its own public values byte for byte, both curve points, and the counterparty's proofs of knowledge (Section 9.2, Section 10.2);
4. `claim_window >=` the default of the host chain (Section 2.2);
5. `t_target_refund - (t_ready_deadline + claim_window) >= SDK_TARGET_REFUND_GAP_POLICY_S = 172_800`. The on-chain floor of `86_400` is the last line of defence only;
6. in 2-sided mode, Rule 2S-2.

### 11.3 Bob: `claim`

1. **Preconditions at `finalized`:** `status == Ready`, the negotiated `terms_hash`, and `t_claim_deadline` read from chain. Bob has never consented to `cancelMutual`. In 1-sided mode his own lock output has `target_min_conf` confirmations.
2. **Write-ahead log.** Before the first network send, Bob durably persists (`fsync`) a `SECRET_BROADCAST(Claim)` record: the signed type-2 transaction bytes, chain id, nonce and `t_claim_deadline`. A restart resumes from this record and never derives a different scalar.
3. **Broadcast (no external secret simulation).** Bob MUST NEVER call `eth_call` or `eth_estimateGas` with the real `u_b` on any external or untrusted RPC node (that would leak `u_b` before broadcast). Pre-flight checks use local verification (`u_b * G == U_b`, `status == Ready`, `now_head` below cutoff) and a fixed gas limit (at least `120_000`) or an in-process local EVM simulation. The raw signed transaction is then sent directly to at least two independent RPC endpoints. A builder-private or sequencer-private path relaxes no rule.
4. **Cutoffs.** Both `now_head` (Section 11.5) and the local wall clock MUST satisfy each bound.

| Action | L1-hosted | Base-hosted |
| :--- | :--- | :--- |
| Initial broadcast | `< t_claim_deadline - 600` | `< t_claim_deadline - 5_400`, to the sequencer |
| Re-sign with a higher fee (same nonce) | `< t_claim_deadline - 120` | `< t_claim_deadline - 120` |
| Rebroadcast of identical bytes | `< t_claim_deadline` | `< t_claim_deadline` |
| Start L1 forced inclusion | n/a | no later than `t_claim_deadline - 4_500`, unless the swap is `Claimed` at `finalized` on two RPC legs |
| L1 block timestamp of the forced claim | n/a | `< t_claim_deadline - 3_600` for the deterministic guarantee |

5. **Fees.** Initial `maxFeePerGas >= 3 *` base fee. While unconfirmed, Bob replaces with at least a 12.5% bump every 2 blocks on L1. Before the first broadcast, the SDK MAY refuse a quote if estimated claim gas exceeds `SDK_CLAIM_FEE_CAP_BPS = 500` of `payout_gwei`; however, once `SECRET_BROADCAST(Claim)` exists, the scalar is already public and the SDK MUST lift this cap up to the available gas balance (up to `payout_gwei`) rather than letting a fee spike forfeit 100% of principal.
6. **No expiry.** An EVM transaction has no blockhash expiry. A claim that lands at or after `t_claim_deadline` reverts `0x700D` and still publishes the scalar.
7. **The scalar is public from the first broadcast.** Bob keeps re-claiming inside rule 4 until the claim is `finalized`. After a reorg he claims again (Section 7.4). A claim that never lands before `t_claim_deadline` loses Bob's counter-asset; rules 1 to 5 bound that window.
8. A recovered Bob without a WAL treats his first `claim` as an initial broadcast and never consents to `cancelMutual`.

### 11.4 Alice: `refund` and `refundSecretless`

| Step | Rule |
| :--- | :--- |
| From `Open` | Broadcast iff the finalized view shows `Open`, `now_fin >= t0`, AND Alice has a complete WAL confirming she has NOT signed or broadcast `setReady` for this swap (if she has, or on seed-only recovery without WAL, she MUST wait until `now_fin >= t_ready_deadline` confirms `setReady` did not land, so she cannot leak `u_a` while `setReady` is still eligible to land). In 1-sided mode, while `now_fin < t_ready_deadline` and a lock output matching the terms is visible in the target-chain mempool or chain, Alice MUST NOT refund automatically; she waits for confirmations and signs `setReady` (or waits for `now_fin >= t_ready_deadline` if recovered without WAL). |
| From `Ready` | Broadcast iff the finalized view shows `Ready` and `now_fin >= t_claim_deadline + SDK_REFUND_START_DELAY_S` (`60`), with a state re-read at that finalized block. Block timestamps strictly increase, so no `claim` can land afterwards. The local wall clock never authorizes the broadcast. |
| WAL and broadcast | Persist `SECRET_BROADCAST(Refund)` before the first send. After it exists Alice MUST NEVER sign `setReady` for this swap. Alice MUST NEVER call `eth_call` or `eth_estimateGas` with the real `u_a` on an external or untrusted RPC node; use a fixed gas limit (at least `120_000`) or local simulation. |
| Retry | No deadline. Alice re-signs with higher fees and rebroadcasts until the finalized view is terminal. On Base she MAY use Section 11.6. |
| `refundSecretless` | Signed only if the finalized view shows `Open` or `Ready`, `now_fin >= t_target_refund + 3_600`, no `SECRET_BROADCAST(Refund)` record exists, and `u_a` is unavailable or Alice chooses not to reveal it. |

On Base, `finalized` can stall while batches are withheld. The chain through `t_claim_deadline` is fixed from L1 data no later than wall clock `t_claim_deadline + BASE_SEQ_WINDOW_S` plus L1 finality. Alice waits; she never substitutes `latest` or `safe`.

### 11.5 Chain View and Clock Handling

1. **Finalized view.** At least two independent RPC legs (or the party's own node plus one) MUST return the same `finalized` block hash at the compared height and identical `getSwap(terms_hash)` output at that block (EIP-1898 block-hash parameter). On Base, `finalized` means an L2 block derived from finalized L1 data.
2. `now_fin` is the minimum `finalized` block timestamp over the legs. It is the only clock for lower-bound decisions ("the deadline has passed").
3. `now_head` is the maximum of every leg's `latest` block timestamp and the local wall clock. It is the only clock for upper-bound decisions (cutoffs, "still before the deadline").
4. The two clocks MUST NOT be exchanged. Block numbers are never used as time.
5. If the wall clock and the host chain's `latest` timestamp (both Ethereum L1 and Base L2) differ by more than `SDK_CLOCK_SKEW_MAX = 120` s (allowing for normal Base `BASE_MAX_SEQ_DRIFT_S` bounds only via L1 origin comparison), the SDK vetoes new risk entry ONLY (`open`, `lock`, `setReady`). It MUST NEVER veto an exit (`claim`, `refund`, `settle`, sweeps) or a retry of an existing `SECRET_BROADCAST`.
6. **L1 time.** `block.timestamp` is the slot start on a 12 s grid.
7. **Base time.** `block.timestamp` advances by 2 s and satisfies `origin_ts <= ts <= origin_ts + BASE_MAX_SEQ_DRIFT_S`, where `origin_ts` is the timestamp of the block's L1 origin. L2 time can lead wall time by at most `1_800` s and can lag it during an outage. Every Base bound in this document absorbs both directions.
8. At most one secret-bearing transaction kind is in flight per swap.

### 11.6 Standard OP-Stack L1 Deposit Inclusion

Any call of this contract on Base can be forced from L1 through the standard `OptimismPortal`:

```text
OptimismPortal.depositTransaction(
    _to         = escrow address,
    _value      = 0,                              // msg.value of the L1 call is 0
    _gasLimit   = gasLimit,                       // >= 300_000 (SDK_FORCED_L2_GAS_LIMIT_ESCROW) for claim, refund, setReady, cancelMutual, settlePublic; >= 1_400_000 (SDK_FORCED_L2_GAS_LIMIT_POOL) for fundSwapFromPool and settleToPool
    _isCreation = false,
    _data       = exact L2 calldata )
```

**Sender handling.**

- If the L1 caller is an EOA that sends the transaction directly, the L2 `msg.sender` is the same address. The contract's `msg.sender` checks then pass for an EOA authority.
- If the L1 caller is a contract `c`, the L2 `msg.sender` is `applyL1ToL2Alias(c) = c + 0x1111000000000000000000000000000000001111 (mod 2^160)`. An authority that is not exactly this alias fails with `0x700B`.
- The SDK MUST read `from` and `to` of the emitted `TransactionDeposited(address indexed from, address indexed to, uint256 indexed version, bytes opaqueData)` event and require `from == authority` and `to == escrow`.
- Sponsored deposits through an EIP-7702 delegated sender are out of scope for v1, because the aliasing of delegated senders depends on the portal version.
- The contract never reads `tx.origin`, so no other sender rule exists.

**Timing.**

1. A deposit in an L1 block with timestamp `T1` executes in the first L2 block of that L1 origin epoch, with `T1 <= block.timestamp <= T1 + BASE_MAX_SEQ_DRIFT_S`.
2. A forced `claim` with `T1 < t_claim_deadline - 3_600` therefore executes with `block.timestamp < t_claim_deadline - 1_800`. The remaining `1_800` s covers an L1 reorg and re-inclusion up to L1 finality.
3. Escalation starts no later than `t_claim_deadline - 4_500`, which leaves `900` s (75 L1 slots) for L1 inclusion with fee escalation. The SDK rebroadcasts the same signed L1 transaction until it is `finalized` on L1.
4. The outcome is deterministic. Before `t_claim_deadline` no other transition of a `Ready` swap exists without Bob's consent: `refund` needs `block.timestamp >= t_claim_deadline` and `cancelMutual` needs both parties. The forced `claim` therefore succeeds, or it reverts `0x700A` because Bob's sequencer-path claim already landed. A duplicate costs gas only.
5. The sequencer may withhold the batch for up to the sequencing window (`BASE_SEQ_WINDOW_S`, 3,600 L1 blocks). The deposit is then derived from L1 alone. Its execution time is still bounded by item 1; only its visibility on L2 is late.
6. **The scalar is on L1.** `opaqueData = mint[32] || value[32] || gasLimit[8] || isCreation[1] || data`. For `claim(bytes,bytes32)` the scalar is at calldata bytes `[36, 68)`, that is `opaqueData[109, 141)`. The counterparty reads it there and MUST check `u * G == U` locally before use.

**Assumptions.** The SDK resolves the portal address and the rollup parameters from the Superchain registry and pins them. `BASE_SEQ_WINDOW_S` and `BASE_MAX_SEQ_DRIFT_S` are worst-case design bounds, not on-chain values. Before a party enters a deadline-bound role on Base, the SDK MUST simulate `depositTransaction` against the pinned portal. If the portal rejects deposits (upgrade or pause), the sequencer becomes trusted for liveness and the SDK MUST refuse new Base-hosted deadline-bound roles.

### 11.7 The 48 h Gap vs the Sequencing Window

In 1-sided mode Alice must confirm her key-path sweep before wall clock `t_target_refund - SDK_MTP_FUTURE_MARGIN_S`. A claim with host timestamp `< t_claim_deadline < D` is visible to her no later than wall clock `D + VIS(host)` (Section 10.3). Her guaranteed sweep window is therefore `gap - 7_200 - VIS(host)`.

| Host chain | `VIS` (s) | Window at the `172_800` policy | Window at the `86_400` floor |
| :--- | ---: | ---: | ---: |
| Ethereum L1 | `0` | `165_600` (46 h) | `79_200` (22 h) |
| Base | `54_000` | `111_600` (31 h) | `25_200` (7 h) |
| Solana (reference) | `68_400` | `97_200` (27 h) | `10_800` (3 h) |

- The policy gap is more than 3 times the conservative sequencing window (`54_000` s). A full-window batch withholding on Base with >=20% missed L1 slots still leaves Alice 31 h.
- A forced claim is visible on L1 at inclusion, so the `54_000` case needs a sequencer that includes Bob's claim and withholds its batch.
- Bob never depends on the sequencing window: his bound is the forced-inclusion path of Section 11.6.
- Alice's refund depends on it for delay only (Section 11.4). Bob then recovers through the key path once `u_a` is visible, or through the CLTV leaf after `t_target_refund`.
- The window is 3,600 L1 blocks. Missed L1 slots stretch it in seconds (open item `EVM-SECP-O4`).

### 11.8 Recovery and Retention

- The contract stores no terms. Recovery needs the 356 bytes. Both parties MUST persist the terms before the first lock.
- Seed-only discovery uses `SwapOpened` logs filtered by the indexed `aliceRefundAuth` or `bobClaimAuth` topic over the BIP32 gap limit. The log carries the full terms. This needs an RPC that still serves those logs; history expiry can remove them.
- `revealedSecret[terms_hash]` and the swap word stay readable until `closeSettled`, which is possible no earlier than `settled_at + RETENTION_S` (30 days). An unsettled swap is never deleted.
- (Alice, `Claimed`): the binding deadline is Section 11.7, not the retention period.
- (Bob, `Refunded` or `Cancelled`): Bob MUST complete his sweep before `settled_at + RETENTION_S`. Afterwards `u_a` survives only in logs and calldata.

## 12. Ethereum L1 vs Base L2

| Topic | Ethereum L1 | Base L2 (OP-Stack) | Rule |
| :--- | :--- | :--- | :--- |
| Chain id | `1` / `11155111` | `8453` / `84532` | carried in `terms.host_chain_id` (checked at open); in `EVM_INSTANCE_ID` off chain |
| Escrow address | identical | identical | separation by chain id only |
| `block.timestamp` | slot start, 12 s grid | 2 s grid, within `[origin_ts, origin_ts + 1_800]` | Section 11.5 |
| Visibility of a secret-bearing transaction | public mempool at first broadcast | sequencer, then block gossip, batch data, or L1 deposit calldata | secret is public from the first broadcast on both |
| Transaction expiry | none | none | cutoffs are SDK-side (Section 11.3) |
| Tag for irreversible decisions | `finalized` (`768` to `1_152` s) | `finalized` (derived from finalized L1 data) | never `latest` or `safe` for risk entry |
| Reorg of a landed `claim` | until finalized | unsafe-head reorg or L1 reorg of the batch | no restart gate; re-claim |
| Censorship path | fee escalation, proposer diversity | `OptimismPortal` forced inclusion | deterministic bound on Base only |
| `msg.sender` of a forced call | n/a | EOA unchanged, L1 contract aliased | Section 11.1 rule 2 |
| Default `claim_window` | `1_800` (LTC), `3_600` (BTC, 2-sided) | `10_800` | Section 2.2 |
| Claim cutoffs | `600` / `120` | `5_400` / `4_500` / `3_600` | Section 11.3 |
| Worst-case visibility of a landed claim | `0` | `54_000` s | Section 11.7 |
| Alice's sweep window (1-sided, policy gap) | `165_600` s | `111_600` s | Section 11.7 |
| `ecrecover` (`0x01`), SHA-256 (`0x02`) | native | native | constructor self-test on every chain |
| Force-send vectors | `SELFDESTRUCT`, fee recipient, beacon withdrawals | `SELFDESTRUCT` | never accounted (Section 8) |
| Fee model | execution gas | execution gas plus L1 data fee | none in contract |
| Bytecode | identical | identical | CI compares runtime code hashes on all four chains |

### 12.1 Gas (Estimates, Not Measurements)

Arithmetic from EIP-2929, EIP-2028 and EIP-3529. `forge snapshot` values in CI are authoritative. Calldata for 356-byte terms is about `5_600` gas. Figures include the `21_000` intrinsic gas.

| Function | Gas | Main components |
| :--- | ---: | :--- |
| `openSwapPublic` | about `58_000` | new swap word `22_100`, `SwapOpened` log `5_500`, validation `2_500` |
| `fundSwapFromPool` | pool `transact` plus about `75_000` | plus `25_000` when the gas drop creates Alice's account |
| `setReady` | about `35_000` | plus `11_600` for the stipend push, plus `25_000` if Bob's account is new |
| `claim`, `refund` | about `60_000` | `revealedSecret` write `22_100`, `ecrecover` `3_000`, swap word `5_000` |
| `refundSecretless` | about `34_000` | no precompile `0x01`, no secret write |
| `cancelMutual` | about `33_000` | plus `1_100` for `SwapCancelled` on the second consent |
| `settlePublic` | about `52_000` (`Claimed`), `47_000` (other) | payout `11_600`; plus `17_100` for the first accrual after a sweep; plus `25_000` for a new destination |
| `settleToPool` | pool `transact` plus about `35_000` | |
| `closeSettled` | about `31_000` net | two slots cleared, refund capped at 20% |
| `sweepDeployerFee` | about `34_000` net | |
| Forced deposit (L1 side) | about `80_000` to `120_000` L1 gas | portal call, log, L2 gas burn |

- A public EVM leg costs about `216_000` gas in total: about `104_000` for the funder (`openSwapPublic`, `setReady` with stipend) and about `112_000` for the claimer (`claim`, `settlePublic`).
- Pool `transact` is `0.83M` to `1.05M` (`01-SPEC-EVM-POOL.md` Section 13).
- On Base the execution gas is the same and the L1 data fee for about 450 bytes is negligible. The cost matters on L1 only.
- `setReady` with a stipend needs `gasleft() >= 80_000` at the push; the SDK sets a gas limit of at least `150_000`.

### 12.2 Per-Chain SDK Defaults

| Parameter | L1-hosted leg | Base-hosted leg |
| :--- | :--- | :--- |
| `claim_window` default | `1_800` (LTC), `3_600` (BTC, 2-sided) | `10_800` |
| Claimer authority | EOA recommended | forcible authority required |
| Forced-path L1 funding | n/a | required for the claimer |
| Lock acceptance | `finalized` | `finalized` |

### 12.3 CI Gas Ceilings

`claim <= 75_000`, `refund <= 75_000`, `refundSecretless <= 45_000`, `openSwapPublic <= 70_000`, `setReady <= 50_000` excluding the push, `cancelMutual <= 45_000`, `settlePublic <= 85_000` excluding account creation and payee code, `closeSettled <= 50_000`, `sweepDeployerFee <= 50_000`. `fundSwapFromPool` and `settleToPool` MUST stay within the pool ceiling plus `110_000` and `60_000`.

## 13. Verification

### 13.1 Invariants (Foundry and Formal)

| ID | Invariant | Verified by |
| :--- | :--- | :--- |
| `ES-1` | `terms_hash` matches the reference encoder; changing any terms byte, `chainid` (`vm.chainId`) or the escrow address changes it | differential fuzz |
| `ES-2` | Every opening rule of Section 4 rejects with its code; valid terms open | unit, one case per rule |
| `ES-3` | `(S - S_left) + winner_gwei + fee_accrued == V` for every terminal status; `vault_required` cannot overflow `uint64` | `halmos`, fuzz |
| `ES-4` | `address(this).balance >= 10^9 * (sum of unsettled vault remainders) + accruedDeployerFeeWei`, with a handler that force-sends ETH | Foundry invariant |
| `ES-5` | Only these edges exist: `None -> Open -> Ready -> Claimed`, `Open -> Refunded`, `Ready -> Refunded`, `Open -> Cancelled`, `Ready -> Cancelled`, terminal `-> None` by `closeSettled` | Foundry invariant |
| `ES-6` | For a `Ready` swap no timestamp admits both `claim` and `refund`; `refundSecretless` is never earlier than `refund` | `halmos` |
| `ES-7` | `mulBaseEq(u, addr(u * G))` is true for `1 <= u < N`; false for `0`, `u >= N` and any other address; both parity branches and `s == SECP_HALF_N` covered | differential fuzz against a reference library, vectors |
| `ES-8` | `claim`, `refund` and `refundSecretless` make no call except to `0x01` and `0x02`, move no ETH, and succeed with a reverting pool, payee and fee recipient | static scan, unit |
| `ES-9` | `revealedSecret` is written at most once per swap life; it is the scalar of `U_b` on `Claimed`, of `U_a` or zero on `Refunded`, zero on `Cancelled` | Foundry invariant |
| `ES-10` | Caller checks: only Alice for `setReady`, `refund`, `refundSecretless`; only Bob for `claim`; only the winner for settlement | fuzz |
| `ES-11` | Stipend: paid exactly once in total; the `80_000` gas floor holds; a reverting or gas-burning Bob cannot block `setReady` | unit with malicious payees |
| `ES-12` | `fundSwapFromPool`: `adapterDataHash == terms_hash` is forced; `POOL_RECEIVED_WEI == publicOut * 10^9`; drop equals `publicOut - vault_required`; a copied proof fails at the pool and with other terms | integration |
| `ES-13` | `receive()` reverts unless `msg.sender == POOL` and `EXPECT_POOL == 1` | unit |
| `ES-14` | `settleToPool`: `publicIn == winner_gwei`, exact `msg.value`, winner check enforced | integration |
| `ES-15` | Fee: `F = floor(P * bps / 10_000)`; accrues only on `Claimed`; the fee recipient cannot delay any settlement; `sweepDeployerFee` sends the accrual, never the balance | unit, fuzz |
| `ES-16` | Reentrancy through destination, Bob, Alice, fee recipient or pool payees reverts `0x7017` | unit |
| `ES-17` | `closeSettled` only after `settled_at + 2_592_000` and `t0`; the same terms can never be re-opened | unit with `vm.warp` |
| `ES-18` | After a state rollback of a landed `claim`, the same claim succeeds again while `block.timestamp < t_claim_deadline` | unit with snapshots |
| `ES-19` | A forced deposit from Bob's EOA claims; one from an aliased sender reverts `0x700B`; alias vectors hold | fork test |
| `ES-20` | 2-sided model over two instances: with Rule 2S-1 and the Section 11.3 cutoffs, neither fault state of Section 10.6 is reachable for an honest party | model-based fuzz |
| `ES-21` | Solana `mul_base_eq` reference and `mulBaseEq` accept the same `(k, K)` set on shared vectors; the SEC1 and affine encodings agree | cross-implementation vectors |
| `ES-22` | No `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2` | static scan |
| `ES-23` | Runtime code hash identical on chain ids `1`, `11155111`, `8453`, `84532`; the constructor self-test passes on each | deployment script, fork test |
| `ES-24` | Gas ceilings of Section 12.3 | `forge snapshot` gate |

### 13.2 Test Vectors

`vectors/evm_escrow_secp_v1_vectors.json` families:

- `terms_evm`: encode, decode and one rejection per rule.
- `terms_hash_evm`: on all four chain ids.
- `evm_instance_id`, `sol_instance_id`.
- `mul_base_eq_evm`: `u = 1`, `u = 2`, `u = N - 1`, `u = 0`, `u = N`, and the `SECP_HALF_N` boundary.
- `addr_of_point`, `swap_core_packing`, `fee_and_conservation`.
- `key_derivation_evm`: BIP32 authorities and the HMAC context with `EVM_INSTANCE_ID`.
- `pok_evm`.
- `taproot_handover_evm`: lock output and both sweeps with an EVM `terms_hash`.
- `two_sided`: both legs' terms for the six ordered chain pairs, shared `K`, stagger arithmetic, decision table.
- `forced_deposit`: portal calldata, `opaqueData` offsets, alias.

Alias vectors: `0x0000000000000000000000000000000000000000 -> 0x1111000000000000000000000000000000001111` and `0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF -> 0x1111000000000000000000000000000000001110`.

Reused unchanged from the Solana vector files: `CScriptNum`, `asset_chain_tag`, BIP327 `KeyAgg`, BIP340, BIP341 and BIP350 families.

### 13.3 Deviations from Solana `parnote-escrow-secp256k1`

| Topic | Solana | EVM | Reason |
| :--- | :--- | :--- | :--- |
| Terms | 312 B, little-endian, SEC1 keys, 32-byte authorities | 356 B, big-endian, `host_chain_id`, `integrator_id`, affine keys, 20-byte authorities | `ecrecover` binds an address of both coordinates; fork-safe chain binding; tamper-proof integrator attribution |
| `terms_hash` | `parnote-secp-v02`, `program_id` | `parnote-secp-evm-v1`, `address(this)`, `terms` (containing `host_chain_id`) | replay protection across L1, Base and forks without stranding open swaps |
| State | 448 B full and 312 B settled accounts | one word plus the scalar; terms in calldata and one log | storage cost |
| Opening from the pool | `create_swap` + `fund_swap_from_pool`, `Unfunded`, `close_unfunded` | one `fundSwapFromPool` | no packet limit |
| Gas for a shielded funder | separate fee payer | gas drop from `public_out` | no fee payer on EVM |
| `refund` forms | one instruction, by data length | `refund` and `refundSecretless` | ABI clarity |
| `cancel_mutual` | two signers in one transaction | two consent calls | no multi-signer transaction |
| Deployer fee | paid during settlement, `is_unpayable` guard | accrued, swept by `sweepDeployerFee` | the fee recipient cannot block a winner |
| Stipend | skipped if Bob is unpayable | pushed with `30_000` gas, `80_000` gas floor | same goal |
| Undisbursed stipend on `Claimed` | stays in the vault dust | paid to Bob at settlement | zero-dust accounting |
| Amount floors | rent minimum | `payout_gwei > 0` | no rent |
| Early close | both signatures | none | early delete would allow re-opening |
| `mul_base_eq` | limb arithmetic, 64-byte point | `mulmod`, 20-byte address | precompile interface |
| Clock | `Clock` sysvar, finality in seconds | `block.timestamp`, finality in minutes | Section 11.5 |
| Transaction expiry | `recent_blockhash` | none | Section 11.3 rule 6 |
| Forced inclusion | none | `OptimismPortal` on Base | Section 11.6 |
| Recovery discovery | `getProgramAccounts` with `memcmp` | `SwapOpened` logs; terms kept off chain | storage-light design |
| Error codes | implementation-defined `0x7000` base | fixed table of Section 6.1 | |
| 2-sided mode | not specified | Section 10 (SDK convention, no on-chain change) | new counter-assets |

### 13.4 Open Audit Items

| ID | Point | Draft position |
| :--- | :--- | :--- |
| `EVM-SECP-O1` | `SDK_MIN_CLAIM_WINDOW_L1_S = 1_800` (LTC) against L1 finality of `768` to `1_152` s and the `600` s cutoff | Bob has `48` to `432` s for the initial broadcast. Funds are safe (a missed window ends in `refund`), but swaps can fail to complete. Raise the LTC default to `3_600` before freeze, or accept the failure rate. |
| `EVM-SECP-O2` | `SOL_INSTANCE_ID` is a new off-chain identifier | Needs adoption in the Solana SDK documents. No program change. |
| `EVM-SECP-O3` | `LAND(L1) = 7_200` has no protocol-level forced inclusion behind it | Conservative judgment value (2 h); revisit with measured L1 inclusion data. |
| `EVM-SECP-O4` | The sequencing window is 3,600 L1 blocks; missed slots stretch `BASE_SEQ_WINDOW_S` | Raised to `54_000` s (>=20% missed L1 slots absorbed); the Base window of Section 11.7 stays `111_600` s (31 h). |
| `EVM-SECP-O5` | Solana clock behaviour after a halt (`VIS` and `LAND` both charge the full `68_400` s) | Conservative double count; may be reduced after analysis. |
| `EVM-SECP-O6` | Portal deposit availability under pause or upgrade | SDK simulation gate of Section 11.6; trust assumption on the Base portal. |
| `EVM-SECP-O7` | Sections 1 to 9 of this document reference the rules above by number | Cross-references `9.4`, `10.2`, `10.3`, `11.1` to `11.4` match this continuation. |

## 14. Shared Core and Ethereum L1 `ParnoteEscrowSecp256k1LUSD` Leaf

To enable direct 1-hop swaps (`BTC`, `LTC`, `SOL`, `Base ETH` <-> `P[LUSD]`) and same-chain 2-sided `P[ETH] <-> P[LUSD]` swaps (using one shared secp256k1 scalar with zero extra swap-adapter code), the implementation splits this contract into an abstract core and two minimal value-movement leaves:

```text
abstract EscrowCoreSecp256k1     // 356 B terms parsing, terms_hash, state machine, timelocks, mulBaseEq, 5 bps fee math, tstore lock
  |-- ParnoteEscrowSecp256k1     // Native ETH leaf (Ethereum L1 + Base L2, payable openSwapPublic, zero ERC-20 code)
  +-- ParnoteEscrowSecp256k1LUSD // LUSD leaf (Ethereum L1 only, non-payable, IERC20 LUSD + P[LUSD] immutables)
```

### 14.1 LUSD Leaf Rules (Ethereum L1 Only)
- **Not deployed on Base L2:** Base L2 remains strictly native ETH-only.
- **Inheritance:** `EscrowCoreSecp256k1` keeps core entry logic `internal` (avoiding `payable` -> `nonpayable` Solidity override errors). `ParnoteEscrowSecp256k1` exposes `external payable openSwapPublic`, while `ParnoteEscrowSecp256k1LUSD` exposes non-payable `external openSwapPublic` and `IParnoteEscrowSecp256k1LUSD` (no `receive()` or `fallback()`).
- **Immutables & mainnet pin:** `POOL = P[LUSD]` and `LUSD` immutable. Constructor verifies `LUSD.code.length > 0`, `IERC20Metadata(LUSD).decimals() == 18`, `if (block.chainid == 1) require(LUSD == 0x5f98805A4E8be255a32880FDeC7F6728C6568bA0)`, caches Liquity's `TROVE_MANAGER`, `STABILITY_POOL`, and `BORROWER_OPERATIONS` (queried from `LUSD.troveManagerAddress()` / `stabilityPoolAddress()` / `borrowerOperationsAddress()` and verified against mainnet constants on `chainid == 1`), verifies `DEPLOYER_FEE_RECIPIENT` is not any forbidden LUSD address, and grants one-time `SafeERC20.forceApprove(LUSD, POOL, type(uint256).max)` (verifying resulting allowance). Liquity v1 `LUSDToken.transferFrom` decrements every allowance, `type(uint256).max` included, so the approval shrinks by each `P[LUSD]` pull; it cannot run out because the LUSD supply is far below `2^255`.
- **Unit & fee parity:** All term amounts (`payout_gwei`, `claim_stipend_gwei`, `deployer_fee`) represent `10^-9 LUSD` units (`10^9` base units, widened to `uint256` before arithmetic). Canonical `DEPLOYER_FEE_BPS = 5` accrues in kind (`LUSD`) in `accruedDeployerFeeWei` (keeping the ABI getter name identical across leaves; represents base units `10^-18 LUSD`) and is swept via `sweepDeployerFee()` to `DEPLOYER_FEE_RECIPIENT`. Solvency invariant: `LUSD.balanceOf(address(this)) >= 10^9 * (unsettled vault remainders) + accruedDeployerFeeWei`.
- **Public opening (`openSwapPublic`):** pulls `uint256(vault_required) * 10^9` LUSD from `msg.sender` via `SafeERC20.safeTransferFrom` and requires exact balance delta `LUSD.balanceOf(address(this)) - balBefore == uint256(vault_required) * 10^9` (`0x700F`).
- **Pool funding (`fundSwapFromPool`) - exact zero gas-drop:** requires **`args.publicOut == vault_required`** (exact, reverting `0x7010` otherwise, so no excess LUSD can ever be trapped!). The escrow calls `P[LUSD].transact(args)` synchronously under Pool Rule A-1 (`msg.sender == address(this)` and `adapterDataHash == terms_hash`) and verifies exact LUSD balance delta `LUSD.balanceOf(address(this)) - balBefore == uint256(vault_required) * 10^9` (`0x7012`). No `EXPECT_POOL`/`receive()` is used.
- **Pool settlement (`settleToPool`) - exact debit:** the escrow reads `LUSD.balanceOf(address(this))` before and after `P[LUSD].transact(args)` and requires `before >= after && before - after == uint256(winner_gwei) * 10^9` (`0x7012`); an unreadable balance also reverts `0x7012`.
- **In-kind stipend & cold ERC-20 gas floor:** `claim_stipend` is denominated in `LUSD` and pushed on `setReady` using **`LUSD_STIPEND_PUSH_GAS = 65_000`** and **`LUSD_STIPEND_PUSH_MIN_GASLEFT = 120_000`** (SDK `setReady` gas limit `>= 200_000`; cold `LUSD.transfer` to a fresh EOA requires ~`32k..35k` gas inside `LUSDToken`, so the ETH leaf's `30_000` gas limit MUST NOT be inherited). On failure, `STIPEND_DISBURSED` is cleared and the stipend is paid at settlement.
- **LUSD recipient validation (mandatory everywhere):** Reject `address(0)`, `LUSD`, `TROVE_MANAGER`, `STABILITY_POOL`, `BORROWER_OPERATIONS`, `address(this)`, and `POOL` for `alice_refund_auth`, `bob_claim_auth` (`0x7003`), `settlePublic` `destination` (`0x7011`), and build-time `DEPLOYER_FEE_RECIPIENT`. For `args.feeRecipient` (`0x7011`), unconditionally reject `{LUSD, TROVE_MANAGER, STABILITY_POOL, BORROWER_OPERATIONS, address(this), POOL}`, and reject `address(0)` only when `args.fee > 0` (matching `01-SPEC` `0x5006`).
- **L1 ETH gas for LUSD-leg authorities:** Because `setReady`, `claim`, `refund`, `cancelMutual`, `settlePublic`, and `settleToPool` require `msg.sender == authority`, plain EOA authorities on LUSD legs MUST hold L1 ETH for gas (e.g., via a plain `P[ETH]` withdrawal) or use an L1 ERC-4337/EIP-7702 account with an LUSD paymaster.
- **Same-chain `P[ETH] <-> P[LUSD]` 2-sided mode:** Uses `ParnoteEscrowSecp256k1` as one leg and `ParnoteEscrowSecp256k1LUSD` as the counter-leg under one shared scalar `k` (Section 10, `STAGGER = 7_200` s, `claim_window >= 3_600` s). `EVM_INSTANCE_ID` differs between the two legs because their escrow addresses differ, and `asset_chain_tag` uses `ethereum:ETH` and `ethereum:LUSD`.

