# 06 - EVM Stateless Maker RFQ / DvP Router Specification (`ParnoteRfqRouter.sol`)

- **Status:** FINALIZED PRE-FREEZE SPEC (5-family blind-reviewed)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/rfq/ParnoteRfqRouter.sol` (immutable, no proxy, no owner, no pause)
- **Targets:** Ethereum Mainnet (`1`), Sepolia (`11155111`), Base (`8453`), Base Sepolia (`84532`), Arbitrum One (`42161`), Arbitrum Sepolia (`421614`), BNB Smart Chain (`56`), BSC Testnet (`97`) -- identical `CREATE2` bytecode and address
- **Compiler:** `solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`, `optimizer = true`, `bytecode_hash = "none"`, `cbor_metadata = false`
- **Depends on:** `ParnotePool` (`01-SPEC-EVM-POOL.md`), referred to below as `POOL`
- **Purpose:** Zero-TVL, single-transaction same-chain Delivery-versus-Payment (DvP) between any standard exact-transfer ERC-20 token (e.g., `USDC`, `USDT`, `WBTC`, `cbBTC`, `wstETH`) and the host chain's native gas asset (`ETH` or `BNB`) or its shielded pool (`P[ETH]`, `P[BNB]`), settled directly against PEX makers with zero external DEX dependency and zero ERC-20 custody in Parnote contracts.

---

## 1. Security Model and Design Invariants

1. **Zero ERC-20 TVL:** The router NEVER holds ERC-20 tokens between transactions. Every fill pulls ERC-20 directly `from -> to` in the same atomic transaction as the native leg. Rebasing, reflection, and fee-on-transfer tokens are unsupported and rejected by exact balance-delta checks.
2. **Zero Wrapped-Native (`WETH`/`WBNB`) Dependency:** Native legs settle exclusively via `msg.value` or `POOL.transact`, keeping `initCode` and the `CREATE2` address 100% identical across all chains.
3. **Minimal Storage:** Only two storage items exist:
   - `mapping(address => mapping(uint256 => uint256)) public nonceBitmap` (shared maker/taker nonce space per signer; `word = nonce >> 8`, `mask = 1 << (nonce & 0xff)`)
   - `uint256 public accruedDeployerFeeWei` (native-only; invariant `accruedDeployerFeeWei <= address(this).balance`; force-fed native is never swept)
4. **Reentrancy Lock (EIP-1153):** Every state-changing external function (`fillTokenToNative`, `fillTokenToPool`, `fillNativeToToken`, `fillPoolToToken`, `cancelNonce`, `sweepDeployerFee`) MUST check `if (tload(0) != 0) revert RfqError(0xA001); tstore(0, 1);` on entry and `tstore(0, 0);` before returning.
5. **ECDSA-Only Signers:** Orders and quotes are signed by EOAs (ECDSA `ecrecover` only; ERC-1271 smart-account signers are an explicit non-goal in v1, though smart accounts may act as `msg.sender` filler or `recipient`).
6. **Forbidden in source and Yul:** `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`.
7. **Zero-Returndata-Copy Native Calls:** All native transfers use inline assembly `call(gas(), to, amt, 0, 0, 0, 0)` to prevent returndata bombs.

---

## 2. Constants, Constructor, and Fee Math

| Name | Value / Rule |
| :--- | :--- |
| `POOL` | Constructor immutable; canonical native `ParnotePool` address (identical on all chains) |
| `GWEI` | `1_000_000_000` wei |
| `MAX_DEPLOYER_FEE_BPS` | `200` (`2.00%` hard cap) |
| `DEPLOYER_FEE_BPS` | Compile-time constant in `0..=200`; canonical build `5` (`0.05%`) |
| `DEPLOYER_FEE_RECIPIENT` | Compile-time constant EOA (or same-owner counterfactual address across all chains); not zero, not precompile (`0x01..0xffff`), not `POOL`, not `address(this)` |
| `CREATE2` salt | `SHA256("parnote-evm-rfq-router-v1")` via `0x4e59b44847b379578588920cA78FbF26c0B4956C` |
| `POOL_TO_TOKEN_TAG` | `keccak256("parnote-rfq-pool-to-token-v1")` |
| Transient slots | `0`: reentrancy lock; `1`: `EXPECT_POOL`; `2`: `POOL_RECEIVED_WEI` |

Constructor checks (no `msg.sender` or `block.chainid` read):
- `POOL != address(0)` and `POOL.code.length > 0` (`0xA011`)
- `DEPLOYER_FEE_BPS <= MAX_DEPLOYER_FEE_BPS`
- `DEPLOYER_FEE_RECIPIENT != address(0)`, not in `0x01..0xffff`, `!= POOL`, `!= address(this)`

### Gwei-Aligned Fee Math (Native Leg Only)

All native amounts are denominated in **gwei** (`uint64 nativeNetGwei`, matching `01..04-SPEC`) so every quote is natively compatible with `ParnotePool` without rounding lock-outs or `uint256` overflow:

```text
require nativeNetGwei > 0                                               // else 0xA006
deployerFeeGwei = (uint256(nativeNetGwei) * DEPLOYER_FEE_BPS) / 10_000  // floor division
nativeGrossGwei = uint256(nativeNetGwei) + deployerFeeGwei
require nativeGrossGwei <= type(uint64).max                             // else 0xA006
nativeNetWei    = uint256(nativeNetGwei) * GWEI
deployerFeeWei  = deployerFeeGwei * GWEI
nativeGrossWei  = nativeGrossGwei * GWEI
```

---

## 3. EIP-712 Domain, Verbatim Typehashes, and Signatures

### 3.1 Dynamic Domain Separator (Fork-Safe)

Recomputed dynamically with `block.chainid` and `address(this)` (never cached at deploy time):

```text
EIP712_DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
domainSeparator() = keccak256(abi.encode(
    EIP712_DOMAIN_TYPEHASH,
    keccak256("ParnoteRfqRouter"),
    keccak256("1"),
    block.chainid,
    address(this)
))
digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash))
```

### 3.2 `TokenToNativeOrder` (Signed by Taker; Filled by Maker with `msg.value`)

```solidity
struct TokenToNativeOrder {
    address taker;          // ERC-20 owner and signer (MUST != address(0))
    address maker;          // Authorized filler (address(0) = any filler)
    address recipient;      // Native receiver when public (MUST == address(0) when toPool)
    address token;          // ERC-20 token address (extcodesize > 0, != POOL, != address(this))
    uint256 tokenAmount;    // Exact ERC-20 base units pulled from taker -> maker (> 0)
    uint64  nativeNetGwei;  // Exact native gwei delivered to recipient or POOL (> 0)
    bytes32 poolArgsHash;   // bytes32(0) for public; keccak256(abi.encode(poolArgs)) for toPool
    uint64  deadline;       // block.timestamp <= deadline
    uint256 nonce;          // Taker's unique nonce in nonceBitmap[taker]
    uint32  integratorId;   // Opaque attribution tag (0 = none)
}
```

Verbatim typehash:
```text
TOKEN_TO_NATIVE_TYPEHASH = keccak256("TokenToNativeOrder(address taker,address maker,address recipient,address token,uint256 tokenAmount,uint64 nativeNetGwei,bytes32 poolArgsHash,uint64 deadline,uint256 nonce,uint32 integratorId)")
```

### 3.3 `NativeToTokenQuote` (Signed by Maker; Filled by Taker with `msg.value` or `POOL`)

```solidity
struct NativeToTokenQuote {
    address maker;          // ERC-20 owner and signer (MUST != address(0))
    address taker;          // Authorized filler (address(0) = any filler)
    address token;          // ERC-20 token address (extcodesize > 0, != POOL, != address(this))
    uint256 tokenAmount;    // Exact ERC-20 base units pulled from maker -> recipient (> 0)
    uint64  nativeNetGwei;  // Exact native gwei delivered to maker (> 0)
    uint64  deadline;       // block.timestamp <= deadline
    uint256 nonce;          // Maker's unique nonce in nonceBitmap[maker]
    uint32  integratorId;   // Opaque attribution tag (0 = none)
}
```

Verbatim typehash:
```text
NATIVE_TO_TOKEN_TYPEHASH = keccak256("NativeToTokenQuote(address maker,address taker,address token,uint256 tokenAmount,uint64 nativeNetGwei,uint64 deadline,uint256 nonce,uint32 integratorId)")
```

### 3.4 Signature Verification

- Require `sig.length == 65` (`r[32] || s[32] || v[1]`; reject EIP-2098 compact signatures).
- Require `v == 27 || v == 28` and EIP-2 low-S `uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0`.
- Recover signer via `ecrecover(digest, v, r, s)`; require `recovered != address(0) && recovered == expectedSigner`, else revert `0xA004`.

---

## 4. ABI

```solidity
interface IParnoteRfqRouter {
    error RfqError(uint16 code);

    event RfqFilled(
        bytes32 indexed orderHash,     // EIP-712 digest
        address indexed maker,         // Resolved maker (msg.sender if order.maker == 0)
        address indexed taker,         // Resolved taker (msg.sender if quote.taker == 0)
        address token,
        uint256 tokenAmount,
        uint64  nativeNetGwei,
        uint64  deployerFeeGwei,
        bool    tokenToNative,
        bool    usesPool,
        uint32  integratorId
    );
    event NonceCancelled(address indexed signer, uint256 indexed nonce);
    event DeployerFeeSwept(uint256 amountWei);

    function fillTokenToNative(
        TokenToNativeOrder calldata order,
        bytes calldata sig,
        bytes calldata permitData
    ) external payable;

    function fillTokenToPool(
        TokenToNativeOrder calldata order,
        bytes calldata sig,
        bytes calldata permitData,
        IParnotePool.TransactArgs calldata poolArgs
    ) external payable;

    function fillNativeToToken(
        NativeToTokenQuote calldata quote,
        bytes calldata sig,
        address recipient
    ) external payable;

    function fillPoolToToken(
        NativeToTokenQuote calldata quote,
        bytes calldata sig,
        address recipient,
        IParnotePool.TransactArgs calldata poolArgs
    ) external;

    function cancelNonce(uint256 nonce) external;
    function sweepDeployerFee() external;
    receive() external payable;

    function isNonceUsed(address signer, uint256 nonce) external view returns (bool);
    function domainSeparator() external view returns (bytes32);
}
```

---

## 5. Normative Execution Rules

### 5.1 Normative Token Helpers (`TokenLib`)
- `validateToken(token)`: require `token != address(0) && token != POOL && token != address(this) && token.code.length > 0`, else revert `0xA008`.
- `safeBalanceOf(token, account)`: low-level `staticcall` to `balanceOf(address)` (`0x70a08231`); require `success && returndatasize >= 32`, else revert `0xA008`.
- `safeTransferFromExact(token, from, to, amount)`:
  1. `senderBefore = safeBalanceOf(token, from)` and `recvBefore = safeBalanceOf(token, to)`
  2. Low-level `call` to `transferFrom(address,address,uint256)` (`0x23b872dd`); require `success && (returndatasize == 0 || (returndatasize >= 32 && decodedWord == 1))`, else revert `0xA00F` (supports `USDT` void-return while rejecting false/short/non-canonical returns).
  3. `senderAfter = safeBalanceOf(token, from)` and `recvAfter = safeBalanceOf(token, to)`
  4. Require `senderBefore >= senderAfter && (senderBefore - senderAfter) == amount` and `recvAfter >= recvBefore && (recvAfter - recvBefore) == amount`, else revert `0xA009`.
- `tryPermit(token, owner, minValue, permitData)`:
  - If `permitData.length == 0`, return immediately.
  - Require `permitData.length == 160` (`abi.encode(uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)`), else revert `0xA013`.
  - Decode `(value, deadline, v, r, s)`; require `value >= minValue`, else revert `0xA013`.
  - Build call internally with hardcoded selector `0xd505accf` (`permit(address,address,uint256,uint256,uint8,bytes32,bytes32)`) passing `(owner, address(this), value, deadline, v, r, s)` at 0 value. Ignore call failure and returndata unconditionally (resists permit front-running DoS; the subsequent `safeTransferFromExact` is the sole arbiter). Never forward raw `permitData` as calldata. DAI-style permits and Permit2 are unsupported.

### 5.2 `fillTokenToNative` and `fillTokenToPool`
1. Acquire lock (`tload(0) == 0` else `0xA001`; `tstore(0, 1)`).
2. Validate `block.timestamp <= order.deadline` (`0xA002`), `order.taker != address(0)` (`0xA011`), `order.taker != msg.sender` (`0xA003`), `order.maker == address(0) || order.maker == msg.sender` (`0xA003`), `order.tokenAmount > 0` (`0xA006`), `validateToken(order.token)` (`0xA008`).
3. Mode checks:
   - `fillTokenToNative`: require `order.poolArgsHash == bytes32(0)` (`0xA012`), `order.recipient != address(0)` (`0xA011`), `order.recipient != address(this) && order.recipient != POOL && order.recipient != order.token` (`0xA007`).
   - `fillTokenToPool`: require `order.recipient == address(0)` (`0xA012`), `order.poolArgsHash != bytes32(0)` (`0xA012`), `keccak256(abi.encode(poolArgs)) == order.poolArgsHash` (`0xA00B`), `poolArgs.publicIn == order.nativeNetGwei && poolArgs.publicOut == 0 && (poolArgs.flags & 0xFC) == 0` (`0xA012`), `poolArgs.feeRecipient != address(this) && poolArgs.feeRecipient != POOL && (poolArgs.feeRecipient != address(0) || poolArgs.fee == 0)` (`0xA007`, `T32-P3-2`). These checks precede every token and native transfer.
4. Compute gwei fee math (Section 2); require `msg.value == nativeGrossWei` (`0xA00A`).
5. Compute EIP-712 `orderDigest`; verify `order.taker` signature (`0xA004`); test-and-set `nonceBitmap[order.taker][order.nonce >> 8]` bit `order.nonce & 0xff` (`0xA005` if already set).
6. Call `tryPermit(order.token, order.taker, order.tokenAmount, permitData)`.
7. Call `safeTransferFromExact(order.token, order.taker, msg.sender, order.tokenAmount)`.
8. `accruedDeployerFeeWei += deployerFeeWei`.
9. Emit `RfqFilled(orderDigest, msg.sender, order.taker, order.token, order.tokenAmount, order.nativeNetGwei, uint64(deployerFeeGwei), true, isPool, order.integratorId)`.
10. Deliver native leg:
    - `fillTokenToNative`: zero-returndata-copy `call(gas(), order.recipient, nativeNetWei, 0, 0, 0, 0)` (else `0xA00E`).
    - `fillTokenToPool`: `POOL.transact{value: nativeNetWei}(poolArgs)`.
11. Release lock (`tstore(0, 0)`).

### 5.3 `fillNativeToToken` and `fillPoolToToken`
1. Acquire lock (`tload(0) == 0` else `0xA001`; `tstore(0, 1)`).
2. Validate `block.timestamp <= quote.deadline` (`0xA002`), `quote.maker != address(0)` (`0xA011`), `quote.taker == address(0) || quote.taker == msg.sender` (`0xA003`), `recipient != address(0)` (`0xA011`), `recipient != address(this) && recipient != POOL && recipient != quote.maker && recipient != quote.token` (`0xA007`), `quote.tokenAmount > 0` (`0xA006`), `validateToken(quote.token)` (`0xA008`).
3. Compute gwei fee math (Section 2).
4. Compute EIP-712 `quoteDigest`; verify `quote.maker` signature (`0xA004`); test-and-set `nonceBitmap[quote.maker][quote.nonce >> 8]` bit `quote.nonce & 0xff` (`0xA005` if already set).
5. Collect native leg:
   - `fillNativeToToken`: require `msg.value == nativeGrossWei` (`0xA00A`).
   - `fillPoolToToken` (`nonpayable`):
     - Require `poolArgs.publicIn == 0` (`0xA012`), `poolArgs.publicOut == nativeGrossGwei` (`0xA00C`), `poolArgs.recipient == address(this)` (`0xA012`), `(poolArgs.flags & 0xFC) == 0 && (poolArgs.flags & 0x02) != 0` (`0xA012`), `poolArgs.feeRecipient != address(this) && poolArgs.feeRecipient != POOL && (poolArgs.feeRecipient != address(0) || poolArgs.fee == 0)` (`0xA007`, `T32-P3-2`; fails fast instead of reaching the pool's own `address(0)` refusal).
     - Require `poolArgs.adapterDataHash == keccak256(abi.encode(POOL_TO_TOKEN_TAG, quoteDigest, recipient))` (`0xA00B`). *(Cryptographically binds Alice's shielded Groth16 withdrawal to the exact quote and `recipient`, preventing mempool front-running and quote-substitution theft even when `quote.taker == address(0)` for relayer privacy.)*
     - Set `tstore(1, 1)` (`EXPECT_POOL`) and `tstore(2, 0)` (`POOL_RECEIVED_WEI`), call `POOL.transact(poolArgs)`, clear `tstore(1, 0)`, read `tload(2)` and clear `tstore(2, 0)`, require the value read `== nativeGrossWei` (`0xA00C`).
6. Call `safeTransferFromExact(quote.token, quote.maker, recipient, quote.tokenAmount)`.
7. `accruedDeployerFeeWei += deployerFeeWei`.
8. Emit `RfqFilled(quoteDigest, quote.maker, msg.sender, quote.token, quote.tokenAmount, quote.nativeNetGwei, uint64(deployerFeeGwei), false, isPool, quote.integratorId)`.
9. Deliver native leg: zero-returndata-copy `call(gas(), quote.maker, nativeNetWei, 0, 0, 0, 0)` (else `0xA00E`).
10. Release lock (`tstore(0, 0)`).

### 5.4 `cancelNonce`, `sweepDeployerFee`, and `receive`
- `cancelNonce(uint256 nonce)` (`nonpayable`): acquire lock (`0xA001`); check bit in `nonceBitmap[msg.sender][nonce >> 8]`; revert `0xA005` if already set; set bit; emit `NonceCancelled(msg.sender, nonce)`; release lock.
- `sweepDeployerFee()` (`nonpayable`): acquire lock (`0xA001`); `uint256 amount = accruedDeployerFeeWei`; require `amount > 0` (`0xA010`); `accruedDeployerFeeWei = 0` (CEI); emit `DeployerFeeSwept(amount)`; zero-returndata-copy `call(gas(), DEPLOYER_FEE_RECIPIENT, amount, 0, 0, 0, 0)` (else `0xA00E`); release lock. NEVER sweep `address(this).balance`.
- `receive()` (`payable`): require `msg.sender == POOL && tload(0) == 1 && tload(1) == 1`, else revert `0xA00D`; `tstore(2, tload(2) + msg.value)`.

### 5.5 Error Codes (`0xA001..0xA013`)
- `0xA001` `Reentrancy`
- `0xA002` `Expired`
- `0xA003` `UnauthorizedFiller` (incl. self-fill `order.taker == msg.sender`)
- `0xA004` `BadSignature`
- `0xA005` `NonceUsed`
- `0xA006` `BadAmount` (zero amount or gwei overflow)
- `0xA007` `BadRecipient`
- `0xA008` `BadToken` (zero, `POOL`, router, no code, or bad `balanceOf`)
- `0xA009` `ExactTransferMismatch` (`balAfter < balBefore` or `balAfter - balBefore != amount`)
- `0xA00A` `BadMsgValue`
- `0xA00B` `PoolBindingMismatch` (`poolArgsHash` or `adapterDataHash` mismatch)
- `0xA00C` `PoolOutputMismatch`
- `0xA00D` `UnexpectedEth`
- `0xA00E` `NativeTransferFailed`
- `0xA00F` `TokenTransferFailed`
- `0xA010` `NothingToSweep`
- `0xA011` `ZeroAddress`
- `0xA012` `ModeMismatch`
- `0xA013` `BadPermitData`

---

## 6. Solana Parity Note (Zero On-Chain Code Required)

On Solana, no router program is needed: `parnote-exchange` and `parnote-maker` compose a single 2-signer (`Alice` + `Maker`) atomic transaction containing `SPL Token Transfer` + `SystemProgram::transfer` / `parnote-pool::transact` + `5 bps` native fee transfer.

---

## 7. Mandatory Foundry Tests (Prompt 31 Gate)

1. `fillTokenToNative`: pre-approval, 160-byte EIP-2612 `permit`, permit front-running DoS resilience, malformed `permitData` (`0xA013`), `USDT` void-return `transferFrom`, non-canonical bool return (`0xA00F`), fee-on-transfer / decreasing balance (`0xA009`), self-fill (`0xA003`).
2. `fillTokenToPool`: real Groth16 deposit proof into `ParnotePool`, `poolArgsHash` mismatch (`0xA00B`), `publicIn != nativeNetGwei` / `publicOut != 0` (`0xA012`).
3. `fillNativeToToken` & `fillPoolToToken`: real Groth16 withdrawal proof from `ParnotePool` with `flags & 0x02` and `adapterDataHash` binding; **mandatory hijack tests** proving swapped `recipient` and swapped attacker `quote` both revert `0xA00B`; unsolicited ETH to `receive()` reverts `0xA00D`.
4. `cancelNonce` (unused succeeds, used reverts `0xA005`), replay (`0xA005`), `Expired` (`0xA002`), high-S & 64-byte EIP-2098 sigs (`0xA004`), wrong `chainId` domain separation.
5. `sweepDeployerFee`: exact `5 bps` gwei fee accrual, `0xA010` on empty, ignores force-fed ETH (`vm.deal` / selfdestruct), reentrancy guard (`0xA001`), reverting recipient (`0xA00E`).
6. Static scan & multi-chain `CREATE2` address identity across chain IDs `1`, `8453`, `42161`, `56`.
