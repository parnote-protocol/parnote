# Parnote v2.3 EVM: `ParnoteBond.sol` Specification

- **Status:** DRAFT (EVM port, pre-freeze audit input)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/ParnoteBond.sol` (immutable, no proxy, no owner, no pause, zero fee)
- **Targets:** Ethereum Mainnet (`1`), Sepolia (`11155111`), Base Mainnet (`8453`), Base Sepolia (`84532`), one shared bytecode
- **Depends on:** `ParnotePool` (`01-SPEC-EVM-POOL.md`), referred to below as `POOL`
- **Source specification:** `BOND.md` v2.3 (`BOND-D11`, `BOND-D12`)
- **Changes to the Solana programs or the circuit:** none

## 1. Scope

`ParnoteBond` holds maker collateral in native ETH. A bond has a fixed size `bonded_gwei >= MIN_BOND_GWEI` that is a multiple of `MIN_BOND_GWEI`. It is funded only from the shielded pool, advertises a 32-byte endpoint key and a supported-asset bitmask for maker discovery, and is released to its cold authority only after an on-chain unbonding delay.

| Key | Type | Role |
| :--- | :--- | :--- |
| `cold_authority` | `address` | Capital, descriptor, rotation, unlock and withdraw authority. It is `msg.sender` of every function except `fundBondFromPool`. |
| `hot_pubkey` | `bytes32` | Raw Ed25519 public key that signs maker snapshots and quotes off chain. It never sends a transaction and is never verified on chain. |

The contract is a registry. It has no slashing, no admin key, no pause switch, no upgrade hook and no fee of any kind (Section 4). Normative keywords follow RFC 2119.

## 2. Constants

### 2.1 On-Chain

| Name | Value |
| :--- | :--- |
| `GWEI` | `1_000_000_000` wei |
| `MIN_BOND_GWEI` | `10_000_000` (`0.01` ETH, `10^16` wei); floor and rounding step |
| `UNBONDING_DELAY_MAINNET_S` | `604_800` (7 days) |
| `UNBONDING_DELAY_TESTNET_S` | `600` |
| `BOND_ID_TAG_EVM` | ASCII `parnote-bond-evm-v1` (19 bytes) |
| `BOND_FUND_TAG_EVM` | ASCII `parnote-bond-fund-evm-v1` (24 bytes) |
| `POOL` | constructor immutable; identical on all chains |
| Precompiles used | `0x02` (SHA-256) |

Run-time delay selection, evaluated at every withdrawal:

```text
unbonding_delay_s = 600        if block.chainid == 11155111 or block.chainid == 84532
                  = 604_800    otherwise
```

- One bytecode serves all four chains.
- Every unlisted chain id, including the id of a future chain split, gets the 7-day delay. The short delay cannot be obtained outside the two listed test networks.
- All times use `block.timestamp`. `block.number` and `tx.origin` are never read.

### 2.2 Off-Chain (Discovery Clients, Normative)

| Name | Value | Use |
| :--- | :--- | :--- |
| `ACTIVATION_DELAY_MAINNET_S` | `86_400` | a bond counts only when `finalized_now >= funded_at + delay` |
| `ACTIVATION_DELAY_TESTNET_S` | `60` | same, on `11155111` and `84532` |
| `BOND_ACK_TAG_EVM` | ASCII `parnote-bond-ack-evm-v1` (23 bytes) | hot-key acknowledgment (Section 10.3) |

## 3. Contract Properties

1. Immutable. No admin key, no pause, no upgrade path, no parameter writable after construction.
2. Forbidden in source and Yul: `tx.origin`, `block.number`, `blockhash`, `block.coinbase`, `block.prevrandao`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`. CI MUST fail on any occurrence.
3. Authorization is by `msg.sender` only. No signature is verified on chain.
4. The only address constant is `POOL`. There is no fee recipient and no fee arithmetic.
5. Every amount is in gwei. Every wei transfer is `gwei * 10^9`.
6. No function has an upper time bound. Censorship or clock lag can delay a bond owner but cannot cost funds.

### 3.1 Build and Deployment

- Compiler settings as in `01-SPEC-EVM-POOL.md` Section 4.1.
- Deployed with `CREATE2` through `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `SHA256("parnote-evm-bond-v1")`, constructor argument `POOL`. The pool address is identical on all chains, so the init code, the bond address and the runtime bytecode are identical too.
- The constructor MUST NOT read `msg.sender` and writes no storage. It reverts `0x100E` unless `POOL` is outside `0x00..0xffff`, is not the bond itself and has code (`POOL.code.length != 0`).
- The SDK pins the bond address and `keccak256(runtime code)` per chain.

## 4. Zero-Fee Design

`ParnoteBond` is strictly and unconditionally zero-fee (`0 bps`, port of `BOND-D12`).

- `withdrawPublic` pays exactly `bonded_gwei * 10^9` wei to `exitRecipient`.
- `withdrawToPool` deposits exactly `bonded_gwei` into the pool (`publicIn == bonded_gwei`).
- No other function moves ETH out of the contract.
- The only wei that reaches neither the bond nor the owner's chosen recipients is the pool relayer fee that the prover's own `transact` proof pays out of the pool.

A bond is collateral, not a trade. The unbonding delay already prevents churn, so a fee would add no Sybil resistance. Protocol deployer fees exist only on settled swaps in the escrow adapter (`02-SPEC-EVM-ESCROW-SECP256K1.md` Section 8).

## 5. Units and Bond Sizing

- `bonded_gwei` is a `uint64` in gwei, consistent with pool rule U-1. `bonded_wei = uint256(bonded_gwei) * 10^9`.
- On-chain rule: `bonded_gwei >= 10_000_000 && bonded_gwei % 10_000_000 == 0`. In wei: `bonded_wei >= 0.01 ETH` in steps of `0.01 ETH`.
- The size is fixed at `createBond` and never changes.
- The low immutable floor stays usable across large ETH price moves. Clients enforce higher dynamic display floors off chain.
- Round steps keep pool withdrawal amounts in a small set of denominations.

## 6. Identifiers and Storage

### 6.1 `bond_id`

```text
bond_id = SHA256(
    "parnote-bond-evm-v1"          // [  0,  19)
 || uint256_be(block.chainid)      // [ 19,  51)
 || address(this)                  // [ 51,  71)
 || cold_authority                 // [ 71,  91)
 || salt[16]                       // [ 91, 107)
)                                  // 107-byte preimage
```

- `cold_authority` is `msg.sender` of `createBond`, so nobody can occupy another owner's identifier.
- The identifier is unique across chains although the contract address is shared.
- It is computed once, at `createBond`. Later calls take `bondId` as an argument, so a bond stays reachable after a chain id change.

### 6.2 Storage Layout

| Slot | Name | Type |
| ---: | :--- | :--- |
| `0` | `bonds` | `mapping(bytes32 bondId => Bond)`; four words at `keccak256(bondId . 0) + 0..3` |
| `1` | `totalBondedGwei` | `uint64` |

`Bond` word `0`:

| Bits | Field | Notes |
| :--- | :--- | :--- |
| `[0, 8)` | `state` | `0 None`, `1 Unfunded`, `2 Active`, `3 Unlocking` |
| `[8, 72)` | `bonded_gwei` | `uint64` |
| `[72, 232)` | `cold_authority` | `address`; never changes |
| `[232, 256)` | reserved | zero |

`Bond` word `1`:

| Bits | Field | Notes |
| :--- | :--- | :--- |
| `[0, 40)` | `funded_at` | `uint40`; `0` while `Unfunded`; set by `fundBondFromPool` and `cancelUnlock` |
| `[40, 80)` | `unlock_requested_at` | `uint40`; `0` unless `Unlocking` |
| `[80, 120)` | `descriptor_updated_at` | `uint40`; `0` until the first setter (`fundBondFromPool`, `updateDescriptor`, `rotateHotKey`) |
| `[120, 184)` | `descriptor_rev` | `uint64`; starts at `1` |
| `[184, 248)` | `supported_assets_bitmask` | `uint64` |
| `[248, 256)` | reserved | zero |

`Bond` word `2`: `hot_pubkey` (`bytes32`). `Bond` word `3`: `onion_v3_pubkey` (`bytes32`).

- `salt` is not stored. It is bound in `bond_id` and emitted in `BondCreated`.
- Solana state codes map as `Unfunded 0 -> 1`, `Active 1 -> 2`, `Unlocking 2 -> 3`. Code `0` means that no bond exists.
- Transient storage: slot `0` reentrancy lock, slot `1` `EXPECT_POOL` flag, slot `2` `POOL_RECEIVED_WEI`.
- There is no per-bond vault. The contract balance backs all bonds, and `totalBondedGwei` is the sum of `bonded_gwei` over `Active` and `Unlocking` bonds.

## 7. ABI

```solidity
interface IParnoteBond {
    error BondError(uint16 code);

    event BondCreated(bytes32 indexed bondId, address indexed coldAuthority, bytes32 indexed hotPubkey,
                      bytes16 salt, uint64 bondedGwei, bytes32 onionV3Pubkey, uint64 supportedAssetsBitmask);
    event BondFunded(bytes32 indexed bondId, uint64 bondedGwei, uint40 fundedAt);
    event BondClosedUnfunded(bytes32 indexed bondId);
    event DescriptorUpdated(bytes32 indexed bondId, bytes32 onionV3Pubkey,
                            uint64 supportedAssetsBitmask, uint64 descriptorRev);
    event HotKeyRotated(bytes32 indexed bondId, bytes32 indexed hotPubkey, uint64 descriptorRev);
    event UnlockRequested(bytes32 indexed bondId, uint40 unlockRequestedAt);
    event UnlockCancelled(bytes32 indexed bondId, uint40 fundedAt);
    event BondWithdrawn(bytes32 indexed bondId, address destination, uint64 bondedGwei);   // destination 0 = pool

    function createBond(uint64 bondedGwei, bytes16 salt, bytes32 hotPubkey, bytes32 onionV3Pubkey,
                        uint64 supportedAssetsBitmask) external returns (bytes32 bondId);
    function fundBondFromPool(bytes32 bondId, IParnotePool.TransactArgs calldata args) external;
    function closeUnfunded(bytes32 bondId) external;
    function updateDescriptor(bytes32 bondId, bytes32 onionV3Pubkey, uint64 supportedAssetsBitmask) external;
    function rotateHotKey(bytes32 bondId, bytes32 newHotPubkey) external;
    function requestUnlock(bytes32 bondId) external;
    function cancelUnlock(bytes32 bondId) external;
    function withdrawPublic(bytes32 bondId, address exitRecipient) external;
    function withdrawToPool(bytes32 bondId, IParnotePool.TransactArgs calldata args) external;
    receive() external payable;

    function getBond(bytes32 bondId) external view returns (
        uint8 state, uint64 bondedGwei, address coldAuthority, bytes32 hotPubkey, bytes32 onionV3Pubkey,
        uint64 supportedAssetsBitmask, uint64 descriptorRev,
        uint40 fundedAt, uint40 unlockRequestedAt, uint40 descriptorUpdatedAt);
    function bondIdOf(address coldAuthority, bytes16 salt) external view returns (bytes32);
    function adapterDataHashOf(bytes32 bondId) external view returns (bytes32);
    function unbondingDelayS() external view returns (uint40);
    function withdrawableAt(bytes32 bondId) external view returns (uint40);   // 0 unless Unlocking
    function totalBondedGwei() external view returns (uint64);
    function POOL() external view returns (address);
    function MIN_BOND_GWEI() external pure returns (uint64);
}
```

With `T = (uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes)`, the canonical signatures are:

`createBond(uint64,bytes16,bytes32,bytes32,uint64)`, `fundBondFromPool(bytes32,T)`, `closeUnfunded(bytes32)`, `updateDescriptor(bytes32,bytes32,uint64)`, `rotateHotKey(bytes32,bytes32)`, `requestUnlock(bytes32)`, `cancelUnlock(bytes32)`, `withdrawPublic(bytes32,address)`, `withdrawToPool(bytes32,T)`, `getBond(bytes32)`, `bondIdOf(address,bytes16)`, `adapterDataHashOf(bytes32)`, `unbondingDelayS()`, `withdrawableAt(bytes32)`, `totalBondedGwei()`, `BondError(uint16)`.

Selectors and event topics are `keccak256` of these strings. They are generated and pinned in `vectors/evm_abi_v1.json` and are not hand-transcribed here.

### 7.1 Error Codes

All failures revert with `BondError(code)`. Codes shared with `BOND.md` Section 8 keep their numbers. ABI decoding failures and ETH sent to a non-payable function revert with empty data.

| Code | Name | Raised when |
| :--- | :--- | :--- |
| `0x1000` to `0x1007` | reserved | Solana account-model errors; never returned |
| `0x1008` | `BondExists` | `createBond` on an existing `bond_id` (Solana `AccountAlreadyInitialized`) |
| `0x1009` | `InvalidState` | the bond is not in a state the function accepts, including `None` |
| `0x100A` | `InvalidBondAmount` | below `MIN_BOND_GWEI` or not a multiple of it |
| `0x100B` | `InvalidAuthority` | `msg.sender != cold_authority`; zero `hot_pubkey`; new hot key equal to the old one |
| `0x100C` | `InvalidOnionPubkey` | `onion_v3_pubkey == 0` |
| `0x100D` | reserved | `InvalidAssetsBitmask`; never returned (`BOND-D11`) |
| `0x100E` | `AliasedRecipient` | a recipient or fee recipient is `address(0)`, `address(this)` or `POOL` where forbidden |
| `0x100F` | `InvalidTransactArgs` | a `TransactArgs` constraint of Section 9.2 or 9.9 fails |
| `0x1010` | `VaultBalanceMismatch` | `POOL_RECEIVED_WEI != bonded_gwei * 10^9` after the pool call |
| `0x1011` | `UnbondingNotElapsed` | withdrawal before `unlock_requested_at + unbonding_delay_s` |
| `0x1012` | `ArithmeticOverflow` | `descriptor_rev` or `totalBondedGwei` overflow (proven unreachable) |
| `0x1013` | `UnexpectedEther` | `receive()` outside an expected pool payout |
| `0x1014` | `PayoutFailed` | the call paying `exitRecipient` failed |
| `0x1015` | `Reentrancy` | lock already held |

## 8. `adapterDataHash`

```text
adapter_data_hash = SHA256(
    "parnote-bond-fund-evm-v1"     // [  0,  24)
 || uint256_be(block.chainid)      // [ 24,  56)
 || address(this)                  // [ 56,  76)
 || POOL                           // [ 76,  96)
 || bond_id                        // [ 96, 128)
 || u64_be(bonded_gwei)            // [128, 136)
 || cold_authority                 // [136, 156)
 || hot_pubkey                     // [156, 188)
)                                  // 188-byte preimage
```

- The contract computes the hash from storage at `fundBondFromPool`. The caller cannot supply it.
- The Solana preimage (220 bytes) also holds `vault_pda`. EVM has no vault account, and `bond_id` already binds the chain, the contract, the owner and the salt.
- `hot_pubkey` is bound. A `rotateHotKey` between proving and funding invalidates the proof, as on Solana.
- `onion_v3_pubkey` and the bitmask are not bound, as on Solana.

## 9. Functions

Every function except the views and `receive` takes the reentrancy lock (`tstore(0, 1)`, reverting `0x1015` if already `1`) on entry and clears it (`tstore(0, 0)`) on normal exit so multiple calls in the same transaction (for example a multicall or batched maker lifecycle) succeed. "Cold" means the stored `cold_authority`. Cold-only functions revert `0x1009` for a bond in state `None` before the caller check.

### 9.1 `createBond(bondedGwei, salt, hotPubkey, onionV3Pubkey, supportedAssetsBitmask)`

Checks, in this order (port of `BOND-D9`):

1. `bondedGwei >= MIN_BOND_GWEI` and `bondedGwei % MIN_BOND_GWEI == 0` (`0x100A`);
2. `hotPubkey != 0` (`0x100B`);
3. `onionV3Pubkey != 0` (`0x100C`);
4. `bonds[bond_id].state == None` with `bond_id` computed from `msg.sender` (`0x1008`).

Effects: write the four words with `state = Unfunded`, `cold_authority = msg.sender`, `descriptor_rev = 1`, all three timestamps `0`. Emit `BondCreated`. Return `bond_id`.

Every `uint64` bitmask is accepted, including `0`. The function is not payable.

### 9.2 `fundBondFromPool(bondId, args)` (Permissionless)

1. Require `state == Unfunded` (`0x1009`).
2. Require all of the following, else `0x100F` (`0x100E` for the alias check):
   - `args.publicIn == 0`;
   - `args.publicOut == bonded_gwei` (exact; there is no gas drop);
   - `args.flags & 0xFC == 0`;
   - `args.recipient == address(this)`;
   - `args.feeRecipient` is neither `address(this)` nor `POOL`.
3. Copy `args` to memory. Set `flags = (flags & 0x01) | 0x02` and `adapterDataHash` to the value of Section 8.
4. Effects: widen `uint256(totalBondedGwei) + uint256(bonded_gwei)` and require `<= type(uint64).max` (`0x1012`) before storing `totalBondedGwei = uint64(...)` so custom error `0x1012` fires instead of `Panic(0x11)`. Set `state = Active`, `funded_at = descriptor_updated_at = block.timestamp`. Emit `BondFunded`.
5. Set `EXPECT_POOL = 1` and `POOL_RECEIVED_WEI = 0`, call `POOL.transact(args)` with zero value, then set `EXPECT_POOL = 0`, read `POOL_RECEIVED_WEI` and reset it to `0`, so no transient value survives the call. Any pool revert bubbles up and undoes step 4.
6. Require `POOL_RECEIVED_WEI == bonded_gwei * 10^9` (`0x1010`).

Security properties:

- The proof binds `recipient = bond contract`, `public_out` and the hash of Section 8.
- Pool rule A-1 makes the withdrawal executable only by this contract. A copied proof cannot be landed at the pool directly, and it cannot fund another bond, another amount or another hot key.
- Anyone may submit the call. The only possible effect is the intended funding.

### 9.3 `closeUnfunded(bondId)`

Requirements: `state == Unfunded` (`0x1009`), caller is cold (`0x100B`).

Effects: delete the four words. Emit `BondClosedUnfunded`. No ETH moves.

### 9.4 `updateDescriptor(bondId, onionV3Pubkey, supportedAssetsBitmask)`

Requirements: `state` is `Active` or `Unfunded` (`0x1009`; `Unlocking` is rejected), caller is cold (`0x100B`), `onionV3Pubkey != 0` (`0x100C`). Every `uint64` bitmask is accepted.

Effects: write both fields, `descriptor_rev += 1` (checked, `0x1012`), `descriptor_updated_at = block.timestamp`. Emit `DescriptorUpdated`.

`state`, `funded_at`, `bonded_gwei`, `cold_authority` and `hot_pubkey` MUST NOT change (Section 10.2).

### 9.5 `rotateHotKey(bondId, newHotPubkey)`

Requirements: `state` is `Active` or `Unfunded` (`0x1009`), caller is cold (`0x100B`), `newHotPubkey != 0` and `newHotPubkey != hot_pubkey` (`0x100B`).

Effects: write `hot_pubkey`, `descriptor_rev += 1`, `descriptor_updated_at = block.timestamp`. Emit `HotKeyRotated`. `state` and `funded_at` MUST NOT change.

### 9.6 `requestUnlock(bondId)`

Requirements: `state == Active` (`0x1009`), caller is cold (`0x100B`).

Effects: `state = Unlocking`, `unlock_requested_at = block.timestamp`. Emit `UnlockRequested`.

### 9.7 `cancelUnlock(bondId)`

Requirements: `state == Unlocking` (`0x1009`), caller is cold (`0x100B`).

Effects: `state = Active`, `unlock_requested_at = 0`, `funded_at = block.timestamp`. Emit `UnlockCancelled`. The bond loses its activation age.

### 9.8 `withdrawPublic(bondId, exitRecipient)`

Requirements:

- `state == Unlocking` (`0x1009`), caller is cold (`0x100B`);
- `block.timestamp >= unlock_requested_at + unbonding_delay_s`, in `uint256` arithmetic (`0x1011`);
- `exitRecipient` is not `address(0)`, `address(this)` or `POOL` (`0x100E`).

Effects, before the external call: delete the four words, `totalBondedGwei -= bonded_gwei`, emit `BondWithdrawn(bondId, exitRecipient, bonded_gwei)`.

Interaction: `call` `exitRecipient` with `bonded_gwei * 10^9` wei, forwarding all gas and copying no return data. Revert `0x1014` on failure; nothing changes and the owner retries with another recipient.

### 9.9 `withdrawToPool(bondId, args)`

Requirements:

- `state == Unlocking` (`0x1009`), caller is cold (`0x100B`), delay elapsed (`0x1011`);
- `args.publicIn == bonded_gwei`, `args.publicOut == 0`, `args.flags & 0xFE == 0`, `args.adapterDataHash == 0`, else `0x100F`;
- `args.feeRecipient` is neither `address(this)` nor `POOL` (`0x100E`).

Effects, before the external call: delete the four words, `totalBondedGwei -= bonded_gwei`, emit `BondWithdrawn(bondId, address(0), bonded_gwei)`.

Interaction: `POOL.transact{value: bonded_gwei * 10^9}(args)`.

- The bond contract is the pool depositor (`msg.sender` of the pool call) and is bound in the proof by pool rule A-2.
- A pool revert (stale root, TVL cap during the ramp, nullifier race) reverts the withdrawal. The owner retries with a fresh proof or uses `withdrawPublic`.
- The cold-authority check is mandatory: the proof alone does not identify the bond.

### 9.10 `receive()`

Reverts `0x1013` unless `msg.sender == POOL && EXPECT_POOL == 1`. When accepted, it adds `msg.value` to `POOL_RECEIVED_WEI`. A plain pool withdrawal addressed to the bond contract, or any direct transfer, therefore reverts at the sender.

### 9.11 State Machine

```text
None      --createBond-------> Unfunded
Unfunded  --fundBondFromPool-> Active
Unfunded  --closeUnfunded----> None
Active    --requestUnlock----> Unlocking
Unlocking --cancelUnlock-----> Active          (funded_at reset)
Unlocking --withdrawPublic---> None            (after the delay)
Unlocking --withdrawToPool---> None            (after the delay)
```

`updateDescriptor` and `rotateHotKey` are self-loops on `Unfunded` and `Active`. No other edge exists.

A deleted `bond_id` can be created again by the same owner with the same salt; `descriptor_rev` restarts at `1`. Owners SHOULD use a fresh salt per bond.

## 10. Descriptor Semantics

### 10.1 Fields

- `onion_v3_pubkey` is the 32-byte endpoint public key of `BOND.md` Section 5.2: the raw Ed25519 public key of the maker's Tor v3 service. The contract checks only that it is non-zero.
- `supported_assets_bitmask` uses the bit assignments of `BOND.md` Section 5.2 (bits `0..=6` are `ZPH, ZSD, ZRS, ZYS, XMR, LTC, BTC`; bits `7..=63` are forward-compatible). This document assigns no bit. The contract accepts every value.
- `descriptor_rev` increases by exactly `1` on every `updateDescriptor` and `rotateHotKey`.

### 10.2 Soft-Pause (`BOND-D11`)

- `supported_assets_bitmask == 0` hides the maker: discovery clients MUST NOT route a quote to a bond whose bitmask has no bit for the requested asset.
- `updateDescriptor` never changes `state` or `funded_at`. A bond that goes `non-zero -> 0 -> non-zero` stays `Active`, keeps its activation age, and stays locked under the unbonding delay.
- A later non-zero update resumes discovery immediately.
- `requestUnlock -> cancelUnlock` is the opposite: it resets `funded_at` and costs a fresh activation delay.

### 10.3 Discovery Rules (Off Chain)

A discovery client counts a bond only if all of the following hold at the `finalized` tag:

1. `state == Active`;
2. `finalized_now >= funded_at + ACTIVATION_DELAY_S` of the chain;
3. the bitmask has the bit of the requested asset;
4. the maker's snapshot carries a valid hot-key acknowledgment for exactly this bond.

```text
ack_msg = "parnote-bond-ack-evm-v1" || uint256_be(chainid) || bond_contract[20] || bond_id[32]     // 107 bytes
ack     = Ed25519_sign(hot_sk, ack_msg)                                                           // RFC 8032, 64 bytes
valid iff Ed25519_verify(hot_pubkey from getBond(bond_id), ack_msg, ack)
```

The acknowledgment replaces the hot-key signer of the Solana `create_bond` and `rotate_hot_key`. Without it, anyone could register a bond that names a foreign hot key. `hot_pubkey` is not unique on chain.

## 11. Native ETH Safety

1. **Accounting never reads the balance.** `totalBondedGwei` changes only by `+ bonded_gwei` at funding and `- bonded_gwei` at withdrawal.
2. **Solvency invariant:** `address(this).balance >= totalBondedGwei * 10^9` after every call.
3. **Force-sent ETH** (`SELFDESTRUCT` beneficiary, L1 fee recipient, beacon withdrawals, pre-funding of the `CREATE2` address) is an untracked donation. It is trapped and can never be withdrawn.
4. **Checks-effects-interactions** plus the transient lock. Withdrawals delete the bond before the external call.
5. **Payouts** forward all gas and copy no return data.
6. ETH enters only through an expected pool payout (Section 9.10).

## 12. Ethereum L1 vs Base L2

| Topic | Ethereum L1 | Base L2 (OP-Stack) | Rule in this contract |
| :--- | :--- | :--- | :--- |
| Chain id | `1` / `11155111` | `8453` / `84532` | read at run time in `bond_id`, in the adapter hash and for the delay |
| Bond address | identical | identical | `bond_id` separates chains |
| Unbonding delay | `604_800` / `600` s | `604_800` / `600` s | selected by chain id (Section 2.1) |
| Delay in blocks (informative) | `50_400` / `50` slots | `302_400` / `300` blocks | never used; time is `block.timestamp` |
| Timestamp behaviour | slot start, 12 s grid | 2 s grid; may lead its L1 origin by up to `1_800` s and lag during an outage | lead shortens the delay by at most `1_800` s; lag only delays |
| Censorship | proposer and builder level | sequencer; forced inclusion through `OptimismPortal` | no deadline exists, so censorship never costs funds |
| `msg.sender` of a forced call | n/a | EOA unchanged; L1 contract `c` becomes `c + 0x1111000000000000000000000000000000001111` | a cold authority that must be forcible is an EOA or such an alias |
| Cold authority account type | any (EOA, multisig, ERC-4337) | any; an L2-only contract has no forced path | SDK warns when the cold authority on Base is not forcible |
| Registry reads | `finalized` tag | `finalized` tag (L1-finalized batch data) | discovery MUST NOT trust `latest` |
| Force-send vectors | `SELFDESTRUCT`, fee recipient, beacon withdrawals | `SELFDESTRUCT` | donations (Section 11) |
| Fee model | execution gas | execution gas plus L1 data fee | none in contract |
| Bytecode | identical | identical | CI compares runtime code hashes on all four chains |

The contract never reads `tx.origin`. A forced deposit is built as in `02-SPEC-EVM-ESCROW-SECP256K1.md` Section 11.6, with the bond contract as `_to`. For pool-calling forced deposits (`fundBondFromPool` and `withdrawToPool`), the SDK MUST pass `_gasLimit >= 1_400_000` (`SDK_FORCED_L2_GAS_LIMIT_POOL`); for non-pool bond calls (`createBond`, `updateDescriptor`, `rotateHotKey`, `requestUnlock`, `withdrawPublic`, `closeUnfunded`), `_gasLimit >= 300_000` (`SDK_FORCED_L2_GAS_LIMIT_ESCROW`) suffices.

## 13. Gas (Estimates, Not Measurements)

Arithmetic from EIP-2929, EIP-2028 and EIP-3529. `forge snapshot` values in CI are authoritative. Figures include the `21_000` intrinsic gas.

| Function | Gas | Main components |
| :--- | ---: | :--- |
| `createBond` | about `115_000` | four new words `86_300`, log `2_900`, SHA-256 and checks |
| `fundBondFromPool` | pool `transact` plus about `35_000` | plus `17_100` when `totalBondedGwei` was zero |
| `closeUnfunded` | about `34_000` net | four words cleared, refund capped at 20% |
| `updateDescriptor` | about `36_000` | two word updates, log |
| `rotateHotKey` | about `36_000` | two word updates, log |
| `requestUnlock`, `cancelUnlock` | about `34_000` | two word updates, log |
| `withdrawPublic` | about `49_000` net | four words cleared, payout `11_600`; plus `25_000` for a new recipient |
| `withdrawToPool` | pool `transact` plus about `30_000` | |

- Pool `transact` is `0.83M` to `1.05M` (`01-SPEC-EVM-POOL.md` Section 13).
- On Base the execution gas is the same and the L1 data fee is negligible.
- Hard CI ceilings: `createBond <= 130_000`; `updateDescriptor`, `rotateHotKey`, `requestUnlock`, `cancelUnlock`, `closeUnfunded <= 45_000`; `withdrawPublic <= 75_000` excluding account creation and payee code; the two pool functions stay within the pool ceiling plus `60_000`.

## 14. Invariants (Foundry and Formal)

Invariant runs use a pool harness with a stubbed verifier. Integration tests use the real pool and real proofs.

| ID | Invariant | Verified by |
| :--- | :--- | :--- |
| `EB-1` | Zero fee: `withdrawPublic` pays exactly `bonded_gwei * 10^9` to `exitRecipient`; `withdrawToPool` sends exactly that value to `POOL`; no other path moves ETH out | fuzz, static scan (no address constant except `POOL`) |
| `EB-2` | `address(this).balance >= totalBondedGwei * 10^9`, with a handler that force-sends ETH | Foundry invariant |
| `EB-3` | `totalBondedGwei` equals the ghost sum of `bonded_gwei` over `Active` and `Unlocking` bonds | Foundry invariant |
| `EB-4` | `bonded_gwei >= 10_000_000`, a multiple of `10_000_000`, unchanged from creation to deletion | fuzz, `halmos` |
| `EB-5` | Only the edges of Section 9.11 exist | Foundry invariant |
| `EB-6` | Every function except `fundBondFromPool` and the views reverts unless `msg.sender == cold_authority`; `cold_authority` never changes | fuzz |
| `EB-7` | No withdrawal succeeds before `unlock_requested_at + unbonding_delay_s`; the delay is `600` exactly for chain ids `11155111` and `84532` and `604_800` for every other id | `halmos`, fuzz with `vm.chainId` and `vm.warp` |
| `EB-8` | `updateDescriptor` with any `uint64` bitmask, including `0`, preserves `state`, `funded_at`, `bonded_gwei`, `cold_authority`, `hot_pubkey` | `halmos`, fuzz |
| `EB-9` | `descriptor_rev` starts at `1` and increases by exactly `1` per `updateDescriptor` and `rotateHotKey` | Foundry invariant |
| `EB-10` | `cancelUnlock` sets `funded_at = block.timestamp` and `unlock_requested_at = 0` | unit |
| `EB-11` | `updateDescriptor` and `rotateHotKey` revert in `Unlocking` | unit |
| `EB-12` | `fundBondFromPool`: each argument rule rejects; the hash equals the reference encoder; `POOL_RECEIVED_WEI` equals the bond size | integration, differential fuzz |
| `EB-13` | A funding proof fails for another bond, amount, hot key, chain id or contract address, and when sent to the pool directly | integration |
| `EB-14` | `receive()` reverts unless `msg.sender == POOL` and `EXPECT_POOL == 1` | unit |
| `EB-15` | Reentrancy through `exitRecipient` or pool payees reverts `0x1015` | unit with malicious payees |
| `EB-16` | `bond_id` matches the reference encoder; it differs for any change of chain id, contract, owner or salt | differential fuzz |
| `EB-17` | Word packing round-trips for all field values | `halmos` |
| `EB-18` | Force-sent ETH is never paid out | Foundry invariant |
| `EB-19` | No `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2` | static scan |
| `EB-20` | Runtime code hash identical on chain ids `1`, `11155111`, `8453`, `84532` | deployment script |
| `EB-21` | Gas ceilings of Section 13 | `forge snapshot` gate |

## 15. Test Vectors

`vectors/evm_bond_v1_vectors.json` families: `bond_id_evm` (four chain ids), `adapter_data_hash_evm`, `bond_amount` (floor, step, rejections), `unbonding_delay_chainid` (listed and unlisted ids), `bond_word_packing`, `state_machine`, `descriptor_soft_pause`, `bond_ack_evm` (Ed25519, RFC 8032).

## 16. Deviations from Solana `parnote-bond`

| Topic | Solana | EVM | Reason |
| :--- | :--- | :--- | :--- |
| Unit and floor | lamports, `0.05 SOL` floor and step | gwei, `0.01 ETH` floor and step | pool rule U-1 |
| Identity | `bond_pda` from `cold_authority` and salt | `bond_id` with chain id and contract address | shared address across chains |
| Vault | one `vault_pda` per bond | pooled balance, `totalBondedGwei` | no account model |
| State | 168 B account, `Unfunded = 0` | four words, `None = 0`, `Unfunded = 1` | mapping default |
| Time | slots (`1_512_000` / `600`) | seconds (`604_800` / `600`) | `block.timestamp` only |
| Cluster selection | compile-time feature | `block.chainid` at run time | one bytecode |
| `cold_authority` | 32-byte Ed25519 key, signer | `address`, `msg.sender` | EVM authorization |
| `hot_pubkey` | signs `create_bond` and `rotate_hot_key`; may sign `update_descriptor` | `bytes32`, never on chain as a sender | no Ed25519 verification on EVM |
| `update_descriptor` authority | hot or cold | cold only | same |
| `cold != hot` check | on chain | not applicable (different types); `hot_pubkey != 0` | |
| Fee payer, rent recipient | separate accounts | none | gas model, no rent |
| Dust sweep | vault dust to `rent_recipient` | none; donations are trapped | accounting never reads the balance |
| Adapter preimage | 220 B, little-endian | 188 B, big-endian, chain id | replay protection |
| Errors | `0x1000..=0x1012` | shared codes kept, `0x1000..=0x1007` reserved, `0x1013..=0x1015` added | |

## 17. Draft Resolutions (Audit Input)

| ID | Point | Draft resolution |
| :--- | :--- | :--- |
| `EVM-BOND-D1` | One bytecode with two delay values | Run-time `block.chainid` selection with the long delay as the default for every unlisted id (Section 2.1). |
| `EVM-BOND-D2` | The hot key cannot sign EVM transactions | No on-chain proof of possession. The off-chain acknowledgment of Section 10.3 is mandatory for discovery. |
| `EVM-BOND-D3` | `updateDescriptor` is cold-only, so a soft-pause needs the cold key | Accepted for v1. Alternative for audit: an optional secp256k1 descriptor operator address set by the cold authority. |
| `EVM-BOND-D4` | Gas for a fresh cold authority | The owner funds it through a plain relayed pool withdrawal (pool rule A-4). `fundBondFromPool` keeps `publicOut == bonded_gwei` exactly, as on Solana. |
| `EVM-BOND-D5` | `totalBondedGwei` costs one extra slot update per funding and withdrawal | Kept for the on-chain solvency invariant and for mirrors. |
| `EVM-BOND-D6` | Re-creation of a deleted `bond_id` | Allowed, as on Solana. Indexers key on `BondCreated` events; owners SHOULD use fresh salts. |
| `EVM-BOND-D7` | `descriptor_updated_at` at `createBond` | `0` until the first setter (port of `BOND-D3`). |
| `EVM-BOND-D8` | L2 time may lead its L1 origin by up to `1_800` s | Accepted: at most 0.3% of the mainnet delay. The `600` s test delay is not a security parameter. |

## 18. Multi-Asset Discovery Bitmask (Ethereum L1 `LUSD` Support)

- `ParnoteBond` remains strictly **native ETH-only** on both Ethereum L1 and Base L2 (identical bytecode across all four chains, zero ERC-20 code).
- Makers quoting Ethereum L1 `LUSD` pairs (`ParnotePoolLUSD`, `ParnoteEscrowSecp256k1LUSD`, `ParnoteEscrowEd25519LUSD`) post their single anti-Sybil bond in native `ETH` on `ParnoteBond` and advertise `ethereum:LUSD` support via bit `7` (`1 << 7 = 0x80`) in `supported_assets_bitmask`.
- Because `createBond` and `updateDescriptor` accept every `uint64` bitmask without rejecting unknown bits (Section 9.1, Section 9.4), no on-chain contract change is needed when adding `ethereum:LUSD` or future assets.

