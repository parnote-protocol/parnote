# Parnote v2.3 EVM: `ParnotePool.sol` Specification

- **Status:** DRAFT (EVM port, pre-freeze audit input)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/ParnotePool.sol` (immutable, no proxy, no owner, no pause)
- **Targets:** Ethereum Mainnet (`1`), Sepolia (`11155111`), Base Mainnet (`8453`), Base Sepolia (`84532`), one shared bytecode
- **Circuit:** `circuits/transact.circom` at commit `81a18a9`, unchanged. One `transact.zkey` and one `verification_key` for Solana, Ethereum L1 and Base L2.
- **Changes to the Solana programs or the circuit:** none

## 1. Scope

`ParnotePool` is a depth-32, 2-in-2-out shielded pool of native ETH (`P[ETH]`) verified with BN254 Groth16 through the EIP-196/197 precompiles. It proves exactly the statement of `PROTOCOL_POOL.md` Section 13 with the same seven public inputs in the same order. Only the following differ from the Solana pool:

1. the unit of the `u64` amounts (Section 3);
2. the `ext_hash` preimage (Section 8), which binds `block.chainid` and `address(this)`;
3. the proof wire encoding (uncompressed EIP-197 instead of 128 B compressed, Section 9.2);
4. account mechanics (storage mappings instead of PDAs, `msg.sender` instead of signers).

Normative keywords follow RFC 2119.

## 2. Constants

### 2.1 Field, Curve and Tree

| Name | Value |
| :--- | :--- |
| `R_BN254` | `21888242871839275222246405745257275088548364400416034343698204186575808495617` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`) |
| `P_BN254` | `21888242871839275222246405745257275088696311157297823662689037894645226208583` (`0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47`) |
| `TREE_DEPTH` | `32` |
| `TREE_CAPACITY` | `2^32` leaves (`2^31` pairs) |
| `ROOT_HISTORY_LEN` | `4096` |
| `CT_LEN` | `89` bytes per note ciphertext; `ct` calldata is exactly `178` bytes |
| `FLAG_BIND_FEE_RECIPIENT` | `0x01` |
| `FLAG_HAS_ADAPTER_DATA_HASH` | `0x02` |
| Precompiles used | `0x02` (SHA-256), `0x06` (ecAdd), `0x07` (ecMul), `0x08` (ecPairing). No other precompile, no L2 predeploy. |

`DOMAIN_PK`, `DOMAIN_CM`, `DOMAIN_REAL_NF` and `DOMAIN_DUMMY_NF` live only inside the circuit and are byte-identical to `PROTOCOL_POOL.md` Section 2.1. The contract never sees them.

### 2.2 Units and TVL Ramp

| Name | Value |
| :--- | :--- |
| `GWEI` | `1_000_000_000` wei (one pool unit) |
| `TVL_START_GWEI` | `10_000_000_000` (10 ETH) |
| `TVL_END_GWEI` | `1_000_000_000_000` (1,000 ETH) |
| `TVL_RAMP_S` | `7_776_000` seconds (90.0 days), measured with `block.timestamp` |
| `TVL_UNCAPPED` | `2^64 - 1` |

The same values apply independently to each deployment (each chain has its own pool, its own `deploy_ts` and its own ramp).

### 2.3 Domain Tags

| Name | ASCII tag | Length |
| :--- | :--- | ---: |
| `EXT_TAG_EVM` | `parnote-ext-evm-v1` | 18 |
| `CT_TAG_EVM` | `parnote-ct-evm-v1` | 17 |
| `SYNC_TAG_EVM` | `parnote-sync-evm-v1` | 19 |

All three differ from the Solana tags (`parnote-ext-v3`, `parnote-ct-v3`, `parnote-sync-v3`).

### 2.4 `Truncate248_MSB`

`Truncate248_MSB(H) = uint256(H) >> 8` for a 32-byte SHA-256 digest `H` read big-endian. It equals the Solana definition `[0x00, H[0], ..., H[30]]` and is always `< 2^248 < R_BN254`.

## 3. Native ETH Unit Scaling

The circuit range-checks all seven amount signals to 64 bits and packs `public_in`, `public_out` and `fee` into one field element. If one unit were one wei, a note or a public amount could hold at most `2^64 - 1` wei, which is `18.446744073709551615` ETH. That cap is unusable.

**Rule U-1 (unit):** one pool unit is exactly one gwei. Every circuit amount (`in_i`, `out_j`, `public_in`, `public_out`, `fee`) and the 8-byte amount inside each note ciphertext is denominated in gwei.

| Property | Value |
| :--- | :--- |
| Maximum per amount | `2^64 - 1` gwei, about 18.4 billion ETH |
| Granularity | `10^-9` ETH |
| Wei conversion | `wei = units * 10^9`, in `uint256`; the maximum is below `2^94`, so it cannot overflow |
| ETH supply check | about `1.2 * 10^17` gwei exist, well below `2^64`, so `tracked_tvl` cannot physically overflow; checked arithmetic is still mandatory |

**Rule U-2 (exact multiples):**

- Deposit: `msg.value == uint256(public_in) * 10^9`. This implies `msg.value % 10^9 == 0`, and `msg.value == 0` when `public_in == 0`. Any other value reverts (`0x5004`).
- Withdrawal: the contract pays exactly `uint256(public_out) * 10^9` wei.
- Relayer fee: the contract pays exactly `uint256(fee) * 10^9` wei.

Because calldata carries gwei as `uint64`, the outputs are multiples of `10^9` wei by construction. The only runtime check needed is on `msg.value`.

**Consequences:**

1. The circuit is unit-agnostic. Conservation `in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee` holds over integers because every term is below `2^64`.
2. No sub-gwei value ever enters `tracked_tvl`. Sub-gwei wei can only arrive by force-send and is an untracked donation (Section 12).
3. Lamports and gwei are both `10^-9` of the native coin, so SDK amount formatting and the 89-byte ciphertext layout are shared across chains without change.
4. Adapters (`ParnoteEscrowSecp256k1`, `ParnoteBond`) MUST denominate every amount that can touch the pool in gwei.

## 4. Contract Properties

1. **Asset:** native ETH only. No ERC-20, no WETH.
2. **Immutability:** no proxy, no owner, no admin, no pause, no upgrade hook, no parameter writable after construction.
3. **Zero protocol fee:** strictly `0 bps`. The pool has no treasury. `fee` is a relayer payment chosen by the prover and paid from the pool to `feeRecipient`.
4. **No adapter knowledge:** the pool knows nothing about adapters beyond `ext_hash` and the caller rule of Section 7.2.
5. **Forbidden in source and in every Yul block:** `tx.origin`, `block.number`, `blockhash`, `block.coinbase`, `block.prevrandao`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`. CI MUST fail on any occurrence.
6. **No `receive()` and no `fallback()`:** a plain ETH transfer to the pool reverts.
7. **Time source:** `block.timestamp` only.

### 4.1 Build and Deployment

- Compiler: `solc 0.8.28` exactly, `evm_version = cancun`, `via_ir = true`, optimizer on, `bytecode_hash = none`, `cbor_metadata = false`. The opcodes used beyond Shanghai are `TSTORE`, `TLOAD` and `MCOPY`, available on Ethereum since Dencun and on Base since Ecotone.
- Runtime size MUST be `<= 24_576` bytes (EIP-170). CI gate.
- The constructor takes no arguments and MUST NOT read `msg.sender`. `deploy_ts` is stored in storage, not as an immutable, so the runtime bytecode is identical on all four chains.
- Deployment uses `CREATE2` through the deterministic deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` with `SALT_POOL = SHA256("parnote-evm-pool-v1")`. The pool therefore has the same address on every chain. The SDK MUST verify that the proxy has code before deploying. Cross-chain separation is provided by `block.chainid` (Section 8), not by the address.
- A front-runner who deploys first with the same init code and salt produces the identical contract at the identical address. The only effect is an earlier `deploy_ts`.
- The SDK pins the pool address and `keccak256(runtime code)` per chain.

## 5. Storage Layout

| Slot | Name | Type | Notes |
| ---: | :--- | :--- | :--- |
| `0` | `state` | packed `uint256` | see below |
| `1` | `syncAccumulator` | `bytes32` | Section 11 |
| `2` | `nullifierSpent` | `mapping(uint256 => uint256)` | `1` once spent, never cleared |
| `3 .. 34` | `filledSubtrees` | `uint256[32]` | index `k` is tree level `k`; index `0` unused; level `k` at slot `3 + k` |
| `35 .. 4130` | `roots` | `uint256[4096]` | entry `i` at slot `35 + i` |

Packed slot `0`:

| Bits | Field | Type | Notes |
| :--- | :--- | :--- | :--- |
| `[0, 64)` | `tracked_tvl` | `uint64` | gwei owed to notes; excludes donations |
| `[64, 104)` | `next_leaf_index` | `uint40` | always even, `<= 2^32` |
| `[104, 120)` | `root_head` | `uint16` | index of the newest root, `< 4096` |
| `[120, 160)` | `deploy_ts` | `uint40` | `block.timestamp` at construction |
| `[160, 200)` | `last_root_ts` | `uint40` | `block.timestamp` of the newest root (recorded only, never compared) |
| `[200, 256)` | reserved | | zero |

Transient storage (EIP-1153): slot `0` is the reentrancy lock (`0` unlocked, `1` locked).

Constructor effects: `deploy_ts = block.timestamp`, `last_root_ts = 0`, `next_leaf_index = 0`, `tracked_tvl = 0`, `root_head = 0`, `roots[0] = ZEROS[32]`, `syncAccumulator = 0`. Every insert advances `root_head` (Section 10.3), so the first insert writes `roots[1]` and `ZEROS[32]` stays at `roots[0]` until the ring wraps. `filledSubtrees` stays zero and is never read before it is written (Section 10.2). There is no separate `current_root` variable; the current root is `roots[root_head]`.

## 6. ABI

```solidity
interface IParnotePool {
    struct TransactArgs {
        uint256[8] proof;        // Section 9.2
        uint256 root;
        uint256 nf0;
        uint256 nf1;
        uint256 cm0;
        uint256 cm1;
        uint64  publicIn;        // gwei
        uint64  publicOut;       // gwei
        uint64  fee;             // gwei
        uint16  rootIndex;
        uint8   flags;
        address recipient;
        address feeRecipient;
        bytes32 adapterDataHash;
        bytes   ct;              // exactly 178 bytes: ct_0[89] || ct_1[89]
    }

    error PoolError(uint16 code);

    event Transact(
        uint64 leafIndex, bool inserted,
        uint256 nf0, uint256 nf1, uint256 cm0, uint256 cm1,
        uint256 newRoot,
        uint64 publicIn, uint64 publicOut, uint64 fee,
        bytes32 syncAccumulator, bytes ct
    );

    function transact(TransactArgs calldata args)
        external payable returns (uint64 leafIndex, uint256 newRoot);

    function currentRoot() external view returns (uint256);
    function roots(uint256 index) external view returns (uint256);
    function rootHead() external view returns (uint16);
    function lastRootTs() external view returns (uint40);
    function nextLeafIndex() external view returns (uint40);
    function trackedTvlGwei() external view returns (uint64);
    function deployTs() external view returns (uint40);
    function tvlCapGwei() external view returns (uint64);
    function nullifierSpent(uint256 nf) external view returns (bool);
    function filledSubtrees(uint256 level) external view returns (uint256);
    function syncAccumulator() external view returns (bytes32);
    function poseidon2(uint256 a, uint256 b) external pure returns (uint256);
    function computeExtHash(TransactArgs calldata args, address caller)
        external view returns (uint256);
    function vkSha256() external pure returns (bytes32);
}
```

### 6.1 Canonical Signatures

Each selector is `bytes4(keccak256(signature))` and the event topic is `keccak256(signature)`. CI generates the hex values with `forge inspect` into `vectors/evm_abi_v1.json` and fails on drift. This document does not transcribe keccak outputs by hand.

| Item | Canonical signature |
| :--- | :--- |
| `transact` | `transact((uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes))` |
| `computeExtHash` | `computeExtHash((uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes),address)` |
| `Transact` event | `Transact(uint64,bool,uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,bytes32,bytes)` |
| error | `PoolError(uint16)` |
| views | `currentRoot()`, `roots(uint256)`, `rootHead()`, `lastRootTs()`, `nextLeafIndex()`, `trackedTvlGwei()`, `deployTs()`, `tvlCapGwei()`, `nullifierSpent(uint256)`, `filledSubtrees(uint256)`, `syncAccumulator()`, `poseidon2(uint256,uint256)`, `vkSha256()` |

### 6.2 Error Codes

All failures revert with `PoolError(code)`. ABI decoding failures revert with empty data.

| Code | Name | Raised when |
| :--- | :--- | :--- |
| `0x5001` | `InvalidCiphertextLength` | `ct.length != 178` |
| `0x5002` | `InvalidFlags` | `flags & 0xFC != 0` |
| `0x5003` | `BothPublicInAndOut` | `publicIn > 0 && publicOut > 0` |
| `0x5004` | `ValueMismatch` | `msg.value != publicIn * 10^9` |
| `0x5005` | `InvalidRecipient` | `publicOut > 0` and `recipient` is `address(0)` or `address(this)` |
| `0x5006` | `InvalidFeeRecipient` | `fee > 0` and `feeRecipient` is `address(0)` or `address(this)` |
| `0x5007` | `RecipientMustBeCaller` | Section 7.2 rule A-1 violated |
| `0x5008` | `UnexpectedAdapterDataHash` | `flags & 0x02 == 0` and `adapterDataHash != 0` |
| `0x5009` | `NonCanonicalInput` | a public input is `>= R_BN254`, or a proof coordinate is `>= P_BN254` |
| `0x500A` | `DuplicateNullifier` | `nf0 == nf1` |
| `0x500B` | `InvalidCommitment` | capacity rule of step 8 violated |
| `0x500C` | `UnknownRoot` | `rootIndex >= 4096`, `root == 0`, or `roots[rootIndex] != root` |
| `0x500D` | `NullifierSpent` | either nullifier already spent |
| `0x500E` | `InvalidProof` | infinity point, precompile failure, or pairing result `!= 1` |
| `0x500F` | `InsufficientTvl` | `tracked_tvl + publicIn < publicOut + fee` |
| `0x5010` | `TvlCapExceeded` | net deposit above `cap(now)` |
| `0x5011` | `SolvencyViolation` | defensive balance check failed (proven unreachable) |
| `0x5012` | `PayoutFailed` | the call paying `recipient` failed |
| `0x5013` | `FeePayoutFailed` | the call paying `feeRecipient` failed |
| `0x5014` | `Reentrancy` | lock already held |
| `0x501D` | reserved | Solana `PayeeBelowRent`; never returned on EVM |

## 7. `transact`

### 7.1 Roles

| Solana concept | EVM equivalent |
| :--- | :--- |
| `payer` | none (the transaction sender pays gas) |
| `depositor` (signer) | `msg.sender`, bound into `ext_hash` when `publicIn > 0`; pays `msg.value` |
| `recipient` | `args.recipient` |
| `recipient` must sign (rule 4) | `msg.sender == args.recipient` (rule A-1) |
| `fee_recipient` | `args.feeRecipient` |
| nullifier PDA | `nullifierSpent[nf]` |
| return data | ABI return values `(leafIndex, newRoot)` |

### 7.2 Caller Rules

- **A-1 (adapter-bound withdrawal):** if `publicOut > 0 && (flags & 0x02) != 0` then `msg.sender == recipient` MUST hold, else `0x5007`. A proof that binds an `adapterDataHash` and pays a contract can only be executed by that contract, inside the call that consumes the funds. A copy of the call submitted by anyone else reverts without spending the nullifiers. This replaces the Solana recipient-signer rule and closes the same instruction-ripping attack.
- **A-2 (depositor binding):** when `publicIn > 0` the `ext_hash` preimage contains `msg.sender`. A deposit proof prepared for one caller cannot be executed by another.
- **A-3:** `tx.origin` is never read. The pool cannot distinguish an EOA, a contract, an ERC-4337 account, an EIP-7702 delegated account or an L1-forced deposit transaction, and it does not need to.
- **A-4:** plain withdrawals (`flags & 0x02 == 0`) are callable by anyone. This is the relayer path and the L1 force-inclusion path.

### 7.3 Validation and Execution Order

The contract MUST perform these steps in this order. Any failure reverts the whole call with no state change.

1. **Lock:** if transient slot `0` is non-zero revert `0x5014`; set it to `1`.
2. **Parse:** `ct.length == 178`, else `0x5001`.
3. **Flags:** `flags & 0xFC == 0`, else `0x5002`. If `flags & 0x02 == 0` require `adapterDataHash == 0`, else `0x5008`.
4. **Amounts and caller:**
   - reject `publicIn > 0 && publicOut > 0` (`0x5003`);
   - require `msg.value == uint256(publicIn) * 10^9` (`0x5004`);
   - if `publicOut > 0`, require `recipient` to be neither `address(0)` nor `address(this)` (`0x5005`), then apply rule A-1 (`0x5007`);
   - if `fee > 0`, require `feeRecipient` to be neither `address(0)` nor `address(this)` (`0x5006`).
   - Unused `recipient` and `feeRecipient` values are ignored.
5. **Pack:** `packed_amounts = publicIn | (publicOut << 64) | (fee << 128)`.
6. **ext_hash:** compute per Section 8.
7. **Canonical inputs:** require `root, nf0, nf1, cm0, cm1 < R_BN254` (`0x5009`). `packed_amounts < 2^192` and `ext_hash < 2^248` hold by construction. This MUST precede every nullifier read. The `ecMul` precompile reduces scalars modulo `R_BN254`, so without this check `nf + R_BN254` would verify as the same scalar while occupying a different mapping key (a double spend).
8. **Distinct nullifiers:** `nf0 != nf1` (`0x500A`).
9. **Commitments vs capacity:** if `next_leaf_index < 2^32` require `cm0 != 0 && cm1 != 0`; if `next_leaf_index == 2^32` require `cm0 == 0 && cm1 == 0` (terminal exit). Else `0x500B`.
10. **Root lookup, O(1):** require `rootIndex < 4096`, `root != 0`, `roots[rootIndex] == root` (`0x500C`).
11. **Nullifiers unspent:** `nullifierSpent[nf0] == 0 && nullifierSpent[nf1] == 0` (`0x500D`).
12. **Groth16:** verify per Section 9 (`0x5009` or `0x500E`).
13. **TVL and solvency:**
    - widen operands to `uint256` before addition (`uint256(tracked_tvl) + uint256(publicIn)` and `uint256(publicOut) + uint256(fee)`) so custom errors fire rather than Solidity `Panic(0x11)`;
    - require `uint256(tracked_tvl) + uint256(publicIn) >= uint256(publicOut) + uint256(fee)` (`0x500F`);
    - `uint256 new_tvl = uint256(tracked_tvl) + uint256(publicIn) - uint256(publicOut) - uint256(fee)`;
    - if `new_tvl > uint256(tracked_tvl)`, require `new_tvl <= uint256(cap(block.timestamp))` (`0x5010`);
    - defensive check: `address(this).balance >= (uint256(tracked_tvl) + uint256(publicIn)) * 10^9` (`0x5011`). The live balance already includes `msg.value` here.
    - cast `uint64(new_tvl)` (safe because `new_tvl <= type(uint64).max` once `new_tvl <= cap` or `new_tvl <= tracked_tvl`).
14. **Effects** (all before any external call):
    - set `nullifierSpent[nf0] = 1` and `nullifierSpent[nf1] = 1`;
    - unless terminal, insert the pair (Section 10.2) and update the root ring (Section 10.3);
    - update the sync accumulator (Section 11);
    - write slot `0` once with `tracked_tvl = new_tvl` and the new tree fields;
    - emit `Transact`.
15. **Interactions**, in this order:
    - (a) if `publicOut > 0`, `call` `recipient` with `publicOut * 10^9` wei, forwarding all gas and copying no return data; revert `0x5012` on failure;
    - (b) if `fee > 0`, the same to `feeRecipient` with `fee * 10^9` wei; revert `0x5013` on failure.
16. **Unlock:** set transient slot `0` to `0`. Return `(leafIndex, newRoot)`.

Return values: `leafIndex` is `next_leaf_index` before the call (the leaf index of `cm0`). For a terminal exit `leafIndex = 2^32`, `inserted = false`, and `newRoot` is the unchanged current root.

A deposit may carry a fee (`publicIn > 0 && fee > 0`): `tracked_tvl` moves by `publicIn - fee`.

A payout failure reverts everything. Nothing is spent and the proof stays usable. The prover chose `recipient`. A bound `feeRecipient` was chosen by the prover too, and an unbound one by the submitter, so nobody else can be blocked.

## 8. `ext_hash`

```text
ext_hash = Truncate248_MSB(SHA256(
    "parnote-ext-evm-v1"                                    // [  0,  18)
 || uint256_be(block.chainid)                               // [ 18,  50)
 || address(this)                                           // [ 50,  70)  20 bytes
 || flags                                                   // [ 70,  71)
 || (public_in  > 0     ? msg.sender        : zero20)       // [ 71,  91)
 || (public_out > 0     ? recipient         : zero20)       // [ 91, 111)
 || (flags & 0x01 != 0  ? fee_recipient     : zero20)       // [111, 131)
 || (flags & 0x02 != 0  ? adapter_data_hash : zero32)       // [131, 163)
 || u64_be(public_in) || u64_be(public_out) || u64_be(fee)  // [163, 187)
 || SHA256("parnote-ct-evm-v1" || ct_0[89] || ct_1[89])     // [187, 219)
))
```

- The outer preimage is always exactly 219 bytes; the inner one is always 195 bytes.
- `block.chainid` is read at execution time and is never cached. After a chain split, a proof made for one chain id is invalid on the other.
- `flags` bit 0: `0` is an open searcher bounty (any `feeRecipient` may collect `fee`); `1` binds the fee recipient.
- `flags` bit 1: `1` binds `adapter_data_hash` and activates rule A-1 when `public_out > 0`.
- Integers are big-endian here, while the Solana preimage is little-endian. The two preimages also differ in tag and in length (219 vs 231 bytes).
- SHA-256 is kept for structural parity with the Solana SDK code path. It costs under 600 gas more than `keccak256` per call.

## 9. Groth16 Verification (EIP-196 / EIP-197)

### 9.1 Public Inputs

Seven scalars in this order: `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`. This is the order of `component main {public [...]}` in `circuits/transact.circom`. Each is `< R_BN254` (step 7).

`packed_amounts = public_in + public_out * 2^64 + fee * 2^128`. The circuit range-checks the three amounts to 64 bits, so the packing is a bijection.

### 9.2 Proof Encoding (256 Bytes, `uint256[8]`)

| Index | Value | Source in snarkjs `proof.json` |
| ---: | :--- | :--- |
| `0` | `negA.x` | `pi_a[0]` |
| `1` | `negA.y` | `(P_BN254 - pi_a[1]) mod P_BN254` |
| `2` | `B.x_im` | `pi_b[0][1]` |
| `3` | `B.x_re` | `pi_b[0][0]` |
| `4` | `B.y_im` | `pi_b[1][1]` |
| `5` | `B.y_re` | `pi_b[1][0]` |
| `6` | `C.x` | `pi_c[0]` |
| `7` | `C.y` | `pi_c[1]` |

- An Fp2 element is `re + im * i`. snarkjs prints `[re, im]`. EIP-197 encodes the imaginary coefficient first. The G2 order on the wire is therefore `[x_im, x_re, y_im, y_re]`.
- The SDK negates `A`, as on Solana. The eight words are exactly the decompressed points of the Solana 128-byte proof, so one prover output feeds both encoders.
- Uncompressed points are used because on-chain decompression costs more gas than the calldata it would save.

### 9.3 Verifying Key Embedding

The key is embedded as code constants from the single Phase 5 ceremony `verification_key.json`:

| Constant | Encoding |
| :--- | :--- |
| `ALPHA` (G1) | `[vk_alpha_1[0], vk_alpha_1[1]]` |
| `BETA`, `GAMMA`, `DELTA` (G2) | `[X[0][1], X[0][0], X[1][1], X[1][0]]` for `X` in `vk_beta_2`, `vk_gamma_2`, `vk_delta_2` |
| `IC[0..7]` (G1) | `[IC[j][0], IC[j][1]]` |

`vkSha256()` returns `SHA256(ALPHA[64] || BETA[128] || GAMMA[128] || DELTA[128] || IC[0][64] || ... || IC[7][64])` (960 bytes, each coordinate 32-byte big-endian). CI MUST assert all of the following:

- the value equals the hash computed from `verification_key.json`;
- the Solana program embeds the same key;
- `IC[j]` is not the point at infinity for all eight `j`;
- the circuit has fewer than `32_768` constraints.

### 9.4 Procedure

1. Require all eight proof words `< P_BN254` (`0x5009`).
2. Reject `negA == (0, 0)`, `B == (0, 0, 0, 0)` or `C == (0, 0)` (`0x500E`). This matches the Solana infinity rejection.
3. Compute `vk_x = IC[0] + sum_{i=0..6} input_i * IC[i + 1]` with seven `ecMul` calls (`0x07`, input `x || y || scalar`, 96 bytes) and seven `ecAdd` calls (`0x06`, input 128 bytes).
4. Build the 768-byte pairing input (four pairs, each `G1[64] || G2[128]`):

| Offset | Content |
| :--- | :--- |
| `0x000` | `negA.x, negA.y, B.x_im, B.x_re, B.y_im, B.y_re` |
| `0x0c0` | `ALPHA.x, ALPHA.y, BETA[4]` |
| `0x180` | `vk_x.x, vk_x.y, GAMMA[4]` |
| `0x240` | `C.x, C.y, DELTA[4]` |

5. `staticcall` `0x08`. Accept only if the call succeeds, `returndatasize == 32` and the returned word equals `1` in full.

This checks `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`.

**Precompile call rules:**

- Every `staticcall` to `0x06`, `0x07` or `0x08` MUST check the success flag and the exact return size (`64`, `64`, `32`). Any failure reverts `0x500E`.
- The precompiles reject coordinates `>= P_BN254` and points that are off curve. `0x08` also rejects G2 points outside the prime-order subgroup. The contract relies on this and adds no G2 arithmetic of its own.
- A failing precompile call consumes all gas forwarded to it. Relayers MUST simulate before sending.
- OP-Stack caps the `0x08` input at `112_687` bytes since the Granite upgrade. The pool uses `768`.

## 10. Merkle Tree and Root History

### 10.1 Hash

`Poseidon2(a, b)` is circomlib Poseidon over BN254 with `t = 3`, `alpha = 5`, `R_F = 8`, `R_P = 57` and the circomlib round constants and MDS matrix. It is the same function as `Poseidon(2)` in the circuit and `sol_poseidon` with `Bn254X5` on Solana.

- Implemented in Yul as one internal (jump-called, not inlined) function inside `ParnotePool`.
- Any internal strategy is permitted (plain rounds, lazy reduction, optimized sparse partial rounds), provided `poseidon2` matches the `poseidon` vector family byte for byte and passes a differential fuzz against circomlibjs.
- Inputs are always `< R_BN254`: step 7 guarantees it for commitments, and the outputs guarantee it for inner nodes.

Zero subtrees: `ZEROS[0] = 0`, `ZEROS[k + 1] = Poseidon2(ZEROS[k], ZEROS[k])`. `ZEROS[1..32]` are code constants generated from the `merkle_zeros` vectors. Known-answer check (to be confirmed against the vectors in CI): `ZEROS[1] = 0x2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864`.

Child order: `parent = Poseidon2(left, right)`, where `left` is the child with path bit 0.

### 10.2 Pair Insert (Single-Write Frontier)

Every non-terminal `transact` inserts `cm0` at leaf `next_leaf_index` and `cm1` at `next_leaf_index + 1`.

```text
i     = next_leaf_index / 2                  // pair index at level 1
node  = Poseidon2(cm0, cm1)
wrote = false
for L in 1 ..= 31:
    if ((i >> (L - 1)) & 1) == 1:
        node = Poseidon2(filledSubtrees[L], node)
    else:
        if !wrote: filledSubtrees[L] = node; wrote = true
        node = Poseidon2(node, ZEROS[L])
new_root = node
next_leaf_index += 2
```

- Exactly 32 hashes per insert.
- At most one `SSTORE` into `filledSubtrees` (exactly one unless `i == 2^31 - 1`), and `popcount(i)` `SLOAD`s.
- **Equivalence:** the Solana pool stores a node at every zero-bit level. Only the store at the lowest zero-bit level is ever read later. At that level `node` is a complete subtree. The value is read only by inserts in the sibling subtree, and no insert in that sibling range has its lowest zero bit at the same level. Roots are therefore identical to the reference algorithm for every insert sequence (invariant `EP-6`). The array contents differ from the Solana `filled_subtrees` at higher levels, so mirrors MUST NOT compare them across chains.
- **Terminal exit:** once `next_leaf_index == 2^32`, only `cm0 == cm1 == 0` is accepted, nothing is inserted and the root does not change. Before that, both commitments are non-zero.

### 10.3 Root Ring

- **Lookup:** O(1) through `rootIndex` (step 10). An index `>= 4096` or a zero root always rejects, so an unwritten slot never matches.
- **Update** after a non-terminal insert (`EVM-P2-1`):

```text
root_head = (root_head + 1) & 4095
roots[root_head] = new_root
last_root_ts = block.timestamp
```

- Every insert gets its own slot. `block.timestamp` is recorded in `last_root_ts` for indexers and is never compared. `block.number` is not used anywhere.
- **Why no same-timestamp overwrite.** Earlier drafts overwrote `roots[root_head]` when `block.timestamp == last_root_ts`. On chains with sub-second blocks (Arbitrum One about 0.25 s, BSC about 0.75 s) consecutive blocks share one integer second, so that rule overwrote the finalized root of block N with the root of block N + 1. A proof built against the end of block N then failed `0x500C`, even though the SDK followed the completed-block rule below.
- **Horizon:** the last 4,096 inserts. A root stays valid until 4,096 further non-terminal `transact` calls land. Measured in time the horizon is `4_096 * G_tx / gas_throughput`, with `G_tx` about `0.83M` to `1.05M` gas per `transact` (Section 12). It is minutes, not hours, if blocks are filled with pool calls. A flushed root costs a rebuilt proof and never funds: the pool has no deadline.
- The SDK MUST build proofs against the root at the end of a completed block, never against an intra-block or preconfirmed (flashblock) root.

## 11. Sync Accumulator and Event

```text
acc_0     = 0x00..00
acc_{n+1} = SHA256("parnote-sync-evm-v1" || acc_n || inserted_flag || cm_0 || cm_1 || nf_0 || nf_1 || ct_0[89] || ct_1[89])
```

- The preimage is 358 bytes. `inserted_flag` is `0x01` for an insert and `0x00` for a terminal exit. Field elements are 32-byte big-endian.
- Ciphertexts are never written to storage. They appear only in calldata and in the `Transact` log.
- The `Transact` event carries every preimage field plus the public amounts, so a mirror needs logs only. No call traces are needed for adapter-initiated calls.
- A mirror recomputes the chain from the logs and compares it with `syncAccumulator()` at the same block (`eth_call`, or `eth_getProof` for a light client). A mismatch proves a missed or forged log.
- The 89-byte ciphertext format is `PROTOCOL_POOL.md` Section 14, with the amount in gwei.

## 12. Native ETH Safety

1. **Accounting never reads the balance.** `tracked_tvl` changes only by `+ publicIn - publicOut - fee`. The single balance read (step 13) is a defensive lower-bound check.
2. **Force-sent ETH** is an untracked donation. It is permanently trapped and can never satisfy a shortfall of `tracked_tvl`. The sources are a `SELFDESTRUCT` beneficiary, a block fee recipient on L1, beacon-chain withdrawals on L1, and pre-funding of the `CREATE2` address.
3. **Solvency invariant:** `address(this).balance >= tracked_tvl * 10^9` after every call.
4. **Checks-effects-interactions** (steps 14 then 15) plus the transient reentrancy lock. A reentrant `transact` reverts `0x5014`, which makes the outer payout fail and reverts the outer call.
5. **Payouts** forward all gas and copy no return data, which defeats return-data bombs.

## 13. Gas (Estimates, Not Measurements)

Arithmetic from EIP-1108, EIP-2929 and EIP-2028. `forge snapshot` values in CI are authoritative. `P2` is the gas of one `Poseidon2` call: about `14_000` to `16_000` with optimized sparse partial rounds, about `21_000` with plain rounds.

| Component | Gas | Basis |
| :--- | ---: | :--- |
| Intrinsic | `21_000` | |
| Calldata (about 1,000 bytes, about 690 non-zero) | `12_500` | 16 / 4 per byte |
| Groth16: 4 pairings | `181_000` | `45_000 + 4 * 34_000` |
| Groth16: 7 `ecMul` + 7 `ecAdd` + call overhead | `45_500` | `7 * 6_000 + 7 * 150 +` calls |
| Two nullifiers (cold read, zero to non-zero write) | `44_200` | `2 * 22_100` |
| Slot `0` (cold read and write) | `5_000` | |
| Sync accumulator slot and hash | `5_400` | |
| Root lookup | `2_100` | |
| `ext_hash` (two SHA-256 calls) | `600` | |
| `Transact` log (608 data bytes) | `5_700` | |
| Decoding, checks, memory | `4_000` | |
| **Core subtotal (no tree)** | **about `327_000`** | |
| 32 Poseidon hashes | `32 * P2` = `448_000` to `672_000` | |
| Frontier write and reads | `5_000 + 2_100 * popcount(i)` | first write per level `22_100` |
| Root ring write | `22_100` first 4,096 inserts, then `5_000` | every insert advances (Section 10.3) |
| **`transact` private transfer** | **about `0.83M` to `1.05M`** | |
| Withdrawal extra | `11_600` per payee, plus `25_000` if the account is new | |

**The 270k to 330k target.** It is not attainable for a `transact` that inserts into a depth-32 Poseidon tree. The core subtotal alone is about 327k before any hashing. The target figure corresponds to the verification core, not to the full call.

Hard CI ceilings:

- `transact <= 1_150_000` gas;
- `P2 <= 21_500` gas, with a design target of `P2 <= 16_000`.

On Base the execution gas is the same and the L1 data fee for about 1 kB of calldata is negligible. The cost matters only on L1.

### 13.1 Decision Record: Deferred Root

A variant could skip the root computation in `transact` and expose a permissionless `checkpoint()`. Each insert would average 2 hashes, and `transact` would cost about 365k.

It is rejected for v1 for these reasons:

1. Notes would not be spendable until someone pays for a checkpoint. At low volume that is about once per transaction anyway.
2. Gas per call would become unpredictable. The carry chain depends on the index at inclusion time, with a worst case of 32 hashes.
3. It breaks parity with the frozen Solana state machine and its vectors: `new_root` per call and one root per inserting slot.
4. Adapters would lose the atomic insert-and-root semantics.

This is the one open design decision that can move L1 cost materially. It MUST be re-evaluated before freeze if L1 gas is ranked above parity.

## 14. Ethereum L1 vs Base L2

| Topic | Ethereum L1 | Base L2 (OP-Stack) | Rule in this contract |
| :--- | :--- | :--- | :--- |
| Chain id | `1` / `11155111` | `8453` / `84532` | bound at run time in `ext_hash` |
| Block time | 12 s slots | 2 s | `block.timestamp` only; ramp is `7_776_000` s on both |
| Timestamp control | fixed by slot | fixed cadence; L2 time may lag wall time during a sequencer outage | lag only delays the ramp; no deadline exists in the pool |
| Root ring horizon | last 4,096 inserts | last 4,096 inserts | every insert advances (Section 10.3) |
| Mempool | public | private sequencer | relayers simulate; no secret exists in pool calldata |
| Censorship | proposer and builder level | sequencer; forced inclusion from L1 | Section 14.1 |
| `msg.sender` for forced tx | n/a | L1 EOA unchanged; L1 contract aliased | `tx.origin` never read; rules A-1, A-2 use `msg.sender` |
| Finality for mirrors | `finalized` tag | `finalized` tag (L1-finalized batch data) | mirrors and SDK MUST NOT trust `latest` on Base for irreversible decisions |
| Force-send vectors | `SELFDESTRUCT`, fee recipient, beacon withdrawals | `SELFDESTRUCT` | all are donations (Section 12) |
| Precompiles | `0x01` to `0x0a` and later additions | the same plus L2 extras | only `0x02`, `0x06`, `0x07`, `0x08` |
| Fee model | execution gas | execution gas plus L1 data fee | none in contract |
| Per-transaction gas caps | protocol cap of `2^24` gas where active | deposit gas metering | `transact` stays below `1.15M` |
| Bytecode | identical | identical | CI compares runtime code hashes on all four chains |

### 14.1 Forced Inclusion on Base

A user censored by the Base sequencer calls `OptimismPortal.depositTransaction(to = pool, value, gasLimit, isCreation = false, data = transact calldata)` on L1.

1. **Withdrawal (`publicOut > 0`, flag `0x02` clear):** callable by any L1 sender. The proof binds `recipient`, not the caller. Always reachable.
2. **Deposit (`publicIn > 0`):** the proof MUST be built with `depositor` equal to the L2 `msg.sender` of the forced transaction. That is the L1 EOA address itself, or `applyL1ToL2Alias(l1Contract) = l1Contract + 0x1111000000000000000000000000000000001111` (mod `2^160`) for an L1 contract. The L1 call MUST pass both `msg.value == publicIn * 10^9` and `_value == publicIn * 10^9` to `depositTransaction` so that the minted L2 value delivered to the pool equals `publicIn * 10^9`.
3. **Execution time:** the forced transaction executes in the first L2 block of its L1 origin epoch. Its `block.timestamp` is at most `BASE_MAX_SEQ_DRIFT_S = 1_800` s after the L1 block timestamp. The root it proves against stays in the ring until 4,096 further inserts land (Section 10.3). A sequencer that both censors and fills the ring with 4,096 valid `transact` calls inside that window can make the forced call fail `0x500C`. The SDK then rebuilds the proof against a newer root and resubmits; funds are never at risk (item 4), but each round costs the user an L1 deposit. This is the price of `EVM-P2-1` and is tracked as open item `EVM-P2-1-O1` in the Task 32 report.
4. **Canonicity:** the sequencer may withhold batches for up to the sequencing window (3,600 L1 blocks; `BASE_SEQ_WINDOW_S = 54_000` s conservatively absorbs >=20% missed L1 slots). After that the deposit is derived from L1 alone. The pool has no deadline, so this delays a user but never costs funds. A proof whose root expired is simply rebuilt.
5. **Forced gas limit:** the SDK MUST pass `_gasLimit >= 1_400_000` (`SDK_FORCED_L2_GAS_LIMIT_POOL`) for any forced transaction calling `transact` (directly or through escrow/bond) to cover cold storage, Groth16, Poseidon2 insertion, callback payouts, and EIP-150 63/64 margin.
6. The SDK resolves the portal address and the rollup parameters from the Superchain registry and pins them. The two constants above are worst-case design bounds, not on-chain values.

## 15. Cross-Chain Replay Analysis

| Replay attempt | Why it fails |
| :--- | :--- |
| Solana proof on any EVM pool | different `ext_hash` tag, layout and length; the seventh public input differs and the pairing fails |
| L1 proof on Base, or the reverse, with the same pool address | `block.chainid` is in the preimage |
| Proof for another pool deployment on the same chain | `address(this)` is in the preimage |
| Proof after a chain split | `block.chainid` is read at execution |
| Transaction replay | EIP-155 covers the envelope; the proof layer does not rely on it |

Notes are not chain-separated inside the circuit: `DOMAIN_CM` and the nullifier domains are shared. This is safe for three reasons:

1. Every pool has its own tree and its own nullifier set.
2. A commitment can appear in a second tree only if someone who knows its opening funds it there with real value.
3. Spending it there needs a fresh proof bound to that chain.

## 16. Invariants (Foundry and Formal)

| ID | Invariant | Verified by |
| :--- | :--- | :--- |
| `EP-1` | All public inputs `< R_BN254` before any nullifier read, root lookup or precompile call | unit, `halmos` |
| `EP-2` | `unpack(pack(a, b, c)) == (a, b, c)` for all `uint64` triples | `halmos` |
| `EP-3` | `!(publicIn > 0 && publicOut > 0)`; `msg.value == publicIn * 10^9` | fuzz |
| `EP-4` | `address(this).balance >= tracked_tvl * 10^9` after every call, with a handler that force-sends ETH | Foundry invariant |
| `EP-5` | `tracked_tvl' == tracked_tvl + publicIn - publicOut - fee`; ghost sum of flows equals `tracked_tvl` | Foundry invariant |
| `EP-6` | `roots[root_head]` equals the root of a reference tree (naive insert, circomlibjs Poseidon) after every insert, including indices with long carry chains | differential fuzz |
| `EP-7` | `next_leaf_index` even, non-decreasing, `<= 2^32`; `+2` below capacity with non-zero commitments, `+0` at capacity with zero commitments | invariant, storage-cheat test at capacity |
| `EP-8` | A nullifier is accepted at most once; `nf0 != nf1`; `nf` and `nf + R_BN254` cannot both be spent | fuzz |
| `EP-9` | `cap` is non-decreasing in time, `10 ETH` at deploy, uncapped from `7_776_000` s, never rejects `new_tvl <= tracked_tvl` | `halmos`, vectors |
| `EP-10` | Root lookup is O(1); index `>= 4096` or zero root rejects; every insert advances `root_head`, and two inserts in one `block.timestamp` keep both roots (`EVM-P2-1`) | unit with `vm.warp` and `vm.roll`, `halmos` |
| `EP-11` | Rule A-1: a copied adapter-bound withdrawal from any other caller reverts and spends nothing | unit |
| `EP-12` | `ext_hash` matches the reference encoder; changing `chainid` (`vm.chainId`), pool address, caller, recipient, any flag or any ciphertext byte changes it | differential fuzz |
| `EP-13` | One valid proof fails after `vm.chainId` changes or at a second deployment address | unit |
| `EP-14` | Groth16 rejects: swapped G2 limbs, un-negated `A`, infinity points, coordinates `>= P_BN254`, any single-bit input change | unit, fuzz |
| `EP-15` | Pairing result compared in full; every precompile return size checked | review, unit with mocked precompiles |
| `EP-16` | Sync accumulator recomputed from logs equals storage, for top-level and adapter-initiated calls | integration |
| `EP-17` | Reentrancy through `recipient` or `feeRecipient` reverts | unit with malicious payees |
| `EP-18` | Plain ETH transfers revert; no function reads `tx.origin` or `block.number` | unit, static scan |
| `EP-19` | Runtime code hash is identical on chain ids `1`, `11155111`, `8453`, `84532` | deployment script |
| `EP-20` | Gas ceilings of Section 13 | `forge snapshot` gate |

TVL cap vectors (`elapsed -> cap` in gwei):

| `elapsed` (s) | `cap` (gwei) |
| ---: | :--- |
| `0` | `10_000_000_000` |
| `1` | `10_000_127_314` |
| `3_888_000` | `505_000_000_000` |
| `7_775_999` | `999_999_872_685` |
| `7_776_000` | `2^64 - 1` |

```text
elapsed = block.timestamp - deploy_ts
cap     = TVL_START_GWEI                                               if elapsed == 0
        = 2^64 - 1                                                     if elapsed >= 7_776_000
        = TVL_START_GWEI + floor(990_000_000_000 * elapsed / 7_776_000)  otherwise
```

The cap is enforced only when `new_tvl > tracked_tvl`. Donations are excluded.

## 17. Test Vectors

`vectors/evm_pool_v1_vectors.json` families: `ext_hash_evm` (all four flag combinations, deposit, withdrawal, private transfer, each on the four chain ids), `packed_amounts`, `groth16_evm_encoding` (snarkjs proof to 8 words, and Solana 128 B proof to the same 8 words), `vk_sha256`, `merkle_insert` (shared with Solana), `root_ring_advance`, `tvl_cap_gwei`, `sync_accumulator_evm`, `unit_scaling`. Shared families reused unchanged from `vectors/v3_test_vectors.json`: `poseidon`, `merkle_zeros`, `merkle_order`, `bn254_canonical`, `truncate248`.

## 18. Deviations from the Solana Pool

| Topic | Solana | EVM | Reason |
| :--- | :--- | :--- | :--- |
| Unit | lamport | gwei | Section 3 |
| `ext_hash` | 231 B, LE amounts | 219 B, BE amounts, chain id, 20-byte addresses | replay protection |
| Proof | 128 B compressed | 256 B uncompressed | precompile input format |
| Root tag | slot | `block.timestamp` | no `block.number` anywhere |
| `filled_subtrees` | written at every zero bit | written once per insert | gas; identical roots |
| Rent rules | payee rent checks, vault rent floor | none | no rent on EVM |
| Payer | separate signer | none | gas model |
| Recipient signer | signer flag | `msg.sender == recipient` | rule A-1 |

## 19. Shared Core and Ethereum L1 `ParnotePoolLUSD` Leaf (`P[LUSD]`)

To support a shielded, non-freezeable USD vault on Ethereum L1 without modifying `circuits/transact.circom` or running a second Groth16 trusted-setup ceremony, the implementation splits `ParnotePool` into a shared abstract core and two minimal value-movement leaves:

```text
abstract PoolCore            // Internal _transact: Merkle tree, nullifiers, Groth16 verifier (shared VK), ext_hash, tracked_tvl, tstore lock
  |-- ParnotePool            // Native ETH leaf (Ethereum L1 + Base L2, external payable transact, zero ERC-20 code)
  +-- ParnotePoolLUSD        // LUSD leaf (Ethereum L1 only, external non-payable transact + transactWithPermit, IERC20Metadata LUSD immutable)
```

### 19.1 Value-Movement Hooks and Inheritance
- `PoolCore` keeps `_transact(TransactArgs calldata args)` `internal` (avoiding Solidity `payable` -> `nonpayable` override errors) and defines three internal virtual hooks:
  - `_pull(uint256 amountBaseUnits)`: invoked **before Step 13** (after canonical/nullifier/Groth16 validation, or at Step 4 before Step 13) when `publicIn > 0`, so `_poolBalance()` already includes `publicIn * 10^9` at Step 13 (`0x5011`).
  - `_poolBalance() internal view returns (uint256)`: returns `address(this).balance` on `ParnotePool` and `IERC20(LUSD).balanceOf(address(this))` on `ParnotePoolLUSD`.
  - `_push(address to, uint256 amountBaseUnits, uint16 errCode)`: invoked in Step 15 for `publicOut > 0` (`0x5012`) and `fee > 0` (`0x5013`).
- `ParnotePool` (ETH leaf, deployed identically on Ethereum L1 and Base L2 via `CREATE2`) exposes `external payable transact`, implements `_pull` via `msg.value == publicIn * 10^9`, and `_push` via native ETH `call`. Zero ERC-20 bytecode enters the ETH/Base deployment.
- `ParnotePoolLUSD` (Ethereum L1 only; NOT deployed on Base L2 to avoid upgradeable bridge risk) exposes `IParnotePoolLUSD` (non-payable `transact` and `transactWithPermit`, same 4-byte `transact` selector):
  - **Constructor checks:** `LUSD.code.length > 0`, `IERC20Metadata(LUSD).decimals() == 18`, and `if (block.chainid == 1) require(LUSD == 0x5f98805A4E8be255a32880FDeC7F6728C6568bA0)` (Sepolia allows a mock 18-decimal LUSD).
  - **Non-payable:** reverts if `msg.value != 0`; no `receive()` or `fallback()`.
  - **Unit scaling:** `1` pool unit = `10^9` base units (`10^-9 LUSD`, 9 decimal places). Maximum representable `uint64` is `1.84 * 10^10 LUSD` (`18.4B LUSD`).
  - **`_pull(publicIn * 10^9)`:** always pulls from `msg.sender` (NEVER from a caller-supplied `depositor` parameter), recording `balBefore = LUSD.balanceOf(address(this))`, calling `SafeERC20.safeTransferFrom(LUSD, msg.sender, address(this), amount)`, and requiring `LUSD.balanceOf(address(this)) >= balBefore` and `LUSD.balanceOf(address(this)) - balBefore == amount` (`0x5011`).
  - **`_push(to, amount, errCode)`:** calls low-level `LUSD.call(abi.encodeCall(IERC20.transfer, (to, amount)))`, requiring `success && (returndatasize == 0 || (returndatasize >= 32 && abi.decode(ret, (bool))))`, else reverting `PoolError(errCode)` (so all failures revert with `PoolError(code)` per Section 6.2; Liquity-forbidden recipients revert atomically at Step 15 without spending nullifiers).
  - **`transactWithPermit(TransactArgs calldata args, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external returns (uint64 leafIndex, uint256 newRoot)`:** acquires transient lock (`tstore(0, 1)`), requires `args.publicIn > 0` (`0x5004`), executes `try ILUSD(LUSD).permit(msg.sender, address(this), uint256(args.publicIn) * 10^9, deadline, v, r, s) {} catch {}` (tolerant of front-run permit), then calls internal `_transactUnlocked(args)` and clears `tstore(0, 0)`.
  - **`poolBalance()`:** a failed or short `LUSD.balanceOf` reverts `0x5011` instead of reporting `0`.
  - **Solvency invariant:** `LUSD.balanceOf(address(this)) >= uint256(tracked_tvl) * 10^9` after every call. Direct LUSD transfers to the pool are untracked donations and never credit `tracked_tvl`.
  - **Domain separation:** `ext_hash` binds `block.chainid` and `address(this)`. Because `ParnotePool` and `ParnotePoolLUSD` have distinct addresses, proofs can never replay between `P[ETH]` and `P[LUSD]`. Wallets MUST derive note blindings per pool address.
  - **Relayer fees:** Paid in kind (`LUSD`) via `args.fee`, allowing `P[LUSD]` users to transact without holding public `ETH`.
  - **Pool fee:** `0 bps` forever, identical to `ParnotePool`.
  - **TVL cap (Section 2.2 / Section 16 schedule):** Pinned in LUSD pool units (`10^-9 LUSD`): `LUSD_TVL_START = 25_000 * 10^9` (`25_000 LUSD`) at deploy, ramping linearly to `LUSD_TVL_END = 2_500_000 * 10^9` (`2.5M LUSD`) over `7_776_000` s (90 days), and uncapped (`type(uint64).max`) from `deploy_ts + 7_776_000` s onward (all intermediate arithmetic widened to `uint256`).

