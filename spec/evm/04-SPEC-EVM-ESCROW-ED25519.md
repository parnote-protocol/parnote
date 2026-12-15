# 04 - EVM Escrow Ed25519 Specification (ParnoteEscrowEd25519.sol)

- **Status:** DRAFT (EVM port, pre-freeze audit input)
- **License:** CC0-1.0
- **Contract:** `chains/evm/src/ParnoteEscrowEd25519.sol` (immutable, no proxy, no owner, no pause)
- **Targets:** Ethereum Mainnet (`1`), Sepolia (`11155111`), Base Mainnet (`8453`), Base Sepolia (`84532`), one shared bytecode
- **Depends on:** `ParnotePool` (`01-SPEC-EVM-POOL.md`), referred to below as `POOL`
- **Counter-assets:** CryptoNote chains whose spend keys live in the prime-order Ed25519 group: `monero:*` and `zephyr:*` (1-sided key handover, Section 10)
- **Ported from:** Solana `parnote-escrow-ed25519` v2.3 (`ESCROW_ED25519.md`); structure follows `02-SPEC-EVM-ESCROW-SECP256K1.md`

## 1. Scope

The contract escrows native ETH for atomic swaps against a CryptoNote output locked to the standard address `(S, V)` with `S = S_a + S_b`. One 32-byte Ed25519 scalar is revealed on `claim` (`s_b`) or on `refund` (`s_a`). The contract verifies `s * B == S_x` on chain in pure Yul, with no precompile other than SHA-256.

| Role | Holds | On-chain key |
| :--- | :--- | :--- |
| **Alice** (ETH locker) | `s_a`, `u_a`, `alice_salt` | `alice_refund_auth` |
| **Bob** (CryptoNote locker) | `s_b`, `u_b`, `bob_salt` | `bob_claim_auth` |

- `claim(s_b)` gives Bob the ETH and lets Alice spend the lock with `s = (s_a + s_b) mod L`.
- `refund(s_a)` gives Alice her ETH back and lets Bob sweep the lock back with the same `s`.
- **There is no `refundSecretless`.** CryptoNote has no script timelock. A refund that does not reveal `s_a` would return Alice's ETH and leave Bob's lock unspendable forever. Every `Refunded` swap therefore carries `s_a`.
- **`punish` is retained from the Solana program.** Without it Alice could leave a swap unrefunded forever and ransom Bob's lock at zero cost. From `t2` Bob may take the vault (Section 8.4, open item `EVM-ED-O1`).
- **1-sided only.** The revealed scalar is a CryptoNote spend-key share. There is no 2-sided mode.

Entry and settlement work both unshielded (`openSwapPublic`, `settlePublic`) and shielded (`fundSwapFromPool`, `settleToPool`).

## 2. Constants

### 2.1 On-Chain

| Name | Value |
| :--- | :--- |
| `ED_P` | `2^255 - 19` = `0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed` |
| `ED_L` | `2^252 + 27742317777372353535851937790883648493` = `0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed` |
| `ED_D` | `-121665 / 121666 mod ED_P` = `0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3` |
| `ED_K` | `2 * ED_D mod ED_P` = `0x2406d9dc56dffce7198e80f2eef3d13000e0149a8283b156ebd69b9426b2f159` |
| `ED_BX` | `0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a` |
| `ED_BY` | `0x6666666666666666666666666666666666666666666666666666666666666658` (`4/5 mod ED_P`) |
| `ED_NEG_BX` | `ED_P - ED_BX` = `0x5e96c92c3291ac013f5b1dce022923a396d3389f6ada584d36a9d29f70da2ad3` |
| `ED_NEG_BY` | `ED_P - ED_BY` = `0x1999999999999999999999999999999999999999999999999999999999999995` |
| `COMB_TABLES`, `COMB_TEETH`, `COMB_SPACING` | `2`, `7`, `19` (`2 * 7 * 19 = 266` signed digits) |
| `COMB_TABLE_LEN` | `12_288` bytes (`128` entries of `96` bytes) |
| `COMB_TABLE_SHA256` | SHA-256 of the table, pinned in the vectors (Section 5.5) |
| `GWEI` | `1_000_000_000` wei |
| `SWAP_TERMS_LEN` | `452` bytes |
| `TERMS_TAG_EVM` | ASCII `parnote-ed25519-evm-v1` (22 bytes) |
| `INSTANCE_TAG_EVM` | ASCII `parnote-evm-instance-v1` (23 bytes) |
| `MIN_CLAIM_WINDOW_S` | `1_200` |
| `MIN_REFUND_WINDOW_S` | `86_400` (24 h on-chain floor between the latest `t_claim_deadline` and `t2`) |
| `RETENTION_S` | `2_592_000` (30 days after `settled_at`) |
| `MAX_DEPLOYER_FEE_BPS` | `200` |
| `DEPLOYER_FEE_BPS` | compile-time constant in `0..=200`; canonical build `5` |
| `DEPLOYER_FEE_RECIPIENT` | compile-time constant address, identical on all chains |
| `STIPEND_PUSH_GAS` | `30_000` |
| `STIPEND_PUSH_MIN_GASLEFT` | `80_000` |
| `POOL` | constructor immutable; identical on all chains (Section 3.1) |
| Precompiles used | `0x02` (SHA-256) only. No `0x01`, no `0x05` (modexp), no pairing, no L2 predeploy. |

The curve is twisted Edwards `-x^2 + y^2 == 1 + ED_D * x^2 * y^2 (mod ED_P)` with base point `B = (ED_BX, ED_BY)` of prime order `ED_L` and cofactor `8`. Below, `P`, `L`, `D`, `K` abbreviate `ED_P`, `ED_L`, `ED_D`, `ED_K`.

All times use `block.timestamp`. `block.number` and `tx.origin` are never read.

### 2.2 Off-Chain (SDK, Normative)

| Name | Value | Use |
| :--- | :--- | :--- |
| `ED_INV8_L` | `(3 * L + 1) / 8` (`= 8^-1 mod L`, exact division) | cofactor witness `Q = ED_INV8_L * P` (Section 10.3) |
| `SDK_REFUND_GAP_POLICY_S` | `172_800` (48 h) | minimum `t2 - (t_ready_deadline + claim_window)` in every quote |
| `POLICY_T2_MAKER_ALICE_S` / `POLICY_T2_TAKER_ALICE_S` | `259_200` / `604_800` | minimum `t2 - t0` by direction |
| `SDK_T0_FLOOR_S` | `3_600` | minimum `t0 - now_head` at quote acceptance (absorbs L1 finality `768..1_152` s + lock cutoff) |
| `SDK_READY_SLACK_S` | `3_600` | upper-bound slack on `t_ready_deadline` above `t0 + max(3_600, target_min_conf * 240)` |
| `SDK_LOCK_CUTOFF_S` | `300` | Bob locks only while `now_head <= t0 - 300` |
| `SDK_MIN_CLAIM_WINDOW_L1_S` | `3_600` | default `claim_window`, escrow on L1 |
| `SDK_MIN_CLAIM_WINDOW_BASE_S` | `10_800` | default `claim_window`, escrow on Base |
| `SDK_CLAIM_CUTOFF_S` / `SDK_CLAIM_RETRY_CUTOFF_S` | `600` / `120` | L1-hosted claim broadcast, before `t_claim_deadline` |
| `SDK_REFUND_CUTOFF_S` | `900` | L1-hosted initial refund broadcast, before `t2` |
| `SDK_CLAIM_CUTOFF_BASE_S`, `SDK_REFUND_CUTOFF_BASE_S` | `5_400` | Base-hosted initial broadcast to the sequencer, before the deadline |
| `SDK_FORCE_ESCALATE_BASE_S` | `4_500` | latest moment to start L1 forced inclusion, before the deadline |
| `SDK_FORCE_INCLUDE_CUTOFF_BASE_S` | `3_600` | latest L1 block timestamp of the forced call, before the deadline |
| `SDK_REFUND_START_DELAY_S` | `60` | after `t_claim_deadline` at `finalized` |
| `SDK_CLOCK_SKEW_MAX` | `120` | wall clock vs host chain; vetoes new risk entry only |
| `SDK_HINT_MAX_AGE` / `SDK_HINT_RESCAN_MARGIN` | `30` / `10` target-chain blocks | `target_height_hint` |
| `SDK_SECRET_GAS_LIMIT` | `150_000` | fixed gas limit of `claim` and `refund` |
| `SDK_FORCED_L2_GAS_LIMIT_ESCROW` | `300_000` | L2 gas limit for non-pool forced deposits (`claim`, `refund`, `punish`, `setReady`, `cancelMutual`, `settlePublic`, `openSwapPublic`) |
| `SDK_FORCED_L2_GAS_LIMIT_POOL` | `1_400_000` | L2 gas limit for pool-calling forced deposits (`fundSwapFromPool`, `settleToPool`) |
| `SDK_FORCED_L1_GAS` | `200_000` | minimum L1 gas budget of one forced deposit (dynamically estimated with non-secret calldata) |
| `SDK_CLAIM_FEE_CAP_BPS` | `500` | pre-broadcast fee sanity cap (Section 11.3) |
| `BASE_SEQ_WINDOW_S` | `54_000` | worst-case sequencer withholding (3,600 L1 blocks with >=20% missed-slot margin) |
| `BASE_MAX_SEQ_DRIFT_S` | `1_800` | worst-case L2 time minus L1 origin time (design bound) |
| Key tags | `parnote-sa-v3`, `parnote-ua-v3`, `parnote-sb-v3`, `parnote-ub-v3`, `parnote-view-v3`, `parnote-pok-v3` | unchanged from Solana; `EVM_INSTANCE_ID` replaces `escrow_program_id` |
| BIP32 authority roles | `7` (Alice), `8` (Bob) | Section 10.3 |

## 3. Contract Properties

1. Immutable. No admin key, no pause, no upgrade path, no configurable parameter.
2. Forbidden in source and Yul: `tx.origin`, `block.number`, `blockhash`, `delegatecall`, `callcode`, `selfdestruct`, `create`, `create2`. No computed jump exists; the comb table bytes are never executed.
3. Authorization is by `msg.sender` only. No signatures over messages are verified.
4. `claim`, `refund` and `punish` move no ETH and make no external call except precompile `0x02` (Section 8.4).
5. All curve arithmetic uses `MULMOD`, `ADDMOD` and `CODECOPY` only: zero `modexp`, zero inversion, zero square root, zero Groth16.
6. The deployer fee is accrued in storage and swept separately. Settlement never calls `DEPLOYER_FEE_RECIPIENT` (Section 9).
7. Every amount is in gwei. Every wei transfer is `gwei * 10^9`.

### 3.1 Build and Deployment

- Compiler settings as in `01-SPEC-EVM-POOL.md` Section 4.1.
- Deployed with `CREATE2` through `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `SHA256("parnote-evm-escrow-ed25519-v1")`, constructor argument `POOL`. The pool address is identical on all chains, so the init code, the escrow address and the runtime bytecode (including the immutable and the comb table) are identical too.
- Runtime size MUST be `<= 24_576` bytes (EIP-170) and init code `<= 49_152` bytes (EIP-3860). The budget is in Section 5.6.
- Build-time assertions:
  - `DEPLOYER_FEE_BPS <= 200`;
  - `DEPLOYER_FEE_RECIPIENT != address(0)`;
  - `DEPLOYER_FEE_RECIPIENT` is not in `0x01..0xffff`, not an OP-Stack predeploy (`0x4200...` range), and not the pool, the escrow or the bond address;
  - `POOL != address(0)`, `POOL` is not in `0x01..0xffff`, `POOL != address(this)`, `POOL` has code (`POOL.code.length != 0`) and `POOL != TABLE_ADDR` (all `0x801A`).
- The constructor MUST NOT read `msg.sender`.

### 3.2 Constructor Self-Test

The constructor runs the same internal functions as the runtime against the table bytes that are about to be deployed (Section 5.6) and reverts `0x801A` unless every row holds. It costs about `170_000` to `185_000` gas once.

| ID | Check | Expected | Covers |
| :--- | :--- | :--- | :--- |
| `ST-1` | `SHA256(table[12_288])` | `== COMB_TABLE_SHA256` | all 128 entries |
| `ST-2` | `mulBaseEq(1, ED_BX, ED_BY)` | `true` | odd path, `k = 0` |
| `ST-3` | `mulBaseEq(2, X2, Y2)`, `(X2, Y2) = affine(2 * B)` | `true` | smallest even scalar |
| `ST-4` | `mulBaseEq(L - 1, ED_NEG_BX, ED_BY)` | `true` | largest scalar, `k = L - 1` |
| `ST-5` | `mulBaseEq(2^252, XH, YH)`, `(XH, YH) = affine(2^252 * B)` | `true` | high-bit scalar (bit 252 of `s` and of `k`) |
| `ST-6` | `mulBaseEq(0, ED_BX, ED_BY)` | `false` | zero scalar |
| `ST-7` | `mulBaseEq(L, ED_BX, ED_BY)` and `mulBaseEq(L + 1, ED_BX, ED_BY)` | `false`, `false` | no silent reduction mod `L` |
| `ST-8` | `mulBaseEq(1, ED_NEG_BX, ED_BY)` | `false` | negated point |
| `ST-9` | `mulBaseEq(1, 0, P - 1)` and `pointCheck(0, P - 1, 0, P - 1)` | `false`, `false` | order-2 point `(0, -1)` |
| `ST-10` | `pointCheck(ED_NEG_BX, ED_NEG_BY, QBX, QBY)` | `false` | mixed-order point `B + (0, -1)` |
| `ST-11` | `pointCheck(ED_BX, ED_BY, QBX, QBY)`, `(QBX, QBY) = affine(ED_INV8_L * B)` | `true` | honest witness |
| `ST-12` | `pointCheck(0, 1, 0, 1)` | `false` | identity |

The rows `ST-2`, `ST-4`, `ST-6` to `ST-9` and `ST-12` use only constants of Section 2.1. The three derived points `(X2, Y2)`, `(XH, YH)`, `(QBX, QBY)` (used in `ST-3`, `ST-5`, `ST-10`, `ST-11`) and `COMB_TABLE_SHA256` are produced by the reference generator, pinned in vector family `self_test`, and cross-checked in CI against two independent Ed25519 libraries. This document does not transcribe derived curve points by hand.

### 3.3 Instance Identifier

```text
EVM_INSTANCE_ID = SHA256("parnote-evm-instance-v1" || uint256_be(chainid) || escrow_address[20])     // 75-byte preimage
```

It replaces `escrow_program_id[32]` in every off-chain derivation of Section 10. It is computed off chain. During recovery (including after a chain split that changes the RPC chain id), the SDK MUST derive `EVM_INSTANCE_ID` from `terms.host_chain_id`, never from the live RPC `eth_chainId`. It differs from the secp256k1 escrow's identifier because the escrow address differs.

## 4. `SwapTermsEd25519Evm` (452 Bytes, Big-Endian Integers)

Passed as `bytes calldata terms` of exactly 452 bytes to every function. Every point is an affine pair of two 32-byte big-endian words. All eight coordinate words are 32-byte aligned relative to the start of `terms`.

| Offset | Length | Field | Type | On-chain rule at opening |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `host_chain_id` | `u64` | MUST equal `block.chainid` at opening (`0x8008`) |
| `8` | `16` | `asset_chain_tag` | bytes | Non-empty printable ASCII (`0x21..=0x7E`) containing `:`, followed only by `0x00` bytes (`0x8002`) |
| `24` | `20` | `alice_refund_auth` | address | Not `address(0)`, `address(this)`, `POOL` or `TABLE_ADDR` (`0x8003`) |
| `44` | `20` | `bob_claim_auth` | address | Not `address(0)`, `address(this)`, `POOL` or `TABLE_ADDR` (`0x8003`) |
| `64` | `64` | `S_a` | `x[32] \|\| y[32]` | `pointCheck` with witness `Q_0` (Section 5.3; `0x8004`/`0x8005`) |
| `128` | `64` | `S_b` | `x[32] \|\| y[32]` | `pointCheck` with `Q_1`; `S_b.y != S_a.y` (so `S_b != +/- S_a`) (`0x8004`/`0x8005`) |
| `192` | `64` | `U_a` | `x[32] \|\| y[32]` | `pointCheck` with `Q_2` (`0x8004`/`0x8005`) |
| `256` | `64` | `U_b` | `x[32] \|\| y[32]` | `pointCheck` with `Q_3`; `U_b.y != U_a.y` (`0x8004`/`0x8005`) |
| `320` | `16` | `alice_salt` | bytes16 | none |
| `336` | `16` | `bob_salt` | bytes16 | none |
| `352` | `8` | `target_height_hint` | `u64` | none |
| `360` | `8` | `payout_gwei` | `u64` | `> 0` (`0x8006`) |
| `368` | `8` | `claim_stipend_gwei` | `u64` | any |
| `376` | `8` | `target_amount` | `u64` | `> 0` (target-chain atomic units; `0x8006`) |
| `384` | `8` | `t0` | `u64` | `block.timestamp < t0 <= t_ready_deadline` (`0x8007`) |
| `392` | `8` | `t_ready_deadline` | `u64` | see `t0` (`0x8007`) |
| `400` | `8` | `t2` | `u64` | `t2 <= 0xFFFFFFFFFF` and `uint256(t_ready_deadline) + uint256(claim_window) + 86_400 <= uint256(t2)` (`0x8007`) |
| `408` | `4` | `claim_window` | `u32` | `>= 1_200` (`0x8007`) |
| `412` | `4` | `target_min_conf` | `u32` | `>= 1` (`0x8008`) |
| `416` | `32` | `target_network_id` | bytes32 | non-zero (`0x8008`) |
| `448` | `4` | `integrator_id` | `u32` | none (`0` = none; opaque attribution bound in `terms_hash`) |

Size check: `8 + 16 + 20 + 20 + 4 * 64 + 16 + 16 + 7 * 8 + 4 + 4 + 32 + 4 = 452`.

Derived values (widening all `uint64` operands to `uint256` before arithmetic, including all gwei-to-wei multiplications and `settled_at + RETENTION_S`, so custom errors fire instead of Solidity `Panic(0x11)`):

```text
terms_hash     = SHA256("parnote-ed25519-evm-v1" || address(this)[20] || terms[452])   // 494-byte preimage
deployer_fee   = floor(uint256(payout_gwei) * DEPLOYER_FEE_BPS / 10_000)               // gwei
vault_required = uint256(payout_gwei) + deployer_fee + uint256(claim_stipend_gwei)     // MUST be <= 2^64 - 1 (0x8006)
```

- `host_chain_id` is carried inside `terms` and checked against `block.chainid` at opening only. This blocks cross-chain replay at opening, and an already-open swap cannot be stranded if a chain split changes `block.chainid` mid-swap.
- `terms_hash` binds `host_chain_id` and `address(this)`. The same terms cannot be replayed across L1, Base, another deployment, the secp256k1 escrow or Solana (tag `parnote-terms-v3`).
- `t_claim_deadline` is not a term. It is fixed at `setReady` as `block.timestamp + claim_window` and satisfies `t_claim_deadline <= t2 - 86_400 < 2^40`.
- The cofactor witnesses `Q_0..Q_3` are calldata of the opening call only. They are not part of `terms`, of `terms_hash` or of any log, and any valid witness is accepted.
- The CryptoNote 32-byte key encodings are derived off chain (Section 10.1).

### 4.1 Decision Record: Affine Points in `terms`

Two designs satisfy "zero inversion on chain". Design B is adopted.

| Property | A: compressed 32-byte points in `terms` | **B: affine `(x, y)` in `terms` (adopted)** |
| :--- | :--- | :--- |
| `terms` length / `terms_hash` preimage | `324` / `366` bytes | `452` / `494` bytes |
| Opening witness calldata | `384` bytes (`4 x` and `4 Q`) | `256` bytes (`4 Q`) |
| `claim` / `refund` ABI | 3 arguments: an extra 32-byte `x` witness | 2 arguments, as in the secp256k1 escrow |
| On-chain encoding logic | sign-bit split and parity checks at opening and at reveal; `-0` rule | none: `x < P` and `y < P` is the whole canonical rule |
| Extra gas, public happy path (4 calls) | about `2_800` | about `9_500` |

- **Secret safety.** In design A a secret-bearing call carries a caller-supplied auxiliary value. A wrong `x` witness reverts the call while its calldata publishes the scalar. In design B every fallible encoding step runs at opening, when no secret is in flight, and `claim`/`refund` depend only on `terms`, the scalar, the swap word, the clock and the caller.
- **Canonical form.** An affine pair with both words `< P` is unique per point. The non-canonical `y >= P` encodings and the two `-0` encodings have no affine representation, so no decompression rule exists on chain.
- **Cost.** Design B costs about `6_700` gas more per public lifecycle (about 2.5%): `128` more calldata bytes on each terms-carrying call (about `2_100` gas) and `1_024` gas of log data once. On Base this is negligible.
- **Rejected alternative.** Recovering `x` with one `modexp` inversion keeps design A at 2 arguments, but adds precompile `0x05`, whose price differs by fork (EIP-2565, EIP-7883), for no benefit.

## 5. On-Chain Ed25519 Cryptography

The design is Hybrid A+C1: a cofactor-8 witness at opening (`8 * Q == P`, Section 5.3) and a fixed-base 2-table `t = 7` signed all-odd comb at reveal (`s * B == S`, Section 5.4).

### 5.1 Field and Group Conventions

- A field element is a `uint256` in `[0, P)`. Every operation returns a fully reduced value.
- `fadd(a, b) = addmod(a, b, P)`; `fsub(a, b) = addmod(a, P - b, P)` strictly requires `b < P` (reduced operand); general field negation is `fneg(x) = (x == 0) ? 0 : P - x`; `fmul(a, b) = mulmod(a, b, P)`.
- `onCurve(x, y)`: with `xx = fmul(x, x)` and `yy = fmul(y, y)`, require `fsub(yy, xx) == fadd(1, fmul(D, fmul(xx, yy)))`.
- A point in extended coordinates is `(X : Y : Z : T)` with `x = X / Z`, `y = Y / Z`, `x * y = T / Z` (preserving `X * Y == Z * T (mod P)` whenever `T` is live). The identity is `(0 : 1 : 1 : 0)`. The negative of `(x, y)` is `(fneg(x), y)`.
- `|E(F_P)| = 8 * L` and `gcd(8, L) = 1`, so `8 * E(F_P)` is exactly the subgroup `<B>` of order `L`.
- Every `fsub` right-hand operand and every comparison operand MUST be fully reduced in `[0, P)`; all Yul `staticcall`s to precompile `0x02` MUST verify `success && returndatasize() == 32`.

### 5.2 Point Formulas

**Doubling** (`dbl-2008-hwcd`, `a = -1`, `4M + 4S`). Input `(X1, Y1, Z1)`; `T1` is not read.

```text
A = X1^2
B = Y1^2
C = 2 * Z1^2
E = (X1 + Y1)^2 - A - B
G = B - A
F = G - C
H = -(A + B)
X3 = E * F      Y3 = G * H      Z3 = F * G      T3 = E * H
```

**Mixed addition** (`madd-2008-hwcd-3`, `a = -1`, `Z2 = 1`, `7M`). The second operand is a precomputed tuple `(ypx, ymx, t2d) = (y2 + x2, y2 - x2, 2 * D * x2 * y2)`.

```text
A = (Y1 - X1) * ymx
B = (Y1 + X1) * ypx
C = T1 * t2d
D2 = 2 * Z1
E = B - A      F = D2 - C      G = D2 + C      H = B + A
X3 = E * F     Y3 = G * H      Z3 = F * G      T3 = E * H
```

- **Negation of a table tuple:** `(ypx, ymx, t2d) -> (ymx, ypx, P - t2d)`. Every table entry has `t2d != 0`, so `P - t2d` is reduced.
- **Completeness.** `-1` is a square and `D` is a non-square modulo `P`. Both formulas are therefore exception-free on `E(F_P)`: they are correct for the identity, for equal operands and for opposite operands, and `Z3 != 0` always.
- `T3` MAY be skipped when the next operation is a doubling or the final comparison.

### 5.3 Opening Check `pointCheck(x, y, qx, qy)`

Applied at opening to `S_a`, `S_b`, `U_a`, `U_b` with the witnesses `Q_i = (q[2i], q[2i + 1])`, `i = 0..3`.

```text
pointCheck(x, y, qx, qy):
  1. require x < P and y < P                                       else 0x8004
  2. require y != 1                                                else 0x8004   // identity (0, 1)
  3. require onCurve(x, y)                                         else 0x8004
  4. require qx < P and qy < P and onCurve(qx, qy)                 else 0x8005
  5. (X, Y, Z) = dbl(dbl(dbl((qx, qy, 1))))                        // 8 * Q, three doublings, no T
  6. require Z != 0 and X == fmul(Z, x) and Y == fmul(Z, y)        else 0x8005
```

Pair rules, checked once per pair (`0x8004`): `S_a.y != S_b.y` and `U_a.y != U_b.y`.

- **Soundness.** Steps 4 to 6 prove `(x, y) = 8 * Q` for a curve point `Q`, hence `(x, y)` is in `<B>`. Step 2 excludes the identity. All 7 non-identity points of `E[8]` and every mixed-order point `s * B + T` are rejected, because no witness exists for them.
- **Step 4 is mandatory.** The doubling formula does not use `D`. Without `onCurve(Q)` an off-curve witness would run on a different curve (invalid-curve attack).
- **Step 3 is implied** by steps 4 to 6 and is kept as defence in depth (about `60` gas per point).
- **Completeness.** For every `P` in `<B>` other than the identity, `Q = ED_INV8_L * P` passes. So does `Q + T` for each `T` in `E[8]`.
- **Pair rule.** `-(x, y) = (P - x, y)`, so two points of `<B>` with equal `y` are equal or opposite. The rule rejects `S_b == S_a`, `S_b == -S_a` (hence `S_a + S_b == O`) and the same for `U`.
- **Never use `8 * P != O`.** It accepts mixed-order points, which make the lock output unspendable and leak `u mod 8` through the view key.
- Cost: no `modexp`, no square root, no `L * P` multiplication. Four points cost about `9_000` gas.

### 5.4 `mulBaseEq(s, x, y)`

`s` is the `uint256` value of the `bytes32` argument (big-endian, like every other word of this contract). The CryptoNote wire form is `cn_scalar(s)` (Section 10.1).

```text
mulBaseEq(s, x, y):
  1. if s == 0 or s >= L:    return false          // exactly 1 <= s <= L - 1, no reduction
  2. if x >= P or y >= P:    return false
  3. s1 = s        if s is odd
        = s + L    if s is even                    // s1 is odd, 1 <= s1 <= 2L - 1 < 2^254, s1 * B == s * B
  4. k  = s1 >> 1                                  // s1 = 2k + 1, 0 <= k <= L - 1 < 2^253
  5. b_i = (k >> i) & 1  for 0 <= i <= 264         // b_i = 0 for 253 <= i <= 264
     b_265 = 1
  6. acc = (0 : 1 : 1 : 0)
     for c = 18 down to 0:
         if c != 18: acc = dbl(acc)
         for j = 0, 1:
             w   = sum over t = 0..6 of ( b_(133 j + 19 t + c) << t )     // 7-bit column word
             neg = 1 - (w >> 6)
             m   = (w xor (0x3F * neg)) and 0x3F
             (ypx, ymx, t2d) = TABLE[j][m]
             if neg == 1: (ypx, ymx, t2d) = (ymx, ypx, P - t2d)
             acc = madd(acc, ypx, ymx, t2d)
  7. (X : Y : Z : _) = acc
     return Z != 0 and X == fmul(Z, x) and Y == fmul(Z, y)
```

**Recoding proof.** Let `d_i = 2 * b_i - 1` in `{-1, +1}` and `K = k + 2^265`. Then

```text
sum over i = 0..265 of d_i * 2^i  =  2 * K - (2^266 - 1)  =  2 * k + 1  =  s1
```

Position `i = 133 j + 19 t + c` belongs to table `j`, tooth `t`, column `c`. Column `(j, c)` contributes `2^c * sum_t d_i * 2^(133 j + 19 t) * B`. With top tooth bit `b = 1` this is `+TABLE[j][w and 0x3F]`; with `b = 0` every digit is negated and it is `-TABLE[j][(not w) and 0x3F]`. Horner evaluation over `c` gives `s1 * B`.

| Scalar | `s1` | `k` | Note |
| :--- | :--- | :--- | :--- |
| `s = 1` | `1` | `0` | all `b_i = 0` except `b_265`; 37 negated entries plus `TABLE[1][0]` |
| `s = 2` | `L + 2` | `(L + 1) / 2` | smallest even scalar |
| `s = L - 2` | `L - 2` | `(L - 3) / 2` | largest odd scalar |
| `s = L - 1` | `2L - 1` | `L - 1` | largest `k`; bit 252 of `k` set |
| `s = 0`, `s >= L` | rejected in step 1 | | includes `L`, `L + 1`, `2^256 - 1` |

- **Operation count:** `18` doublings and `38` mixed additions. An implementation MAY replace the first addition by a direct load of the entry. Any bit-gathering strategy for `w` is permitted. Only the accept set is normative.
- **Bit 265.** `SHR` by `256` or more returns `0` in the EVM, so `b_i = (k >> i) & 1` is correct for every `i <= 264`. Position 265 is `(j, t, c) = (1, 6, 18)` and is set unconditionally.
- **No malleability.** For a point `S` in `<B>` other than the identity exactly one word `s` is accepted. The identity is never matched.
- **No inversion.** Step 7 compares projectively against the affine words of `terms`.
- **No dependency on opening.** `mulBaseEq` returns `true` iff `1 <= s < L`, `x, y < P` and `(x, y) == s * B`. An off-curve or torsioned `(x, y)` simply never matches.
- Cost: about `26_000` gas.

### 5.5 Comb Table

```text
e(j, m)      = 2^(133 j) * ( 2^114 + sum over t = 0..5 of (2 * bit_t(m) - 1) * 2^(19 t) )     j in {0, 1}, m in 0..63
(xe, ye)     = affine( e(j, m) * B )
TABLE[j][m]  = be32((ye + xe) mod P) || be32((ye - xe) mod P) || be32(2 * D * xe * ye mod P)   // 96 bytes
offset(j, m) = 6_144 * j + 96 * m
COMB_TABLE   = TABLE[0][0..63] || TABLE[1][0..63]                                              // 12_288 bytes
```

- Every `e(j, m)` is a positive integer below `2^248 < L`, so every entry is a non-identity point of `<B>` with `xe != 0`, `ye != 0` and `t2d != 0`.
- The top tooth (`t = 6`, weight `2^114`) is always positive. The 64 entries per table cover the 128 sign patterns through negation.
- CI regenerates all 128 entries with an independent generator and compares them byte for byte with the runtime bytecode. `COMB_TABLE_SHA256 = SHA256(COMB_TABLE)` is pinned in the vectors and returned by `combTableSha256()`.

### 5.6 Table Placement and Code Size Budget

- `COMB_TABLE` is one contiguous data region of the runtime bytecode. At run time entry `(j, m)` is read with `codecopy(scratch, COMB_TABLE_OFFSET + offset(j, m), 96)`.
- In the constructor the same internal function reads the same bytes at `INIT_TABLE_OFFSET`, which is the offset of the runtime code inside the init code plus `COMB_TABLE_OFFSET`. The table exists exactly once in the init code.
- `COMB_TABLE_OFFSET` and `INIT_TABLE_OFFSET` are either computed from a tail-appended data section (`sub(codesize(), 12288)`, eliminating two-pass runtime offset patching) or pinned as fixed-width constants verified by CI not to fold/resize. Internal Yul curve helpers (`dbl`, `madd`, `pointCheck`, `mulBaseEq`) MUST NOT be inlined across callers so non-table runtime code stays within budget. CI asserts that both regions hold the generator output and that the table region is unreachable as executable control flow.
- The deployment script repeats `ST-1` to `ST-12` against the deployed contract through `mulBaseEq`, `pointCheck` and `combTableSha256`.

| Component | Budget (bytes) |
| :--- | ---: |
| Comb table | `12_288` (exact) |
| Ed25519 Yul: `onCurve`, `pointCheck`, `dbl`, `madd`, recoding, comb loop, comparison (about 300 lines) | `<= 1_600` |
| Escrow logic: dispatcher, terms validation, state machine, pool calls, settlement, events, views | `<= 9_600` |
| **Design target** | **`<= 23_488`** |
| Hard limit (EIP-170) | `24_576` |

Hard CI gates: runtime `<= 24_576` bytes; non-table runtime bytes `<= 12_288`; init code `<= 49_152` bytes. The fallback if the non-table code exceeds its gate is open item `EVM-ED-O2`.

## 6. Storage Layout

| Slot | Name | Type |
| ---: | :--- | :--- |
| `0` | `swapCore` | `mapping(bytes32 termsHash => uint256)` |
| `1` | `revealedSecret` | `mapping(bytes32 termsHash => bytes32)` |
| `2` | `accruedDeployerFeeWei` | `uint256` |

`swapCore` word:

| Bits | Field | Notes |
| :--- | :--- | :--- |
| `[0, 8)` | `status` | `0 None`, `1 Open`, `2 Ready`, `3 Claimed`, `4 Refunded`, `5 Punished`, `6 Cancelled` |
| `[8, 16)` | `flags` | `0x01 STIPEND_DISBURSED`, `0x02 VAULT_SETTLED`, `0x04 CANCEL_ALICE`, `0x08 CANCEL_BOB` |
| `[16, 56)` | `t_claim_deadline` | `uint40`; `0` until `setReady` |
| `[56, 96)` | `settled_at` | `uint40`; `0` until settlement |
| `[96, 256)` | reserved | zero |

Transient storage: slot `0` reentrancy lock, slot `1` `EXPECT_POOL` flag, slot `2` `POOL_RECEIVED_WEI`.

- **Storage-light design.** The terms travel in calldata on every call and are authenticated by `terms_hash`. The full terms are emitted once in `SwapOpened`.
- The revealed scalar is written to storage as well as to a log. A counterparty can read it with `eth_call` or `eth_getStorageAt` from any node, without a log index.
- Status codes `1` to `6` equal the Solana codes. `Unfunded` (`7`) does not exist (Section 8.2).

## 7. ABI

```solidity
interface IParnoteEscrowEd25519 {
    error EscrowError(uint16 code);

    event SwapOpened(bytes32 indexed termsHash, address indexed aliceRefundAuth,
                     address indexed bobClaimAuth, bool fromPool, bytes terms);
    event SwapReady(bytes32 indexed termsHash, uint40 tClaimDeadline, bool stipendDisbursed);
    event SwapClaimed(bytes32 indexed termsHash, bytes32 secret);
    event SwapRefunded(bytes32 indexed termsHash, bytes32 secret);       // never zero
    event SwapPunished(bytes32 indexed termsHash);
    event SwapCancelConsent(bytes32 indexed termsHash, address indexed party);
    event SwapCancelled(bytes32 indexed termsHash);
    event SwapSettled(bytes32 indexed termsHash, uint8 status, address destination,
                      uint64 winnerGwei, uint64 deployerFeeGwei);        // destination 0 = pool
    event SwapClosed(bytes32 indexed termsHash);
    event DeployerFeeSwept(uint256 amountWei);

    function openSwapPublic(bytes calldata terms, uint256[8] calldata q)
        external payable returns (bytes32 termsHash);
    function fundSwapFromPool(bytes calldata terms, uint256[8] calldata q,
                              IParnotePool.TransactArgs calldata args)
        external returns (bytes32 termsHash);
    function setReady(bytes calldata terms) external;
    function claim(bytes calldata terms, bytes32 sB) external;
    function refund(bytes calldata terms, bytes32 sA) external;
    function punish(bytes calldata terms) external;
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
    function mulBaseEq(bytes32 s, uint256 x, uint256 y) external view returns (bool);
    function pointCheck(uint256 x, uint256 y, uint256 qx, uint256 qy) external view returns (bool);
    function combTableSha256() external view returns (bytes32);
    function accruedDeployerFeeWei() external view returns (uint256);
    function POOL() external view returns (address);
    function DEPLOYER_FEE_BPS() external view returns (uint16);
    function DEPLOYER_FEE_RECIPIENT() external view returns (address);
}
```

- `q = [Q_0.x, Q_0.y, Q_1.x, Q_1.y, Q_2.x, Q_2.y, Q_3.x, Q_3.y]` for `S_a`, `S_b`, `U_a`, `U_b` in that order.
- The external `pointCheck` returns `false` where the internal check reverts. `combTableSha256()` hashes the 12,288 table bytes read with `CODECOPY`.
- There is no `refundSecretless` (Section 1).

With `T = (uint256[8],uint256,uint256,uint256,uint256,uint256,uint64,uint64,uint64,uint16,uint8,address,address,bytes32,bytes)`, the canonical signatures are:

`openSwapPublic(bytes,uint256[8])`, `fundSwapFromPool(bytes,uint256[8],T)`, `setReady(bytes)`, `claim(bytes,bytes32)`, `refund(bytes,bytes32)`, `punish(bytes)`, `cancelMutual(bytes)`, `settlePublic(bytes,address)`, `settleToPool(bytes,T)`, `closeSettled(bytes)`, `sweepDeployerFee()`, `getSwap(bytes32)`, `termsHashOf(bytes)`, `quote(bytes)`, `mulBaseEq(bytes32,uint256,uint256)`, `pointCheck(uint256,uint256,uint256,uint256)`, `combTableSha256()`, `EscrowError(uint16)`.

Selectors and event topics are `keccak256` of these strings. They are generated and pinned in `vectors/evm_abi_v1.json` and are not hand-transcribed here.

### 7.1 Error Codes

| Code | Name | Code | Name |
| :--- | :--- | :--- | :--- |
| `0x8001` | `InvalidTermsLength` | `0x800E` | `InvalidSecret` |
| `0x8002` | `InvalidAssetChainTag` | `0x800F` | `ValueMismatch` |
| `0x8003` | `InvalidAuthority` | `0x8010` | `InvalidTransactArgs` |
| `0x8004` | `InvalidPoint` | `0x8011` | `ForbiddenAlias` |
| `0x8005` | `InvalidWitness` | `0x8012` | `PoolReceiveMismatch` |
| `0x8006` | `InvalidAmounts` | `0x8013` | `UnexpectedEther` |
| `0x8007` | `InvalidTimelocks` | `0x8014` | `PayoutFailed` |
| `0x8008` | `InvalidTargetParams` | `0x8015` | `AlreadySettled` |
| `0x8009` | `SwapExists` | `0x8016` | `RetentionNotElapsed` |
| `0x800A` | `InvalidState` | `0x8017` | `Reentrancy` |
| `0x800B` | `Unauthorized` | `0x8018` | `InsufficientGas` |
| `0x800C` | `TooEarly` | `0x8019` | `NothingToSweep` |
| `0x800D` | `TooLate` | `0x801A` | `SelfTestFailed` |

The range is disjoint from the secp256k1 escrow (`0x7001..0x701A`) and the pool (`0x5001..0x501D`).

## 8. Functions

Every function except the views and `receive` takes the reentrancy lock (`tstore(0, 1)`, reverting `0x8017` if already `1`) on entry and clears it (`tstore(0, 0)`) on normal exit, so multiple calls in the same transaction succeed. Every function taking `terms` (including `termsHashOf` and `quote`) requires `terms.length == 452` (`0x8001`). `termsHashOf` hashes any 452-byte input without semantic validation; `quote` validates amount fields and `uint64` overflow (`0x8006`) independently of chain id, timestamps and curve checks. "Alice" means `alice_refund_auth` and "Bob" means `bob_claim_auth`.

### 8.1 `openSwapPublic(terms, q)` payable

1. Validate every non-curve rule of Section 4. The error codes are by field group: tag `0x8002`, authorities `0x8003`, amounts `0x8006`, timelocks `0x8007`, `host_chain_id` and target parameters `0x8008`.
2. Require `swapCore[terms_hash] == 0` (`0x8009`).
3. Run `pointCheck` on `S_a`, `S_b`, `U_a`, `U_b` with `Q_0..Q_3` and the two pair rules of Section 5.3 (`0x8004`, `0x8005`).
4. Require `msg.value == vault_required * 10^9` (`0x800F`).
5. Write `status = Open`. Emit `SwapOpened(..., fromPool = false, terms)`.

Any caller may fund. The witnesses derive from public values, so no secret is needed to open. A third party that front-runs with the same terms donates its own ETH to the same swap. The victim's transaction reverts and keeps its value.

### 8.2 `fundSwapFromPool(terms, q, args)`

Single-transaction shielded opening. The Solana `create_swap`, `fund_swap_from_pool` and `close_unfunded` split is a packet-size artefact and has no EVM counterpart.

1. Steps 1 to 3 of Section 8.1.
2. Require all of the following, else `0x8010` (`0x8011` for the alias check):
   - `args.publicIn == 0`;
   - `args.publicOut >= vault_required`;
   - `args.flags & 0xFC == 0`;
   - `args.recipient == address(this)`;
   - `args.feeRecipient` is neither `address(this)`, `POOL` nor `TABLE_ADDR` (`T32-P3-1`: its runtime starts with `0x00` `STOP`, so a fee pushed there is burned), and is not `address(0)` when `args.fee > 0`.
3. Copy `args` to memory. Set `flags = (flags & 0x01) | 0x02` and `adapterDataHash = terms_hash`. The escrow supplies the hash; the caller cannot substitute it.
4. Write `status = Open` and emit `SwapOpened(..., fromPool = true, terms)`.
5. Set `EXPECT_POOL = 1` and `POOL_RECEIVED_WEI = 0`, call `POOL.transact(args)` with zero value, then set `EXPECT_POOL = 0`, read `POOL_RECEIVED_WEI` and reset it to `0`, so no transient value survives the call. Any pool revert bubbles up.
6. Require `POOL_RECEIVED_WEI == args.publicOut * 10^9` (`0x8012`).
7. **Gas drop:** `drop = args.publicOut - vault_required`. If `drop > 0`, push `drop * 10^9` wei to Alice with all gas, and revert `0x8014` on failure. A shielded Alice uses a fresh authority address that has no ETH for `setReady`, `refund` or settlement. The drop is bound by the proof through `public_out`.

`receive()` reverts `0x8013` unless `msg.sender == POOL && EXPECT_POOL == 1`. When accepted, it adds `msg.value` to `POOL_RECEIVED_WEI`. A plain pool withdrawal addressed to the escrow, or any direct transfer, therefore reverts at the sender.

Security properties:

- The proof binds `recipient = escrow`, `adapter_data_hash = terms_hash` and `public_out`.
- Pool rule A-1 makes the withdrawal executable only by the escrow. A copied proof cannot be landed at the pool directly, and it cannot be attached to other terms.
- The call carries no secret, so a failed pool call (stale root, TVL, nullifier race) costs only a retry.

### 8.3 `setReady(terms)`

Requirements: caller is Alice (`0x800B`), `status == Open` and both `CANCEL_ALICE` and `CANCEL_BOB` clear (`0x800A`, `EVM-P2-2`, `T32-P2-1`), `block.timestamp <= t_ready_deadline` (`0x800D`).

Effects: `status = Ready`, `t_claim_deadline = block.timestamp + claim_window`.

Stipend push, when `claim_stipend_gwei > 0`:

1. Require `gasleft() >= 80_000` (`0x8018`).
2. Set `STIPEND_DISBURSED`.
3. `call` Bob with `claim_stipend_gwei * 10^9` wei and exactly `30_000` gas, copying no return data. The call carries value, so the EVM adds its `2_300` gas call stipend: Bob's code runs with `32_300` gas.
4. On failure, clear `STIPEND_DISBURSED` and continue.

The gas floor stops Alice from forcing the push to fail by under-supplying gas. An undisbursed stipend stays escrowed and is paid at settlement (Section 9).

Emit `SwapReady`.

### 8.4 `claim(terms, sB)`, `refund(terms, sA)`, `punish(terms)`

| Function | Caller | State and time condition | Effect |
| :--- | :--- | :--- | :--- |
| `claim` | Bob | `Ready && !CANCEL_BOB && block.timestamp < t_claim_deadline` | require `mulBaseEq(sB, S_b.x, S_b.y)` (`0x800E`); `revealedSecret = sB`; `status = Claimed` |
| `refund` | Alice | `(Open && block.timestamp >= t0) \|\| (Ready && block.timestamp >= t_claim_deadline)` | require `mulBaseEq(sA, S_a.x, S_a.y)` (`0x800E`); `revealedSecret = sA`; `status = Refunded` |
| `punish` | Bob | `(Open \|\| Ready) && block.timestamp >= t2` | `revealedSecret` stays zero; `status = Punished` |

- Errors: `0x800B` (caller), `0x800A` (state; for `claim` also Bob's own cancel consent), `0x800C` or `0x800D` (time), `0x800E` (secret). The consent check precedes the time and secret checks.
- `settled_at` stays `0`, no ETH moves, and there is no external call other than precompile `0x02`.
- `claim` and `refund` are mutually exclusive in time for a `Ready` swap. `claim` and `punish` are too: `t_claim_deadline <= t2 - 86_400`.
- **`refund` has no upper bound.** It stays valid after `t2` until a `punish` lands, so Alice can still exit after a chain or sequencer outage. From `t2` the two calls race. The SDK cutoffs of Section 11.4 keep an honest Alice out of that race.
- **`punish` is allowed in both `Open` and `Ready`.** Without `Open -> Punished`, Alice could leave the swap `Open` past `t2` and ransom Bob's lock at zero risk.
- **No secretless refund.** Every path that returns ETH to Alice without Bob's consent reveals `s_a`.

**Atomicity rule for secrets.** A reverted EVM transaction still publishes its calldata. The secret-bearing calls therefore depend only on `terms`, the scalar, the swap word, the clock and the caller. No witness, no pool state, no payee and no third-party contract can make them revert. Settlement is separate and has no deadline.

**No restart gate.** If a reorg removes a `claim` after `s_b` became public, Bob can claim again while `block.timestamp < t_claim_deadline`. A removed `refund` can be repeated as long as no `punish` has landed. The Solana post-restart `punish` grace has no EVM counterpart (Section 13.3).

### 8.5 `cancelMutual(terms)`

- Requirements: `status` is `Open` or `Ready` (`0x800A`); caller is Alice or Bob (`0x800B`).
- Effect: use two independent `if` checks (not `else if`). If `msg.sender == Alice`, set `CANCEL_ALICE` and emit `SwapCancelConsent(terms_hash, Alice)`. If `msg.sender == Bob`, set `CANCEL_BOB` and emit `SwapCancelConsent(terms_hash, Bob)`. A self-swap with `alice_refund_auth == bob_claim_auth` thus cancels in one call. When both bits are set, `status = Cancelled` and `SwapCancelled` is emitted.
- Consent is not revocable and reveals no secret. `Cancelled` is the only state in which Alice recovers her ETH without `s_a`. The SDK rules that make this safe for Bob are in Section 11.5.
- **On-chain consent guards (`EVM-P2-2`, `T32-P2-1`):** consent forbids a forward transition with `0x800A`: `CANCEL_ALICE` or `CANCEL_BOB` blocks `setReady`, and `CANCEL_BOB` blocks `claim`. Bob's consent in `Open` therefore also blocks `setReady`, so the stipend is never pushed to a Bob who has already abandoned the swap; Alice completes the cancel with her own `cancelMutual` and recovers `payout + fee + stipend` in full at settlement. Alice's consent alone does not block `claim`, and `punish` is not consent-guarded. `refund` is deliberately not guarded: if Bob withholds his consent, Alice still refunds from `t0` (`Open`) or `t_claim_deadline` (`Ready`) under the Section 11.4 cutoffs, so Bob can never refuse `cancelMutual` and hold her vault until `punish` at `t2`.

### 8.6 `settlePublic(terms, destination)` and `settleToPool(terms, args)`

Common requirements:

- `status` is `Claimed`, `Refunded`, `Punished` or `Cancelled` (`0x800A`);
- `VAULT_SETTLED` is clear (`0x8015`);
- the caller is the winner (`0x800B`): Bob on `Claimed` and `Punished`, Alice on `Refunded` and `Cancelled`.

Common effects, before any external call:

- set `VAULT_SETTLED` and `settled_at = block.timestamp`;
- if `status == Claimed && deployer_fee > 0`, add `deployer_fee * 10^9` to `accruedDeployerFeeWei`;
- emit `SwapSettled`.

Amounts are in Section 9.

- **`settlePublic`:** `destination` MUST NOT be `address(0)`, `address(this)`, `POOL` or `TABLE_ADDR` (`0x8011`). Push `winner_gwei * 10^9` wei with all gas; revert `0x8014` on failure. Nothing changes on a revert, and the winner retries with another destination.
- **`settleToPool`:**
  - require `args.publicIn == winner_gwei`, `args.publicOut == 0`, `args.flags & 0xFE == 0` and `args.adapterDataHash == 0`, else `0x8010`;
  - require `args.feeRecipient` to be neither `address(this)`, `POOL` nor `TABLE_ADDR` (`T32-P3-1`), and not `address(0)` when `args.fee > 0`, else `0x8011`;
  - call `POOL.transact{value: winner_gwei * 10^9}(args)`.
  - The escrow is the pool depositor (`msg.sender` of the pool call), and it is bound in the proof.
  - A pool revert reverts the settlement, and the winner retries with a fresh proof.
  - The winner check is mandatory: the proof alone does not identify the swap.

Both functions are deadline-free and carry no secret.

### 8.7 `closeSettled(terms)`

Permissionless. Requirements, else `0x8016`:

- `VAULT_SETTLED` is set;
- `block.timestamp >= settled_at + 2_592_000`;
- `block.timestamp >= t0`.

Effects: delete `swapCore[terms_hash]` and `revealedSecret[terms_hash]`, then emit `SwapClosed`.

The `t0` condition makes re-opening the same terms impossible afterwards, because opening requires `block.timestamp < t0`. There is no early close. An early delete would remove the only storage copy of the revealed scalar and would allow the same terms to be re-opened.

### 8.8 `sweepDeployerFee()`

Permissionless. Requirements: `accruedDeployerFeeWei > 0` (`0x8019`).

Effects: set the accrual to zero, push the amount to `DEPLOYER_FEE_RECIPIENT` with all gas, revert `0x8014` on failure (the accrual is restored by the revert), and emit `DeployerFeeSwept`.

## 9. Fees and Zero-Dust Accounting

With `Pg = payout_gwei`, `St = claim_stipend_gwei`, `F = floor(Pg * DEPLOYER_FEE_BPS / 10_000)`, `V = Pg + F + St`, and `St_left = St` if `STIPEND_DISBURSED` is clear, else `0`:

| Terminal status | Winner | `winner_gwei` | Fee accrued |
| :--- | :--- | :--- | :--- |
| `Claimed` | Bob | `Pg + St_left` | `F` |
| `Refunded` | Alice | `Pg + F + St_left` | `0` |
| `Punished` | Bob | `Pg + F + St_left` | `0` |
| `Cancelled` | Alice | `Pg + F + St_left` | `0` |

- **Conservation identity:** `(St - St_left) + winner_gwei + fee_accrued == V` in every row. All terms are whole gwei, so no wei of dust is created or stranded.
- **Fee schedule:** one escrow leg, `5 bps` at the canonical setting, charged on top of `Pg` and paid only on `Claimed`. The CryptoNote side carries no Parnote fee.
- Before signing, the SDK MUST read `DEPLOYER_FEE_BPS()` and MUST reject an instance that is not `5 bps`.
- Example: `Pg = 1_000_000_000` gwei gives `F = 500_000` gwei. `Pg < 2_000` gwei gives `F = 0`.
- **Non-blocking fee:** settlement performs a storage addition only. A reverting, gas-burning or reentrant fee recipient cannot delay or fail any winner settlement. It can only fail `sweepDeployerFee`, which changes nothing.
- **Force-sent ETH** is never accounted and stays trapped. `sweepDeployerFee` sends the accrual, never the balance.

## 10. CryptoNote Key Handover (1-Sided)

The target-chain protocol is that of `ESCROW_ED25519.md` Sections 9 to 11, with `terms_hash` and `EVM_INSTANCE_ID` substituted. It is restated here so that this document is self-contained.

### 10.1 Encodings Between EVM Words and CryptoNote Bytes

On chain every scalar and coordinate is a big-endian `uint256` word. CryptoNote uses 32-byte little-endian encodings. The SDK converts as follows.

```text
le32(n)        = 32-byte little-endian encoding of n, 0 <= n < 2^256
cn_scalar(s)   = le32(s)                              // byte reversal of the EVM word
cn_point(x, y) = le32(y + 2^255 * (x & 1))            // RFC 8032 Section 5.1.2: y little-endian, bit 255 = LSB of x
```

Decoding 32 bytes into an affine pair (RFC 8032 Section 5.1.3), fail closed:

1. `n = le_int(bytes)`, `sign = n >> 255`, `y = n mod 2^255`; require `y < P`.
2. Recover `x` from the curve equation; reject if no square root exists.
3. Reject `x == 0 && sign == 1` (the `-0` encodings).
4. Choose the root with `x & 1 == sign`.

- For canonical affine pairs on the curve, `cn_point` and this decoder are inverse bijections. An accepted `terms` point therefore has exactly one CryptoNote encoding.
- The revealed word `s` in `revealedSecret`, in the events and in calldata is big-endian. The wallet key is `cn_scalar(s)`. Vector family `cn_encoding` contains byte-asymmetric cases. A byte-reversed scalar makes `claim` revert while publishing the secret, so Section 11.3 rule 3 is mandatory.

### 10.2 Assets and Networks

`asset_chain_tag` selects the chain, the wallet implementation and the asset. `target_network_id` is the genesis block hash of the target network: the hash the daemon reports for height `0`, parsed as 32 big-endian bytes. The values are pinned in vector family `cn_networks` and are not hand-transcribed here.

| `asset_chain_tag` | Network | Wire asset | Standard address prefix | Enabled |
| :--- | :--- | :--- | :--- | :--- |
| `monero:XMR` | mainnet | none (single asset) | `18` | no |
| `monero:sXMR` | stagenet | none | `24` | gated (`EVM-ED-O6`) |
| `monero:tXMR` | testnet | none | `53` | gated (`EVM-ED-O6`) |
| `zephyr:ZPH` | mainnet | `"ZPH"` | `0x6241d18c0` | no |
| `zephyr:ZSD` | mainnet | `"ZSD"` | `0x6241d18c0` | no |
| `zephyr:ZRS` | mainnet | `"ZRS"` | `0x6241d18c0` | no |
| `zephyr:ZYS` | mainnet | `"ZYS"` | `0x6241d18c0` | no |
| `zephyr:tZPH` | testnet, stagenet or regtest, separated by `target_network_id` | `"ZPH"` | pinned in `cn_networks` | gated (`EVM-ED-O6`) |
| `zephyr:tZSD`, `zephyr:tZRS`, `zephyr:tZYS` | as `zephyr:tZPH` | `"ZSD"`, `"ZRS"`, `"ZYS"` | pinned in `cn_networks` | gated (`EVM-ED-O6`) |

- Mainnet rows stay disabled in SDK releases until this adapter is frozen and audited.
- Only `ZPH` is live-verified on the Solana adapter. Every other row MUST pass its own target-chain verification gate before an SDK enables it (open item `EVM-ED-O6`).
- An unknown tag or an unknown `target_network_id` aborts. The SDK never guesses a chain.

### 10.3 Deterministic Key Derivation

**EVM authorities:** BIP32 secp256k1, `alice_refund_auth = m/44'/60'/20558'/7'/i'`, `bob_claim_auth = m/44'/60'/20558'/8'/i'`. Authorities SHOULD be fresh EOAs (Section 11.1).

**Hash to scalar.** `H_s(m) = le_int(Keccak256(m)) mod L`. Keccak-256 is the original padding (`cn_fast_hash`), the same function as the EVM `keccak256` opcode, not NIST SHA3-256.

**Swap scalars**, with `seed_A` and `seed_B` the 32-byte wallet secrets of `MIRROR_AND_REGISTRY.md` Section 8.2 and 16-byte CSPRNG salts that are unique per swap:

```text
s_a = H_s("parnote-sa-v3" || seed_A[32] || EVM_INSTANCE_ID[32] || alice_salt[16])     S_a = s_a * B     // 93-byte preimage
u_a = H_s("parnote-ua-v3" || seed_A[32] || EVM_INSTANCE_ID[32] || alice_salt[16])     U_a = u_a * B
s_b = H_s("parnote-sb-v3" || seed_B[32] || EVM_INSTANCE_ID[32] || bob_salt[16])       S_b = s_b * B
u_b = H_s("parnote-ub-v3" || seed_B[32] || EVM_INSTANCE_ID[32] || bob_salt[16])       U_b = u_b * B
```

- If any scalar is `0` (probability `2^-252`) the SDK draws a new salt.
- `terms` carries the affine coordinates of the four points.
- Both salts are in `terms`, and `terms` is in the `SwapOpened` log, so every scalar is recomputable from the seed alone. `s_a` cannot be lost while the seed exists.
- **Witnesses.** The opener computes `Q_i = ED_INV8_L * P_i` for the four points and passes their affine coordinates as `q`. This needs no secret.

Before signing any terms, each party checks:

- its own four coordinate words, byte for byte;
- `pointCheck` for all four points, evaluated in-process, plus an independent `L * P == O` check;
- `S_a.y != S_b.y` and `U_a.y != U_b.y`;
- both of the counterparty's proofs of knowledge (Section 10.5).

### 10.4 View Key

```text
Z_uv = u_a * U_b = u_b * U_a                       // plain scalar multiplication, no cofactor
v    = H_s("parnote-view-v3" || cn_point(Z_uv) || cn_point(U_a) || cn_point(U_b))     // 111-byte preimage
V    = v * B
```

- If `v == 0`, the SDK computes `v = H_s(preimage || [ctr])` for `ctr = 0x01, 0x02, ...` and takes the first non-zero result. Exactly one counter byte is appended to the 111-byte preimage; it is replaced, never accumulated.
- `u_a` and `u_b` are never revealed. An observer of `(S_a, S_b, U_a, U_b, s_b)` learns nothing about `v`.
- Before computing `u_self * U_counterparty`, the SDK MUST have verified `U_counterparty` as in Section 10.3. A torsioned `U` would leak `u mod 8` through `v`.
- No view key is exchanged: both parties derive the same `v`.

### 10.5 Un-Cofactored Schnorr Proof of Knowledge

The parties first exchange `(S_a, U_a, alice_salt)` and `(S_b, U_b, bob_salt)`. Each then proves knowledge of the discrete logs of its two keys, bound to the swap context:

```text
ctx = asset_chain_tag[16] || EVM_INSTANCE_ID[32] || alice_salt[16] || bob_salt[16]
   || cn_point(S_a) || cn_point(S_b) || cn_point(U_a) || cn_point(U_b)                // 208 bytes
c   = H_s("parnote-pok-v3" || role[1] || ctx || cn_point(R))                          // 255-byte preimage
valid  iff  R and Pk pass the Section 10.3 point checks  &&  1 <= z <= L - 1  &&  z * B == R + c * Pk
```

- `role` selects the proven key `Pk`: `0x01` Alice spend (`S_a`), `0x02` Alice view (`U_a`), `0x03` Bob spend (`S_b`), `0x04` Bob view (`U_b`). Any other role byte is invalid.
- The prover picks a uniformly random nonce `r` per proof, `R = r * B`, `z = r + c * x mod L`.
- The verifier MUST NOT use the cofactored equation `8z * B == 8(R + c * Pk)`, which accepts torsion components.
- Binding `EVM_INSTANCE_ID`, both salts and all four keys makes a proof valid for one swap on one escrow instance on one chain only.

### 10.6 Lock Address and Lock Verification

The lock address is the CryptoNote standard address `(prefix, cn_point(S), cn_point(V))` with `S = S_a + S_b`. Both shares are prime-order, so `S = ((s_a + s_b) mod L) * B` whether or not `s_a + s_b >= L`. Before creating any ephemeral wallet the SDK MUST check `v * B == V`, that the address decodes to exactly `(prefix, S, V)`, and for a full-key wallet `s * B == S`.

Bob pays exactly one output of at least `target_amount` to `(S, V)` with `unlock_time == 0` and, on Zephyr, the wire asset of Section 10.2.

`check_lock_output` (all conditions MUST hold; fail closed):

1. Open a fresh ephemeral view-only wallet (`viewkey = cn_scalar(v)`, restore height `target_height_hint - 10`, saturating) after the address check.
2. Chain facts come from the daemon, never from a reused view-only wallet. For the lock transaction require `in_pool == false`, `double_spend_seen == false`, `block_height > 0` and `confirmations >= target_min_conf`. A missing field rejects.
3. From the raw transaction: `unlock_time == 0`; exactly one output to the lock address in this transaction; on Zephyr, that output's asset type equals the wire asset exactly (case-sensitive).
4. From the wallet for that output: `amount >= target_amount`, subaddress index `(0, 0)`, not frozen, `unlocked == true`; on Zephyr the same asset type. `spent == false` of a view-only wallet carries no security meaning.
5. Bind the verified transaction hash and output key. The per-swap salts make `(S, V)` single-use.
6. Any custom `tx_extra` parsing MUST be bounds-checked and non-panicking, MUST handle additional transaction public keys (tag `0x04`), and MUST decode varints canonically.

### 10.7 Confirmation Tiers

Security after `setReady` rests on confirmation depth. `target_min_conf` MUST be at least `tier(payout_gwei)`:

| `payout_gwei` | `tier` (minimum `target_min_conf`) |
| :--- | ---: |
| `<= 25_000_000` (0.025 ETH) | `10` |
| `> 25_000_000` and `< 100_000_000` | `15` |
| `[100_000_000, 500_000_000)` | `30` |
| `[500_000_000, 1_250_000_000]` | `60` |
| `> 1_250_000_000` | `90` |

The bands are the Solana lamport bands scaled 1:20 (open item `EVM-ED-O4`). Both parties check the tier before committing. Makers additionally enforce a global reorg-exposure cap over all open swaps.

### 10.8 Paths

- **Happy path.** Bob calls `claim(s_b)` under Section 11.3. Alice reads `s_b` from `revealedSecret`, from `SwapClaimed`, from pending or reverted calldata, or from the L1 deposit calldata of a forced claim. She checks `1 <= s_b < L` and `s_b * B == S_b`, computes `s = (s_a + s_b) mod L` and sweeps (Section 10.9). There is no target-chain deadline.
- **Timeout path.** Alice calls `refund(s_a)` under Section 11.4. Bob reads `s_a`, checks it against `S_a` and sweeps back with the same `s`.
- **Punish path.** If the swap is still `Open` or `Ready` at `t2`, Bob calls `punish` and takes the vault. The lock stays unspendable unless `s_a` becomes public later. Bob keeps watching every source of `s_a` and sweeps if it appears.
- **Cancelled path.** No scalar is revealed. Bob consents only when no lock exists or can still appear (Section 11.5).

The clocks (host-chain `block.timestamp`, target-chain confirmations) are independent. Once a scalar is revealed, only the sweeper knows `s`, so a target-chain delay never costs funds.

### 10.9 Sweep

The sweeper opens an ephemeral full-key wallet (`spendkey = cn_scalar((s_a + s_b) mod L)`, `viewkey = cn_scalar(v)`) after the Section 10.6 checks, sweeps the swap asset in full, and requires a zero remaining balance and a confirmed receipt at the destination.

- Every automatic sweep is delayed by a uniformly random `+5..30 min` after the revealed scalar is `finalized` on the host chain, so sweeps cannot be linked to the host transaction by timing. A user may sweep manually at any time.
- A persisted sweep time more than `30 min` ahead of the device clock can only come from a backward clock jump; the SDK then re-plans the sweep durably from the current clock.

## 11. Off-Chain SDK Lifecycle

Every SDK, wallet daemon and maker MUST implement this section. Each rule is a fixed bound.

### 11.1 Authorities, Accounts and Gas

1. Authorities SHOULD be fresh single-swap EOAs derived as in Section 10.3. The nonce sequence of an authority then contains this swap's calls only.
2. **Base-hosted swaps.** Both roles are deadline-bound: Bob before `t_claim_deadline`, Alice before `t2`. In v1, `alice_refund_auth` and `bob_claim_auth` MUST be plain EOAs whose private keys can sign both L2 transactions and L1 `OptimismPortal.depositTransaction` calls directly. ERC-4337 accounts, EIP-7702 delegated accounts, L2-only contract wallets and L1-aliased contract addresses MUST NOT be used.
3. Authorities SHOULD NOT carry an EIP-7702 delegation during a swap.
4. **Funder gas.** Public entry uses the funder's own ETH. Shielded entry uses the gas drop of Section 8.2.
5. **Claimer gas.** Before locking target funds, Bob MUST verify that `claim_stipend_gwei` (or existing host-chain ETH on `bob_claim_auth`) covers the upfront gas reservation `SDK_SECRET_GAS_LIMIT * 3 * base_fee` plus `settlePublic` (`87_000 * 2 * base_fee`) at quote time.
6. **Forced-path funding.** On a Base-hosted swap each authority MUST hold L1 ETH for `SDK_FORCED_L1_GAS = 200_000` gas at four times the current L1 base fee: Alice before opening, Bob before his initial `claim` broadcast. The stipend and the gas drop are paid on L2 and cannot provide this. A shielded Alice SHOULD fund her authority on L1 from an L1 pool withdrawal, so no funded wallet is linked to it. An SDK MUST refuse a deadline-bound role on Base without this funding.

### 11.2 Quote Validation and Timelock Policy

Validation is split into three lifecycle stages. Quote-age, `t0` lead-time, and height-hint freshness checks apply ONLY to **quote acceptance / new risk entry** and MUST NEVER prevent an exit (`claim`, `refund`, `punish`, settlement) or recovery of an already accepted swap:

1. **Quote acceptance (before opening or locking):** each party MUST check:
   - the chain id, the escrow address, `keccak256(runtime code)` and `combTableSha256()` against the pinned values; `DEPLOYER_FEE_BPS() == 5`;
   - `termsHashOf(terms)` against a local recomputation, and `host_chain_id` against the intended chain;
   - every item of Section 10.3 and both proofs of Section 10.5;
   - `asset_chain_tag` and `target_network_id` name an enabled row of Section 10.2 for the wallet in use;
   - `claim_window >=` the default of the host chain (Section 2.2);
   - `t2 - (t_ready_deadline + claim_window) >= SDK_REFUND_GAP_POLICY_S = 172_800` and `t2 - t0 >=` the direction policy (`259_200` when the maker is Alice, `604_800` when the taker is Alice);
   - `t0 >= now_head + SDK_T0_FLOOR_S` (`3_600` s uniformly so `Open` can finalize on L1/Base before Bob's lock cutoff);
   - `target_min_conf >= tier(payout_gwei)`, `t_ready_deadline >= t0 + max(3_600, target_min_conf * 240)` AND `t_ready_deadline <= t0 + max(3_600, target_min_conf * 240) + SDK_READY_SLACK_S` (`3_600` s, preventing a malicious maker Bob from holding Alice's ETH hostage in `Open` towards `t2`);
   - `tip - SDK_HINT_MAX_AGE <= target_height_hint <= tip` (saturating). Every rescan starts at `target_height_hint - SDK_HINT_RESCAN_MARGIN`, saturating;
   - gas solvency (Section 11.1 rules 4 to 6).
2. **Target lock (Bob):** finalized `Open` with negotiated `terms_hash`, `now_head <= t0 - SDK_LOCK_CUTOFF_S`, no `LOCAL_ABORTED` record.
3. **Exit and recovery (`claim`, `refund`, `punish`, settlement, sweep):** authenticate historical `terms` against `terms_hash`, verify `terms.host_chain_id` for `EVM_INSTANCE_ID`, and apply only the stage-specific rules of Sections 11.3 to 11.5 and 11.9.

A party that receives a quote failing any item in stage 1 MUST refuse the swap. It MUST NOT "fix up" the terms.

### 11.3 Bob: Lock and `claim`

**Lock.** Bob broadcasts the target-chain lock only while the finalized view shows `Open` with the negotiated `terms_hash`, `now_head <= t0 - SDK_LOCK_CUTOFF_S`, Section 11.2 passes, and no `LOCAL_ABORTED` record exists (Section 11.5).

**`claim`.**

1. **Preconditions at `finalized`:** `status == Ready`, the negotiated `terms_hash`, and `t_claim_deadline` read from chain. Bob has never consented to `cancelMutual`. His own lock passes `check_lock_output`.
2. **Write-ahead log.** Before the first network send, Bob durably persists (`fsync`) a `SECRET_BROADCAST(Claim)` record: the signed type-2 transaction bytes, chain id, nonce and `t_claim_deadline`. A restart resumes from this record and never derives a different scalar.
3. **Broadcast (no external secret simulation).** Bob MUST NEVER pass the real `s_b` to `eth_call`, `eth_estimateGas` or the `mulBaseEq` view on any external or untrusted RPC node. Pre-flight checks run in-process: `mulBaseEq(word(s_b), S_b.x, S_b.y)` on the exact calldata word, `status == Ready`, `now_head` below the cutoff. The gas limit is fixed (at least `SDK_SECRET_GAS_LIMIT = 150_000`) or comes from an in-process EVM. The raw signed transaction is then sent to at least two independent RPC endpoints. A builder-private or sequencer-private path relaxes no rule.
4. **Cutoffs.** Both `now_head` (Section 11.6) and the local wall clock MUST satisfy each bound.

| Action | L1-hosted | Base-hosted |
| :--- | :--- | :--- |
| Initial broadcast | `< t_claim_deadline - 600` | `< t_claim_deadline - 5_400`, to the sequencer |
| Re-sign with a higher fee (same nonce) | `< t_claim_deadline - 120` | `< t_claim_deadline - 120` |
| Rebroadcast of identical bytes | `< t_claim_deadline` | `< t_claim_deadline` |
| Start L1 forced inclusion | n/a | no later than `t_claim_deadline - 4_500`, unless the swap is `Claimed` at `finalized` on two RPC legs |
| L1 block timestamp of the forced claim | n/a | `< t_claim_deadline - 3_600` for the deterministic guarantee |

5. **Fees.** Initial `maxFeePerGas >= 3 *` base fee. While unconfirmed, Bob replaces with at least a 12.5% bump every 2 blocks on L1. Before the first broadcast, the SDK MAY refuse a quote if estimated claim gas exceeds `SDK_CLAIM_FEE_CAP_BPS = 500` of `payout_gwei`. Once `SECRET_BROADCAST(Claim)` exists, the scalar is public and the SDK MUST lift this cap up to the available gas balance (up to `payout_gwei`) rather than let a fee spike forfeit the principal.
6. **No expiry.** An EVM transaction has no blockhash expiry. A claim that lands at or after `t_claim_deadline` reverts `0x800D` and still publishes the scalar.
7. **The scalar is public from the first broadcast.** Bob keeps re-claiming inside rule 4 until the claim is `finalized`. After a reorg he claims again (Section 8.4). A claim that never lands before `t_claim_deadline` loses Bob's lock: Alice refunds and holds both scalars.
8. A recovered Bob without a WAL treats his first `claim` as an initial broadcast and never consents to `cancelMutual`.

### 11.4 Alice: `setReady` and `refund`

**`setReady`.** Alice MUST durably persist (`fsync`) a `SET_READY_INTENT` WAL record **before signing** `setReady`. She signs only after `check_lock_output` passes, with an extra `+1..4` target-chain block jitter, while `now_head < t_ready_deadline`. She never signs it after `SECRET_BROADCAST(Refund)` exists, after consenting to `cancelMutual`, or after seed-only recovery.

**`refund`.**

| Step | Rule |
| :--- | :--- |
| From `Open` | Broadcast iff the finalized view shows `Open`, `now_fin >= t0`, AND Alice has a complete WAL confirming NO `SET_READY_INTENT` exists. If `SET_READY_INTENT` exists OR signing history is missing/uncertain (seed-only recovery without WAL), Alice MUST wait until `now_fin > t_ready_deadline` confirms at `finalized` that `setReady` did not land, so she cannot leak `s_a` while a pre-crash `setReady` is still eligible. While `now_fin <= t_ready_deadline` and a lock output matching the terms is visible in the target-chain mempool or chain without `double_spend_seen`, Alice MUST NOT refund automatically (if she has her WAL, she waits for confirmations and signs `setReady`; if recovered without WAL, she waits for `now_fin > t_ready_deadline`). |
| From `Ready` | Broadcast iff the finalized view shows `Ready` and `now_fin >= t_claim_deadline + SDK_REFUND_START_DELAY_S` (`60`), with a state re-read at that finalized block. Block timestamps strictly increase, so no `claim` can land afterwards. The local wall clock never authorizes the broadcast. |
| Upper cutoff, initial broadcast | L1-hosted: `now_head < t2 - 900`. Base-hosted: `now_head < t2 - 5_400` to the sequencer; L1 forced inclusion starts no later than `t2 - 4_500` (unless `Refunded` at `finalized` on two RPC legs); the forced refund's L1 block timestamp is `< t2 - 3_600`. |
| Past the cutoff | No automatic initial refund. The SDK shows both clocks and asks the user. Not refunding forfeits the ETH to `punish` at `t2`; a late refund may still land first. |
| WAL and broadcast | Persist `SECRET_BROADCAST(Refund)` before the first send. After it exists Alice MUST NEVER sign `setReady` for this swap. The non-secret-simulation prohibition and exact-calldata verification of Section 11.3 rule 3 apply to `s_a` (`mulBaseEq(word(s_a), S_a.x, S_a.y)` in-process, fixed gas limit `>= 150_000`, never pass real `s_a` to external `eth_call`/`eth_estimateGas`; state precondition is `Open` or `Ready` per rows above). |
| Retry | No cutoff: `s_a` is already public. Alice re-signs with higher fees and rebroadcasts until the finalized view is terminal. The fee cap is lifted as in Section 11.3 rule 5. On Base she uses Section 11.7. |

- At most one kind of escrow transaction is in flight per party. Alice never has `setReady` and `refund` in flight together.
- On Base, `finalized` can stall while batches are withheld. The chain through `t_claim_deadline` is fixed from L1 data no later than wall clock `t_claim_deadline + BASE_SEQ_WINDOW_S` plus L1 finality. Alice waits; she never substitutes `latest` or `safe`. Section 11.8 shows that the refund gap absorbs this delay.
- An Alice who is offline past `t2` loses the ETH to `punish`. This is by design: it is what protects Bob from a ransom.

### 11.5 Bob: `punish`; Both: `cancelMutual`

**`punish`.** Bob broadcasts iff the finalized view shows `Open` or `Ready` and `now_fin >= t2`. The call carries no secret and has no cutoff. If `s_a` is visible anywhere, Bob also sweeps his lock back.

**`cancelMutual`.** Consent is irrevocable (Section 8.5).

- Bob consents only if all of the following hold:
  - no lock output to `(S, V)` exists or can still appear: either he never broadcast a lock, or his lock transaction is provably dead because a conflicting spend of the same inputs back to himself has `>= max(10, target_min_conf)` confirmations according to the daemon;
  - he has not broadcast `claim`;
  - he appended and `fsync`ed `LOCAL_ABORTED` to his WAL before signing. After `LOCAL_ABORTED` he never locks target funds for this swap, whether or not the cancel completes.
- After consenting, Bob MUST NEVER broadcast `claim`. After broadcasting `claim`, Bob MUST NEVER consent. Otherwise Alice could complete the cancel with `s_b` in hand.
- After consenting, Alice MUST NEVER call `setReady`. Alice may consent at any time. Once Bob's consent is visible in `Open`, `setReady` reverts `0x800A` and Alice consents to complete the cancel.

### 11.6 Chain View and Clock Handling

1. **Finalized view.** At least two independent RPC legs (or the party's own node plus one) MUST return the same `finalized` block hash at the compared height and identical `getSwap(terms_hash)` output at that block (EIP-1898 block-hash parameter). On Base, `finalized` means an L2 block derived from finalized L1 data.
2. `now_fin` is the minimum `finalized` block timestamp over the legs. It is the only clock for lower-bound decisions ("the deadline has passed").
3. `now_head` is the maximum of every leg's `latest` block timestamp and the local wall clock. It is the only clock for upper-bound decisions (cutoffs, "still before the deadline").
4. The two clocks MUST NOT be exchanged. Block numbers are never used as time.
5. If the wall clock and the host chain's `latest` timestamp differ by more than `SDK_CLOCK_SKEW_MAX = 120` s (on Base after allowing `BASE_MAX_SEQ_DRIFT_S` through the L1 origin comparison), the SDK vetoes new risk entry ONLY: `open`, `lock`, `setReady`. It MUST NEVER veto an exit (`claim`, `refund`, `punish`, sweeps) or a retry of an existing `SECRET_BROADCAST`.
6. **L1 time.** `block.timestamp` is the slot start on a 12 s grid.
7. **Base time.** `block.timestamp` advances by 2 s and satisfies `origin_ts <= ts <= origin_ts + BASE_MAX_SEQ_DRIFT_S`, where `origin_ts` is the timestamp of the block's L1 origin. L2 time can lead wall time by at most `1_800` s and can lag it during an outage. Every Base bound in this document absorbs both directions.

### 11.7 Standard OP-Stack L1 Deposit Inclusion

Any call of this contract on Base can be forced from L1 through the standard `OptimismPortal`:

```text
OptimismPortal.depositTransaction(
    _to         = escrow address,
    _value      = 0,                              // vault_required * 10^9 for openSwapPublic, with equal msg.value
    _gasLimit   = gasLimit,                       // >= 300_000 (SDK_FORCED_L2_GAS_LIMIT_ESCROW) for claim, refund, punish, setReady, cancelMutual, settlePublic, openSwapPublic;
                                                  // >= 1_400_000 (SDK_FORCED_L2_GAS_LIMIT_POOL) for fundSwapFromPool and settleToPool
    _isCreation = false,
    _data       = exact L2 calldata )
```

**Sender handling.**

- If the L1 caller is an EOA that sends the transaction directly, the L2 `msg.sender` is the same address. The contract's `msg.sender` checks then pass for an EOA authority.
- If the L1 caller is a contract `c`, the L2 `msg.sender` is `applyL1ToL2Alias(c) = c + 0x1111000000000000000000000000000000001111 (mod 2^160)`. An authority that is not exactly this alias fails with `0x800B`.
- The SDK MUST read `from` and `to` of the emitted `TransactionDeposited(address indexed from, address indexed to, uint256 indexed version, bytes opaqueData)` event and require `from == authority` and `to == escrow`.
- Sponsored deposits through an EIP-7702 delegated sender are out of scope for v1.
- The contract never reads `tx.origin`, so no other sender rule exists.

**Timing**, with `DL = t_claim_deadline` for a forced `claim` and `DL = t2` for a forced `refund`:

1. A deposit in an L1 block with timestamp `T1` executes in the first L2 block of that L1 origin epoch, with `T1 <= block.timestamp <= T1 + BASE_MAX_SEQ_DRIFT_S`.
2. A forced call with `T1 < DL - 3_600` therefore executes with `block.timestamp < DL - 1_800`. The remaining `1_800` s covers an L1 reorg and re-inclusion up to L1 finality.
3. Escalation starts no later than `DL - 4_500`, which leaves `900` s (75 L1 slots) for L1 inclusion. While unincluded, the SDK fee-escalates (same L1 nonce, >=12.5% bump every 2 L1 blocks); once included, it rebroadcasts the included tx bytes across RPCs until `finalized` on L1.
4. **Deterministic `claim`.** Before `t_claim_deadline` no other transition of a `Ready` swap exists without Bob's consent. The forced `claim` succeeds, or it reverts `0x800A` because Bob's sequencer-path claim already landed.
5. **Deterministic `refund`.** Before `t2` no `punish` can execute, `claim` is excluded in time, `cancelMutual` needs Alice, and `setReady` is never signed after `SECRET_BROADCAST(Refund)`. The forced `refund` succeeds, or it reverts `0x800A` because the sequencer-path refund already landed. A duplicate costs gas only.
6. The sequencer may withhold the batch for up to the sequencing window (`BASE_SEQ_WINDOW_S`). The deposit is then derived from L1 alone. Its execution time is still bounded by item 1; only its visibility on L2 is late.
7. **The scalar is on L1.** `opaqueData = mint[32] || value[32] || gasLimit[8] || isCreation[1] || data`. For `claim(bytes,bytes32)` and `refund(bytes,bytes32)` the scalar word is at calldata bytes `[36, 68)`, that is `opaqueData[109, 141)`. The counterparty reads it there and MUST check `s * B == S_x` locally before use.

**Assumptions.** The SDK resolves the portal address and the rollup parameters from the Superchain registry and pins them. `BASE_SEQ_WINDOW_S` and `BASE_MAX_SEQ_DRIFT_S` are worst-case design bounds, not on-chain values. Before a party enters a deadline-bound role on Base, the SDK MUST simulate `depositTransaction` (without the real scalar) against the pinned portal. If the portal rejects deposits (upgrade or pause), the sequencer becomes trusted for liveness and the SDK MUST refuse new Base-hosted swaps.

### 11.8 The Refund Gap vs the Sequencing Window

Alice may start a `Ready` refund once the finalized view passes `t_claim_deadline + 60`, which is visible no later than `VIS(host)` after that timestamp plus host finality. She must start before the cutoff of Section 11.4. With `gap = t2 - t_claim_deadline >= t2 - (t_ready_deadline + claim_window)`:

```text
window = gap - SDK_REFUND_START_DELAY_S - VIS(host) - cutoff(host)        // less the finality lag of the host chain
```

| Host chain | `VIS` (s) | Cutoff (s) | Finality lag (s) | Net window at `172_800` policy | Net window at `86_400` floor |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Ethereum L1 | `0` | `900` | `1_152` | `170_688` (47.4 h) | `84_288` (23.4 h) |
| Base | `54_000` | `5_400` | `1_152` | `112_188` (31.2 h) | `25_788` (7.2 h) |

- L1 finality lags the head by `768` to `1_152` s (subtracted above). On Base the lag is the L1 finality of the batch data.
- A full-window batch withholding on Base still leaves Alice >31 h at the policy gap and >7 h at the on-chain floor.
- Note on Base `setReady` visibility: Bob only broadcasts `claim` after `Ready` is `finalized`. Under normal sequencer operation `Ready` finalizes in `~15..20` min (well inside `SDK_MIN_CLAIM_WINDOW_BASE_S = 10_800` s); if the Base sequencer withholds batches past `t_claim_deadline - 5_400` s before `Ready` finalizes, Bob never reveals `s_b` and Alice simply refunds after `t_claim_deadline`, so funds remain safe.
- Alice has no target-chain deadline. After `Claimed` her sweep can wait for any visibility delay.

### 11.9 Recovery and Retention

- The contract stores no terms. Recovery needs the 452 bytes. Both parties MUST persist the terms before the first lock.
- Seed-only discovery uses `SwapOpened` logs filtered by the indexed `aliceRefundAuth` or `bobClaimAuth` topic over the BIP32 gap limit. The log carries the full terms, including `host_chain_id` (used to derive `EVM_INSTANCE_ID`), both salts, all four points, `asset_chain_tag`, `target_network_id`, `target_height_hint` and `integrator_id`. This needs an RPC that still serves those logs; history expiry can remove them.
- Dispatch on `(role, status)` at `finalized`:
  - **(Alice, `Claimed`)** and **(Bob, `Refunded`)**: the party is the target-chain sweeper. It recomputes its scalars (Section 10.3), requires `1 <= revealed < L` and `revealed * B == counterparty_S`, re-runs the point and pair checks, rebuilds `v`, `S` and `V`, checks the address, and sweeps (Section 10.9).
  - **Live states (`Open`, `Ready`)**: nothing has been revealed. The party continues under Sections 11.3 to 11.5 with the recovered-party rules: a recovered Alice without WAL treats `SET_READY_INTENT` as `UNKNOWN` (never signs `setReady`, and MUST wait until `now_fin > t_ready_deadline` before `refund(s_a)` from `Open`); Bob may `claim` after `check_lock_output` on his own lock, or `punish` from `t2`, and never consents to `cancelMutual`.
  - **ETH-winner states** ((Bob, `Claimed`), (Alice, `Refunded`), (Bob, `Punished`), (Alice, `Cancelled`)): the party settles if the vault is not yet settled. Settlement is deadline-free.
  - **(Alice, `Punished`)**, **(Bob, `Cancelled`)**: no on-chain action. `revealedSecret` is zero, so the SDK MUST NOT attempt a sweep, except that Bob on `Punished` sweeps if `s_a` appears in any calldata.
- `revealedSecret[terms_hash]` and the swap word stay readable until `closeSettled`, which is possible no earlier than `settled_at + RETENTION_S` (30 days). An unsettled swap is never deleted.
- The sweeper SHOULD complete its sweep before `settled_at + RETENTION_S`. Afterwards the scalar survives only in logs and calldata.

## 12. Ethereum L1 vs Base L2

| Topic | Ethereum L1 | Base L2 (OP-Stack) | Rule |
| :--- | :--- | :--- | :--- |
| Chain id | `1` / `11155111` | `8453` / `84532` | carried in `terms.host_chain_id` (checked at open); in `EVM_INSTANCE_ID` off chain |
| Escrow address | identical | identical | separation by chain id only |
| `block.timestamp` | slot start, 12 s grid | 2 s grid, within `[origin_ts, origin_ts + 1_800]` | Section 11.6 |
| Visibility of a secret-bearing transaction | public mempool at first broadcast | sequencer, then block gossip, batch data, or L1 deposit calldata | secret is public from the first broadcast on both |
| Transaction expiry | none | none | cutoffs are SDK-side (Sections 11.3, 11.4) |
| Tag for irreversible decisions | `finalized` (`768` to `1_152` s) | `finalized` (derived from finalized L1 data) | never `latest` or `safe` for risk entry |
| Reorg of a landed `claim` or `refund` | until finalized | unsafe-head reorg or L1 reorg of the batch | no restart gate; repeat the call |
| Censorship path | fee escalation, proposer diversity | `OptimismPortal` forced inclusion | deterministic bound on Base only |
| `msg.sender` of a forced call | n/a | EOA unchanged, L1 contract aliased | Section 11.1 rule 2 |
| Default `claim_window` | `3_600` | `10_800` | Section 2.2 |
| Claim cutoffs before `t_claim_deadline` | `600` / `120` | `5_400` / `4_500` / `3_600` | Section 11.3 |
| Refund cutoffs before `t2` | `900` | `5_400` / `4_500` / `3_600` | Section 11.4 |
| Worst-case visibility of a landed call | `0` | `54_000` s | Section 11.8 |
| Alice's refund window (policy gap) | `171_840` s | `113_340` s | Section 11.8 |
| Curve arithmetic | `MULMOD`, `ADDMOD`, `CODECOPY` | identical | no precompile except `0x02`; self-test on every chain |
| Force-send vectors | `SELFDESTRUCT`, fee recipient, beacon withdrawals | `SELFDESTRUCT` | never accounted (Section 9) |
| Fee model | execution gas | execution gas plus L1 data fee | none in contract |
| Bytecode | identical | identical | CI compares runtime code hashes on all four chains |

### 12.1 Gas (Estimates, Not Measurements)

Arithmetic from EIP-2929, EIP-2028 and EIP-3529. `forge snapshot` values in CI are authoritative. Calldata for 452-byte terms is about `7_100` gas. Figures include the `21_000` intrinsic gas.

| Function | Gas | Main components |
| :--- | ---: | :--- |
| `openSwapPublic` | about `74_000` | new swap word `22_100`, four `pointCheck` `9_000`, `SwapOpened` log `6_300`, witness calldata `4_100` |
| `fundSwapFromPool` | pool `transact` plus about `91_000` | plus `25_000` when the gas drop creates Alice's account |
| `setReady` | about `36_500` | plus `11_600` for the stipend push, plus `25_000` if Bob's account is new |
| `claim`, `refund` | about `85_000` | comb `26_000`, `revealedSecret` write `22_100`, swap word `5_000` |
| `punish` | about `33_500` | no comb, no secret write |
| `cancelMutual` | about `34_500` | plus `1_100` for `SwapCancelled` on the second consent |
| `settlePublic` | about `53_500` (`Claimed`), `48_500` (other) | payout `11_600`; plus `17_100` for the first accrual after a sweep; plus `25_000` for a new destination |
| `settleToPool` | pool `transact` plus about `36_500` | |
| `closeSettled` | about `32_500` net | two slots cleared, refund capped at 20% |
| `sweepDeployerFee` | about `34_000` net | |
| Forced deposit (L1 side) | about `80_000` to `120_000` L1 gas | portal call, log, L2 gas burn |

- A public lifecycle costs about `261_000` gas in total: about `122_000` for the funder (`openSwapPublic`, `setReady` with stipend) and about `139_000` for the claimer (`claim`, `settlePublic`).
- `claim` and `refund` cost about `25_000` gas more than in the secp256k1 escrow. A Groth16 proof of the same statement would cost about `262_000` and add no privacy, since the scalar is revealed anyway.
- Pool `transact` is `0.83M` to `1.05M` (`01-SPEC-EVM-POOL.md` Section 13).
- On Base the execution gas is the same and the L1 data fee for about 550 to 800 bytes is negligible. The cost matters on L1 only.
- `setReady` with a stipend needs `gasleft() >= 80_000` at the push; the SDK sets a gas limit of at least `150_000`.

### 12.2 Per-Chain SDK Defaults

| Parameter | L1-hosted swap | Base-hosted swap |
| :--- | :--- | :--- |
| `claim_window` default | `3_600` | `10_800` |
| Authorities | EOA recommended | plain EOA required for both |
| Forced-path L1 funding | n/a | required for both |
| Lock and state acceptance | `finalized` | `finalized` |

### 12.3 CI Gas Ceilings

`claim <= 115_000`, `refund <= 115_000`, `punish <= 45_000`, `openSwapPublic <= 95_000`, `setReady <= 52_000` excluding the push, `cancelMutual <= 47_000`, `settlePublic <= 87_000` excluding account creation and payee code, `closeSettled <= 52_000`, `sweepDeployerFee <= 50_000`. Isolated: `mulBaseEq <= 40_000` (with shared `CREATE2` `EXTCODECOPY` comb table), four `pointCheck` calls `<= 14_000`. `fundSwapFromPool` and `settleToPool` MUST stay within the pool ceiling plus `130_000` and `62_000`.

## 13. Verification

### 13.1 Invariants (Foundry and Formal)

| ID | Invariant | Verified by |
| :--- | :--- | :--- |
| `EE-1` | `terms_hash` matches the reference encoder; changing any terms byte (including `host_chain_id` or `integrator_id`) or `address(this)` changes it; changing runtime `vm.chainId` alone does NOT alter `terms_hash` of an already-open swap; witnesses do not enter it | differential fuzz |
| `EE-2` | Every opening rule of Section 4 rejects with its code; valid terms open | unit, one case per rule |
| `EE-3` | `pointCheck` accepts every non-identity `P` in `<B>` with `Q = ED_INV8_L * P` and with `Q + T` for all `T` in `E[8]`; rejects the identity, all 7 other `E[8]` points, mixed-order `s * B + T`, off-curve `P`, off-curve `Q`, `x >= P`, `y >= P` and any wrong `Q` | differential fuzz via FFI against a reference Ed25519 library, vectors |
| `EE-4` | Pair rule: `S_b == S_a` and `S_b == -S_a` reject; the same for `U`; no accepted terms have `S_a + S_b == O` | unit, fuzz |
| `EE-5` | `mulBaseEq(s, x, y)` is true iff `1 <= s < L`, `x, y < P` and `(x, y) == s * B`; boundary scalars `0, 1, 2, L - 2, L - 1, L, L + 1, 2^252, 2^253, 2^256 - 1`; false for the negated point and for `x + P` | differential fuzz, vectors |
| `EE-6` | Recoding: for all `1 <= s < L`, `s1` is odd, `s1 == s (mod L)`, `k < 2^253`, and `sum d_i * 2^i == s1` over the 266 digits | `halmos`, vectors |
| `EE-7` | All 128 table entries equal an independent generator byte for byte; every `t2d != 0`; `combTableSha256() == COMB_TABLE_SHA256`; the table region is never executed | CI generator, disassembly scan |
| `EE-8` | `dbl` and `madd` match the reference on random and edge inputs (identity, equal and opposite operands); `Z3 != 0` always | differential fuzz |
| `EE-9` | `(St - St_left) + winner_gwei + fee_accrued == V` for every terminal status; `vault_required` cannot overflow `uint64` | `halmos`, fuzz |
| `EE-10` | `address(this).balance >= 10^9 * (sum of unsettled vault remainders) + accruedDeployerFeeWei`, with a handler that force-sends ETH | Foundry invariant |
| `EE-11` | Only these edges exist: `None -> Open -> Ready -> Claimed`; `Open` or `Ready` to `Refunded`, `Punished` or `Cancelled`; terminal `-> None` by `closeSettled` | Foundry invariant |
| `EE-12` | No timestamp admits both `claim` and `refund`, or both `claim` and `punish`; `claim` is unreachable in `Open`; every reachable `t_claim_deadline <= t2 - 86_400` | `halmos` |
| `EE-13` | `claim`, `refund` and `punish` make no call except to `0x02`, move no ETH, and succeed with a reverting pool, payee and fee recipient | static scan, unit |
| `EE-14` | `revealedSecret` is written at most once per swap life; it is the scalar of `S_b` on `Claimed` and of `S_a` on `Refunded`; it is zero on `Punished` and `Cancelled`; no `Refunded` swap has a zero secret | Foundry invariant |
| `EE-15` | Caller checks: only Alice for `setReady` and `refund`; only Bob for `claim` and `punish`; only the winner for settlement | fuzz |
| `EE-16` | Stipend: paid exactly once in total; the `80_000` gas floor holds; a reverting or gas-burning Bob cannot block `setReady` | unit with malicious payees |
| `EE-17` | `fundSwapFromPool`: `adapterDataHash == terms_hash` is forced; `POOL_RECEIVED_WEI == publicOut * 10^9`; drop equals `publicOut - vault_required`; a copied proof fails at the pool and with other terms; `receive()` reverts unless `msg.sender == POOL` and `EXPECT_POOL == 1` | integration, unit |
| `EE-18` | `settleToPool`: `publicIn == winner_gwei`, exact `msg.value`, winner check enforced | integration |
| `EE-19` | Fee: `F = floor(Pg * bps / 10_000)`; accrues only on `Claimed`; the fee recipient cannot delay any settlement; `sweepDeployerFee` sends the accrual, never the balance | unit, fuzz |
| `EE-20` | Reentrancy through destination, Bob, Alice, fee recipient or pool payees reverts `0x8017` | unit |
| `EE-21` | `closeSettled` only after `settled_at + 2_592_000` and `t0`; the same terms can never be re-opened | unit with `vm.warp` |
| `EE-22` | After a state rollback, the same `claim` succeeds again while `block.timestamp < t_claim_deadline`, and the same `refund` while no `punish` landed; a forced deposit from an EOA authority succeeds; one from an aliased sender reverts `0x800B` | unit with snapshots, fork test |
| `EE-23` | Conditional two-chain safety/liveness theorem (EVM host, CryptoNote target) under Section 11: assuming host inclusion/finality within the configured windows, durable WAL (or `now_fin > t_ready_deadline` on recovered `Open`), and gas solvency, honest parties suffer neither double theft nor ransom deadlock. Explicit protocol assumption: `punish` in `Open`/`Ready` at `t2` is unconditional on-chain (even if Bob never locked target funds), so Alice's ETH safety relies on executing `refund` within her 48 h to 7 d window before `t2` | model-based fuzz, TLA+ port of the Solana model |
| `EE-24` | No forbidden opcode or keyword (Section 3 item 2); runtime `<= 24_576` bytes and non-table code `<= 12_288` bytes; runtime code hash identical on chain ids `1`, `11155111`, `8453`, `84532`; the self-test passes on each; gas ceilings of Section 12.3 | static scan, deployment script, `forge snapshot` gate |

### 13.2 Test Vectors

`vectors/evm_escrow_ed25519_v1_vectors.json` families:

- `terms_evm`: encode, decode and one rejection per rule.
- `terms_hash_evm`: on all four chain ids.
- `evm_instance_id`.
- `self_test`: `ST-1` to `ST-12`, including `(X2, Y2)`, `(XH, YH)`, `(QBX, QBY)` and `COMB_TABLE_SHA256`.
- `comb_table`: the 128 scalars `e(j, m)` and entries.
- `comb_recoding`: `s -> (s1, k)` and the 38 `(w, neg, m)` triples for the boundary scalars of `EE-5`.
- `mul_base_eq_evm`: accept and reject cases of `EE-5`.
- `ed25519_point_check_evm`: the Solana `ed25519_point_check` cases re-encoded as affine words with witnesses, the torsion matrix and invalid-curve witnesses.
- `ed25519_witness`: `ED_INV8_L` and `Q` for random points.
- `cn_encoding`: `cn_scalar`, `cn_point` and decoder cases, including byte-asymmetric scalars and both `-0` encodings.
- `cn_networks`: `target_network_id` and address prefix per row of Section 10.2.
- `swap_core_packing`, `fee_and_conservation`, `open_guards_evm`, `conf_tier_gwei`.
- `key_derivation_evm`: BIP32 authorities and the four scalars with `EVM_INSTANCE_ID`.
- `view_key_evm`, `pok_evm`: including a torsioned negative that a cofactored verifier would accept.
- `forced_deposit`: portal calldata, `opaqueData` offsets, alias.

Alias vectors: `0x0000000000000000000000000000000000000000 -> 0x1111000000000000000000000000000000001111` and `0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF -> 0x1111000000000000000000000000000000001110`.

Reused unchanged from the Solana vector file: `ed25519_split` (`s_a + s_b` with and without wrap), `ed25519_scalar_check`, `ed25519_rogue`.

### 13.3 Deviations from Solana `parnote-escrow-ed25519`

| Topic | Solana | EVM | Reason |
| :--- | :--- | :--- | :--- |
| Terms | 308 B, little-endian, compressed points, 32-byte authorities, `integrator_id` | 452 B, big-endian, `host_chain_id`, affine points, 20-byte addresses, `target_network_id`, `integrator_id` | Section 4.1; fork-safe chain binding; network separation |
| `terms_hash` | `parnote-terms-v3`, `program_id` | `parnote-ed25519-evm-v1`, `address(this)` | replay protection |
| Point check | syscalls, `(L - 1) * P + P == O` | cofactor witness `8 * Q == P`, three doublings | no curve syscall; about 30 times cheaper than `L * P` |
| Scalar check | curve syscall | 2-table `t = 7` comb in Yul, `CODECOPY` table | no precompile |
| Scalar wire form | 32 B little-endian | big-endian word; `cn_scalar` off chain | one endianness on chain (open item `EVM-ED-O7`) |
| Time fields | `i64`; `now <= t_ready_deadline` | `u64`, `t2 < 2^40`; same inequalities | packing |
| State | 400 B full and 216 B settled accounts | one word plus the scalar; terms in calldata and one log | storage cost |
| Opening from the pool | `create_swap` + `fund_swap_from_pool`, `Unfunded`, `close_unfunded` | one `fundSwapFromPool` | no packet limit |
| Gas for a shielded funder | separate fee payer | gas drop from `public_out` | no fee payer on EVM |
| `punish` gate | `t2` plus post-restart grace of `216_000` slots | `t2` only | no restart sysvar; forced inclusion on Base instead |
| `cancel_mutual` | two signers in one transaction | two consent calls | no multi-signer transaction |
| Deployer fee | paid during settlement, `is_unpayable` guard | accrued, swept by `sweepDeployerFee` | the fee recipient cannot block a winner |
| Stipend | skipped if Bob is unpayable | pushed with `30_000` gas, `80_000` gas floor | same goal |
| Undisbursed stipend on `Claimed` | swept to the fee payer | paid to Bob at settlement | zero-dust accounting |
| Vault dust | swept to the fee payer | force-sent ETH is never accounted | no per-swap account |
| Amount floors | rent minimum | `payout_gwei > 0` | no rent |
| Early close | both signatures | none | early delete would allow re-opening |
| Key derivation and proofs | `escrow_program_id` | `EVM_INSTANCE_ID`; tags unchanged | instance binding |
| Confirmation tiers | lamport bands | gwei bands, scaled 1:20 | unit |
| Transaction expiry | `recent_blockhash` | none | Sections 11.3, 11.4 |
| Forced inclusion | none | `OptimismPortal` on Base | Section 11.7 |
| Recovery discovery | `getProgramAccounts` with `memcmp` | `SwapOpened` logs; terms kept off chain | storage-light design |
| Error codes | implementation-defined | fixed table of Section 7.1 | |

### 13.4 Open Audit Items

| ID | Point | Draft position |
| :--- | :--- | :--- |
| `EVM-ED-O1` | `punish` is part of this contract although the secp256k1 escrow has none, and the Solana post-restart grace is dropped | Kept: without `punish`, Alice can ransom Bob's lock at zero cost. Residual risk: a host-chain outage that outlasts the refund window with no working forced path lets `punish` land at `t2`. Mitigated by the 24 h floor, the 48 h policy gap and forced inclusion on Base. |
| `EVM-ED-O2` | Non-table runtime code must fit `12_288` bytes | If the gate fails: first optimize for size; else fall back to a 2-table `t = 6` comb (`6_144` B table, 22 columns, `21` doublings and `44` additions, about `+3_500` gas), which needs its own recoding vectors. |
| `EVM-ED-O3` | Table placement uses build-pinned offsets and a two-pass build | To be confirmed with the pinned compiler. Alternative: copy the table from a constant to memory per call (about `+2_600` gas, table duplicated in init code). |
| `EVM-ED-O4` | Confirmation tiers in gwei use a fixed 1:20 scaling of the lamport bands | Judgment value; revisit with price data before freeze. |
| `EVM-ED-O5` | BIP32 role indices `7` and `8` are assigned by this document | Needs confirmation against the SDK registry. No contract change. |
| `EVM-ED-O6` | Monero rows, `ZSD`, `ZRS`, `ZYS` and all test-network identifiers are not live-verified | Each row needs its own target-chain gate: wire asset strings, address prefixes, genesis hashes, `unlock_time` behaviour. |
| `EVM-ED-O7` | The revealed scalar is a big-endian word on chain and little-endian in CryptoNote wallets | Kept for a single on-chain endianness and no byte-swap code. The in-process check of Section 11.3 rule 3 and the `cn_encoding` vectors are mandatory. |
| `EVM-ED-O8` | Section 4.1 chooses affine points at about `6_700` gas per lifecycle | Re-evaluate only if L1 gas is ranked above secret safety of the reveal calls. |
| `EVM-ED-O9` | L1 has no protocol-level forced inclusion behind the `900` s and `600` s cutoffs | Conservative judgment values; revisit with measured L1 inclusion data. |
| `EVM-ED-O10` | Portal deposit availability under pause or upgrade | SDK simulation gate of Section 11.7; trust assumption on the Base portal. |
| `EVM-ED-O11` | All gas and code-size figures are estimates | `forge snapshot` and the size gates of Section 5.6 are authoritative. |

## 14. Shared Core, External `CREATE2` Comb Table Option, and Ethereum L1 `ParnoteEscrowEd25519LUSD` Leaf

To enable direct 1-hop `XMR` / CryptoNote <-> `P[LUSD]` swaps on Ethereum L1 without duplicating the Ed25519 cryptography or state machine, the implementation splits this contract into an abstract core and two minimal value-movement leaves:

```text
abstract EscrowCoreEd25519       // 452 B terms parsing, terms_hash, state machine, timelocks, Ed25519 Yul, 5 bps fee math, tstore lock
  |-- ParnoteEscrowEd25519       // Native ETH leaf (Ethereum L1 + Base L2, payable openSwapPublic, zero ERC-20 code)
  +-- ParnoteEscrowEd25519LUSD   // LUSD leaf (Ethereum L1 only, non-payable, IERC20 LUSD + P[LUSD] immutables)
```

### 14.1 LUSD Leaf Rules (Ethereum L1 Only)
- **Not deployed on Base L2:** Base L2 remains strictly native ETH-only.
- **Inheritance & full LUSD parity:** Inherits all hardened LUSD leaf rules from `02-SPEC-EVM-ESCROW-SECP256K1.md` Section 14.1 (`internal` core entry points in `EscrowCoreEd25519`, non-payable `external` leaf, mainnet `block.chainid == 1` LUSD/Liquity pin, `IERC20Metadata(LUSD).decimals() == 18`, `openSwapPublic` `safeTransferFrom` + balance-delta check `0x800F`, `fundSwapFromPool` exact `args.publicOut == vault_required` (`0x8010`) + synchronous `P[LUSD].transact(args)` under Pool Rule A-1 + balance-delta check `0x8012`, `settleToPool` exact debit `before - after == winner_gwei * 10^9` around `P[LUSD].transact(args)` (`0x8012`), `LUSD_STIPEND_PUSH_GAS = 65_000` / `LUSD_STIPEND_PUSH_MIN_GASLEFT = 120_000`, `5 bps` fee accrued in kind in `accruedDeployerFeeWei`, rejection of all 5 Liquity forbidden recipients for auths / `destination` / `feeRecipient` / `DEPLOYER_FEE_RECIPIENT`, rejection of `TABLE_ADDR` as `feeRecipient` (`T32-P3-1`, in the leaf's own override), and L1 ETH pre-funding for LUSD-leg EOA authorities).

### 14.2 Shared `CREATE2` Comb-Table Data Contract (Normative for v1)
- To guarantee ample EIP-170 headroom for both `ParnoteEscrowEd25519` and `ParnoteEscrowEd25519LUSD` and save about `2_400_000` deploy gas per escrow leaf, `COMB_TABLE` is deployed once via `CREATE2` (`0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `SALT_ED25519_TABLE = SHA256("parnote-evm-ed25519-table-v1")`) as an immutable data-only contract `ParnoteEd25519Table` (`12_289` bytes: leading `0x00` `STOP` byte followed by the `12_288`-byte `COMB_TABLE`; identical deterministic address on all chains).
- Both `ParnoteEscrowEd25519` and `ParnoteEscrowEd25519LUSD` take immutable `TABLE_ADDR`, read entries via `extcodecopy(TABLE_ADDR, scratch, 1 + offset(j, m), 96)`, and implement `combTableSha256()` by hashing `extcodecopy(TABLE_ADDR, ptr, 1, 12_288)`.
- **Constructor verification (mandatory, reverts `0x801A`):** assert `TABLE_ADDR.code.length == 12_289`, assert `TABLE_ADDR.codehash == COMB_TABLE_CODEHASH`, and execute `ST-1..ST-12` directly via `EXTCODECOPY` against `TABLE_ADDR`.

