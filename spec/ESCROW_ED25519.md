# Parnote v3: `parnote-escrow-ed25519` Specification

- **Status:** FROZEN (Gate 0)
- **License:** CC0-1.0
- **Program:** `parnote-escrow-ed25519` (Pinocchio, SBPFv3, deployed `--final`, independently of `parnote-pool`)
- **Vectors:** [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json); **Model:** [`model/escrow_two_chain.tla`](model/escrow_two_chain.tla); **Reference:** [`ref-state-machine/`](ref-state-machine/)

## 1. Scope and Roles

`parnote-escrow-ed25519` is a primitive-named atomic swap adapter between native `SOL` on Solana and any CryptoNote-style chain whose spend keys live in the prime-order Ed25519 group. One `--final` deployment serves every target asset; the asset is selected per swap by `asset_chain_tag` (Section 3.2). Reserved tags: `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS`, `monero:XMR`. Only `zephyr:ZPH` is live-verified at Gate 0 (KS2); the others MUST pass their own target-chain verification before an SDK enables them.

| Role | Holds | On-chain key |
| :--- | :--- | :--- |
| **Alice** (SOL locker) | `s_a`, `u_a`, `alice_salt` | `alice_refund_auth` |
| **Bob** (target-chain locker) | `s_b`, `u_b`, `bob_salt` | `bob_claim_auth` |

The target-chain output is locked to the standard address `(S, V)` with `S = S_a + S_b` and `V = v * G`. Bob reveals `s_b` to take the `SOL` (`claim`), which lets Alice spend the output with `s = s_a + s_b mod l`. Alice reveals `s_a` to recover her `SOL` (`refund`), which lets Bob sweep the output back.

## 2. Constants

| Name | Value | Kind |
| :--- | :--- | :--- |
| `MIN_CLAIM_WINDOW` | `1_200` s | on-chain |
| `MIN_REFUND_WINDOW` | `1_200` s | on-chain |
| `RETENTION` | `2_592_000` s (30 days) | on-chain |
| `DEPLOYER_FEE_BPS` | compile-time `u16` in `0..=50` (documented example `5`) | on-chain, immutable |
| `DEPLOYER_FEE_RECIPIENT` | compile-time `Pubkey` | on-chain, immutable |
| `POOL_PROGRAM_ID` | the pinned `parnote-pool` program ID | on-chain, immutable |
| `rent_min_0` | `Rent::get()?.minimum_balance(0)` (currently `890,880` lamports) | runtime |
| `SDK_CLAIM_CUTOFF` | `600` s | SDK |
| `SDK_REFUND_START_DELAY` | `60` s | SDK |
| `SDK_REFUND_CUTOFF` | `900` s | SDK |

`MIN_CLAIM_WINDOW` is strictly larger than `SDK_CLAIM_CUTOFF`. `MIN_REFUND_WINDOW` is strictly larger than `SDK_REFUND_CUTOFF + SDK_REFUND_START_DELAY = 960` s.

## 3. Vocabulary, Terms and PDAs

### 3.1 Unified Amount Vocabulary (ADR-003)

This vocabulary replaces the single `amount` of the architecture document everywhere in Parnote:

| Term | Meaning |
| :--- | :--- |
| `payout_amount` | Exact lamports the counterparty receives on a `Claimed` settlement (the round amount deposited into `parnote-pool` by `settle_to_pool`). The architecture document's `X SOL` / `amount`. |
| `deployer_fee` | `((payout_amount as u128 * DEPLOYER_FEE_BPS as u128) / 10_000) as u64`. Paid only on `Claimed`, only if rent-payable (Section 7.3). |
| `claim_stipend` | Lamports for Bob's claim fees and two nullifier PDAs (about `0.003 SOL`), disbursed to `bob_claim_auth` inside `set_ready`. `0` is allowed. |
| `vault_required` | `payout_amount + deployer_fee + claim_stipend`, checked at `open_swap`. |
| `griefer_dust` | Any lamports anyone sends to `escrow_vault_pda` at any time. Never owed to anyone; swept to `fee_payer` at settlement (Section 7.4). |
| `winner_amount` | What the winner's chosen destination receives at settlement (Section 7.2). |

### 3.2 `SwapTermsV3` (304 bytes, little-endian)

| Offset | Size | Field | Encoding |
| ---: | ---: | :--- | :--- |
| 0 | 16 | `asset_chain_tag` | ASCII, NUL-padded on the right (for example `zephyr:ZPH`) |
| 16 | 32 | `alice_refund_auth` | Solana public key |
| 48 | 32 | `bob_claim_auth` | Solana public key |
| 80 | 32 | `S_a` | Ed25519 point |
| 112 | 32 | `S_b` | Ed25519 point |
| 144 | 32 | `U_a` | Ed25519 point |
| 176 | 32 | `U_b` | Ed25519 point |
| 208 | 16 | `alice_salt` | CSPRNG bytes |
| 224 | 16 | `bob_salt` | CSPRNG bytes |
| 240 | 8 | `zeph_height_hint` | `u64`, target-chain height before the lock |
| 248 | 8 | `payout_amount` | `u64` lamports |
| 256 | 8 | `claim_stipend` | `u64` lamports |
| 264 | 8 | `target_amount` | `u64` target-chain atomic units the lock MUST carry |
| 272 | 8 | `t0` | `i64`, **absolute** unix time |
| 280 | 8 | `t_ready_deadline` | `i64`, **absolute** unix time |
| 288 | 8 | `t2` | `i64`, **absolute** unix time |
| 296 | 4 | `claim_window` | `u32`, **relative** seconds after `set_ready` |
| 300 | 4 | `target_min_conf` | `u32`, required target-chain confirmations |

Absolute timestamps are `i64` like `Clock::unix_timestamp`; the single relative duration is `u32`. `t_claim_deadline` is not a term: it is fixed on chain at `set_ready` as `now + claim_window`. `deployer_fee` is not a term: it is derived from `payout_amount` and the compile-time `DEPLOYER_FEE_BPS` (bound through `program_id`).

### 3.3 `terms_hash` and PDAs

```text
terms_hash        = SHA256("parnote-terms-v3" || escrow_program_id[32] || SwapTermsV3[304])
escrow_state_pda  = find_program_address(["escrow-state", terms_hash], escrow_program_id)
escrow_vault_pda  = find_program_address(["escrow-vault", terms_hash], escrow_program_id)
```

- Both PDAs use the canonical bump. A party verifies a swap by recomputing both addresses from the terms it agreed to; the addresses commit to every term.
- `escrow_vault_pda` is a **system-owned, zero-data** account. The program moves its lamports only with System `Transfer` via `invoke_signed`. Pre-funding it is harmless (it becomes `griefer_dust`).
- `escrow_state_pda` is owned by the escrow program and holds `EscrowState` (Section 8).

## 4. Curve Rules

### 4.1 `escrow_point_check(P)`

A 32-byte point is accepted iff all of the following hold (KS1 measured each sub-check live):

1. `y < p` on the 255-bit `y` field (rejects all 24 non-canonical `y >= p` encodings, including the identity aliases `y = p + 1`);
2. it decodes on the curve (`validate_point` alone is only a decompression check);
3. its canonical re-encoding equals the input bytes (rejects the `-0` encodings `0x01, 0x00..0x80` and `y = p - 1` with sign 1);
4. `P != O`;
5. `add(mul(l - 1, P), P) == O` (prime-order subgroup; rejects all 7 `E[8]` torsion points and every mixed-order `s * G + T`).

`P != O` plus the subgroup check alone are insufficient: the non-canonical identity aliases and the `-0` identity pass both. The redundant `validate_edwards` and `add(P, O)` syscall calls are dropped (saving `2,528 CU` on `open_swap`); the canonical-encoding checks 1 and 3 are done in program code. A naive cofactor check `8 * P != O` is wrong: it accepts every `S_a + T`.

`open_swap` applies `escrow_point_check` to `S_a`, `S_b`, `U_a` and `U_b`. Off chain, a torsioned spend key is accepted by `validate_address`, funded by `transfer` and "verified" by a view-only wallet, yet the output is unspendable (KS2 Neg-4), so this on-chain check is the only barrier and is mandatory.

### 4.2 Rogue-Key Cancellation

`-S_a` passes `escrow_point_check`. If `S_b = -S_a` then `S = O` and everyone "knows" the spend key. `open_swap` MUST reject `S_b == S_a`, `S_b == -S_a` and `S_a + S_b == O`; `parnote-sdk` MUST apply the same rejection before locking any target-chain funds.

### 4.3 Revealed Scalar Check

`claim(s_b)` and `refund(s_a)` accept a 32-byte little-endian scalar `s` only if `s != 0`, `s < l` (so `1 <= s <= l - 1`) and `s * G == S_x` for the stored `S_x`. The curve25519 syscall returns `O` for `mul(0, G)` without error, so `s != 0` MUST be checked in program code. `s >= l` is also rejected by the syscall itself.

## 5. `open_swap` Guards

`open_ts = Clock::unix_timestamp` at execution. All arithmetic is checked; any overflow rejects.

### 5.1 Window Guards

1. `open_ts < t0 <= t_ready_deadline`
2. `claim_window >= MIN_CLAIM_WINDOW` (`1_200` s)
3. `t_ready_deadline + claim_window + MIN_REFUND_WINDOW <= t2`

Because `set_ready` requires `now <= t_ready_deadline`, every reachable `t_claim_deadline = set_ready_ts + claim_window` satisfies `t2 - t_claim_deadline >= MIN_REFUND_WINDOW > 960` s. The `Ready` refund window `[t_claim_deadline, t2)` is never empty, and the honest SDK signing window `[t_claim_deadline + 60, t2 - 900]` is never empty, so Bob can never strand Alice by skipping `claim` and waiting for `punish`.

The `t0 >= open_ts + 15 min` floor and the direction-aware profiles of the architecture document (Maker = Alice `ZEPH -> SOL`: `t0 = 15m`, `claim_window = 2h`, `t2 = 72h`; Mobile Taker = Alice `SOL -> ZEPH`: `t0 = 60m`, `claim_window = 30m`, `t2 = 7d`) are SDK and maker policy; the program enforces only the guards above.

### 5.2 Key and Amount Guards

1. `escrow_point_check` on `S_a`, `S_b`, `U_a`, `U_b` (Section 4.1) and the rogue-key rule (Section 4.2).
2. `payout_amount >= rent_min_0`, so the vault stays rent-exempt after `set_ready` pays the stipend.
3. `claim_stipend == 0 || claim_stipend >= rent_min_0`, so crediting `bob_claim_auth` can never fail for rent.
4. `escrow_vault_pda.lamports() >= vault_required` (funded earlier in the same transaction, typically by a top-level `transact` with `public_out = vault_required` and `recipient = escrow_vault_pda`; any excess is `griefer_dust`).
5. `escrow_vault_pda` is system-owned with zero data.

### 5.3 Griefing-Immune State Creation

`escrow_state_pda` MUST NOT already be owned by the escrow program. The program creates it with the pattern used for pool PDAs: transfer the rent shortfall from `alice_refund_auth` (the payer), `Allocate` 384 bytes and `Assign` to itself via `invoke_signed`. Pre-funded dust is absorbed.

## 6. State Machine

### 6.1 States

`Open = 1`, `Ready = 2`, `Claimed = 3`, `Refunded = 4`, `Punished = 5`, `Cancelled = 6`. `Claimed`, `Refunded`, `Punished` and `Cancelled` are terminal and absorbing. `revealed_scalar` is written at most once (by `claim` or `refund`) and never changes.

### 6.2 Transition Edges (exact on-chain conditions)

`now = Clock::unix_timestamp`; `tcd = t_claim_deadline`.

| Edge | From | Signer(s) | Condition | Effect |
| :--- | :--- | :--- | :--- | :--- |
| `open_swap` | (none) | `alice_refund_auth` | Section 5 (`open_ts = now`) | `Open` |
| `set_ready` | `Open` | `alice_refund_auth` | `now <= t_ready_deadline` | `Ready`; `tcd = now + claim_window`; `claim_stipend` to `bob_claim_auth` |
| `claim(s_b)` | `Ready` | `bob_claim_auth` | `now < tcd`; Section 4.3 on `s_b`, `S_b` | `Claimed`; `revealed_scalar = s_b` |
| `refund(s_a)` | `Open` | `alice_refund_auth` | `t0 <= now < t2`; Section 4.3 on `s_a`, `S_a` | `Refunded`; `revealed_scalar = s_a` |
| `refund(s_a)` | `Ready` | `alice_refund_auth` | `tcd <= now < t2`; Section 4.3 | `Refunded`; `revealed_scalar = s_a` |
| `punish` | `Open` or `Ready` | `bob_claim_auth` | `now >= t2` | `Punished` |
| `cancel_mutual` | `Open` or `Ready` | `alice_refund_auth` and `bob_claim_auth` | `now < t2` | `Cancelled` (no secret revealed) |
| `settle_public` / `settle_to_pool` | terminal, vault not settled | winner auth (Section 7.1) | none (deadline-free) | lamports per Section 7.2; vault ends at 0; state shrinks |
| `close_settled_state` | settled | none, or both auths | `now >= settled_at + RETENTION`, or both `alice_refund_auth` and `bob_claim_auth` sign | state closed (Section 8.3) |

`claim`, `refund` and `punish` touch exactly two accounts (`escrow_state`, signer). They involve no CPI, no Groth16, no root and no TVL check, so an honest reveal can fail only by landing outside its window, which the SDK rules of Section 6.4 prevent.

### 6.3 Disjointness

For every `now: i64` and every reachable state:

- `claim` is unreachable in `Open`;
- `!(can_claim && can_refund)`: claim needs `now < tcd`, refund from `Ready` needs `now >= tcd`;
- `!(can_refund && can_punish)`: refund needs `now < t2`, punish needs `now >= t2`;
- `!(can_claim && can_punish)`: `tcd <= t2 - MIN_REFUND_WINDOW < t2`;
- `!(can_cancel && can_punish)`.

This removes the same-block (Jito) front-run in which Bob lands `claim(s_b)` ahead of Alice's `refund(s_a)` and the reverted refund leaks `s_a`. `punish` is allowed in **both** `Open` and `Ready` at `now >= t2`: without `Open -> Punished`, a malicious Alice could leave the swap `Open` past `t2` and ransom Bob's locked funds at zero risk.

### 6.4 SDK Signing Rules (normative for `parnote-sdk`)

1. Every escrow transaction is signed with a standard `recent_blockhash`, **never** a durable nonce, so an unlanded transaction expires after 150 blocks (about 60 to 90 s) before it can be included late.
2. "Now" is the latest confirmed cluster `Clock::unix_timestamp`, not the device clock.
3. Bob signs `claim(s_b)` only while `now <= tcd - 600`.
4. Alice signs `refund(s_a)` from `Ready` only while `tcd + 60 <= now <= t2 - 900`, and from `Open` only while `t0 <= now <= t2 - 900`.
5. Broadcasting `refund(s_a)` or `claim(s_b)` publishes the secret even if the transaction never lands. Each party keeps at most one escrow transaction in flight and never has `set_ready` and `refund` in flight together. After a broadcast, the party retries with fresh blockhashes inside its window until the transaction lands.
6. Bob broadcasts the target-chain lock only while the swap is `Open` on chain, the terms match, and `now <= t0 - 300` (the architecture document's "refuse to broadcast `ZPH` if `now > T_0 - 5 min`" rule, applied to every direction).
7. Honest Bob co-signs `cancel_mutual` only if no lock output to `(S, V)` exists or can still appear (never broadcast, or provably double-spent back to himself). Alice may co-sign at any time; `cancel_mutual` carries no secret.
8. Alice signs `set_ready` only after `check_lock_output` (Section 10.2) passes. She applies an extra `+1..4` target-chain block jitter before signing.

## 7. Settlement

### 7.1 Instructions and Winner

The winner of a terminal state is `bob_claim_auth` for `Claimed` and `Punished`, and `alice_refund_auth` for `Refunded` and `Cancelled`. The winner signs `settle_public` or `settle_to_pool` and chooses the destination at settlement time; both are deadline-free and may be retried until one succeeds.

- `settle_public`: `winner_amount` goes by System `Transfer` from `escrow_vault_pda` to `destination` (any writable system account other than `escrow_state_pda` or `escrow_vault_pda`).
- `settle_to_pool`: the escrow invokes `parnote-pool` `transact` (`CPI_INTERFACE.md` Section 3) with `depositor = escrow_vault_pda` (signed with the vault seeds), requiring `public_in == winner_amount` and `public_out == 0`. If the pool rejects (stale root, TVL cap, nullifier race), the whole transaction reverts; no secret is involved and the winner can retry or use `settle_public`.

### 7.2 Per-Terminal-State Payout Table

`V` is the vault balance at settlement; `D` is the accumulated `griefer_dust`, so `V = vault_required - (claim_stipend if disbursed) + D`.

| Terminal state | Reached via | `claim_stipend` already sent to `bob_claim_auth` | Winner's destination receives | `DEPLOYER_FEE_RECIPIENT` receives | `fee_payer` receives | Vault after |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Claimed` | `Ready` | yes (at `set_ready`) | `payout_amount` | `deployer_fee` if payable (Section 7.3), else `0` | `D` + (`deployer_fee` if not payable) | `0` |
| `Refunded` | `Open` | no | `payout_amount + deployer_fee + claim_stipend` | `0` | `D` | `0` |
| `Refunded` | `Ready` | yes | `payout_amount + deployer_fee` | `0` | `D` | `0` |
| `Punished` | `Open` | no | `payout_amount + deployer_fee + claim_stipend` (to Bob) | `0` | `D` | `0` |
| `Punished` | `Ready` | yes | `payout_amount + deployer_fee` (to Bob) | `0` | `D` | `0` |
| `Cancelled` | `Open` | no | `payout_amount + deployer_fee + claim_stipend` | `0` | `D` | `0` |
| `Cancelled` | `Ready` | yes | `payout_amount + deployer_fee` | `0` | `D` | `0` |

`deployer_fee` is success-only: it reaches `DEPLOYER_FEE_RECIPIENT` only on `Claimed`. On `Refunded` and `Cancelled` it returns to Alice; on `Punished` it goes to Bob with the rest of the vault. Lamports are conserved exactly in every row and for every aliasing of `destination`, `fee_payer` and `DEPLOYER_FEE_RECIPIENT`.

### 7.3 Rent-Exempt Fee Condition

On `Claimed` with `deployer_fee > 0`, the fee is paid to `DEPLOYER_FEE_RECIPIENT` **iff** `fee_recipient.lamports() + deployer_fee >= rent_min_0`. Otherwise crediting it could fail with `InsufficientFundsForRent`, so the unpayable fee is swept with the residue to `fee_payer` and settlement still succeeds.

### 7.4 Zero-Dust Sweep and Shrink

After paying the winner and the fee, the program transfers the entire remaining vault balance (`griefer_dust` plus any unpaid fee) to `fee_payer`, so `escrow_vault_pda.lamports() == 0` at the end of every settlement for every `griefer_dust >= 0`. It then sets `vault_settled`, records `settled_at = now`, and reallocates `EscrowState` down to the 168-byte settled layout (Section 8.2). Excess rent stays in the account until `close_settled_state`. A second settlement is rejected.

## 8. `EscrowState`

### 8.1 Full Layout (384 bytes, `kind = 1`)

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 1 | `kind` = `1` |
| 1 | 1 | `version` = `3` |
| 2 | 1 | `status` (Section 6.1) |
| 3 | 1 | `flags`: bit 0 `stipend_disbursed`, bit 1 `vault_settled` |
| 4 | 1 | `state_bump` |
| 5 | 1 | `vault_bump` |
| 6 | 2 | reserved (zero) |
| 8 | 32 | `terms_hash` |
| 40 | 32 | `alice_refund_auth` |
| 72 | 32 | `bob_claim_auth` |
| 104 | 32 | `S_a` |
| 136 | 32 | `S_b` |
| 168 | 32 | `U_a` |
| 200 | 32 | `U_b` |
| 232 | 16 | `alice_salt` |
| 248 | 16 | `bob_salt` |
| 264 | 8 | `zeph_height_hint` |
| 272 | 8 | `payout_amount` |
| 280 | 8 | `deployer_fee` |
| 288 | 8 | `claim_stipend` |
| 296 | 8 | `open_ts` |
| 304 | 8 | `t0` |
| 312 | 8 | `t_ready_deadline` |
| 320 | 8 | `t2` |
| 328 | 4 | `claim_window` |
| 332 | 4 | reserved (zero) |
| 336 | 8 | `t_claim_deadline` (`0` until `Ready`) |
| 344 | 32 | `revealed_scalar` (zero until `Claimed` / `Refunded`) |
| 376 | 8 | `settled_at` (`0` until settled) |

### 8.2 Settled Layout (168 bytes, `kind = 2`)

Retained for 30 days after settlement so seed-only recovery can read everything the target-chain sweep needs.

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 1 | `kind` = `2` |
| 1 | 1 | `version` = `3` |
| 2 | 1 | `status` |
| 3 | 1 | `flags` (bit 1 `vault_settled` set) |
| 4 | 1 | `state_bump` |
| 5 | 1 | `vault_bump` |
| 6 | 2 | reserved (zero) |
| 8 | 8 | `settled_at` |
| 16 | 8 | `zeph_height_hint` |
| 24 | 32 | `alice_refund_auth` |
| 56 | 32 | `bob_claim_auth` |
| 88 | 16 | `recovery_salt`: `alice_salt` if `Claimed`, `bob_salt` if `Refunded`, zero otherwise |
| 104 | 32 | `counterparty_U`: `U_b` if `Claimed`, `U_a` if `Refunded`, zero otherwise |
| 136 | 32 | `revealed_scalar` |

The recovering party is Alice after `Claimed` (she sweeps with `s_b`) and Bob after `Refunded` (he sweeps back with `s_a`). Both authority keys are kept for `getProgramAccounts` discovery (`dataSize = 168` with `memcmp` at offset 24 or 56; `dataSize = 384` with `memcmp` at offset 40 or 72 before settlement).

### 8.3 `close_settled_state`

Allowed iff `vault_settled` and (`now >= settled_at + 2_592_000` or both `alice_refund_auth` and `bob_claim_auth` sign). It transfers any lamports that reached `escrow_vault_pda` after settlement (System `Transfer`, `invoke_signed`) and all `escrow_state_pda` lamports to `alice_refund_auth` (the rent payer at `open_swap`), zeroes the data and closes the account. After the retention period anyone may submit it.

## 9. Off-Chain Key Setup

### 9.1 Hash

`H_s(x) = sc_reduce32(Keccak256(x))`: original Keccak-256 (`cn_fast_hash`, padding `0x01`), **not** NIST SHA3-256; the 32-byte digest is read little-endian and reduced modulo `l`. KS2 cross-checked this against `wallet2`'s own deterministic view-key derivation.

### 9.2 Swap Scalars

With `seed_A` / `seed_B` the 32-byte wallet secrets, `escrow_program_id` the 32-byte program ID and 16-byte CSPRNG salts that are unique per swap (so `(S, V)` is single-use even if two devices share a seed):

```text
s_a = H_s("parnote-sa-v3" || seed_A || escrow_program_id || alice_salt)    S_a = s_a * G
u_a = H_s("parnote-ua-v3" || seed_A || escrow_program_id || alice_salt)    U_a = u_a * G
s_b = H_s("parnote-sb-v3" || seed_B || escrow_program_id || bob_salt)      S_b = s_b * G
u_b = H_s("parnote-ub-v3" || seed_B || escrow_program_id || bob_salt)      U_b = u_b * G
```

If any of these scalars is `0` (probability `2^-252`) the SDK draws a new salt. The mapping from the user's mnemonic to `seed_X` and the BIP-44 derivation of `alice_refund_auth` / `bob_claim_auth` (and the recovery gap limit) are **DEFERRED TO PHASE 3 (SDK)**; they do not affect on-chain behaviour.

### 9.3 View-ECDH Key

```text
Z_uv = u_a * U_b = u_b * U_a        (plain scalar multiplication, no cofactor)
v    = H_s("parnote-view-v3" || Z_uv || U_a || U_b);  if v == 0, append counter byte 0x01, 0x02, ... and rehash
V    = v * G
```

`u_a` and `u_b` are never revealed; by CDH an observer of `(S_a, S_b, U_a, U_b, s_b)` learns nothing about `v`. Neither party can force `v = 0`. Before computing `u_self * U_counterparty`, the SDK MUST run `escrow_point_check(U_counterparty)` (a torsioned `U` would leak `u mod 8` through `v`).

### 9.4 Un-Cofactored Schnorr Proof of Knowledge (`"parnote-pok-v3"`)

During setup each party proves knowledge of the discrete logs of its two public keys:

```text
c = H_s("parnote-pok-v3" || role[1] || chain_id[16] || P[32] || K[32])
valid  iff  escrow_point_check(P) && escrow_point_check(K) && 1 <= z <= l - 1 && z * G == K + c * P
```

- `role`: `0x01` Alice spend (`S_a`), `0x02` Alice view-ECDH (`U_a`), `0x03` Bob spend (`S_b`), `0x04` Bob view-ECDH (`U_b`).
- `chain_id`: the 16-byte `asset_chain_tag` of the swap.
- The prover picks a uniformly random secret nonce `k` per proof, `K = k * G`, `z = k + c * x mod l`. The verifier MUST NOT use the cofactored equation `8z * G == 8(K + c * P)`, which accepts torsion components.

### 9.5 Target-Chain Address and Key Checks

The lock address is the CryptoNote **standard** address `(prefix, S, V)` with `S = S_a + S_b` (Zephyr mainnet prefix `0x6241d18c0`, also used by regtest wallets). Because both shares are prime-order, `S = ((s_a + s_b) mod l) * G` whether or not `s_a + s_b >= l`; KS1 and KS2 verified both cases byte for byte on Solana and in `wallet2`. The Zephyr `generate_from_keys` RPC does **not** check keys against the address, so before creating any ephemeral wallet the SDK MUST check `s * G == S` (full-key sweep only), `v * G == V`, and that the address decodes to exactly `(prefix, S, V)`.

## 10. Target-Chain Lock Verification (Zephyr)

### 10.1 Lock

Bob pays exactly one output of at least `target_amount` to `(S, V)` with wire asset `"ZPH"` (exact, case-sensitive; `ZephAsset::Zph -> "ZPH"`) and `unlock_time == 0`, from any of his accounts. Scanning, verification and sweeping are delegated to `wallet2` (view-only ephemeral instance to verify, full-key ephemeral instance to sweep), which handles `tx_extra` tag `0x04` (`additional_tx_pub_keys`) correctly.

### 10.2 `check_lock_output` (all conditions MUST hold; fail closed)

1. Open a **fresh** ephemeral view-only `wallet2` (`generate_from_keys` with `viewkey = v` only, `restore_height = zeph_height_hint - 10`) after the Section 9.5 address check.
2. **Chain facts come from the daemon**, never from a reused view-only `wallet2` (after a reorg it keeps reporting stale `confirmations`, `unlocked` and `block_height`): query daemon `/get_transactions` for the lock `tx_hash` and require `in_pool == Some(false)`, `double_spend_seen == Some(false)`, `block_height > 0` and daemon `confirmations >= target_min_conf`. A missing field rejects.
3. From the raw transaction: `unlock_time == 0`; exactly one `vout` whose output key equals the detected output's public key; that output's `tagged_key.asset_type == "ZPH"`; and `outputs_to_split_in_tx == 1` (exactly one output to the split address in this transaction).
4. From `wallet2` for that output: `asset_type == "ZPH"`, `amount >= target_amount`, `subaddr_index == (0, 0)`, `frozen == false`, wallet `unlocked == true`. (`spent` is always `false` for a view-only wallet, which cannot compute key images; it carries no security meaning.)
5. Bind the verified `tx_hash` and output key; the per-swap salts make `(S, V)` single-use, so a previously swept output to the same address cannot be replayed.
6. Any custom `tx_extra` parsing MUST be bounds-checked and non-panicking, MUST consume `0x00` padding runs and flag padding followed by further tags, MUST check `32 * n` lengths for `0x04`, and MUST decode `varint`s as canonical LEB128 (reject overlong encodings and 10th-byte overflow). A custom Rust scanner that replaces `wallet2` in Phase 2 or 3 MUST also pass an adversarial test whose split output's ephemeral key appears only in `0x04[i]` (with a dummy `0x01`).

### 10.3 Confirmations and Reorg Exposure

Consensus accepts non-zero `unlock_time`, and a shadow-mining attacker keeps the coinbase rewards, so security after `set_ready` rests on confirmation depth. `target_min_conf` MUST be at least the tier for `payout_amount`: `<= 0.5 SOL`: 10; `0.5 to 2 SOL`: 15; `2 to 10 SOL`: 30; `10 to 25 SOL`: 60; `> 25 SOL`: 90. Makers additionally enforce a global reorg-exposure cap on aggregate unconfirmed / sub-60-confirmation volume across all open swaps (example `15 SOL`), use soft `SOL` buckets (`0.5 / 1 / 2 / 5 / 10 / 25 SOL`), and add `+5..30 min` jitter before sweeping.

### 10.4 Sweep

`sweep_split_output` opens an ephemeral full-key `wallet2` (`generate_from_keys` with `spendkey = le_hex((s_a + s_b) mod l)` and `viewkey = v`) after the Section 9.5 checks, runs `sweep_all` for the swap asset, and requires a zero remaining balance and a confirmed receipt at the destination.

### 10.5 Wallet Abstraction

The SDK exposes the 7-method `CryptoNoteChainWallet` trait: `get_chain_tip`, `is_chain_paused`, `get_receive_address`, `estimate_fee`, `send_to_split_address`, `check_lock_output`, `sweep_split_output`.

### 10.6 Verification Status

Live with stock `wallet2` (KS2): claim and refund sweeps for `s_a + s_b < l` and `>= l`, fresh-process seed-only recovery for both roles, `unlock_time` rejection, `0x04` locks, torsion burn demonstration, split-output rejection, mempool-only rejection and reorg rejection via daemon facts. Live `ZPH -> ZSD` / `ZPH -> ZRS` conversion is **NOT LIVE-VERIFIED** (needs an oracle-signed pricing record); asset enforcement is proven at the parser layer and live against a real non-`ZPH` output. Stock `zephyrd --regtest` cannot be used for `ZPH` devnets (KS2 Finding 1); see the Phase 3 devnet note in the Gate 0 sign-off.

## 11. Seed-Only Recovery

A party that lost its device recovers from its seed alone:

1. Derive candidate `alice_refund_auth` / `bob_claim_auth` keys across the BIP-44 gap limit and query `getProgramAccounts` on the escrow program (Section 8.2 filters).
2. Read `(salt, counterparty_U, zeph_height_hint, revealed_scalar, S_counterparty)` from `EscrowState` (full layout before settlement, settled layout after).
3. Recompute `s_self`, `u_self`; run `escrow_point_check` on `U_counterparty` and `S_counterparty`; require `revealed != 0` and `revealed * G == S_counterparty`; apply the rogue-key rule.
4. Recompute `v`, `S`, `V`, check the address (Section 9.5), scan from `zeph_height_hint - 10` and sweep (Section 10.4). `SOL` outcomes are settled with the winner auth key (deadline-free).

The 30-day retention of the settled layout is what makes step 2 possible after the counterparty has already settled; TLC shows that closing the state at settlement strands a crashed party's target-chain funds (`model/mutations/mut_no_retention.cfg`).

## 12. Instruction Encoding

Discriminator is the first data byte. Custom error codes are implementation-defined (Phase 2) and not part of this frozen interface.

| Disc | Instruction | Data after the discriminator | Accounts (in order) |
| :--- | :--- | :--- | :--- |
| `0x00` | `open_swap` | `SwapTermsV3` (304 B) | `alice_refund_auth` (w, s), `escrow_state` (w), `escrow_vault` (r), System program |
| `0x01` | `set_ready` | none | `escrow_state` (w), `alice_refund_auth` (s), `escrow_vault` (w), `bob_claim_auth` (w), System program |
| `0x02` | `claim` | `s_b` (32 B LE) | `escrow_state` (w), `bob_claim_auth` (s) |
| `0x03` | `refund` | `s_a` (32 B LE) | `escrow_state` (w), `alice_refund_auth` (s) |
| `0x04` | `punish` | none | `escrow_state` (w), `bob_claim_auth` (s) |
| `0x05` | `cancel_mutual` | none | `escrow_state` (w), `alice_refund_auth` (s), `bob_claim_auth` (s) |
| `0x06` | `settle_public` | none | `escrow_state` (w), winner auth (s), `escrow_vault` (w), `destination` (w), `deployer_fee_recipient` (w), `fee_payer` (w, s), System program |
| `0x07` | `settle_to_pool` | `transact` fields of `PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to end (493 or 525 B) | `escrow_state` (w), winner auth (s), `escrow_vault` (w), `deployer_fee_recipient` (w), `fee_payer` (w, s), System program, `parnote-pool` program, then the pool's `pool_state` (w), `root_history` (w), `pool_vault` (w), `nf_0` (w), `nf_1` (w), `fee_recipient` (w) |
| `0x08` | `close_settled_state` | none | `escrow_state` (w), `escrow_vault` (w), `alice_refund_auth` (w; signer for early close), `bob_claim_auth` (signer for early close), System program |

`deployer_fee_recipient` MUST equal `DEPLOYER_FEE_RECIPIENT`; `bob_claim_auth` in `set_ready` and the auth accounts everywhere MUST equal the stored keys. In `settle_to_pool` the escrow passes `payer = fee_payer`, `depositor = escrow_vault` (signed), `recipient = fee_payer` (unused, `public_out == 0`) to the pool.

## 13. Verification Obligations

| ID | Invariant | Section | Verified by (phase) |
| :--- | :--- | :--- | :--- |
| E-1 | `claim` unreachable in `Open`; `!(can_claim && can_refund)`; `!(can_refund && can_punish)` for all `now: i64` | 6.3 | Kani `kani_escrow_disjoint_windows_and_monotonicity` (2); `ref-state-machine`; TLC `WindowsDisjoint` |
| E-2 | Terminal states absorbing; `revealed_scalar` write-once | 6.1 | Kani (2); `ref-state-machine`; TLC `RevealedConsistent` |
| E-3 | Non-empty `Ready` refund window for every accepted parameter set | 5.1 | `ref-state-machine`; TLC `RefundWindowNonEmpty`, `AliceExits` |
| E-4 | Every non-terminal state has an exit; vault `>= payout_amount >= rent_min_0` after `set_ready`; vault `== 0` after settlement for every `griefer_dust`; no double settlement; close iff `vault_settled && (now >= settled_at + 2_592_000 \|\| cosigned)` | 7, 8.3 | Kani `kani_escrow_no_deadlock_and_zero_dust_sweep` (2); `ref-state-machine` |
| E-5 | `check_ed25519_scalar(s)` accepts iff `1 <= u256_le(s) <= l - 1` | 4.3 | Kani `kani_ed25519_scalar_canonical` (2); vectors `ed25519_scalar_check.*` |
| E-6 | Point check rejects identity, all 7 `E[8]` points, mixed order, `y >= p`, `-0`; `S_a == +-S_b` rejected | 4.1, 4.2 | `LiteSVM` torsion matrix (2); vectors `ed25519_point_check.*`, `ed25519_rogue` |
| E-7 | 1-lamport pre-funding of `escrow_state_pda` and dust on `escrow_vault_pda` never block a swap; `DEPLOYER_FEE_RECIPIENT.lamports() == 0` never blocks settlement | 5.3, 7.3, 7.4 | `LiteSVM` (2); `ref-state-machine` |
| E-8 | No double theft; no ransom deadlock; crash and seed recovery safe | 6, 11 | TLC (Gate 0); seed-only phone-loss test (2) |

## 14. Test Vectors

`vectors/v3_test_vectors.json` families covering this document: `terms_hash` (absolute vs relative timelock encoding, PDAs, fees), `open_swap_guards`, `deployer_fee`, `pok` (including a torsioned negative that a cofactored verifier would accept), `ed25519_split` (`ks1-split-nowrap`, `ks1-split-wrap`, `v3-nowrap`, `v3-wrap` with `(s, S)`, `(u, U)`, `Z_uv`, `v`), `ed25519_rogue`, `ed25519_point_check`, `ed25519_scalar_check`.
