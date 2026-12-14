# Parnote v3: `parnote-escrow-ed25519` Specification

- **Status:** Pre-freeze v2.3 draft (halt hardening, unified `BOND-D7` `is_unpayable`, opaque `integrator_id`)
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
| `MIN_REFUND_WINDOW` | `86_400` s (24 hours) | on-chain |
| `RESTART_PUNISH_GRACE_SLOTS` | `216_000` slots (~24 hours at 400 ms/slot; identical on Devnet and Mainnet) | on-chain |
| `RETENTION` | `2_592_000` s (30 days) | on-chain |
| `DEPLOYER_FEE_BPS` | compile-time `u16` in `0..=200` (max `2.00%`; documented example `5`) | on-chain, immutable |
| `DEPLOYER_FEE_RECIPIENT` | compile-time `Pubkey` | on-chain, immutable |
| `POOL_PROGRAM_ID` | the pinned `parnote-pool` program ID | on-chain, immutable |
| `rent_min_0` | `Rent::get()?.minimum_balance(0)` (currently `890,880` lamports) | runtime |
| `SDK_CLAIM_CUTOFF` | `600` s before `tcd` (initial `claim` broadcast only, on both `now_hi` and the local wall clock) | SDK |
| `SDK_REFUND_START_DELAY` | `60` s | SDK |
| `SDK_REFUND_CUTOFF` | `900` s (initial `refund` broadcast only) | SDK |
| `SDK_CLAIM_RETRY_CUTOFF` | `120` s before `tcd` (no fresh `claim` re-sign after `SECRET_BROADCAST(claim)`, on both `now_hi` and the local wall clock; identical bytes are rebroadcast until `tcd`) | SDK |
| `SDK_REFUND_RETRY_CUTOFF` | `120` s before `t2` (no fresh `refund` re-sign after `SECRET_BROADCAST(refund)`) | SDK |
| `SDK_LOCK_CUTOFF` | `300` s before `t0` | SDK |
| `SDK_T0_FLOOR` | `900` s after signing | SDK |
| `SDK_CLAIM_WINDOW_FLOOR` | `1_800` s | SDK |
| `SDK_CLOCK_SKEW_MAX` | `120` s between the RPC `Clock` and device UTC (vetoes new risk entry only, Section 6.4 item 2) | SDK |
| `SDK_CLAIM_SLOT_STALL_MS` | `30_000` ms without Solana slot progress (stall veto on `claim` sends, Section 6.4 item 5) | SDK |
| `SDK_PUNISH_GRACE_SLOT_MARGIN` | `2_250` slots (about `900` s) before post-restart grace expiry (last automatic `refund` past `t2`) | SDK |
| `POLICY_T2_MAKER_ALICE_S` / `POLICY_T2_TAKER_ALICE_S` | `259_200` s (72 h) / `604_800` s (7 d), never below `t_ready_deadline - t0 + claim_window + MIN_REFUND_WINDOW` | SDK and maker policy |
| `POLICY_CLAIM_WINDOW_MAKER_ALICE_S` / `POLICY_CLAIM_WINDOW_TAKER_ALICE_S` | `7_200` s (2 h) / `1_800` s (30 min, `= SDK_CLAIM_WINDOW_FLOOR`) | SDK and maker policy |
| `SDK_RPC_CLOCK_SPREAD_MAX` | `30` s between the `Clock` values of the queried RPC endpoints | SDK |
| `SDK_HINT_MAX_AGE` | `30` target-chain blocks | SDK |
| `SDK_HINT_RESCAN_MARGIN` | `10` target-chain blocks | SDK |

`MIN_CLAIM_WINDOW` is strictly larger than `SDK_CLAIM_CUTOFF`. `MIN_REFUND_WINDOW` (`86_400` s, 24 hours) exceeds `SDK_REFUND_CUTOFF + SDK_REFUND_START_DELAY = 960` s by `85_440` s: that difference is the minimum length of the honest SDK refund signing window in `Ready` (Section 5.1). It is sized to absorb extended RPC outages, congestion, clock halts and retries. `RESTART_PUNISH_GRACE_SLOTS = 216_000` delays `punish` after a cluster restart (read via `sol_get_sysvar` on `SysvarLastRestartS1ot1111111111111111111111`, SIMD-0047 / SIMD-0127), while fresh test validators with `last_restart_slot == 0` bypass the delay immediately.

## 3. Vocabulary, Terms and PDAs

### 3.1 Unified Amount Vocabulary (ADR-003)

This vocabulary replaces the single `amount` of the architecture document everywhere in Parnote:

| Term | Meaning |
| :--- | :--- |
| `payout_amount` | Exact lamports the counterparty receives on a `Claimed` settlement (the round amount deposited into `parnote-pool` by `settle_to_pool`). The architecture document's `X SOL` / `amount`. |
| `deployer_fee` | `((payout_amount as u128 * DEPLOYER_FEE_BPS as u128) / 10_000) as u64`. Paid only on `Claimed`, only if rent-payable (Section 7.3). |
| `claim_stipend` | Lamports for Bob's claim fees and two nullifier PDAs (about `0.003 SOL`), disbursed to `bob_claim_auth` inside `set_ready`. `0` is allowed. |
| `vault_required` | `payout_amount + deployer_fee + claim_stipend`. Transferred inside `open_swap_public`, or checked after the CPI inside `fund_swap_from_pool`. |
| `payer` | The writable signer that funds account rent (and, in `open_swap_public`, `vault_required`). It is deliberately separate from `alice_refund_auth`, so a shielded Alice whose keys hold `0 SOL` never links a funded wallet to the swap keys. |
| `state_rent_dest` | The account that receives the `EscrowState` rent when the state is closed. It is always `alice_refund_auth` (the stored key); no extra key is stored. |
| `griefer_dust` | Any lamports anyone sends to `escrow_vault_pda` at any time. Never owed to anyone; swept to `fee_payer` at settlement (Section 7.4), or to `alice_refund_auth` by `close_unfunded` (Section 5.4). Lamports sent to the vault after its settlement are never swept: `close_settled_state` does not touch the vault, and they are treated as burned (Section 8.3). |
| `winner_amount` | What the winner's chosen destination receives at settlement (Section 7.2). |

### 3.2 `SwapTermsV3` (308 bytes, little-endian)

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
| 240 | 8 | `zeph_height_hint` | `u64`, target-chain height shortly before the lock (validated per Section 6.4 item 10) |
| 248 | 8 | `payout_amount` | `u64` lamports |
| 256 | 8 | `claim_stipend` | `u64` lamports |
| 264 | 8 | `target_amount` | `u64` target-chain atomic units the lock MUST carry |
| 272 | 8 | `t0` | `i64`, **absolute** unix time |
| 280 | 8 | `t_ready_deadline` | `i64`, **absolute** unix time |
| 288 | 8 | `t2` | `i64`, **absolute** unix time |
| 296 | 4 | `claim_window` | `u32`, **relative** seconds after `set_ready` |
| 300 | 4 | `target_min_conf` | `u32`, required target-chain confirmations |
| 304 | 4 | `integrator_id` | `u32`, opaque integrator (affiliate) identifier; `0` = no integrator |

Absolute timestamps are `i64` like `Clock::unix_timestamp`; the single relative duration is `u32`. `t_claim_deadline` is not a term: it is fixed on chain at `set_ready` as `now + claim_window`. `deployer_fee` is not a term: it is derived from `payout_amount` and the compile-time `DEPLOYER_FEE_BPS` (bound through `program_id`).

`integrator_id` is an opaque attribution tag for off-chain integrator and affiliate accounting. The program applies no validation rule to it: every `u32` value is valid, `0` means no integrator, and no instruction reads it except to copy it into `EscrowState` (Sections 8.1 and 8.2), so indexers can read it from live and settled accounts without transaction history. It is a term, not instruction data, because `fund_swap_from_pool` is permissionless and relayer-submittable: inside `SwapTermsV3` it is bound in `terms_hash`, hence in both PDAs and in the pool proof's `adapter_data_hash`, so no relayer or third party can change it after the parties agreed on the terms. Changing it yields a different swap. It moves no lamports and never affects authorization, timing or amounts.

### 3.3 `terms_hash` and PDAs

```text
terms_hash        = SHA256("parnote-terms-v3" || escrow_program_id[32] || SwapTermsV3[308])
escrow_state_pda  = find_program_address(["escrow-state", terms_hash], escrow_program_id)
escrow_vault_pda  = find_program_address(["escrow-vault", terms_hash], escrow_program_id)
```

- Both PDAs use the canonical bump. A party verifies a swap by recomputing both addresses from the terms it agreed to; the addresses commit to every term.
- `escrow_vault_pda` is a **system-owned, zero-data** account. The program moves its lamports only with System `Transfer` via `invoke_signed`. Pre-funding it is harmless (it becomes `griefer_dust`). Swap funds reach it only from inside an escrow instruction (`open_swap_public` or `fund_swap_from_pool`), never from a separate top-level instruction, so lamports that count towards `vault_required` cannot exist without an `EscrowState` for the same terms.
- `escrow_state_pda` is owned by the escrow program and holds `EscrowState` (Section 8).

## 4. Curve Rules

### 4.1 `escrow_point_check(P)`

A 32-byte point is accepted iff all of the following hold (KS1 measured each sub-check live):

1. `y < p` on the 255-bit `y` field (rejects all 24 non-canonical `y >= p` encodings, including the identity aliases `y = p + 1`);
2. it decodes on the curve (`validate_point` alone is only a decompression check);
3. it is not a `-0` encoding. Byte-level rule, with `y` the little-endian integer of the 32 bytes after clearing bit 7 of `bytes[31]`: reject iff `(y == 1 || y == p - 1) && (bytes[31] & 0x80 != 0)`. `x = 0` holds exactly for `y = 1` (the identity) and `y = p - 1` (the order-2 point), so these are the only two encodings with a set sign bit and `x = 0`: `01 00 .. 00 80` and `ec ff .. ff ff`. Together with check 1 this is equivalent to "the canonical re-encoding equals the input bytes";
4. `P != O`;
5. `add(mul(l - 1, P), P) == O` (prime-order subgroup; rejects all 7 `E[8]` torsion points and every mixed-order `s * G + T`).

`P != O` plus the subgroup check alone are insufficient: the non-canonical identity aliases and the `-0` identity pass both. The redundant `validate_edwards` and `add(P, O)` syscall calls are dropped (saving `2,528 CU` per opening); the canonical-encoding checks 1 and 3 are done in program code. A naive cofactor check `8 * P != O` is wrong: it accepts every `S_a + T`.

`create_swap` and `open_swap_public` apply `escrow_point_check` to `S_a`, `S_b`, `U_a` and `U_b`. Off chain, a torsioned spend key is accepted by `validate_address`, funded by `transfer` and "verified" by a view-only wallet, yet the output is unspendable (KS2 Neg-4), so this on-chain check is the only barrier and is mandatory.

### 4.2 Rogue-Key Cancellation

`-S_a` passes `escrow_point_check`. If `S_b = -S_a` then `S = O` and everyone "knows" the spend key. `create_swap` and `open_swap_public` MUST reject `S_b == S_a`, `S_b == -S_a` and `S_a + S_b == O`; `parnote-sdk` MUST apply the same rejection before locking any target-chain funds.

### 4.3 Revealed Scalar Check

`claim(s_b)` and `refund(s_a)` accept a 32-byte little-endian scalar `s` only if `s != 0`, `s < l` (so `1 <= s <= l - 1`) and `s * G == S_x` for the stored `S_x`. The curve25519 syscall returns `O` for `mul(0, G)` without error, so `s != 0` MUST be checked in program code. `s >= l` is also rejected by the syscall itself.

## 5. Opening a Swap

A swap is opened either by the 2-transaction shielded flow `create_swap` then `fund_swap_from_pool` (Section 5.4), or by the single-instruction `open_swap_public` (Section 5.5). Both run the same guards (Sections 5.1 and 5.2) and the same state creation (Section 5.3). `open_ts = Clock::unix_timestamp` when `create_swap` or `open_swap_public` executes. All arithmetic is checked; any overflow rejects.

The earlier 2-instruction opening (a top-level `parnote-pool` `transact` paying `escrow_vault_pda`, followed by `open_swap`) is **removed**: its `transact` could be ripped out of the transaction and landed alone, bricking the lamports in a vault with no `EscrowState`, and the pair did not fit a `1,232 B` Tx v0 packet (`PROTOCOL_POOL.md` Section 5.2.1 rule 4, `CPI_INTERFACE.md` Section 3 item 4).

### 5.1 Window Guards

1. `open_ts < t0 <= t_ready_deadline`
2. `claim_window >= MIN_CLAIM_WINDOW` (`1_200` s)
3. `t_ready_deadline + claim_window + MIN_REFUND_WINDOW <= t2` (`MIN_REFUND_WINDOW = 86_400` s)

Because `set_ready` requires `now <= t_ready_deadline`, every reachable `t_claim_deadline = set_ready_ts + claim_window` satisfies `t2 - t_claim_deadline >= MIN_REFUND_WINDOW = 86_400` s. The `Ready` refund window is never empty, and the honest SDK signing window `[t_claim_deadline + 60, t2 - 900]` is at least `85_440` s long, so Bob can never strand Alice by skipping `claim` and waiting for `punish`.

The program enforces only these guards. The profile floors (`t0` floor, `t_ready_deadline` coupling, confirmation tier, `claim_window` floor) are **normative SDK checks** (Section 6.4 item 10); the direction-aware defaults of the architecture document (Maker = Alice `ZEPH -> SOL`: `t0 = 15m`, `claim_window = 2h`, `t2 = 72h`; Mobile Taker = Alice `SOL -> ZEPH`: `t0 = 60m`, `claim_window = 30m`, `t2 = 7d`) are maker policy on top of those floors (`POLICY_T2_*` and `POLICY_CLAIM_WINDOW_*` of Section 2; the SDK and `walletd` reject quotes whose `t2` offset is below the direction-aware policy `t2` or whose `claim_window` is below `SDK_CLAIM_WINDOW_FLOOR`, and bind `t_ready_deadline` to at most `t0 + max(3_600, target_min_conf * 240)` plus the negotiation slack, so a maker cannot stretch it towards `t2` under a long policy `t2`).

### 5.2 Key and Amount Guards

1. `escrow_point_check` on `S_a`, `S_b`, `U_a`, `U_b` (Section 4.1) and the rogue-key rule (Section 4.2).
2. `payout_amount >= rent_min_0`, so the vault stays rent-exempt after `set_ready` pays the stipend.
3. `claim_stipend == 0 || claim_stipend >= rent_min_0`, so crediting `bob_claim_auth` can never fail for rent.
4. `vault_required = payout_amount + deployer_fee + claim_stipend` does not overflow `u64`.

### 5.3 Griefing-Immune State Creation

For `create_swap`, `escrow_state_pda` MUST NOT already be owned by the escrow program. For `open_swap_public`, if `escrow_state_pda` is already owned by the escrow program it is handled by the pre-existing `Unfunded` funding path of Section 5.5 (and rejected for any other state or settled layout). Otherwise the program creates it with the pattern used for pool PDAs: transfer the rent shortfall for 400 bytes from `payer`, `Allocate` 400 bytes and `Assign` to itself via `invoke_signed`. Pre-funded dust is absorbed. The program derives and stores both canonical bumps (`state_bump`, `vault_bump`).

### 5.4 Shielded Opening: `create_swap` then `fund_swap_from_pool` (2 transactions)

**Tx 1: `create_swap`** (signer: `payer` only).

1. Run Sections 5.1 and 5.2 on the supplied `SwapTermsV3` and create `EscrowState` (Section 5.3) with `status = Unfunded`.
2. Move no swap funds and do not touch `escrow_vault_pda`.

Anyone who knows the terms may submit `create_swap`; the resulting state is a pure function of the terms (plus `open_ts`), so a front-run or duplicate `create_swap` is harmless: the SDK treats an existing `Unfunded` state with the same `terms_hash` as its own for both shielded funding (`fund_swap_from_pool`) and public funding (`open_swap_public`, Section 5.5).

**Tx 2: `fund_swap_from_pool`** (signer: `payer` only; the spend is authorized by the Groth16 proof).

1. Require `EscrowState.status == Unfunded` and `now < t0`.
2. Require the supplied `transact` fields to have `public_in == 0` and `public_out > 0`, and the pool `fee_recipient` account to differ from `escrow_vault_pda` and `escrow_state_pda`.
3. Invoke `parnote-pool` `transact` through `invoke_signed` with `flags | FLAG_HAS_ADAPTER_DATA_HASH (0x02)`, `adapter_data_hash = EscrowState.terms_hash` (appended by the escrow, never taken from the caller), `recipient = escrow_vault_pda` **as signer** with seeds `["escrow-vault", terms_hash, vault_bump]`, `payer = payer` and `depositor = payer` (unused).
4. After the CPI require `escrow_vault_pda.lamports() >= vault_required` (any excess is `griefer_dust`) and that the vault is still system-owned with zero data.
5. Set `status = Open`.

The proof binds `recipient.key = escrow_vault_pda` and `adapter_data_hash = terms_hash` through `ext_hash`, and the pool executes it only with the vault PDA as signer, which only this program can provide. The withdrawal therefore cannot be executed outside `fund_swap_from_pool`, cannot be redirected to other terms, and is atomic with `Unfunded -> Open`. If the CPI fails (stale root, nullifier race) the transaction reverts, nothing is spent and Alice retries with a fresh proof; no secret is involved.

**Third-party relayers (rent griefing).** `create_swap` costs its `payer` the `EscrowState` rent, and that rent is later returned to `state_rent_dest = alice_refund_auth`, not to the payer. A relayer that sponsored `create_swap` alone could therefore be drained: the requester never funds, waits for `t0`, and `close_unfunded` hands the relayer's rent to `alice_refund_auth`. A third-party relayer that pays for `create_swap` MUST therefore:

1. require the complete, valid `fund_swap_from_pool` proof **before** paying for anything, and verify it off chain against the terms (`recipient = escrow_vault_pda`, `adapter_data_hash = terms_hash`, `public_out >= vault_required`);
2. require the proof to pay it: `bind_fee_recipient = 1` with the relayer's own account as `fee_recipient`, and `fee >= state_rent + 2 * rent_min_0 + gas`, where `state_rent` is the rent-exempt minimum for 400 bytes, `2 * rent_min_0` covers the two nullifier accounts it funds as pool `payer`, and `gas` is its transaction and priority fees;
3. submit `[create_swap, fund_swap_from_pool]` as one **atomic bundle** (for example a Jito bundle), so that either both land and the fee is paid, or neither lands and no rent is spent.

This is an operational requirement on relayers, not an on-chain rule; a user who pays for her own `create_swap` (from any funded wallet) is unaffected, and the rent returns to her `alice_refund_auth`.

**`close_unfunded`** (permissionless, no signer beyond the fee payer of the transaction). Allowed iff `status == Unfunded` and `now >= t0`. It transfers the entire `escrow_vault_pda` balance (only `griefer_dust` can be there) and all `escrow_state_pda` lamports to `state_rent_dest = alice_refund_auth`, zeroes the data and closes the state, so the vault ends at exactly `0` lamports. Funding an `Unfunded` state (`fund_swap_from_pool` or `open_swap_public`, both requiring `now < t0`) and `close_unfunded` (`now >= t0`) are never enabled together, and after `t0` the same terms can never be opened again (`open_ts < t0` fails).

### 5.5 Public Opening: `open_swap_public` (1 instruction)

Signer: `payer` only.

- **Fresh state (`escrow_state_pda` not yet owned by the escrow program):** the instruction runs Sections 5.1 to 5.3, then performs a System `Transfer` of exactly `vault_required` from `payer` to `escrow_vault_pda` **inside the instruction**, requires the vault to be system-owned with zero data, and sets `status = Open` directly. There is no separate funding instruction, so orphaned vault lamports are impossible: either the whole instruction succeeds and the swap is `Open`, or nothing moves.
- **Pre-existing `Unfunded` state (`escrow_state_pda` already owned by the escrow program):** if `escrow_state_pda` decodes as a full layout with `status == Unfunded` and matching `terms_hash`, and `now < t0`, `open_swap_public` validates `escrow_vault_pda` (`bump == state.vault_bump`, writable, system-owned, zero-data), transfers any state rent shortfall for 400 bytes from `payer` to `escrow_state_pda`, transfers `vault_required` from `payer` to `escrow_vault_pda`, requires the vault to remain a system-owned zero-data account, and sets `status = Open` (preserving `open_ts` from `create_swap`). If `now >= t0` it fails with `WindowClosed` (strictly disjoint from `close_unfunded`). For any status other than `Unfunded`, or a settled layout, it fails with `StateAlreadyExists`.

## 6. State Machine

### 6.1 States

`Open = 1`, `Ready = 2`, `Claimed = 3`, `Refunded = 4`, `Punished = 5`, `Cancelled = 6`, `Unfunded = 7`. `Claimed`, `Refunded`, `Punished` and `Cancelled` are terminal and absorbing. `Unfunded` holds no swap funds; its only exits are `fund_swap_from_pool` (to `Open`), `open_swap_public` (to `Open`, before `t0`), and `close_unfunded` (the account is closed). No other edge is enabled in `Unfunded`: in particular `set_ready`, `refund`, `punish`, `cancel_mutual` and settlement all reject. `revealed_scalar` is written at most once (by `claim` or `refund`) and never changes.

### 6.2 Transition Edges (exact on-chain conditions)

`now = Clock::unix_timestamp`; `tcd = t_claim_deadline`.

| Edge | From | Signer(s) | Condition | Effect |
| :--- | :--- | :--- | :--- | :--- |
| `create_swap` | (none) | `payer` | Sections 5.1 to 5.3 (`open_ts = now`) | `Unfunded` |
| `fund_swap_from_pool` | `Unfunded` | `payer` (plus the proof) | `now < t0`; Section 5.4 | `Open`; vault `>= vault_required` |
| `close_unfunded` | `Unfunded` | none | `now >= t0` | state closed; rent and vault dust to `alice_refund_auth` |
| `open_swap_public` | (none) or `Unfunded` | `payer` | Fresh: Sections 5.1 to 5.3 (`open_ts = now`); existing `Unfunded`: matching `terms_hash` and `now < t0`; Section 5.5 | `Open`; `vault_required` transferred from `payer` |
| `set_ready` | `Open` | `alice_refund_auth` | `now <= t_ready_deadline`; Section 6.5 | `Ready`; `tcd = now + claim_window`; `claim_stipend` to `bob_claim_auth` if payable and rent-sufficient |
| `claim(s_b)` | `Ready` | `bob_claim_auth` | `now < tcd`; Section 4.3 on `s_b`, `S_b` | `Claimed`; `revealed_scalar = s_b` |
| `refund(s_a)` | `Open` | `alice_refund_auth` | `t0 <= now` (no `now < t2` upper bound); Section 4.3 on `s_a`, `S_a` | `Refunded`; `revealed_scalar = s_a` |
| `refund(s_a)` | `Ready` | `alice_refund_auth` | `tcd <= now` (no `now < t2` upper bound); Section 4.3 | `Refunded`; `revealed_scalar = s_a` |
| `punish` | `Open` or `Ready` | `bob_claim_auth` | `now >= t2` and (`last_restart_slot == 0 \|\| slot >= last_restart_slot.saturating_add(216_000)`) | `Punished` |
| `cancel_mutual` | `Open` or `Ready` | `alice_refund_auth` and `bob_claim_auth` | none (no `now < t2` upper bound) | `Cancelled` (no secret revealed) |
| `settle_public` / `settle_to_pool` | terminal, vault not settled | winner auth (Section 7.1) | none (deadline-free) | lamports per Section 7.2; vault ends at 0; state shrinks |
| `close_settled_state` | settled | none, or both auths | `now >= settled_at + RETENTION`, or both `alice_refund_auth` and `bob_claim_auth` sign | state closed (Section 8.3) |

`claim`, `refund` and `punish` touch exactly two accounts (`escrow_state`, signer). They involve no CPI, no Groth16, no root and no TVL check, so an honest reveal can fail only by landing outside its window, which the SDK rules of Section 6.4 prevent.

### 6.3 Disjointness

For every `now: i64` and every reachable state:

- no swap edge is reachable in `Unfunded`, and `fund_swap_from_pool` (`now < t0`) and `close_unfunded` (`now >= t0`) are mutually exclusive;
- `claim` is unreachable in `Open`;
- `!(can_claim && can_refund)`: claim needs `now < tcd`, refund from `Ready` needs `now >= tcd`;
- `!(can_claim && can_punish)`: `tcd <= t2 - MIN_REFUND_WINDOW < t2`.

The pre-v2.3 property `!(can_refund && can_punish)` is **intentionally removed** from E-1: dropping the `now < t2` upper bound on `refund` lets Alice exit after a clock halt or cluster restart, at the cost of a race with `punish` once both are live past `t2` (the honest SDK never starts that race: its initial `refund` stops at `t2 - 900`, or, during post-restart grace, `SDK_PUNISH_GRACE_SLOT_MARGIN` slots before the grace ends).

`can_refund` and `can_cancel` intentionally have no `now < t2` upper bound and overlap `can_punish` once `punish` is live. During a post-restart grace period (`last_restart_slot > 0 && slot < last_restart_slot.saturating_add(RESTART_PUNISH_GRACE_SLOTS)`), `punish` is blocked (`RestartGraceActive`), while `refund(s_a)` and `cancel_mutual` remain enabled even when the cluster clock has jumped past `t2`. `claim(s_b)` remains strictly gated on `Ready && now < tcd` and is never allowed past `tcd`. `punish` remains allowed in **both** `Open` and `Ready` once `now >= t2` and any post-restart grace delay has elapsed: without `Open -> Punished`, a malicious Alice could leave the swap `Open` past `t2` and ransom Bob's locked funds at zero risk.

### 6.4 SDK Signing Rules (normative for `parnote-sdk`)

1. **Blockhash only.** Every escrow transaction is signed with a standard `recent_blockhash`, **never** a durable nonce, so an unlanded transaction expires after 150 blocks (about 60 to 90 s) and can never be included late.
2. **Chain view.** The SDK obtains its view of the chain as follows:
   - (a) `EscrowState`, `Sysvar::Clock` and the `recent_blockhash` (with its `lastValidBlockHeight`) are read at commitment `"finalized"`;
   - (b) at least **two independent** Solana RPC endpoints (different operators) return byte-identical `EscrowState` data, and their `Clock::unix_timestamp` values differ by at most `SDK_RPC_CLOCK_SPREAD_MAX = 30` s. `now_lo` and `now_hi` are the smallest and largest of those timestamps; every "not before" condition below is evaluated on `now_lo` and every "not after" condition on `now_hi`;
   - (c) local clock sanity: `|now - device_utc| <= SDK_CLOCK_SKEW_MAX = 120` s for both `now_lo` and `now_hi` (**risk entry only**, see the scope below); and, for `refund` from `Ready`, a local monotonic timer shows at least `claim_window + 60` s elapsed since this process observed `Ready` (see the timer rule below).

   **Scope of the vetoes.** The RPC clock spread (b) vetoes the **initial** broadcast of a secret, that is while no `SECRET_BROADCAST(kind)` record exists in the WAL (item 5): if it fails, the SDK MUST abort automatic signing of that first `claim(s_b)` or `refund(s_a)`; it also gates `cancel_mutual` (item 7). The local-vs-RPC skew `SDK_CLOCK_SKEW_MAX` of (c) vetoes **new risk entry only**: `create_swap`, `open_swap_public`, `fund_swap_from_pool`, `set_ready`, Bob's target-chain lock (item 6) and co-signing an early `close_settled_state` (item 12). It never vetoes an exit from a swap whose funds are already committed: `refund(s_a)`, `claim(s_b)` (Bob has already locked his target asset), `cancel_mutual`, `close_unfunded`, polling and sweeps. The monotonic timer of (c) still applies to the initial `refund` from `Ready`. Neither (b) nor (c) applies to retries: once `SECRET_BROADCAST(kind)` is persisted, item 5 governs and nothing in (b) or (c) may stop the party from re-signing before the item 5 re-sign cutoff. The device clock is never used alone to allow an action; it only vetoes.

   **`LastRestartSlot` view.** `LastRestartSlot` is read in the **same** `getMultipleAccounts` call as `EscrowState` and `Sysvar::Clock` (one context slot, no extra round-trip), and is accepted only if its owner is the Sysvar program and its data is exactly `8` bytes; the `>= 2` RPC legs must agree on it. An unknown value fails closed for Bob (`punish` is treated as not yet enabled) and never parks Alice: an automatic `refund` that needs the post-restart grace waits for the next observation instead of latching a user-confirmation request, and the confirmation requirement of the timer rule is recomputed on every tick.

   **Monotonic timer for `refund` from `Ready`.** The timer normally starts when the process observes its own `set_ready` at `"finalized"`. After a restart or seed-only recovery there is no such in-process timestamp. In that case, provided no `SECRET_BROADCAST(refund)` record exists, an SDK (including an unattended headless maker) that first observes `Ready` at `"finalized"` across `>= 2` RPCs starts a **fresh** local monotonic timer of `claim_window + 60` s at that observation. Automatic `refund(s_a)` MAY proceed once **both** `now_lo >= tcd + 60` **and** `claim_window + 60` s have elapsed on that timer, while `now_hi <= t2 - 900`. This is safe without any history: the swap was already `Ready` when the timer started, so `tcd` cannot lie later than `claim_window` after the start, whatever the RPCs report. Interactive user confirmation (after the SDK has shown both clocks) is required only when the fresh timer cannot complete before the cutoff, that is when `now_hi + claim_window + 60 > t2 - 900` at the first observation.
3. **Initial `claim`.** Bob signs his first `claim(s_b)` only while `now_hi <= tcd - 600` **and** `device_utc < tcd - 600` (`SDK_CLAIM_CUTOFF` on both clocks, so a frozen cluster clock during a halt never admits a first `claim` inside the final `600` s), the RPC clock spread (item 2(b)) holds, and the Solana slot has advanced within the last `SDK_CLAIM_SLOT_STALL_MS = 30_000` ms. Every `claim` send (initial, re-signed or rebroadcast) uses `sendTransaction` with `skipPreflight: false` and `maxRetries: 0`.
4. **Initial `refund`.** Alice signs her first `refund(s_a)` from `Ready` only while `tcd + 60 <= now_lo` and `now_hi <= t2 - 900`, and from `Open` only while `t0 <= now_lo` and `now_hi <= t2 - 900` (and subject to item 9). Past `t2 - 900` she may still start an automatic `refund` only while a non-zero quorum `last_restart_slot` shows `slot + SDK_PUNISH_GRACE_SLOT_MARGIN < last_restart_slot + RESTART_PUNISH_GRACE_SLOTS` (post-restart grace, during which `punish` is rejected on chain).
5. **Broadcasting a secret is irrevocable.** Broadcasting `refund(s_a)` or `claim(s_b)` publishes the secret even if the transaction never lands. The SDK MUST append and `fsync` a write-ahead-log (WAL) record `SECRET_BROADCAST(kind)` **before** the first network send, and from then on:
   - after broadcasting `refund(s_a)`, Alice MUST NEVER sign `set_ready` for that swap, and MUST keep retrying `refund(s_a)` with fresh `recent_blockhash` values while `now_hi < t2 - SDK_REFUND_RETRY_CUTOFF` (`t2 - 120`), or while a non-zero quorum `last_restart_slot` keeps `punish` blocked (`slot + SDK_PUNISH_GRACE_SLOT_MARGIN < last_restart_slot + RESTART_PUNISH_GRACE_SLOTS`). The `t2 - 900` cutoff applies only to the **initial** broadcast;
   - after broadcasting `claim(s_b)`, Bob MUST NEVER co-sign `cancel_mutual` for that swap, and MUST keep retrying `claim(s_b)` with fresh `recent_blockhash` values while `now_hi < tcd - SDK_CLAIM_RETRY_CUTOFF` (`tcd - 120`) **and** `device_utc < tcd - 120`, and rebroadcast the identical already-signed bytes while `now_lo < tcd` and `device_utc < tcd`. The `tcd - 600` cutoff applies only to the **initial** broadcast. The `SECRET_BROADCAST(claim)` record carries `t_claim_deadline`, so a restarted process restores the deadline from the WAL; a legacy record without it still rebroadcasts identical bytes (each was signed before the re-sign cutoff) but never re-signs until a quorum view supplies `tcd`;
   - **slot stall.** Without a quorum view, the `SDK_CLAIM_SLOT_STALL_MS` stall veto on `claim` retries applies only when every source of slot progress (the quorum view, the quorum block height, and any single reachable safety-route endpoint) has shown zero movement for more than `30` s, so the outage of one RPC operator never aborts retries while the cluster still produces slots. Slot progress is liveness evidence only, never a timing input;
   - **retries are never vetoed early.** Once `SECRET_BROADCAST(kind)` is in the WAL, the party MUST NOT stop retrying because of local clock skew (item 2(c)), missing monotonic history, RPC clock spread (item 2(b)) or the unavailability of all but one RPC endpoint. It keeps re-signing with a fresh `"finalized"` `recent_blockhash` from **any** reachable RPC, and stops only when `>= 2` RPCs report a terminal `EscrowState` at `"finalized"`, or at the re-sign cutoff above;
   - **re-sign cutoff.** A `claim(s_b)` that lands at or after `tcd` fails on chain, yet still publishes `s_b` in a block, where Alice can read it while also taking the `SOL` with `refund(s_a)`. `refund(s_a)` has no on-chain `t2` upper bound: `t2` (extended by `RESTART_PUNISH_GRACE_SLOTS` during a post-restart grace) is the earliest time Bob can land `punish`, after which a later `refund(s_a)` fails on chain (the status is no longer `Ready` or `Open`), yet still publishes `s_a` and lets Bob take both sides. The SDK therefore uses `tcd` as the deadline for `claim` and `t2` as the deadline for `refund` (during a post-restart grace, the grace bound of the first sub-item applies instead). A signed transaction stays landable for `BLOCKHASH_VALID_BLOCKS = 150` blocks (about `60` s nominal, about `90` s under slow slots), so the SDK MUST NOT sign a fresh `recent_blockhash` at or after `deadline - 120`; the `120` s margin also absorbs the lag of the `"finalized"` clock behind the tip. In `[deadline - 120, deadline)` it only rebroadcasts the identical bytes it signed before the cutoff (their blockhash expires before the deadline), and it stops rebroadcasting once `now_lo` reaches the deadline. If fewer than two RPCs are reachable, the quorum clock is unknown and the SDK re-signs only while `device_utc + SDK_CLOCK_SKEW_MAX < deadline - 120`, and never when the deadline itself is unknown; the device clock only vetoes, it never extends the window;
   - a transaction is **in flight** from the moment it is signed until either it is observed in a `"finalized"` block or the `"finalized"` tip's block height (item 2) exceeds its `lastValidBlockHeight`. Nothing else ends the in-flight state: not a timeout, an RPC error or a `"confirmed"` status;
   - each party keeps at most one **kind** of escrow transaction in flight, and Alice never has `set_ready` and `refund` in flight together. Retries of the same secret-carrying instruction may overlap;
   - a party restored by seed-only recovery (Section 11) has no WAL and MUST assume its secret may already be public: a recovered Alice never signs `set_ready`, and a recovered Bob never co-signs `cancel_mutual`. Its own first `refund` or `claim` after recovery is an initial broadcast (items 2 to 4, with the fresh-timer rule of item 2).
6. **Lock.** Bob broadcasts the target-chain lock only while the swap is `Open` (never `Unfunded`) in the view of item 2, the terms match, `now_hi <= t0 - 300`, item 10 passes, and no `LOCAL_ABORTED` record exists for the swap (item 7). This applies to every direction.
7. **`cancel_mutual`.** It carries no secret, but a co-signed cancel that lands after Bob locked would strand his funds, so honest Bob co-signs only if all of the following hold:
   - he inspected the **full transaction message**: it contains exactly one `cancel_mutual` instruction for this swap's accounts, optionally `ComputeBudget` instructions, and nothing else; it uses a standard `recent_blockhash` he fetched himself per item 2; it contains no `AdvanceNonceAccount` instruction and no nonce account;
   - no lock output to `(S, V)` exists or can still appear: either he never broadcast a lock, or his lock transaction is provably dead because a conflicting spend of the same inputs back to himself has `>= max(10, target_min_conf)` confirmations according to daemon `/get_transactions` (Section 10.2 item 2 facts);
   - he has not broadcast `claim(s_b)` (item 5);
   - he appended and `fsync`ed `LOCAL_ABORTED` to his WAL **before** producing the signature. After `LOCAL_ABORTED` he never locks target funds for this swap, whether or not the cancel lands.

   Alice may co-sign at any time (the same message inspection applies to her).
8. **`set_ready`.** Alice signs `set_ready` only after `check_lock_output` (Section 10.2) passes, never after item 5 forbids it, and she applies an extra `+1..4` target-chain block jitter before signing.
9. **No refund race at `t0`.** While the swap is `Open`, `now_lo <= t_ready_deadline`, and a lock output to `(S, V)` that satisfies Section 10.2 items 3 to 5 is visible in the target-chain mempool or chain with `double_spend_seen == false`, honest Alice MUST NOT automatically sign `refund`: she waits for the confirmations and signs `set_ready`, or refunds once `now_lo > t_ready_deadline`. This rule never applies after she has broadcast `refund(s_a)` (item 5 takes precedence).
10. **Profile floors and height hint (both parties).** Before Alice signs `create_swap` or `open_swap_public`, and before Bob locks target funds, each side MUST verify on the agreed terms, with `now_hi` from item 2:
    - `t0 >= now_hi + SDK_T0_FLOOR` (`900` s); a maker acting as Bob for a `SOL -> ZEPH` taker additionally requires `t0 >= now_hi + 3_600`;
    - `target_min_conf >= tier(payout_amount)` (Section 10.3);
    - `t_ready_deadline >= t0 + max(3_600, target_min_conf * 240)`, so the lock can reach `target_min_conf` confirmations (120 s target block time, factor 2) before `set_ready` closes;
    - `claim_window >= SDK_CLAIM_WINDOW_FLOOR` (`1_800` s) and the on-chain guards of Section 5.1;
    - `tip.saturating_sub(SDK_HINT_MAX_AGE) <= zeph_height_hint <= tip`, where `tip = get_chain_tip()` of the wallet for `asset_chain_tag` (Section 10.5). A hint above the tip would hide the lock from every rescan; a hint far below it only costs scan time, and is rejected to bound that cost. Every rescan starts at `zeph_height_hint.saturating_sub(SDK_HINT_RESCAN_MARGIN)`;
    - both of the counterparty's PoKs of Section 9.4 verify against the exact context that goes into the terms.

    A party that receives terms failing any floor MUST refuse the swap; it MUST NOT "fix up" the terms.
11. **Shielded opening.** Alice signs `fund_swap_from_pool` only against an `Unfunded` state whose `terms_hash` she recomputed, and SHOULD do so early enough that the swap is `Open` before `t0 - 300`. If it is not, Bob simply does not lock (item 6), Alice refunds from `t0`, and nothing is lost.
12. **Early `close_settled_state`.** Closing the settled state before `settled_at + RETENTION` needs both auth signatures (Section 8.3) and destroys the recovery record, so a party co-signs it only if all of the following hold:
    - (a) `vault_settled == true` in the settled layout at `"finalized"` across `>= 2` RPCs (item 2 (a) and (b));
    - (b) if the party is the target-chain sweeper for this outcome (Alice on `Claimed`, Bob on `Refunded`), its `sweep_split_output` transaction (Section 10.4) is confirmed on the target chain. It MUST NOT co-sign before sweeping, in particular not while it is waiting out the `+5..30 min` sweep jitter;
    - (c) it inspected the **full transaction message**: exactly one `close_settled_state` instruction for this swap's accounts, optionally `ComputeBudget` instructions, and nothing else (never `set_ready`, `cancel_mutual` or any other escrow instruction); a standard `recent_blockhash` it fetched itself; no `AdvanceNonceAccount` instruction and no nonce account.

    A party that is not the sweeper (the `SOL` winner, or either party on `Punished` / `Cancelled`) needs only (a) and (c). Declining is always safe: after the retention period anyone can close the state.

#### 6.4.1 Refund-Eligibility Decision Table (Alice, normative summary)

This table composes items 2, 4 and 5 for an automatic `refund(s_a)`. It adds no rule: where it and the items above could be read differently, the items above govern. Every row uses the chain view of item 2 (`"finalized"`, `>= 2` RPC legs with byte-identical `EscrowState`, `now_lo` / `now_hi`). `grace_active` means a non-zero quorum `last_restart_slot` with `slot + SDK_PUNISH_GRACE_SLOT_MARGIN < last_restart_slot + RESTART_PUNISH_GRACE_SLOTS`; `grace_unknown` means the legs disagree on `LastRestartSlot`, or its account is missing, not Sysvar-owned or not exactly `8` bytes.

| Case | Normal (this process observed its own `set_ready` at `"finalized"`) | Recovered or restarted, no monotonic history, no `SECRET_BROADCAST(refund)` | `SECRET_BROADCAST(refund)` present in the WAL (retry) |
| :--- | :--- | :--- | :--- |
| From `Open` | Initial broadcast iff `t0 <= now_lo`, `now_hi <= t2 - 900`, the clock-spread veto of item 2(b) passes and item 9 does not apply | Same as normal (no timer is needed in `Open`) | Re-sign with a fresh `recent_blockhash` while `now_hi < t2 - 120`; rebroadcast the identical bytes while `now_lo < t2`; no veto of item 2(b) or 2(c) applies |
| From `Ready`, nominal window | Initial broadcast iff `tcd + 60 <= now_lo`, `now_hi <= t2 - 900`, the item 2(b) veto passes, and the in-process monotonic timer started at the own `set_ready` shows `>= claim_window + 60` s | Initial broadcast iff `tcd + 60 <= now_lo`, `now_hi <= t2 - 900`, the item 2(b) veto passes, and a **fresh** monotonic timer started at the first `"finalized"` `Ready` observation shows `>= claim_window + 60` s | As in the `Open` row: re-sign while `now_hi < t2 - 120`, rebroadcast while `now_lo < t2`; no timer, no spread veto |
| Interactive user confirmation | Never required | Required (after showing both clocks) iff `now_hi + claim_window + 60 > t2 - 900` at the first `"finalized"` `Ready` observation; recomputed on every tick and never latched | Never required |
| Past `t2 - 900`, `grace_active` | Initial broadcast allowed (the post-restart grace blocks `punish` on chain) | Initial broadcast allowed, with the fresh timer of this column still required from `Ready` | Re-sign allowed while `grace_active` holds, even at or past `t2 - 120` |
| Past `t2 - 900`, `grace_unknown` | Wait for the next observation; never latch a confirmation request | Wait for the next observation; never latch a confirmation request | Re-sign only under the `t2 - 120` bound (the grace is not assumed) |
| Past `t2 - 900`, no grace (`last_restart_slot == 0` or expired) | No automatic `refund` | No automatic `refund` | Re-sign stops at `t2 - 120`; identical-bytes rebroadcast stops when `now_lo >= t2` |

Every row also requires the one-kind-in-flight rule of item 5 (never `set_ready` and `refund` in flight together, and never `set_ready` after `SECRET_BROADCAST(refund)`), and a recovered Alice never signs `set_ready`.

### 6.5 `set_ready` Stipend Disbursement and Unpayable Account Predicate

Define two unpayable predicates:

```text
is_unpayable_bob(a) := a.executable || a.owner == Sysvar1111111111111111111111111111111111111
is_unpayable_fee_recipient(a) := a.executable || a.owner != SYSTEM_PROGRAM_ID   (unified BOND-D7)
```

`is_unpayable_fee_recipient` (`BOND-D7`) applies strictly to `deployer_fee_recipient` (Section 7.1 and Section 7.3) and NEVER to winner payouts. **Program-owned wallet note:** a `DEPLOYER_FEE_RECIPIENT` that is a program-owned account (for example a multisig vault or another program's PDA) is always unpayable under `BOND-D7`: every deployer fee is then skipped and swept to `fee_payer`, so the deployer MUST configure a System-owned wallet to be paid. SDKs check this before settlement (`quorum_fee_recipient_unpayable`) and pass the account read-only when it is unpayable. In `set_ready`:

1. `bob_claim_auth` MUST equal the stored key and MUST be passed writable **iff** `claim_stipend > 0 && !is_unpayable_bob(bob_claim_auth)`. When `claim_stipend == 0` or `is_unpayable_bob(bob_claim_auth)`, `bob_claim_auth` may be read-only.
2. `claim_stipend` is transferred from `escrow_vault_pda` to `bob_claim_auth` and `stipend_disbursed` is set to `true` **iff**:
   ```text
   claim_stipend > 0
       && !is_unpayable_bob(bob_claim_auth)
       && bob_claim_auth.lamports + claim_stipend >= rent_min(bob_claim_auth.data_len)
   ```
   Otherwise `0` lamports leave `escrow_vault_pda`, `stipend_disbursed` remains `false`, and `set_ready` still succeeds (`Open -> Ready`). The undisbursed `claim_stipend` remains in `escrow_vault_pda` and is paid out or swept at settlement (Section 7.2).

## 7. Settlement

### 7.1 Instructions and Winner

The winner of a terminal state is `bob_claim_auth` for `Claimed` and `Punished`, and `alice_refund_auth` for `Refunded` and `Cancelled`. The winner signs `settle_public` or `settle_to_pool` and chooses the destination at settlement time; both are deadline-free and may be retried until one succeeds.

- `settle_public`: `winner_amount` goes by System `Transfer` from `escrow_vault_pda` to `destination`. `destination` MUST be a writable **system-owned** account and MUST NOT be `escrow_state_pda` or `escrow_vault_pda`. A program-owned destination (for example a pool vault or a token account) is rejected: shielded settlement goes through `settle_to_pool`.
- `settle_to_pool`: the escrow invokes `parnote-pool` `transact` (`CPI_INTERFACE.md` Section 3) with `depositor = escrow_vault_pda` (signed with the vault seeds), requiring `public_in == winner_amount`, `public_out == 0` and **`has_adapter_data_hash = 0`** (`flags & 0x02 == 0`), so the instruction carries exactly 493 bytes of `transact` fields and the CPI data is 494 bytes. The pool `fee_recipient` account MUST NOT be `escrow_vault_pda` or `escrow_state_pda`. If the pool rejects (stale root, TVL cap, nullifier race), the whole transaction reverts; no secret is involved and the winner can retry or use `settle_public`.

Account rules common to both: `fee_payer` is a signer (so it can never be an escrow PDA) and is passed to the pool as `payer`, which the pool forbids from aliasing its own accounts (`PROTOCOL_POOL.md` Section 5.2.1 rule 2). `deployer_fee_recipient` MUST equal `DEPLOYER_FEE_RECIPIENT` and MUST NOT be `escrow_vault_pda` or `escrow_state_pda` (`ForbiddenAlias`, checked with the `fee_payer` alias check before any lamport moves); it MUST be passed **writable iff `status == Claimed && deployer_fee > 0 && !is_unpayable(deployer_fee_recipient)`** (Section 6.5). Its writability is never required on `Refunded`, `Punished`, or `Cancelled`, when `deployer_fee == 0`, or when `is_unpayable(deployer_fee_recipient)` is true. Any other aliasing among `destination`, `fee_payer`, `DEPLOYER_FEE_RECIPIENT`, the pool `fee_recipient` and the auth keys (none of them an escrow PDA) is permitted and conserves lamports exactly.

### 7.2 Per-Terminal-State Payout Table

`V` is the vault balance at settlement; `D` is the accumulated `griefer_dust`, so `V = vault_required - (claim_stipend if stipend_disbursed) + D`.

| Terminal state | Reached via | `stipend_disbursed` | Winner's destination receives | `DEPLOYER_FEE_RECIPIENT` receives | `fee_payer` receives | Vault after |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Claimed` | `Ready` | `true` (or `false` if skipped / `claim_stipend == 0`) | `payout_amount` | `deployer_fee` if payable (Section 7.3), else `0` | `D` + (`deployer_fee` if not payable) + (`claim_stipend` if `!stipend_disbursed`) | `0` |
| `Refunded` | `Open` | `false` | `payout_amount + deployer_fee + claim_stipend` | `0` | `D` | `0` |
| `Refunded` | `Ready` | `true` / `false` | `payout_amount + deployer_fee` + (`claim_stipend` if `!stipend_disbursed`) | `0` | `D` | `0` |
| `Punished` | `Open` | `false` | `payout_amount + deployer_fee + claim_stipend` (to Bob) | `0` | `D` | `0` |
| `Punished` | `Ready` | `true` / `false` | `payout_amount + deployer_fee` + (`claim_stipend` if `!stipend_disbursed`) (to Bob) | `0` | `D` | `0` |
| `Cancelled` | `Open` | `false` | `payout_amount + deployer_fee + claim_stipend` | `0` | `D` | `0` |
| `Cancelled` | `Ready` | `true` / `false` | `payout_amount + deployer_fee` + (`claim_stipend` if `!stipend_disbursed`) | `0` | `D` | `0` |

`deployer_fee` is success-only: it reaches `DEPLOYER_FEE_RECIPIENT` only on `Claimed`. On `Refunded` and `Cancelled` it returns to Alice; on `Punished` it goes to Bob with the rest of the vault. When `stipend_disbursed == false` on `Claimed` (for example because `bob_claim_auth` was unpayable or sub-rent in `set_ready`, Section 6.5), the undisbursed `claim_stipend` in `escrow_vault_pda` is included in the step-3 residual sweep to `fee_payer`. Lamports are conserved exactly in every row and for every aliasing of `destination`, `fee_payer` and `DEPLOYER_FEE_RECIPIENT`.

### 7.3 Payable and Rent-Exempt Fee Condition

On `Claimed` with `deployer_fee > 0`, the fee is paid to `DEPLOYER_FEE_RECIPIENT` **iff** `!is_unpayable(deployer_fee_recipient)` and `DEPLOYER_FEE_RECIPIENT.lamports() + deployer_fee >= rent_min(DEPLOYER_FEE_RECIPIENT.data_len)`, evaluated on the **live** balance at step 2 of Section 7.4 (after the winner was paid, which matters when `destination` is the fee recipient itself). Otherwise crediting it could fail with `InsufficientFundsForRent` or a runtime writability error, so the unpayable fee is swept with the residue to `fee_payer` and settlement still succeeds.

### 7.4 Zero-Dust Sweep and Shrink

Settlement executes in this order, each step on live balances: (1) pay the winner (`settle_public` transfer, or the `settle_to_pool` CPI); (2) pay the deployer fee if Section 7.3 allows; (3) transfer the **entire remaining** vault balance (`griefer_dust` plus any unpaid fee) to `fee_payer`, so `escrow_vault_pda.lamports() == 0` at the end of every settlement for every `griefer_dust >= 0`; (4) set `vault_settled`, record `settled_at = now`, and reallocate `EscrowState` down to the 220-byte settled layout (Section 8.2). Excess rent stays in the account until `close_settled_state`. A second settlement is rejected.

## 8. `EscrowState`

### 8.1 Full Layout (400 bytes, `kind = 1`)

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
| 332 | 4 | `integrator_id` (copied from `SwapTermsV3`) |
| 336 | 8 | `t_claim_deadline` (`0` until `Ready`) |
| 344 | 32 | `revealed_scalar` (zero until `Claimed` / `Refunded`) |
| 376 | 8 | `settled_at` (`0` until settled) |
| 384 | 16 | `asset_chain_tag` (copied from `SwapTermsV3`) |

Size check: `8 + 3 * 32 + 4 * 32 + 2 * 16 + 8 * 8 + 4 + 4 + 8 + 32 + 8 + 16 = 400`. Offsets `0..384` are unchanged from the 384-byte layout of the first Gate 0 freeze; `asset_chain_tag` is appended. `integrator_id` occupies the 4 bytes at offset 332 that were zero-checked reserved bytes before v2.3; every value decodes.

### 8.2 Settled Layout (220 bytes, `kind = 2`)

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
| 168 | 16 | `asset_chain_tag` |
| 184 | 32 | `counterparty_S`: `S_b` if `Claimed`, `S_a` if `Refunded`, zero otherwise |
| 216 | 4 | `integrator_id` (copied from the full layout) |

Size check: `8 + 8 + 8 + 32 + 32 + 16 + 32 + 32 + 16 + 32 + 4 = 220`. Offsets `0..168` are unchanged from the 168-byte layout of the first Gate 0 freeze; `asset_chain_tag` and `counterparty_S` are appended, and `integrator_id` is appended in v2.3 (offsets `0..216` unchanged).

The recovering party is Alice after `Claimed` (she sweeps with `s_b`) and Bob after `Refunded` (he sweeps back with `s_a`). In both cases `counterparty_S` is the public key of the revealed scalar, so recovery can check `revealed_scalar * G == counterparty_S` from the settled layout alone, and `asset_chain_tag` tells it which chain, daemon and asset the sweep belongs to. Both authority keys are kept for `getProgramAccounts` discovery (`dataSize = 220` with `memcmp` at offset 24 or 56; `dataSize = 400` with `memcmp` at offset 40 or 72 before settlement). Indexers attribute a swap to an integrator by reading `integrator_id` at offset 332 (`dataSize = 400`) or 216 (`dataSize = 220`); it is never a discovery filter for recovery.

### 8.3 `close_settled_state`

Allowed iff `vault_settled` and (`now >= settled_at + 2_592_000` or both `alice_refund_auth` and `bob_claim_auth` sign). It moves all `escrow_state_pda` lamports to `state_rent_dest = alice_refund_auth`, zeroes the data and closes the account. It makes no CPI and does not touch `escrow_vault_pda`: settlement already leaves the vault at exactly `0` lamports (Section 7.4), and the settled layout does not store `terms_hash`, so the vault signer seeds cannot be formed from it. Lamports sent to the vault PDA after settlement are therefore not recoverable through this instruction and are treated as burned `griefer_dust`. After the retention period anyone may submit it. Early closing deletes the only on-chain copy of the recovery tuple (Section 11), so the SDK co-signs it only under Section 6.4 item 12: settled at `"finalized"` on `>= 2` RPCs, the co-signer's own target-chain sweep already confirmed, and a fully inspected message.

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
v    = H_s("parnote-view-v3" || Z_uv || U_a || U_b)
V    = v * G
```

If `v == 0` (probability `2^-252`), the SDK computes `v = H_s("parnote-view-v3" || Z_uv || U_a || U_b || [ctr])` for `ctr = 0x01, 0x02, ...` and takes the first non-zero result. Each attempt appends **exactly one** counter byte to the original 111-byte preimage (`15 + 32 + 32 + 32`; the byte is replaced, never accumulated), so the retry preimage is always 112 bytes. Both parties derive the same `ctr` deterministically; it is not stored on chain.

`u_a` and `u_b` are never revealed; by CDH an observer of `(S_a, S_b, U_a, U_b, s_b)` learns nothing about `v`. Neither party can force `v = 0`. Before computing `u_self * U_counterparty`, the SDK MUST run `escrow_point_check(U_counterparty)` (a torsioned `U` would leak `u mod 8` through `v`).

### 9.4 Un-Cofactored Schnorr Proof of Knowledge (`"parnote-pok-v3"`)

During setup the parties first exchange `(S_a, U_a, alice_salt)` and `(S_b, U_b, bob_salt)`, and then each proves knowledge of the discrete logs of its two public keys, bound to the whole swap context:

```text
ctx = chain_id[16] || escrow_program_id[32] || alice_salt[16] || bob_salt[16] || S_a[32] || S_b[32] || U_a[32] || U_b[32]     (208 bytes)
c   = H_s("parnote-pok-v3" || role[1] || ctx || K[32])                                                                       (255-byte preimage)
valid  iff  escrow_point_check(P) && escrow_point_check(K) && 1 <= z <= l - 1 && z * G == K + c * P
```

- `role` selects the proven key `P` from `ctx`: `0x01` Alice spend (`P = S_a`), `0x02` Alice view-ECDH (`P = U_a`), `0x03` Bob spend (`P = S_b`), `0x04` Bob view-ECDH (`P = U_b`). Any other role byte is invalid.
- `chain_id`: the 16-byte `asset_chain_tag` of the swap. `escrow_program_id`, both salts and all four keys are exactly the values that go into `SwapTermsV3`.
- Binding the program ID, the salts and the counterparty's keys means a proof is valid for one swap only: it cannot be replayed into another deployment, another swap between the same parties, or a key set in which the counterparty's keys were substituted after seeing the proof.
- The prover picks a uniformly random secret nonce `k` per proof, `K = k * G`, `z = k + c * x mod l`. The verifier MUST NOT use the cofactored equation `8z * G == 8(K + c * P)`, which accepts torsion components.
- Each party MUST verify both of the counterparty's proofs before signing `create_swap` / `open_swap_public` or locking target funds (Section 6.4 item 10).

### 9.5 Target-Chain Address and Key Checks

The lock address is the CryptoNote **standard** address `(prefix, S, V)` with `S = S_a + S_b` (Zephyr mainnet prefix `0x6241d18c0`, also used by regtest wallets). Because both shares are prime-order, `S = ((s_a + s_b) mod l) * G` whether or not `s_a + s_b >= l`; KS1 and KS2 verified both cases byte for byte on Solana and in `wallet2`. The Zephyr `generate_from_keys` RPC does **not** check keys against the address, so before creating any ephemeral wallet the SDK MUST check `s * G == S` (full-key sweep only), `v * G == V`, and that the address decodes to exactly `(prefix, S, V)`.

## 10. Target-Chain Lock Verification (Zephyr)

### 10.1 Lock

Bob pays exactly one output of at least `target_amount` to `(S, V)` with wire asset `"ZPH"` (exact, case-sensitive; `ZephAsset::Zph -> "ZPH"`) and `unlock_time == 0`, from any of his accounts. Scanning, verification and sweeping are delegated to `wallet2` (view-only ephemeral instance to verify, full-key ephemeral instance to sweep), which handles `tx_extra` tag `0x04` (`additional_tx_pub_keys`) correctly.

### 10.2 `check_lock_output` (all conditions MUST hold; fail closed)

1. Open a **fresh** ephemeral view-only `wallet2` (`generate_from_keys` with `viewkey = v` only, `restore_height = zeph_height_hint.saturating_sub(10)`) after the Section 9.5 address check.
2. **Chain facts come from the daemon**, never from a reused view-only `wallet2` (after a reorg it keeps reporting stale `confirmations`, `unlocked` and `block_height`): query daemon `/get_transactions` for the lock `tx_hash` and require `in_pool == Some(false)`, `double_spend_seen == Some(false)`, `block_height > 0` and daemon `confirmations >= target_min_conf`. A missing field rejects.
3. From the raw transaction: `unlock_time == 0`; exactly one `vout` whose output key equals the detected output's public key; that output's `tagged_key.asset_type == "ZPH"`; and `outputs_to_split_in_tx == 1` (exactly one output to the split address in this transaction).
4. From `wallet2` for that output: `asset_type == "ZPH"`, `amount >= target_amount`, `subaddr_index == (0, 0)`, `frozen == false`, wallet `unlocked == true`. (`spent` is always `false` for a view-only wallet, which cannot compute key images; `spent == false` is therefore **not** evidence that the output is unspent and carries no security meaning. Replay protection comes from item 5, not from `spent`.)
5. Bind the verified `tx_hash` and output key; the per-swap salts make `(S, V)` single-use, so a previously swept output to the same address cannot be replayed.
6. Any custom `tx_extra` parsing MUST be bounds-checked and non-panicking, MUST consume `0x00` padding runs and flag padding followed by further tags, MUST check `32 * n` lengths for `0x04`, and MUST decode `varint`s as canonical LEB128 (reject overlong encodings and 10th-byte overflow). A custom Rust scanner that replaces `wallet2` in Phase 2 or 3 MUST also pass an adversarial test whose split output's ephemeral key appears only in `0x04[i]` (with a dummy `0x01`).

### 10.3 Confirmations and Reorg Exposure

Consensus accepts non-zero `unlock_time`, and a shadow-mining attacker keeps the coinbase rewards, so security after `set_ready` rests on confirmation depth. `target_min_conf` MUST be at least `tier(payout_amount)`, with these exact bands in lamports (`1 SOL = 1_000_000_000`):

| `payout_amount` | `tier` (minimum `target_min_conf`) |
| :--- | ---: |
| `<= 0.5 SOL` | 10 |
| `> 0.5 SOL` and `< 2 SOL` | 15 |
| `[2 SOL, 10 SOL)` | 30 |
| `[10 SOL, 25 SOL]` | 60 |
| `> 25 SOL` | 90 |

Both parties check the tier before committing (Section 6.4 item 10). Makers additionally enforce a global reorg-exposure cap on aggregate unconfirmed / sub-60-confirmation volume across all open swaps (example `15 SOL`) and use soft `SOL` buckets (`0.5 / 1 / 2 / 5 / 10 / 25 SOL`). Sweep jitter is in Section 10.4.

### 10.4 Sweep

`sweep_split_output` opens an ephemeral full-key `wallet2` (`generate_from_keys` with `spendkey = le_hex((s_a + s_b) mod l)` and `viewkey = v`) after the Section 9.5 checks, runs `sweep_all` for the swap asset, and requires a zero remaining balance and a confirmed receipt at the destination.

**Sweep jitter (Makers and Takers):** every automatic sweep, by either role and in either direction (claim sweep by Alice, sweep-back by Bob), is delayed by a uniformly random `+5..30 min` after the revealed scalar is final on Solana, so sweeps cannot be linked to the Solana transaction by timing. The jitter is skipped only when waiting would cross a safety deadline; there is none on the target chain once the scalar is revealed, so in practice it always applies. A user may sweep manually at any time. A persisted sweep `not_before` more than the maximum jitter (`30 min`) ahead of the device clock can only come from a backward device-clock jump; the SDK then re-plans the sweep (durably) from the current clock instead of parking it.

### 10.5 Wallet Abstraction

The SDK exposes the 7-method `CryptoNoteChainWallet` trait: `get_chain_tip`, `is_chain_paused`, `get_receive_address`, `estimate_fee`, `send_to_split_address`, `check_lock_output`, `sweep_split_output`. One implementation exists per `asset_chain_tag`; the tag stored in `EscrowState` (both layouts) selects it.

### 10.6 Verification Status

Live with stock `wallet2` (KS2): claim and refund sweeps for `s_a + s_b < l` and `>= l`, fresh-process seed-only recovery for both roles, `unlock_time` rejection, `0x04` locks, torsion burn demonstration, split-output rejection, mempool-only rejection and reorg rejection via daemon facts. Live `ZPH -> ZSD` / `ZPH -> ZRS` conversion is **NOT LIVE-VERIFIED** (needs an oracle-signed pricing record); asset enforcement is proven at the parser layer and live against a real non-`ZPH` output. Stock `zephyrd --regtest` cannot be used for `ZPH` devnets (KS2 Finding 1); see the Phase 3 devnet note in the Gate 0 sign-off.

## 11. Seed-Only Recovery

A party that lost its device recovers from its seed alone:

1. Derive candidate `alice_refund_auth` / `bob_claim_auth` keys across the BIP-44 gap limit and query `getProgramAccounts` on the escrow program (Section 8.2 filters: `dataSize = 400` with `memcmp` at 40 or 72, `dataSize = 220` with `memcmp` at 24 or 56). The matching offset tells the party its role.
2. Read the recovery tuple from `EscrowState`:
   - full layout (before settlement): `asset_chain_tag`, own salt, `S_a`, `S_b`, `U_a`, `U_b`, `zeph_height_hint`, `status`, `revealed_scalar`;
   - settled layout: `asset_chain_tag`, `recovery_salt` (own salt), `counterparty_U`, `counterparty_S`, `zeph_height_hint`, `status`, `revealed_scalar`.
3. Select the chain: `asset_chain_tag` MUST be a tag the SDK supports, and it alone selects the daemon, the `CryptoNoteChainWallet` implementation and the asset to sweep. An unknown tag aborts; the SDK never guesses a chain.
4. Dispatch on `(role, status)`. Only two combinations lead to a target-chain sweep, and they are exactly the ones in which `revealed_scalar != 0` is the counterparty's secret:
   - **(Alice, `Claimed`)** and **(Bob, `Refunded`)**: the party is the target-chain sweeper. Continue with step 5.
   - **Live states (`Open`, `Ready`)**: nothing has been revealed (`revealed_scalar == 0`); there is no sweep. The party recomputes its own keys, checks that its stored key equals `S_self`, and continues with the Solana transitions of Section 6 under the recovered-party rules of Section 6.4 (items 2 and 5): Alice may `refund` in its window and never signs `set_ready`; Bob may `claim` (after `check_lock_output` on his own lock) or `punish` from `t2`, and never co-signs `cancel_mutual`. For that `check_lock_output`, Bob takes `target_amount` and `target_min_conf` from `SwapTermsV3` (his local WAL, the maker quote record, or the archival `open_swap_public` / `create_swap` transaction calldata), because the 400-byte on-chain `EscrowState` stores `terms_hash` rather than those target-chain fields.
   - **`SOL`-winner states** ((Bob, `Claimed`), (Alice, `Refunded`), (Bob, `Punished`), (Alice, `Cancelled`)): the party settles with `settle_public` or `settle_to_pool` if the vault is not yet settled (deadline-free). It has nothing to sweep with a revealed scalar; on `Refunded` Alice's own `s_a` is the revealed value.
   - **Remaining combinations** ((Alice, `Punished`), (Bob, `Cancelled`)): no on-chain action. `revealed_scalar == 0`, so the SDK MUST NOT attempt the sweep branch.
5. Sweep branch, for (Alice, `Claimed`) and (Bob, `Refunded`) only. Recompute `s_self`, `u_self` (Section 9.2) and `S_self = s_self * G`. Run `escrow_point_check` on `counterparty_U` and `counterparty_S`; require `revealed != 0`, `revealed < l` and **`revealed * G == counterparty_S`**; apply the rogue-key rule to `(S_self, counterparty_S)`. In the full layout the party additionally checks that its own stored key equals `S_self`. Then recompute `v` (Section 9.3), `S = S_self + counterparty_S` and `V`, check the address (Section 9.5), scan from `zeph_height_hint.saturating_sub(10)` and sweep with `s = (s_self + revealed) mod l` (Section 10.4).
6. A recovered party has no WAL and follows Section 6.4 item 5 (last bullet). An `Unfunded` state needs no recovery: no funds were ever in it, and anyone can `close_unfunded` from `t0`.

The 30-day retention of the settled layout is what makes step 2 possible after the counterparty has already settled; TLC shows that closing the state at settlement strands a crashed party's target-chain funds (`model/mutations/mut_no_retention.cfg`). A party that recovers later than `settled_at + 30 days` may find the state closed (assumption A5, Section 13.1).

### 11.1 Recovery Input Matrix

What a party can do from its **seed plus the live or settled on-chain `EscrowState` alone** (`400 B` full or `220 B` settled layout, read through the quorum of Section 6.4 item 2), and what additionally needs the `308 B` `SwapTermsV3` from the local WAL, the maker quote record, or archival `open_swap_public` / `create_swap` transaction calldata:

| Party and state | Seed + on-chain account alone | Additionally needs `SwapTermsV3` |
| :--- | :--- | :--- |
| (Alice, `Claimed`) target-chain sweep | Complete: `alice_salt` (or `recovery_salt`), `S_b` / `counterparty_S`, `U_b` / `counterparty_U`, `revealed_scalar = s_b`, `zeph_height_hint` and `asset_chain_tag` rebuild `(S, V)`, `v` and the sweep key (step 5) | Nothing |
| (Bob, `Refunded`) target-chain sweep | Complete: `bob_salt` (or `recovery_salt`), `S_a` / `counterparty_S`, `U_a` / `counterparty_U`, `revealed_scalar = s_a`, `zeph_height_hint` and `asset_chain_tag` (step 5) | Nothing |
| `SOL` settlement of any terminal state (`settle_public`, `settle_to_pool`) | Complete: the program computes `winner_amount` from the stored layout; the winner signs with its derived authority key | Nothing |
| `close_settled_state` after `settled_at + RETENTION` | Complete | Nothing |
| (Alice, `Open` or `Ready`): `refund(s_a)` | Complete: `s_a` from `seed_A` and `alice_salt`; the windows use stored `t0`, `t_claim_deadline` and `t2` | Nothing |
| (Bob, `Ready`): `claim(s_b)`; (Bob, `Open` or `Ready`): `punish` from `t2` | Complete for the Solana transition: `s_b` from `seed_B` and `bob_salt`; stored `t_claim_deadline` and `t2` | Nothing for the transition itself |
| (Bob, `Open` or `Ready`): `check_lock_output` on his own lock before `claim` | Partial: `(S, V)` and `zeph_height_hint` only | `target_amount` and `target_min_conf` (the `400 B` layout stores `terms_hash`, not these target-chain fields) |
| (Bob, `Open`): first target-chain lock after recovery | Never: a recovered Bob without a WAL record of his lock does not lock (item 6 requires the agreed terms) | Not applicable |
| (Alice, `Open`): `set_ready` after recovery | Never: a recovered Alice never signs `set_ready` (Section 6.4 item 5) | Not applicable |
| (Alice, `Punished`), (Bob, `Cancelled`) | No on-chain action and no sweep | Nothing |

The archival calldata is not guaranteed: RPC operators prune transaction history, so a recovering Bob in a live state SHOULD keep `SwapTermsV3` in a second backup (for example the maker quote record) and otherwise waits for the counterparty's terminal transition, which never requires those fields.

## 12. Instruction Encoding

Discriminator is the first data byte. Custom error codes are implementation-defined (Phase 2) and not part of this frozen interface.

| Disc | Instruction | Data after the discriminator | Accounts (in order) |
| :--- | :--- | :--- | :--- |
| `0x00` | `open_swap_public` | `SwapTermsV3` (308 B) | `payer` (w, s), `escrow_state` (w), `escrow_vault` (w), System program |
| `0x01` | `set_ready` | none | `escrow_state` (w), `alice_refund_auth` (s), `escrow_vault` (w), `bob_claim_auth` (w required iff `claim_stipend > 0 && !is_unpayable(bob_claim_auth)`), System program |
| `0x02` | `claim` | `s_b` (32 B LE) | `escrow_state` (w), `bob_claim_auth` (s) |
| `0x03` | `refund` | `s_a` (32 B LE) | `escrow_state` (w), `alice_refund_auth` (s) |
| `0x04` | `punish` | none | `escrow_state` (w), `bob_claim_auth` (s) |
| `0x05` | `cancel_mutual` | none | `escrow_state` (w), `alice_refund_auth` (s), `bob_claim_auth` (s) |
| `0x06` | `settle_public` | none | `escrow_state` (w), winner auth (s), `escrow_vault` (w), `destination` (w), `deployer_fee_recipient` (w required iff `status == Claimed && deployer_fee > 0 && !is_unpayable(deployer_fee_recipient)`), `fee_payer` (w, s), System program |
| `0x07` | `settle_to_pool` | `transact` fields of `PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to 493 (exactly 493 B; `flags & 0x02` MUST be `0`) | `escrow_state` (w), winner auth (s), `escrow_vault` (w), `deployer_fee_recipient` (w required iff `status == Claimed && deployer_fee > 0 && !is_unpayable(deployer_fee_recipient)`), `fee_payer` (w, s), System program, `parnote-pool` program, then the pool's `pool_state` (w), `root_history` (w), `pool_vault` (w), `nf_0` (w), `nf_1` (w), `fee_recipient` (w) |
| `0x08` | `close_settled_state` | none | `escrow_state` (w), `alice_refund_auth` (w; signer for early close), `bob_claim_auth` (signer for early close) |
| `0x09` | `create_swap` | `SwapTermsV3` (308 B) | `payer` (w, s), `escrow_state` (w), System program |
| `0x0a` | `fund_swap_from_pool` | `transact` fields of `PROTOCOL_POOL.md` Section 5.2.2 bytes 1 to 493 (exactly 493 B; the escrow sets `flags \|= 0x02` and appends `terms_hash`) | `payer` (w, s), `escrow_state` (w), `escrow_vault` (w), System program, `parnote-pool` program, then the pool's `pool_state` (w), `root_history` (w), `pool_vault` (w), `nf_0` (w), `nf_1` (w), `fee_recipient` (w) |
| `0x0b` | `close_unfunded` | none | `escrow_state` (w), `escrow_vault` (w), `state_rent_dest` (w; MUST equal the stored `alice_refund_auth`), System program |

Discriminators `0x01` to `0x08` are unchanged from the first Gate 0 freeze; `0x00` is now `open_swap_public` (the former `open_swap` no longer exists) and `0x09` to `0x0b` are new.

`deployer_fee_recipient` MUST equal `DEPLOYER_FEE_RECIPIENT`; `bob_claim_auth` in `set_ready` and the auth accounts everywhere MUST equal the stored keys. `alice_refund_auth` and `bob_claim_auth` are not accounts of `create_swap`, `open_swap_public` or `fund_swap_from_pool`; they appear only inside the terms.

- In `settle_to_pool` the escrow passes `payer = fee_payer`, `depositor = escrow_vault` (signed), `recipient = fee_payer` (unused, `public_out == 0`) to the pool; the CPI data is `0x01` followed by the 493 supplied bytes (494 B).
- In `fund_swap_from_pool` the escrow passes `payer = payer`, `depositor = payer` (unused, `public_in == 0`), `recipient = escrow_vault` (signed) to the pool; the CPI data is `0x01`, the 493 supplied bytes with bit 1 of `flags` set, then `terms_hash` (526 B). The prover computes `ext_hash` with `flags | 0x02`, `recipient = escrow_vault_pda` and `adapter_data_hash = terms_hash`.
- Transaction sizes are budgeted in `CPI_INTERFACE.md` Section 7.

## 13. Verification Obligations

| ID | Invariant | Section | Verified by (phase) |
| :--- | :--- | :--- | :--- |
| E-1 | `claim` unreachable in `Open`; `!(can_claim && can_refund)`; `!(can_claim && can_punish)` for all `now: i64`, `slot: u64`, `last_restart_slot: u64`; no swap edge in `Unfunded`; post-restart anti-deadlock during `RESTART_PUNISH_GRACE_SLOTS`. The pre-v2.3 `!(can_refund && can_punish)` is intentionally not an obligation (Section 6.3) | 6.3 | Kani `kani_escrow_disjoint_windows_and_monotonicity`, `kani_escrow_post_restart_anti_deadlock_and_safety` (2); `ref-state-machine`; TLC `WindowsDisjoint` |
| E-2 | Terminal states absorbing; `revealed_scalar` write-once | 6.1 | Kani (2); `ref-state-machine`; TLC `RevealedConsistent` |
| E-3 | `Ready` refund window `>= 86_400` s and SDK signing window `>= 85_440` s for every accepted parameter set | 5.1 | `ref-state-machine`; TLC `RefundWindowNonEmpty`, `AliceExits` |
| E-4 | Every non-terminal state has an honest (non-`punish`) exit before `t2`; vault `>= payout_amount >= rent_min_0` after `set_ready`; vault `== 0` after settlement for every `griefer_dust`; no double settlement; close iff `vault_settled && (now >= settled_at + 2_592_000 \|\| cosigned)` | 7, 8.3 | Kani `kani_escrow_no_deadlock_and_zero_dust_sweep` (2); `ref-state-machine` |
| E-5 | `check_ed25519_scalar(s)` accepts iff `1 <= u256_le(s) <= l - 1` | 4.3 | Kani `kani_ed25519_scalar_canonical` (2); vectors `ed25519_scalar_check.*` |
| E-6 | Point check rejects identity, all 7 `E[8]` points, mixed order, `y >= p`, `-0`; `S_a == +-S_b` rejected | 4.1, 4.2 | `LiteSVM` torsion matrix (2); vectors `ed25519_point_check.*`, `ed25519_rogue` |
| E-7 | 1-lamport pre-funding of `escrow_state_pda`, dust on `escrow_vault_pda`, front-run `create_swap` before `open_swap_public`, unpayable/sub-rent `bob_claim_auth`, and zero-lamport/sub-rent/unpayable `DEPLOYER_FEE_RECIPIENT` never block a swap or settlement; a read-only `DEPLOYER_FEE_RECIPIENT` never blocks non-`Claimed`, zero-fee, or unpayable settlements | 5.3, 5.5, 6.5, 7.1, 7.3, 7.4 | `LiteSVM` (2); `ref-state-machine`; Kani (2) |
| E-8 | No double theft; no ransom deadlock; crash and seed recovery safe; safe under dropped honest broadcasts given the irrevocable-retry rule | 6, 11 | TLC (Gate 0), Section 13.1; seed-only phone-loss test (2) |
| E-9 | Vault lamports counted towards `vault_required` never exist without an `EscrowState` for the same terms: funding happens only inside `open_swap_public` or `fund_swap_from_pool`; `fund_swap_from_pool` only in `Unfunded` and `now < t0`; `close_unfunded` only in `Unfunded` and `now >= t0`, leaving the vault at `0` | 5.4, 5.5 | `ref-state-machine` `unfunded_lifecycle`, `lamport_conservation_and_zero_vault`; TLC `FundingConsistent`; `LiteSVM` instruction-ripping test (2) |
| E-10 | Escrow account aliasing: `destination`, `fee_payer`, `deployer_fee_recipient` and the pool `fee_recipient` never equal `escrow_vault_pda` / `escrow_state_pda`; `settle_public` destination is system-owned; `settle_to_pool` has `has_adapter_data_hash = 0`; exact conservation under every permitted aliasing | 7.1, 12 | `ref-state-machine` `settlement_account_aliasing`, `lamport_conservation_and_zero_vault`; Kani `kani_escrow_no_deadlock_unfunded_and_zero_dust_sweep` with `deployer_fee_recipient` ranging over every account index (mutant `M35`) (2) |
| E-11 | `EscrowState` layouts are gap-free and exactly `400 B` / `220 B`; settled layout carries `asset_chain_tag`, `integrator_id` and `counterparty_S` with `revealed * G == counterparty_S` | 8, 11 | `ref-state-machine` `escrow_state_layouts`; seed-only phone-loss test (2) |

### 13.1 Scope of the TLA+ Proof: Assumptions and Residual Risks

The TLC result (E-8) holds under the following assumptions. Each one is either enforced by a normative SDK rule or is a stated residual risk; none is hidden.

| ID | Assumption | Where it lives in the model | Backed by | Residual risk if violated |
| :--- | :--- | :--- | :--- | :--- |
| A1 | An honest broadcast transaction lands before its blockhash expires | `Tick` guard, positive configurations with `UnlandedBroadcast = FALSE` | none (network liveness) | covered by A1u |
| A1u | Honest transactions may be dropped any number of times, but censorship is not sustained to the end of the on-chain window: the last retry of `refund(s_a)` before `t2` (or post-restart grace expiry) and of `claim(s_b)` before `tcd` lands | `Tick` guard, `escrow_two_chain_unlanded.cfg` | Section 6.4 item 5 (irrevocable retry); `MIN_REFUND_WINDOW = 86_400` s and `MIN_CLAIM_WINDOW = 1_200` s give the retries room | An adversary that censors one party's transactions on Solana for the whole remaining window (up to `t2` / grace expiry, or up to `tcd`) after the secret is public can take both sides. Not preventable by any protocol rule; mitigated by long windows and multiple RPC / relay paths |
| A2 | An honest Alice who crashed is back (seed-only recovery) by `t2 - 900` | `Tick` guard | user obligation; profiles with `t2` of 72 h or 7 d | Alice offline past `t2` loses the `SOL` to `punish` (by design: this is what protects Bob from a ransom) |
| A3 | No target-chain reorg of depth `>= target_min_conf` | guard `zConf < K` in `BobReorg` | Section 10.3 tiers and the maker global exposure cap | A deeper reorg after `set_ready` lets Bob double-spend the lock; economic bound only |
| A4 | Honest Alice signs `refund` no later than `t2 - 900` | `Tick` guard | Section 6.4 item 4 | as A2 |
| A5 | A party that needs seed-only recovery performs it within `RETENTION` (30 days) of settlement | `stateAlive` never expires in the model (unless `NoRetention`) | Section 8.3; `mut_no_retention.cfg` shows the failure when retention is `0` | Recovery after the state was closed cannot read the salt and revealed scalar; target-chain funds of that party are stranded |
| A6 | Honest parties read the true chain time and `EscrowState` | honest guards use the exact `now` and `esc` | Section 6.4 item 2 (`"finalized"`, `>= 2` independent RPCs, local clock guard) | All queried RPC endpoints collude **and** the device clock is wrong by more than 120 s in the same direction; or a `"finalized"` block is rolled back |
| A7 | The WAL survives between a secret broadcast and its landing | guard in `AliceCrash` / `BobCrash`, unlanded configuration only | Section 6.4 item 5 (`fsync` before send) | Device loss in exactly that interval, combined with dropped transactions (A1u) for the rest of the window: a recovered party cannot know its secret is public. Recovered Alice never signs `set_ready`, which removes her exposure in `Open`; the remaining exposure is the conjunction of device loss and sustained dropping |
| A8 | Solana makes progress and its `Clock` tracks real time to within the SDK cutoffs, apart from halts that end in a cluster restart | not modelled (time is a single global tick) | `MIN_REFUND_WINDOW = 86_400` s; `RESTART_PUNISH_GRACE_SLOTS = 216_000` after a restart; Section 6.4 items 3 to 5 (both-clock cutoffs, slot-stall veto, `LastRestartSlot` in the atomic view) | **Residual (v2.3): prolonged non-restart degradation.** A long stall, extreme slot slowdown or `Clock` drift that does **not** end in a cluster restart leaves `last_restart_slot` unchanged, so no `punish` grace is granted: if the degradation outlasts the `86_400` s refund window, an honest Alice may be unable to land `refund(s_a)` before `t2` and Bob's `punish` becomes valid when the `Clock` passes `t2`. Mitigated only by the 24 h window, the SDK stall and cutoff vetoes, and the long policy `t2` defaults (72 h / 7 d) |

Abstractions of the model that are not assumptions about the environment: one swap and at most one crash per honest party; time in 300 s ticks with SDK cutoffs rounded up; lamport amounts, fees, dust and rent are abstracted away (they are covered by `ref-state-machine`); `create_swap` is the initial state and funding (`fund_swap_from_pool` or `open_swap_public`) is one atomic step; `cancel_mutual` is one atomic step, which is sound only because of Section 6.4 item 7 (message inspection, `LOCAL_ABORTED` before co-signing, no durable nonce); the target chain is a single lock transaction with a confirmation counter and reorgs below `K`.

## 14. Test Vectors

`vectors/v3_test_vectors.json` families covering this document: `terms_hash` (absolute vs relative timelock encoding, PDAs, fees, the normative SDK profile floors and the `fund_swap_from_pool` `ext_hash` binding), `open_swap_guards` (the window guards of `create_swap` / `open_swap_public`, including the `86_400` s refund floor), `conf_tier` (band edges), `ready_deadline_floor`, `deployer_fee`, `pok` (context-bound transcript, rebinding negatives, and a torsioned negative that a cofactored verifier would accept), `ed25519_split` (`ks1-split-nowrap`, `ks1-split-wrap`, `v3-nowrap`, `v3-wrap` with `(s, S)`, `(u, U)`, `Z_uv`, `v`), `ed25519_rogue`, `ed25519_point_check`, `ed25519_scalar_check`.
