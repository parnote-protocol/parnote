# Parnote v3: `parnote-cpi` Interface Specification

- **Status:** FROZEN (Gate 0, audit remediation revision 3)
- **License:** CC0-1.0
- **Crate:** `programs/parnote-cpi` (`MIT OR Apache-2.0`, zero dependencies beyond the Solana program ABI types)

## 1. Scope

`parnote-cpi` is the only supported way for another on-chain program (an "adapter", such as `parnote-escrow-ed25519`) to call `parnote-pool` `transact`. It contains no logic that the pool trusts: the pool re-derives and re-checks everything (`PROTOCOL_POOL.md` Section 5.2.3). This document fixes the types and rules adapters MUST follow.

## 2. Contents of the Crate

| Item | Purpose |
| :--- | :--- |
| `POOL_PROGRAM_ID` | The pinned `parnote-pool` program ID (set at Phase 5 deployment) |
| `TransactArgs` | Owned struct mirroring `PROTOCOL_POOL.md` Section 5.2.2 (`proof[128]`, `root`, `nf_0`, `nf_1`, `cm_0`, `cm_1`, `public_in`, `public_out`, `fee`, `root_index`, `flags`, `ct_0[89]`, `ct_1[89]`, `adapter_data_hash: Option<[u8; 32]>`) |
| `TransactArgs::encode` | Byte-exact instruction data (494 or 526 bytes) with discriminator `0x01` |
| `TransactAccounts` | The 10 account metas in the order of `PROTOCOL_POOL.md` Section 5.2.1 |
| `ext_hash(program_id, &TransactArgs, depositor, recipient, fee_recipient)` | The `PROTOCOL_POOL.md` Section 6 formula, for off-chain proof construction and adapter self-checks |
| `pack_amounts` / `unpack_amounts` | `PROTOCOL_POOL.md` Section 7.1 |
| `parse_return_data` | Parses the 40-byte `(leaf_idx, new_root)` return data |
| `invoke_transact` / `invoke_transact_signed` | Thin wrappers around `invoke` / `invoke_signed` |
| `recipient_signer_required(flags, public_out)` | `public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0)` (`PROTOCOL_POOL.md` Section 5.2.1 rule 4) |

The crate MUST compile for both SBPF (`programs/*`) and host targets with no heap allocation on the SBPF path.

## 3. Invoking `transact` via CPI

1. The adapter passes the 10 accounts in the frozen order. The pool program account and the System program MUST be present in the outer instruction.
2. **Depositor PDA:** when an adapter deposits lamports it controls (for example `settle_to_pool`), the depositor is a **system-owned, zero-data PDA of the adapter**, marked signer through `invoke_transact_signed` with the adapter's seeds. The pool performs the System `Transfer` from that PDA; the signer privilege propagates through the nested CPI. The CPI depth is adapter (1) to pool (2) to System (3).
3. **Binding:** because `ext_hash` binds `depositor.key` when `public_in > 0`, a proof prepared for a deposit from an adapter PDA cannot be replayed from any other account, and vice versa.
4. **Withdrawal into an adapter (CPI only, never a top-level instruction pair):** an adapter that needs pool funds MUST invoke `transact` itself, through `invoke_transact_signed`, with `public_out > 0`, `recipient` set to its own vault PDA **marked signer with the vault seeds**, `flags | FLAG_HAS_ADAPTER_DATA_HASH`, and an `adapter_data_hash` that commits to the adapter state consuming the funds. The pool rejects such a withdrawal unless `recipient` signed (`PROTOCOL_POOL.md` Section 5.2.1 rule 4), so the withdrawal and the adapter's state transition are one atomic instruction.
   - The 2-instruction pattern "top-level `transact` with `recipient = adapter vault`, then an adapter instruction" is **FORBIDDEN**. Its `transact` can be ripped out and landed alone, stranding the lamports in a vault with no adapter state (vault bricking), and the pair does not fit a Tx v0 packet together with the adapter's own data.
   - `parnote-escrow-ed25519` uses the 2-transaction opening `create_swap` then `fund_swap_from_pool` (`ESCROW_ED25519.md` Section 5.4): the second transaction performs the CPI with `adapter_data_hash = terms_hash` and `recipient = escrow_vault_pda`.
   - An SDK MUST NOT produce a proof with `flags & 0x02 == 0` whose recipient is an adapter-controlled account.
5. **Fee recipient:** adapters that relay proofs through a dedicated relayer SHOULD set `bind_fee_recipient = 1`. Open searcher bounties use `bind_fee_recipient = 0`. An adapter MUST reject a pool `fee_recipient` equal to any account it owns or signs for (its vault and state PDAs), whatever the `fee` amount.
   - **Sponsored adapter setup:** when a third-party relayer pays rent for an adapter state that the same proof later funds (for example `create_swap` before `fund_swap_from_pool`, where the rent returns to `state_rent_dest = alice_refund_auth` and not to the relayer), the relayer MUST hold the valid funding proof upfront, the proof MUST set `bind_fee_recipient = 1` with the relayer as `fee_recipient` and `fee >= state_rent + 2 * rent_min_0 + gas`, and the relayer MUST submit `[create_swap, fund_swap_from_pool]` as an atomic bundle (for example a Jito bundle). Otherwise the requester can grief the relayer's rent through `close_unfunded` (`ESCROW_ED25519.md` Section 5.4).
6. **Adapter data:** `has_adapter_data_hash = 1` binds 32 adapter-defined bytes into the proof. `parnote-escrow-ed25519` v3 sets it to `1` with `adapter_data_hash = terms_hash` in `fund_swap_from_pool` and pins it to `0` in `settle_to_pool` (a deposit needs no recipient binding). The adapter, not the caller, appends the hash to the CPI data, so a caller cannot substitute another value.
7. **Payer:** the account an adapter passes as the pool `payer` MUST be a signer of the outer transaction and MUST NOT be a pool account (`PROTOCOL_POOL.md` Section 5.2.1 rule 2).

## 4. Return Data

After a successful CPI the adapter MAY read return data with `sol_get_return_data`. It MUST check that the returning program ID equals `POOL_PROGRAM_ID` and that the length is exactly 40 bytes before using `(leaf_idx, new_root)`.

## 5. Atomicity Rule for Secrets

A failing CPI aborts the entire transaction, and a failed Solana transaction still publishes its instruction data. Therefore an adapter MUST NOT place a secret (for example a swap scalar) in any transaction that also performs a `transact` CPI whose success depends on mutable pool state (stale root, TVL cap, nullifier race). `parnote-escrow-ed25519` satisfies this by decoupling the 2-account `claim(s_b)` / `refund(s_a)` from the deadline-free `settle_to_pool` (`ESCROW_ED25519.md` Section 6). `fund_swap_from_pool` carries no secret, so a failed CPI there costs only a retry.

## 6. Event Parity

Mirrors reconstruct pool events from `transact` instruction data. An adapter-initiated `transact` appears in `meta.innerInstructions`; mirrors MUST parse both locations so that the recomputed sync accumulator matches `PoolState.sync_accumulator` (`PROTOCOL_POOL.md` Section 11).

## 7. Limits

- Compute: the full adapter plus pool path MUST fit `280,000 CU` (Phase 2 `LiteSVM` gate).
- Size (Tx v0 with the frozen global address lookup table holding the System program, the `parnote-pool` program, `pool_state`, `root_history`, `pool_vault` and `DEPLOYER_FEE_RECIPIENT`; Tx v1, `4,096 B`, is also supported):

  | Transaction | Signers | Derived size (no `ComputeBudget` instructions) | Limit |
  | :--- | :--- | ---: | :--- |
  | `create_swap` (304 B of terms) | `payer` | `544 B` | MUST be `<= 920 B` |
  | `open_swap_public` (304 B of terms) | `payer` | `577 B` | MUST be `<= 920 B` |
  | `fund_swap_from_pool` (493 B of `transact` fields) | `payer` | `876 B` | budget `899 B`, MUST be `<= 920 B` |
  | `settle_to_pool` (493 B, `has_adapter_data_hash = 0`), winner auth is also `fee_payer` | 1 | `879 B` | budget `899 B`, MUST be `<= 920 B` |
  | `settle_to_pool`, separate `fee_payer` | 2 | `975 B` | budget `995 B`, MUST be `<= 1,232 B` |

  Derivation of a row: `1 + 64 * signers` (signatures) `+ 1` (version) `+ 3` (header) `+ 1 + 32 * static_keys + 32` (keys, blockhash) `+ 1 + (1 + 1 + accounts + 2 + data_len)` (one instruction) `+ 1 + 32 + 2 + lookups` (one table). The `920 B` limit and the `899 B` budget (the transaction size KS1 measured for its composite spike) apply to the **single-signer** form without `ComputeBudget` instructions. Each additional signer adds `96 B` (a 64-byte signature and a 32-byte static key), which gives the `995 B` two-signer budget; `ComputeBudget` adds `40 B` for `SetComputeUnitLimit` alone (one static program key and an 8-byte instruction) and `52 B` with `SetComputeUnitPrice`. Every listed transaction with both `ComputeBudget` instructions and two signers stays below the `1,232 B` packet limit (worst case `995 + 52 = 1,047 B`). The Phase 2 `LiteSVM` gate measures each row byte for byte and fails on any row above its limit.
- Stack: every frame in the adapter and the pool stays below 4 KiB.

## 8. Versioning

The `parnote-ext-v3`, `parnote-ct-v3` and `parnote-sync-v3` tags fix this interface version. Any incompatible change requires a new pool deployment and new tags; there is no in-place upgrade path.
