# Parnote v3: `parnote-cpi` Interface Specification

- **Status:** FROZEN (Gate 0)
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

The crate MUST compile for both SBPF (`programs/*`) and host targets with no heap allocation on the SBPF path.

## 3. Invoking `transact` via CPI

1. The adapter passes the 10 accounts in the frozen order. The pool program account and the System program MUST be present in the outer instruction.
2. **Depositor PDA:** when an adapter deposits lamports it controls (for example `settle_to_pool`), the depositor is a **system-owned, zero-data PDA of the adapter**, marked signer through `invoke_transact_signed` with the adapter's seeds. The pool performs the System `Transfer` from that PDA; the signer privilege propagates through the nested CPI. The CPI depth is adapter (1) to pool (2) to System (3).
3. **Binding:** because `ext_hash` binds `depositor.key` when `public_in > 0`, a proof prepared for a deposit from an adapter PDA cannot be replayed from any other account, and vice versa.
4. **Withdrawal into an adapter:** an adapter that needs pool funds in the same transaction (for example the 2-instruction `open_swap`: `transact` then `open_swap`) uses a top-level `transact` with `public_out > 0` and `recipient` set to the adapter's vault PDA. `ext_hash` binds `recipient.key`, so a searcher cannot redirect the funds.
5. **Fee recipient:** adapters that relay proofs through a dedicated relayer SHOULD set `bind_fee_recipient = 1`. Open searcher bounties use `bind_fee_recipient = 0`.
6. **Adapter data:** `has_adapter_data_hash = 1` binds 32 adapter-defined bytes into the proof. It is reserved for future shared-vault bridges; `parnote-escrow-ed25519` v3 sets it to `0`.

## 4. Return Data

After a successful CPI the adapter MAY read return data with `sol_get_return_data`. It MUST check that the returning program ID equals `POOL_PROGRAM_ID` and that the length is exactly 40 bytes before using `(leaf_idx, new_root)`.

## 5. Atomicity Rule for Secrets

A failing CPI aborts the entire transaction, and a failed Solana transaction still publishes its instruction data. Therefore an adapter MUST NOT place a secret (for example a swap scalar) in any transaction that also performs a `transact` CPI whose success depends on mutable pool state (stale root, TVL cap, nullifier race). `parnote-escrow-ed25519` satisfies this by decoupling the 2-account `claim(s_b)` / `refund(s_a)` from the deadline-free `settle_to_pool` (`ESCROW_ED25519.md` Section 6).

## 6. Event Parity

Mirrors reconstruct pool events from `transact` instruction data. An adapter-initiated `transact` appears in `meta.innerInstructions`; mirrors MUST parse both locations so that the recomputed sync accumulator matches `PoolState.sync_accumulator` (`PROTOCOL_POOL.md` Section 11).

## 7. Limits

- Compute: the full adapter plus pool path MUST fit `280,000 CU` (Phase 2 `LiteSVM` gate).
- Size: `settle_to_pool` MUST fit `<= 920 B` as Tx v0 with the frozen global address lookup table; Tx v1 (`4,096 B`) is also supported.
- Stack: every frame in the adapter and the pool stays below 4 KiB.

## 8. Versioning

The `parnote-ext-v3`, `parnote-ct-v3` and `parnote-sync-v3` tags fix this interface version. Any incompatible change requires a new pool deployment and new tags; there is no in-place upgrade path.
