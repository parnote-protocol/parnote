# Parnote v3: `parnote-bond` Specification

- **Status:** DRAFT (Phase 5 PEX, overnight draft v2.2; daytime audit input, not frozen)
- **License:** CC0-1.0
- **Programs:** `parnote-bond` (host-testable `rlib`, Kani target) and `parnote-bond-program` (thin SBPF `cdylib` entrypoint), Pinocchio, SBPFv3, deployed `--final`
- **Reference:** [`ref-state-machine-pex/src/bond.rs`](ref-state-machine-pex/src/bond.rs); **Vectors:** [`vectors/bond_v1_vectors.json`](vectors/bond_v1_vectors.json)
- **Changes to `parnote-pool`, `parnote-cpi` or `parnote-escrow-ed25519`:** none

## 1. Scope

`parnote-bond` holds a maker's capital bond in native `SOL`. A bond is funded only from the shielded pool (`fund_bond_from_pool`, a `parnote-pool` `transact` CPI), advertises a Tor v3 onion key and a supported-asset bitmask for maker discovery, and is released to its cold authority only after an on-chain unbonding delay (`withdraw_public` or `withdraw_to_pool`).

| Key | Role |
| :--- | :--- |
| `cold_authority` | Capital, rotation, unlock and withdraw authority. Signs `create_bond`, `close_unfunded`, `rotate_hot_key`, `request_unlock`, `cancel_unlock`, `withdraw_public`, `withdraw_to_pool`. |
| `hot_pubkey` | Signs maker snapshots and quotes off chain. Signs `create_bond` and may sign `update_descriptor`. Never signs a cold-only instruction. |

The program has no admin key, no pause switch, no upgrade hook and no fee other than the optional compile-time deployer fee of Section 4.

### 1.1 Dual-Crate Layout and Dependencies

- `chains/solana/parnote-bond`: host-testable `rlib` with all logic and the Kani harnesses.
- `chains/solana/parnote-bond-program`: thin SBPF `cdylib` with `no_allocator!`, `program_entrypoint!({ MAX_IX_ACCOUNTS + 1 })` (`= 15`) and a `SECURITY.TXT V1` `.rodata` marker.
- Dependencies: `parnote-cpi` (frozen) and `pinocchio` (`edition = "2024"`, `no_std`, `#![forbid(unsafe_code)]`, zero heap allocation).

## 2. Compatibility with `parnote-cpi` and `parnote-escrow-ed25519`

- `parnote-cpi::TransactAccounts` frozen 10-account order: `#0 pool_state (w)`, `#1 root_history (w)`, `#2 pool_vault (w)`, `#3 nf_0 (w)`, `#4 nf_1 (w)`, `#5 payer (w, s)`, `#6 depositor (w, s iff public_in > 0)`, `#7 recipient (w iff public_out > 0, s iff recipient_signer_required)`, `#8 fee_recipient (w iff fee > 0)`, `#9 system_program`.
- `parnote-bond` mirrors `parnote-escrow-ed25519`:
  - `fund_bond_from_pool` receives **494 bytes** (`1` discriminator and the `493` `transact` field bytes), enforces `(flags & !FLAGS_DEFINED) == 0`, preserves only the caller's bit 0 (`FLAG_BIND_FEE_RECIPIENT`), sets `flags |= FLAG_HAS_ADAPTER_DATA_HASH`, and appends its own computed 32-byte `adapter_data_hash` (a 526-byte CPI).
  - The runtime entrypoint `program_id: &Address` (never a hardcoded constant) is used in `assign`, in PDA derivation and in `adapter_data_hash`, so `invoke_signed` works identically on `LiteSVM`, Devnet and Mainnet.
  - Every slot read is `Clock::get()?.slot` (no sysvar accounts).
  - Safe Pinocchio helpers (`#![forbid(unsafe_code)]`): `is_owned_by(&SYSTEM_PROGRAM_ID)` and `close_state_to` (`try_borrow_mut()?.fill(0)`, `set_lamports(0)`, `dest.set_lamports(credited)`, `state.close()`).
  - Instructions `0x01..=0x08` validate `bond_pda` and `vault_pda` with `Address::derive_address(..., Some(stored_bump), program_id)` (fixed `1,500 CU`, never `find_program_address`), which keeps the pool-CPI instructions at `<= 280,000 CU`.

## 3. Cluster Features

Exactly one cluster feature MUST be selected:

```rust
#[cfg(all(feature = "devnet", feature = "mainnet"))]
compile_error!("select only one cluster feature");
#[cfg(not(any(feature = "devnet", feature = "mainnet")))]
compile_error!("select either feature \"devnet\" or \"mainnet\"");
```

- `parnote-bond-program` forwards `devnet` and `mainnet` to `parnote-bond`.
- `devnet = ["parnote-cpi/devnet-test-id"]`: calls `parnote_cpi::retain_devnet_sentinel()`. It does NOT require `POOL_PROGRAM_ID_IS_PLACEHOLDER == true`, which allows a real Devnet `PARNOTE_POOL_PROGRAM_ID` override.
- `mainnet = []`: enforces `assert!(!parnote_cpi::POOL_PROGRAM_ID_IS_PLACEHOLDER)`, and `cargo tree -e features` MUST show that `devnet-test-id` is absent. While `parnote-cpi` stays frozen with its unprovisioned-mainnet `compile_error!`, a `--features mainnet` build is verified with `expect_failure`, as in `scripts/check_escrow_fee_config.sh`.

## 4. Compile-Time Deployer Fee

The configuration is a 1-for-1 port of `chains/solana/parnote-escrow-ed25519/src/config.rs`:

- `PARNOTE_DEPLOYER_FEE_BPS` (`0..=200`, default `0`), with the compile-time assertion `DEPLOYER_FEE_BPS <= MAX_DEPLOYER_FEE_BPS`.
- `PARNOTE_DEPLOYER_FEE_RECIPIENT` (base58 or 64 hex characters, default `SYSTEM_PROGRAM_ID = [0u8; 32]`), with the compile-time assertion `(DEPLOYER_FEE_BPS == 0) == is_zero(DEPLOYER_FEE_RECIPIENT)`.
- Compile-time denylist when `DEPLOYER_FEE_BPS > 0`: `POOL_PROGRAM_ID`, `PLACEHOLDER_POOL_PROGRAM_ID`, the BPF loaders (upgradeable, v2, `LoaderV4`), `ComputeBudget`, `AddressLookupTable`, and the `Clock`, `Rent` and `Instructions` sysvars.

Runtime payment rule (it prevents `InsufficientFundsForRent`, for example on Devnet Tier 1 at `5` bps, where the fee is `500_000` lamports `< rent_min(0)`):

1. `fee = floor(tier_lamports * DEPLOYER_FEE_BPS / 10_000)`.
2. `is_unpayable(dfr)` matches `parnote-escrow-ed25519`: the account is executable or not owned by the System program.
3. `deployer_fee_recipient` MUST be writable iff `fee > 0 && !is_unpayable(dfr)`.
4. `fee` moves from `vault_pda` to `deployer_fee_recipient` iff `fee > 0 && !is_unpayable(dfr) && dfr.lamports().saturating_add(fee) >= rent_min(dfr.data_len())`.
5. A skipped fee (unpayable or sub-rent) stays in `vault_pda` and sweeps to `exit_recipient` (`withdraw_public`) or to `rent_recipient` (`withdraw_to_pool`, which keeps `public_in == tier_lamports - fee` for the pre-built Groth16 proof).

The fee is charged ONLY on `withdraw_public` and `withdraw_to_pool`. `close_unfunded`, `update_descriptor` and `rotate_hot_key` charge `0`.

## 5. Accounts

### 5.1 `bond_pda` and `vault_pda`

- `bond_pda`: seeds `[b"parnote-bond-v1", cold_authority, salt[16]]`, `168` bytes. Initialized only if `is_owned_by(&SYSTEM_PROGRAM_ID)` and `data_len() == 0`; the payer funds `top_up = rent_min(168).saturating_sub(lamports)` (no transfer if `0`, which handles both 1-lamport and over-funded PDAs), then `allocate(168)` and `assign(program_id)` via `invoke_signed`.
- `vault_pda`: seeds `[b"parnote-bond-vault-v1", bond_pda]`, a zero-data System-owned vault holding exactly `tier_lamports` while funded (the tier is always read from `BondState.tier_id`). Every sweep is an `invoke_signed` System `Transfer`, and the program asserts `vault_pda.lamports() == 0` afterwards.

### 5.2 `BondState` (168 Bytes, Little-Endian)

| Offset | Length | Field | Type | Invariant |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `1` | `version` | `u8` | Must be `1`. |
| `1` | `1` | `state` | `u8` | `0 = Unfunded`, `1 = Active`, `2 = Unlocking`. |
| `2` | `1` | `tier_id` | `u8` | `1 = Tier 1`, `2 = Tier 2`, `3 = Tier 3`. |
| `3` | `1` | `bond_bump` | `u8` | Canonical PDA bump of `bond_pda`. |
| `4` | `1` | `vault_bump` | `u8` | Canonical PDA bump of `vault_pda`. |
| `5` | `3` | `_reserved0` | `[u8; 3]` | Must be `[0, 0, 0]`. |
| `8` | `32` | `cold_authority` | `[u8; 32]` | Capital, rotation, unlock and withdraw authority. |
| `40` | `32` | `hot_pubkey` | `[u8; 32]` | Signs snapshots and quotes; must differ from `cold_authority`. |
| `72` | `32` | `onion_v3_pubkey` | `[u8; 32]` | Raw Tor v3 Ed25519 public key; non-zero on chain. |
| `104` | `8` | `supported_assets_bitmask` | `u64` LE | Non-zero; bits `0..=6` are `ZPH, ZSD, ZRS, ZYS, XMR, LTC, BTC`; bits `7..=63` are `0`. |
| `112` | `8` | `descriptor_rev` | `u64` LE | Starts at `1`; `checked_add(1)` on `update_descriptor` and `rotate_hot_key`. |
| `120` | `8` | `funded_slot` | `u64` LE | `0` while `Unfunded`; set by `fund_bond_from_pool` and `cancel_unlock`. |
| `128` | `8` | `unlock_requested_slot` | `u64` LE | `0` while `Unfunded` or `Active`; set by `request_unlock`. |
| `136` | `16` | `salt` | `[u8; 16]` | Unique per-bond seed salt. |
| `152` | `8` | `descriptor_updated_slot` | `u64` LE | Set by `fund_bond_from_pool`, `update_descriptor` and `rotate_hot_key`. |
| `160` | `8` | `_reserved1` | `[u8; 8]` | Must be all zero. |

Compile-time assertion: `assert!(BOND_STATE_LEN == 168);`

## 6. `adapter_data_hash` (221-Byte Preimage)

```text
adapter_data_hash = SHA256(
    b"parnote-bond-fund-v1"        // 20 bytes, no NUL
 || program_id[32]                 // 32 bytes (runtime entrypoint program_id)
 || parnote_cpi::POOL_PROGRAM_ID   // 32 bytes (cluster-specific)
 || bond_pda[32]                   // 32 bytes
 || vault_pda[32]                  // 32 bytes
 || tier_id (u8)                   //  1 byte
 || tier_lamports (u64 LE)         //  8 bytes
 || cold_authority[32]             // 32 bytes
 || hot_pubkey[32]                 // 32 bytes
)
```

Exact length: `20 + 32 * 4 + 1 + 8 + 32 * 2 = 221` bytes (`assert!(ADAPTER_HASH_PREIMAGE_LEN == 221)`).

## 7. Instructions

`IX_ACCOUNTS: [usize; 9] = [5, 11, 5, 2, 3, 2, 2, 7, 14]`; `MAX_IX_ACCOUNTS = 14`; `program_entrypoint!({ MAX_IX_ACCOUNTS + 1 })` `= 15`. Every instruction validates the exact `data.len()` and the exact `accounts.len()`.

### 7.1 `0x00` `create_bond`

- Data (`58` B): `[0x00, tier_id(1), salt(16), onion_v3_pubkey(32), supported_assets_bitmask(8 LE)]`.
- Accounts (`5`): `#0 fee_payer (w, s)`, `#1 cold_authority (s)`, `#2 hot_pubkey (s)`, `#3 bond_pda (w)`, `#4 system_program`.
- Checks: `tier_id in 1..=3`, `cold != hot`, `onion != 0`, `assets != 0`, reserved asset bits `== 0`, `fee_payer != bond_pda`, uninitialized System-owned `bond_pda`.

### 7.2 `0x01` `fund_bond_from_pool` (Permissionless)

- Data (`494` B): `[0x01, transact_fields(493)]`.
- Accounts (`11`): `#0 payer (w, s)`, `#1 bond_pda (w)`, `#2 vault_pda (w)`, `#3 system_program`, `#4 pool_program (== POOL_PROGRAM_ID)`, `#5 pool_state (w)`, `#6 root_history (w)`, `#7 pool_vault (w)`, `#8 nf_0 (w)`, `#9 nf_1 (w)`, `#10 fee_recipient (w if fee > 0)`.
- Checks: `state == Unfunded`, `fee_recipient` is neither `bond_pda` nor `vault_pda`, `public_in == 0`, `public_out == tier_lamports`, `(flags & !FLAGS_DEFINED) == 0`.
- Effect: rewrites `flags = (flags & FLAG_BIND_FEE_RECIPIENT) | FLAG_HAS_ADAPTER_DATA_HASH` and appends the computed 32-byte `adapter_data_hash`; calls `invoke_transact_signed` (`depositor = payer`, `recipient = vault_pda` signed by the `vault_pda` seeds); verifies that the `vault_pda` balance grew by exactly `tier_lamports`; sets `Active`, `funded_slot = slot`, `descriptor_updated_slot = slot`.

### 7.3 `0x02` `close_unfunded`

- Data (`1` B). Accounts (`5`): `#0 cold_authority (s)`, `#1 bond_pda (w)`, `#2 vault_pda (w)`, `#3 rent_recipient (w)`, `#4 system_program`.
- Checks: `state == Unfunded`, `cold_authority` match, `rent_recipient` is neither `bond_pda` nor `vault_pda`.
- Effect: sweeps any `vault_pda` dust via `invoke_signed`, asserts `vault_pda.lamports() == 0`, then `close_state_to(bond_pda, rent_recipient)`.

### 7.4 `0x03` `update_descriptor`

- Data (`41` B): `[0x03, onion_v3_pubkey(32), supported_assets_bitmask(8 LE)]`. Accounts (`2`): `#0 authority (s)`, `#1 bond_pda (w)`.
- Checks: `state == Active || state == Unfunded` (rejects `Unlocking`), `authority == hot_pubkey || authority == cold_authority`, `onion != 0`, `assets != 0`, reserved asset bits `== 0`.
- Effect: updates both fields, `descriptor_rev.checked_add(1)`, `descriptor_updated_slot = slot`.

### 7.5 `0x04` `rotate_hot_key`

- Data (`1` B). Accounts (`3`): `#0 cold_authority (s)`, `#1 new_hot_pubkey (s)`, `#2 bond_pda (w)`.
- Checks: `state == Active || state == Unfunded` (rejects `Unlocking`), `cold_authority` match, `new_hot != cold`, `new_hot != old_hot`.
- Effect: updates `hot_pubkey`, `descriptor_rev.checked_add(1)`, `descriptor_updated_slot = slot`; preserves `state` and `funded_slot`.

### 7.6 `0x05` `request_unlock`

- Data (`1` B). Accounts (`2`): `#0 cold_authority (s)`, `#1 bond_pda (w)`.
- Checks: `state == Active`, `cold_authority` match. Effect: `state = Unlocking`, `unlock_requested_slot = slot`.

### 7.7 `0x06` `cancel_unlock`

- Data (`1` B). Accounts (`2`): `#0 cold_authority (s)`, `#1 bond_pda (w)`.
- Checks: `state == Unlocking`, `cold_authority` match. Effect: `state = Active`, `unlock_requested_slot = 0`, `funded_slot = slot`.

### 7.8 `0x07` `withdraw_public`

- Data (`1` B). Accounts (`7`): `#0 cold_authority (s)`, `#1 bond_pda (w)`, `#2 vault_pda (w)`, `#3 exit_recipient (w)`, `#4 rent_recipient (w)`, `#5 deployer_fee_recipient (w iff fee > 0 && !is_unpayable)`, `#6 system_program`.
- Checks: `state == Unlocking`, `cold_authority` match, `slot >= unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS)`, `deployer_fee_recipient == DEPLOYER_FEE_RECIPIENT`, and non-aliasing (`exit_recipient`, `rent_recipient` and `deployer_fee_recipient` are neither `bond_pda` nor `vault_pda`).
- Effect: pays `fee` per Section 4, sweeps the remaining `vault_pda` balance to `exit_recipient`, asserts `vault_pda.lamports() == 0`, then `close_state_to(bond_pda, rent_recipient)`.

### 7.9 `0x08` `withdraw_to_pool`

- Data (`494` B): `[0x08, transact_fields(493)]`.
- Accounts (`14`): `#0 payer (w, s)`, `#1 cold_authority (s)`, `#2 bond_pda (w)`, `#3 vault_pda (w)`, `#4 rent_recipient (w)`, `#5 deployer_fee_recipient (w iff fee > 0 && !is_unpayable)`, `#6 system_program`, `#7 pool_program (== POOL_PROGRAM_ID)`, `#8 pool_state (w)`, `#9 root_history (w)`, `#10 pool_vault (w)`, `#11 nf_0 (w)`, `#12 nf_1 (w)`, `#13 fee_recipient (w if pool relayer fee > 0)`.
- Checks: `state == Unlocking`, `cold_authority` match, `slot >= unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS)`, `deployer_fee_recipient == DEPLOYER_FEE_RECIPIENT`, non-aliasing (`rent_recipient`, `deployer_fee_recipient` and `fee_recipient` are neither `bond_pda` nor `vault_pda`), `public_in == tier_lamports - fee`, `public_out == 0`, `(flags & FLAG_HAS_ADAPTER_DATA_HASH) == 0`, `(flags & !FLAGS_DEFINED) == 0`.
- Effect: pays `fee` per Section 4, invokes `parnote-pool` via `invoke_transact_signed` (`depositor = vault_pda`, unused `recipient = payer`), sweeps the remaining dust and any unpaid fee in `vault_pda` to `rent_recipient`, asserts `vault_pda.lamports() == 0`, then `close_state_to(bond_pda, rent_recipient)`.
- Packet size: the worst case of 14 distinct accounts in a legacy transaction with `ComputeBudget` is about `1,210 B < 1,232 B` (about `1,027 B` with a Tx v0 address lookup table).

## 8. Errors

`BondError` (`u32`, `0x1000..=0x1012`):

| Code | Name |
| :--- | :--- |
| `0x1000` | `InvalidInstructionData` |
| `0x1001` | `WrongAccountCount` |
| `0x1002` | `MissingSigner` |
| `0x1003` | `AccountNotWritable` |
| `0x1004` | `InvalidSystemProgram` |
| `0x1005` | `InvalidPoolProgram` |
| `0x1006` | `InvalidPda` |
| `0x1007` | `InvalidOwner` |
| `0x1008` | `AccountAlreadyInitialized` |
| `0x1009` | `InvalidState` |
| `0x100A` | `InvalidTier` |
| `0x100B` | `InvalidAuthority` |
| `0x100C` | `InvalidOnionPubkey` |
| `0x100D` | `InvalidAssetsBitmask` |
| `0x100E` | `AliasedRecipient` |
| `0x100F` | `InvalidTransactArgs` |
| `0x1010` | `VaultBalanceMismatch` |
| `0x1011` | `UnbondingNotElapsed` |
| `0x1012` | `ArithmeticOverflow` |

## 9. Constants and Compile-Time Invariants

| Constant | `devnet` Feature | `mainnet` Feature (TBD pre-audit) | Usage |
| :--- | :--- | :--- | :--- |
| `TIER_1_LAMPORTS` | `1_000_000_000` (1 SOL) | `10_000_000_000` (10 SOL) | On chain |
| `TIER_2_LAMPORTS` | `5_000_000_000` (5 SOL) | `50_000_000_000` (50 SOL) | On chain |
| `TIER_3_LAMPORTS` | `10_000_000_000` (10 SOL) | `250_000_000_000` (250 SOL) | On chain |
| `ACTIVATION_DELAY_SLOTS` | `150` (about 1 min) | `216_000` (about 24 hours) | Shared constant enforced off chain by discovery clients |
| `UNBONDING_DELAY_SLOTS` | `600` (about 4 min) | `1_512_000` (about 7 days) | On chain (`const_assert!(UNBONDING_DELAY_SLOTS > 300 + 150 + 32)`) |
| `MAX_DEPLOYER_FEE_BPS` | `200` (2.00%) | `200` (2.00%) | On chain (`const_assert!(DEPLOYER_FEE_BPS <= 200)`) |

Bond CLI subcommands live in `client/` under `AGPL-3.0-or-later` and are scheduled with the Phase 2/3 integration, separately from the on-chain contract build.

## 10. Draft Resolutions (Daytime Audit Input)

The v2.2 source leaves the following points open. The draft implementation resolves them as stated; each is an explicit audit item and none weakens a stated invariant.

| ID | Point | Draft resolution |
| :--- | :--- | :--- |
| `BOND-D1` | Error for a `deployer_fee_recipient` that is not `DEPLOYER_FEE_RECIPIENT` (no dedicated code in Section 8). | `InvalidAuthority` (`0x100B`). |
| `BOND-D2` | Error for a `bond_pda` owned by this program whose data is not a valid `BondState` (wrong length, `version`, `state`, `tier_id` or non-zero reserved bytes). | `InvalidState` (`0x1009`). |
| `BOND-D3` | `descriptor_updated_slot` at `create_bond` (Section 5.2 lists only the three setters). | `0` until the first setter runs. |
| `BOND-D4` | Order of the vault delta check in `fund_bond_from_pool` when `vault_pda` holds griefer dust before funding. | The check compares the live balance after the CPI with the live balance before it (`after - before == tier_lamports`); pre-existing dust is kept and swept at withdrawal. |
| `BOND-D5` | A `bond_pda` or `vault_pda` that does not match the stored-bump derivation, or a `vault_pda` that is not a zero-data System account. | `InvalidPda` (`0x1006`) for an address mismatch, `InvalidOwner` (`0x1007`) for a wrong owner or non-empty data. |
| `BOND-D6` | `create_bond` on an address that is System-owned with non-zero data length. | `AccountAlreadyInitialized` (`0x1008`); a program-owned `bond_pda` is `AccountAlreadyInitialized` as well. |
| `BOND-D7` | `is_unpayable`: Section 4 item 2 says it "matches `parnote-escrow-ed25519` (executable or non-System-owned)", but `parnote-escrow-ed25519` implements `executable || owner == Sysvar1111...`. | The bond follows its own normative parenthetical: executable or not owned by the System program. A program-owned recipient is therefore skipped (the fee is swept to the bond owner) instead of being required writable. The escrow-secp256k1 adapter keeps the exact `parnote-escrow-ed25519` definition. |
| `BOND-D8` | Spec helper names (`is_owned_by`). | Pinocchio 0.12 spells the safe owner check `AccountView::owned_by`; it is used everywhere. |
