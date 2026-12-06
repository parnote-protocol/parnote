# Parnote v3: `parnote-pool` Protocol Specification

- **Status:** FROZEN (Gate 0, audit remediation revision 3)
- **License:** CC0-1.0
- **Program:** `parnote-pool` (Pinocchio, SBPFv3, deployed `--final` with no upgrade authority)
- **Vectors:** [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json)

## 1. Scope

This document fixes the on-chain behaviour, account layouts and byte encodings of `parnote-pool`: a depth-32, `2-in-2-out` shielded pool of native `SOL` verified with BN254 Groth16. It also fixes the public statement that `circuits/transact.circom` (Phase 1) must prove. The adapter-facing CPI rules are in [`CPI_INTERFACE.md`](CPI_INTERFACE.md).

## 2. Constants

| Name | Value |
| :--- | :--- |
| `R_BN254` | `21888242871839275222246405745257275088548364400416034343698204186575808495617` (BE hex `30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`) |
| `TREE_DEPTH` | `32` |
| `TREE_CAPACITY` | `2^32` leaves |
| `ROOT_HISTORY_LEN` | `4096` |
| `CT_LEN` | `89` bytes per note ciphertext |
| `TVL_START` | `100 SOL` = `100_000_000_000` lamports |
| `TVL_END` | `10,000 SOL` = `10_000_000_000_000` lamports |
| `TVL_RAMP_S` | `7_776_000` seconds (90.0 days) |
| `FLAG_BIND_FEE_RECIPIENT` | `0x01` |
| `FLAG_HAS_ADAPTER_DATA_HASH` | `0x02` |
| `EXT_TAG` | ASCII `parnote-ext-v3` (14 bytes) |
| `CT_TAG` | ASCII `parnote-ct-v3` (13 bytes) |
| `SYNC_TAG` | ASCII `parnote-sync-v3` (15 bytes) |

### 2.1 Domain Constants

Each domain constant is `DOMAIN_X = BigEndian(SHA256(ascii_tag)) mod R_BN254`, encoded as a 32-byte big-endian scalar. The reduction is mandatory: three of the four raw digests are `>= R_BN254`. The constants are **not** all 253-bit: after reduction `DOMAIN_PK` and `DOMAIN_REAL_NF` are 252-bit and `DOMAIN_CM` and `DOMAIN_DUMMY_NF` are 253-bit.

| Name | Tag | `SHA256(tag) >= r` | Value (BE hex) |
| :--- | :--- | :--- | :--- |
| `DOMAIN_PK` | `parnote-pk-v3` | false | `0a26de9b0583d82a014c735ac7749ad55efd13175617104535a1d8864aa07b6d` |
| `DOMAIN_CM` | `parnote-cm-v3` | true | `197494764bb6f3160153a280eab1a7c17a3cf5f06e0b9a735bf161144fc3a4bf` |
| `DOMAIN_REAL_NF` | `parnote-real-nf-v3` | true | `0caf0f897f6c46be77eb478c21a99eb44f7a91e8fe922f57bd2e56cb19c63b0d` |
| `DOMAIN_DUMMY_NF` | `parnote-dummy-nf-v3` | true | `115667e0bcf0d5ece134783825d31c2778e99be37bf8aa19366f0caf8f0ca047` |

### 2.2 `Truncate248_MSB`

`Truncate248_MSB(H) = [0x00, H[0], H[1], ..., H[30]]` for a 32-byte digest `H`. The result is read as a 32-byte big-endian BN254 scalar; it keeps the 248 most significant bits of `H` and is always `< 2^248 < R_BN254`.

## 3. Program Properties

1. **Asset:** strict 1-to-1 native `SOL` (`u64` lamports). No custom tokens.
2. **Immutability:** deployed `--final` (`UpgradeAuthority = None`). No admin key, no pause switch, no upgrade hook, no configurable parameter after deployment.
3. **Zero protocol fee:** the pool charges nothing and has no treasury. The only lamport flows are those in Section 5.2 step 13. The `fee` field is a relayer/searcher payment chosen by the prover, paid from the pool vault to `fee_recipient`.
4. **No swap logic:** the pool knows nothing about adapters beyond the generic `ext_hash` binding (Section 6) and CPI compatibility ([`CPI_INTERFACE.md`](CPI_INTERFACE.md)).
5. **Heap:** the program uses no heap allocation (Pinocchio `no_allocator!`). Large stack frames are isolated with `#[inline(never)]` and every frame stays under the 4 KiB BPF stack limit.

## 4. Accounts

### 4.1 `PoolState` PDA

- Seeds: `["pool-state"]`, canonical bump from `find_program_address`. Owner: `parnote-pool`. Size: **1,144 bytes**.

| Offset | Size | Field | Notes |
| ---: | ---: | :--- | :--- |
| 0 | 1 | `kind` | `0x01` (PoolState v3) |
| 1 | 1 | `version` | `3` |
| 2 | 1 | `state_bump` | canonical bump of this PDA |
| 3 | 1 | `vault_bump` | canonical bump of the pool vault PDA |
| 4 | 4 | reserved | zero |
| 8 | 8 | `deploy_ts` | `i64`, `Clock::unix_timestamp` at `initialize` |
| 16 | 8 | `next_leaf_index` | `u64`, always even, `<= 2^32` |
| 24 | 8 | `tracked_tvl` | `u64` lamports owed to notes (excludes rent floor and donations) |
| 32 | 8 | `vault_rent_floor` | `u64`, `Rent::minimum_balance(0)` at `initialize` |
| 40 | 32 | `root_history` | address of the `RootHistory` account |
| 72 | 2 | `root_head` | `u16`, index of the newest root, `< 4096` |
| 74 | 6 | reserved | zero |
| 80 | 8 | `last_root_slot` | `u64`, `Clock::slot` of the newest root |
| 88 | 32 | `current_root` | newest Merkle root (BE) |
| 120 | 992 | `filled_subtrees` | levels 1 to 31, 32 bytes each, level `k` at offset `120 + 32 * (k - 1)` |
| 1112 | 32 | `sync_accumulator` | Section 11 |

### 4.2 Pool Vault PDA

- Seeds: `["pool-vault"]`, canonical bump. Owner: `parnote-pool`. Data length: 0.
- Holds `tracked_tvl + vault_rent_floor + donations` lamports. Anyone may send lamports to it; donations are never tracked and are permanently trapped.
- **Solvency invariant:** `vault.lamports() >= tracked_tvl + vault_rent_floor` after every instruction. Withdrawing the entire `tracked_tvl` therefore never fails with `InsufficientFundsForRent`, regardless of donations.

### 4.3 `RootHistory` Account

- A keypair account of exactly **131,072 bytes** (`4096 x 32`), owner `parnote-pool`, created by the deployer with a top-level `SystemProgram::CreateAccount` (a CPI cannot allocate it) and zero-filled.
- Entry `i` occupies bytes `[32 * i, 32 * i + 32)`. There is no header; `root_head` and `last_root_slot` live in `PoolState`.
- Its address is bound into `PoolState.root_history` by `initialize` and is checked on every `transact`.
- At `250 ms` slots the 4,096 entries cover more than 17 minutes (6.8 minutes even at `100 ms` slots).

### 4.4 Nullifier PDAs

- Seeds: `["nf", nf_i]` where `nf_i` is the 32-byte big-endian nullifier. The address MUST be derived with canonical `find_program_address(&[b"nf", &nf_i], program_id)`. The program MUST NOT accept a caller-supplied bump and MUST NOT cap the bump search: an unverified bump lets one nullifier map to about 128 valid PDAs (a double-spend), and a capped search bricks notes whose canonical bump lies past the cap.
- A spent nullifier is a zero-data account owned by `parnote-pool` holding at least `Rent::minimum_balance(0)` lamports. The pool never debits it.
- **Griefing-immune creation:** anyone can pre-fund a nullifier PDA address. For each nullifier the program:
  1. rejects with `NullifierSpent` if the account is owned by `parnote-pool`;
  2. otherwise requires it to be system-owned with zero data, transfers the shortfall `max(0, rent_min_0 - lamports)` from `payer` (System `Transfer`), and `Assign`s it to `parnote-pool` via `invoke_signed` with seeds `["nf", nf_i, bump]`.
  Pre-funded dust is therefore absorbed, never a denial of service.

## 5. Instructions

The first byte of instruction data is the discriminator. Custom error codes are implementation-defined (Phase 2) and are not part of this frozen interface; clients MUST NOT depend on their numeric values.

### 5.1 `initialize` (`0x00`)

Permissionless and callable exactly once.

| # | Account | Flags |
| ---: | :--- | :--- |
| 0 | `payer` | writable, signer |
| 1 | `pool_state` PDA | writable |
| 2 | `pool_vault` PDA | writable |
| 3 | `root_history` | writable; owner `parnote-pool`, 131,072 bytes, all zero |
| 4 | System program | |

Data: `[0x00]` (1 byte). Effects:

1. Reject if `pool_state` is already owned by `parnote-pool`.
2. Create `pool_state` (1,144 bytes) and `pool_vault` (0 bytes) with the griefing-immune pattern of Section 4.4 (top up, `Allocate` where needed, `Assign`), `pool_vault` funded to exactly `rent_min_0 = Rent::minimum_balance(0)` from `payer` (plus any pre-existing dust, which becomes an untracked donation).
3. Set `deploy_ts = Clock::unix_timestamp`, `vault_rent_floor = rent_min_0`, `next_leaf_index = 0`, `tracked_tvl = 0`, `current_root = zeros[32]`, `filled_subtrees[k] = zeros[k]`, `root_head = 0`, `last_root_slot = Clock::slot`, `sync_accumulator = [0u8; 32]`, and write `history[0] = zeros[32]`.

A front-runner calling `initialize` first can only bind a `RootHistory` account it created with owner `parnote-pool` at its own expense; the outcome is functionally identical. The SDK pins the program ID and ELF hash, not the `RootHistory` address.

### 5.2 `transact` (`0x01`)

#### 5.2.1 Accounts

| # | Account | Flags | Used when |
| ---: | :--- | :--- | :--- |
| 0 | `pool_state` PDA | writable | always |
| 1 | `root_history` | writable | always; MUST equal `PoolState.root_history` |
| 2 | `pool_vault` PDA | writable | always |
| 3 | `nf_0` PDA | writable | always |
| 4 | `nf_1` PDA | writable | always |
| 5 | `payer` | writable, signer | always; funds nullifier rent shortfall |
| 6 | `depositor` | writable; signer iff `public_in > 0` | `public_in > 0` |
| 7 | `recipient` | writable; signer iff `public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0)` | `public_out > 0` |
| 8 | `fee_recipient` | writable | `fee > 0` |
| 9 | System program | | always |

Account rules (checked in Section 5.2.3 step 3):

1. **Unused positions** (6 to 8) are ignored and may repeat any key (for example `payer`, to keep address lookup tables small).
2. **Forbidden aliases:** `payer` MUST NOT equal `pool_state`, `root_history`, `pool_vault`, `nf_0` or `nf_1` (accounts #0 to #4 as passed). A used `depositor`, `recipient` or `fee_recipient` MUST NOT equal any of those five accounts either.
3. **Permitted aliases:** aliasing among `payer`, `depositor`, `recipient` and `fee_recipient` is permitted; lamports are conserved exactly in every aliasing case, with the step order of Section 5.2.3 step 13 applied to live balances.
4. **Adapter-bound withdrawals need the recipient's signature:** whenever `public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0)`, `recipient` (account #7) MUST be a **signer**, otherwise the instruction is rejected. A program-derived `recipient` can only sign through its owning program's `invoke_signed`, so a proof that binds an `adapter_data_hash` and pays a PDA can be executed only by that adapter, inside the adapter instruction that consumes the funds.
5. **External payee rent exemption:** every non-zero credit from `pool_vault` to `recipient` or `fee_recipient` in step 13 MUST leave the payee with `lamports >= rent.minimum_balance(payee.data_len)`; otherwise the instruction rejects with `PoolError::PayeeBelowRent (0x501D)`. When `recipient == fee_recipient` and `fee > 0`, the check on `recipient` is deferred until `fee` is credited in step 13(d) so an aliased payee whose combined credit meets its rent-exempt minimum succeeds.
6. **`PoolState` reserved padding:** `transact` rejects any `PoolState` account whose reserved padding ranges (bytes `[4, 8)` or `[74, 80)`) are non-zero (`PoolError::InvalidPoolState`).

Rule 4 closes the instruction-ripping attack on any "`transact`, then adapter instruction" pair: without it, anyone could copy the `transact` instruction out of the user's transaction and land it alone. The nullifiers would be spent and the lamports would sit in an adapter vault PDA that no adapter state accounts for, permanently unrecoverable. With rule 4 the ripped instruction fails (the vault PDA is not a signer at top level), nothing is spent, and the proof stays usable through the adapter's CPI. Adapters MUST therefore set `FLAG_HAS_ADAPTER_DATA_HASH` on every withdrawal into an account they control ([`CPI_INTERFACE.md`](CPI_INTERFACE.md) Section 3). Plain withdrawals (`flags & 0x02 == 0`) to ordinary wallets are unaffected.

#### 5.2.2 Instruction Data

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 1 | `0x01` |
| 1 | 128 | `proof` (Section 7.2) |
| 129 | 32 | `root` (BE) |
| 161 | 32 | `nf_0` (BE) |
| 193 | 32 | `nf_1` (BE) |
| 225 | 32 | `cm_0` (BE) |
| 257 | 32 | `cm_1` (BE) |
| 289 | 8 | `public_in` (`u64` LE) |
| 297 | 8 | `public_out` (`u64` LE) |
| 305 | 8 | `fee` (`u64` LE) |
| 313 | 2 | `root_index` (`u16` LE) |
| 315 | 1 | `flags` |
| 316 | 89 | `ct_0` |
| 405 | 89 | `ct_1` |
| 494 | 32 | `adapter_data_hash`, present iff `flags & FLAG_HAS_ADAPTER_DATA_HASH != 0` |

The data length MUST be exactly 494 bytes (adapter hash absent) or 526 bytes (present).

#### 5.2.3 Validation and Execution Order

The program MUST perform these steps in this order. Any failure aborts the whole transaction with no state change.

1. **Parse** the fixed layout; reject a wrong length.
2. **Flags:** reject unless `flags & !0x03 == 0`.
3. **Amounts and accounts:** reject if `public_in > 0 && public_out > 0`. Then apply the account rules of Section 5.2.1: reject a forbidden alias (`payer`, or a used `depositor` / `recipient` / `fee_recipient`, equal to one of accounts #0 to #4); require `payer` to be a signer and, if `public_in > 0`, `depositor` to be a signer; and if `public_out > 0 && (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0)`, reject unless `recipient` is a signer.
4. **Pack:** `packed_amounts = public_in + public_out * 2^64 + fee * 2^128` (Section 7.1).
5. **ext_hash:** compute per Section 6 from the instruction data and the account keys.
6. **Canonical inputs:** reject unless all seven public inputs `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash` satisfy `u256_be(x) < R_BN254`. This MUST happen **before** nullifier PDA derivation, before the `RootHistory` lookup and before Groth16 verification. Without it the `alt_bn128` multiplication accepts `nf + r` as the same scalar as `nf` and the pairing verifies an aliased nullifier (confirmed live on Solana Devnet in KS1).
7. **Distinct nullifiers:** reject if `nf_0 == nf_1` (byte equality).
8. **Commitments vs capacity:** if `next_leaf_index < 2^32`, require `cm_0 != [0u8; 32] && cm_1 != [0u8; 32]`; if `next_leaf_index == 2^32` (full tree), require `cm_0 == [0u8; 32] && cm_1 == [0u8; 32]` (terminal exit).
9. **Root lookup, O(1):** require `root_index < 4096`, `root != [0u8; 32]` and `history[root_index] == root`. No linear scan.
10. **Groth16:** verify the proof against the embedded verifying key and the seven inputs (Section 7). Reject any proof whose decompressed `-A`, `B`, or `C` equals all-zero bytes (`PoolError::InvalidProof`), and accept only if the pairing result buffer equals `0x00..01` in full.
11. **Nullifier PDAs:** derive both canonically (Section 4.4), require the passed accounts to match, reject if either is spent, and check `nf_0_pda != nf_1_pda`.
12. **TVL and solvency:** `new_tvl = tracked_tvl + public_in - public_out - fee` computed in exact integers; reject if `tracked_tvl + public_in < public_out + fee` (never wrap). If `new_tvl > tracked_tvl`, require `new_tvl <= cap(Clock::unix_timestamp)` (Section 8). Then compute `new_vault = pool_vault.lamports() + public_in - public_out - fee` in exact integers from the **live** vault balance; reject if `pool_vault.lamports() + public_in < public_out + fee` (a vault shortfall is a rejection, never an underflow) and require `new_vault >= new_tvl + vault_rent_floor`. Donations are part of the live balance but never make up for a shortfall of `tracked_tvl`.
13. **Lamport flows**, in exactly this order, each against live balances (aliased keys share one balance): (a) create the nullifier accounts (Section 4.4), the rent shortfall coming from `payer`; (b) if `public_in > 0`, System `Transfer` of `public_in` from `depositor` to `pool_vault`; (c) if `public_out > 0`, debit `pool_vault` and credit `recipient` by `public_out`, requiring post-credit `recipient.lamports() >= rent.minimum_balance(recipient.data_len)` unless `recipient == fee_recipient && fee > 0` (deferred to step 13(d)); (d) if `fee > 0`, debit `pool_vault` and credit `fee_recipient` by `fee`, requiring post-credit `fee_recipient.lamports() >= rent.minimum_balance(fee_recipient.data_len)` (`PoolError::PayeeBelowRent (0x501D)` on violation). Set `tracked_tvl = new_tvl`. A deposit may carry a fee (`public_in > 0 && fee > 0`): the fee leaves the vault after the deposit arrived, and `tracked_tvl` moves by `public_in - fee`. Step 12 guarantees that (c) and (d) cannot fail on the vault balance.
14. **Tree:** unless terminal, insert the pair `(cm_0, cm_1)` (Section 9) and update the root history (Section 10).
15. **Sync accumulator:** update per Section 11.
16. **Return data:** `sol_set_return_data(u64_le(leaf_idx) || new_root)` (Section 12).

The one-sided amount rule (step 3), the conservation enforced by the circuit and the solvency check (step 12) together guarantee `vault.lamports() >= tracked_tvl + vault_rent_floor` after every successful `transact`.

## 6. `ext_hash`

```text
ext_hash = Truncate248_MSB(SHA256(
    "parnote-ext-v3" || program_id || flags ||
    (public_in  > 0          ? depositor.key     : [0u8; 32]) ||
    (public_out > 0          ? recipient.key     : [0u8; 32]) ||
    (flags & 0x01 != 0       ? fee_recipient.key : [0u8; 32]) ||
    (flags & 0x02 != 0       ? adapter_data_hash : [0u8; 32]) ||
    u64_le(public_in) || u64_le(public_out) || u64_le(fee) ||
    SHA256("parnote-ct-v3" || ct_0[89] || ct_1[89])
))
```

- `program_id` is the `parnote-pool` program ID (32 bytes). The preimage is always 231 bytes.
- `flags` bit 0 (`bind_fee_recipient`): `0` = open searcher bounty (any `fee_recipient` may collect `fee`); `1` = the fee recipient is bound into the proof (front-run-proof dedicated relayer).
- `flags` bit 1 (`has_adapter_data_hash`): `1` = a 32-byte `adapter_data_hash` is appended to the instruction data and bound; `0` = zero calldata bytes and `[0u8; 32]` in the preimage. When bit 1 is set and `public_out > 0`, `recipient` MUST also be a signer (Section 5.2.1 rule 4). The signer requirement is an account check, not part of the preimage: `ext_hash` binds `recipient.key` and `adapter_data_hash`, and the signature proves that the bound recipient itself (in practice the adapter that owns the PDA) is executing the withdrawal.
- Bits 2 to 7 are reserved and MUST be zero (Section 5.2.3 step 2).
- Both ciphertexts are always exactly 89 bytes, so a byte cannot be shifted between `ct_0` and `ct_1` without changing `ext_hash`.

## 7. Groth16 Statement and Proof Encoding

### 7.1 Public Inputs

Seven big-endian BN254 scalars in this order: `root, nf_0, nf_1, cm_0, cm_1, packed_amounts, ext_hash`. Each MUST be `< R_BN254` (Section 5.2.3 step 6).

`packed_amounts = public_in + public_out * 2^64 + fee * 2^128 <= 2^192 - 1 < R_BN254`. As 32 big-endian bytes: bytes `[0, 8)` are zero, bytes `[8, 16)` are `fee`, bytes `[16, 24)` are `public_out`, bytes `[24, 32)` are `public_in`, each big-endian. Because the circuit range-checks all seven amount signals to 64 bits, congruence modulo `r` implies equality over the integers and the packing is a bijection.

### 7.2 Proof Layout (128 bytes)

| Bytes | Element | Encoding |
| :--- | :--- | :--- |
| `[0, 32)` | `-A` (G1) | compressed, big-endian `x`; the prover/SDK negates `A` |
| `[32, 96)` | `B` (G2) | compressed, big-endian, `x_c1 \|\| x_c0` (EIP-197 order) |
| `[96, 128)` | `C` (G1) | compressed, big-endian `x` |

- **Flags (arkworks `SWFlags` semantics):** bit 7 (`0x80`) of byte 0 of each element is set iff `y` is the lexicographically largest of `{y, -y}`; bit 6 (`0x40`) marks the point at infinity. For G2, Fq2 comparison orders `c1` first, then `c0`.
- **G2 flag position:** the G2 sign bit lives in bit 7 of **byte 0 of the 64-byte G2 encoding** (proof byte 32), not in byte 32 of the G2 encoding. KS1 proved this live on Solana Devnet with an `(A, -B, C)` proof: flag in byte 0 verifies, cleared fails the pairing, moved to G2 byte 32 fails decompression.
- This is not the gnark encoding (gnark uses top-two-bit masks).

### 7.3 Verification

The program decompresses `-A`, `B`, `C` (`alt_bn128` compression syscalls), rejects immediately (`PoolError::InvalidProof`) if any decompressed `-A`, `B`, or `C` equals all-zero bytes (point at infinity), computes `vk_x = IC[0] + sum_i input_i * IC[i + 1]`, and checks `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1` with the pairing syscall. The pairing syscall returns success even for a failing pairing; the program MUST compare the full 32-byte result buffer to `0x00..01`. G2 decompression performs no subgroup check, so a decompressed point MUST never be treated as validated outside the pairing.

The embedded verifying key comes from the public Phase 5 MPC ceremony. Phase 1 CI MUST assert `vk.ic[j] != G1::zero()` for all eight `IC` points and `num_constraints < 32,768`.

## 8. TVL Cap

```text
cap(now) = TVL_START                                                   if now - deploy_ts <= 0
         = u64::MAX                                                    if now - deploy_ts >= 7_776_000
         = TVL_START + floor((TVL_END - TVL_START) * (now - deploy_ts) / 7_776_000)   otherwise
```

- `now - deploy_ts` is computed in `i128` and the interpolation in `u128` (overflow-free); division rounds down.
- `cap` is monotonically non-decreasing in `now`.
- The cap is enforced **only** when `new_tvl > tracked_tvl` (net deposits). Withdrawals, private transfers and any transaction that does not increase `tracked_tvl` are never rejected by the cap.
- `vault_rent_floor` and donations are excluded from `tracked_tvl`.

## 9. Merkle Tree

- **Hash:** `Poseidon(2)` over BN254 with the circomlib `x5` parameters (`t = 3`), as exposed by `sol_poseidon` / `solana_poseidon::hashv` with `Parameters::Bn254X5` and big-endian 32-byte inputs. Inputs MUST be exactly 32 bytes and `< R_BN254`.
- **Zero leaf:** `zeros[0] = [0u8; 32]` (field element 0). `zeros[k + 1] = Poseidon(zeros[k], zeros[k])`. `zeros[32]` is the empty root.
- **Child order:** `parent = Poseidon(left, right)`, where `left` is the child with path bit 0 (even index) and `right` the child with path bit 1.
- **Pair insert:** every non-terminal `transact` inserts `cm_0` at leaf `next_leaf_index` and `cm_1` at `next_leaf_index + 1` (`next_leaf_index` is even). The program computes `node = Poseidon(cm_0, cm_1)` at level 1 and walks levels 1 to 31 with the incremental rule: if the level index bit is 0, store `filled_subtrees[level] = node` and set `node = Poseidon(node, zeros[level])`, else `node = Poseidon(filled_subtrees[level], node)`. The result is the new root; `next_leaf_index += 2`.
- **Terminal exit:** once `next_leaf_index == 2^32`, only transactions with `cm_0 == cm_1 == [0u8; 32]` are accepted, no leaf is inserted and the root does not change. Before that point both commitments MUST be non-zero, so a literal zero leaf is never inserted.
- **Inductive invariant:** `next_leaf_index % 2 == 0 && next_leaf_index <= 2^32`.

## 10. Root History

- **Lookup:** O(1) via the caller-supplied `root_index` (Section 5.2.3 step 9). An index `>= 4096` or a zero root always rejects, so an uninitialized (zero) slot never matches.
- **Update:** after a non-terminal insert at slot `s`: if `s == last_root_slot`, overwrite `history[root_head]` in place (same-slot update); if `s > last_root_slot`, set `root_head = (root_head + 1) & 4095`, write `history[root_head]`, and set `last_root_slot = s` (advance). `current_root` is set to the new root in both cases.
- The history therefore holds one root per slot for the last 4,096 slots that inserted.

## 11. Sync Accumulator

```text
acc_0     = [0u8; 32]                 (written by initialize)
acc_{n+1} = SHA256("parnote-sync-v3" || acc_n || inserted_flag || cm_0 || cm_1 || nf_0 || nf_1 || ct_0[89] || ct_1[89])
```

- `inserted_flag` is one byte: `0x01` when the pair was inserted, `0x00` for a terminal exit.
- Every value in the preimage is present in the `transact` instruction data. A mirror that parses `transact` both as a top-level instruction and inside CPI `meta.innerInstructions` reproduces `PoolState.sync_accumulator` exactly; any mismatch proves a missed or forged event (Phase 2 `LiteSVM` parity test, [`MIRROR_AND_REGISTRY.md`](MIRROR_AND_REGISTRY.md)).

## 12. Return Data

`sol_set_return_data(u64_le(leaf_idx) || new_root)`, 40 bytes. `leaf_idx` is the value of `next_leaf_index` before the instruction (the leaf index of `cm_0`). For a terminal exit `leaf_idx = 2^32` and `new_root` is the unchanged current root.

## 13. Circuit Statement (`circuits/transact.circom`, Phase 1)

The Phase 1 circuit MUST prove exactly this statement over the public inputs of Section 7.1, with a hard CI ceiling of fewer than `32,768` (`2^15`) R1CS constraints and a `128 B` compressed proof:

1. `Num2Bits(64)` on all seven amount signals `in_0, in_1, out_0, out_1, public_in, public_out, fee`; `packed_amounts === public_in + public_out * 2^64 + fee * 2^128`; `in_0 + in_1 + public_in === out_0 + out_1 + public_out + fee`.
2. Per input `i`: `owner_pk_i = Poseidon(2)([DOMAIN_PK, sk_i])`, `cm_in_i = Poseidon(4)([DOMAIN_CM, in_i, owner_pk_i, blind_in_i])`; `is_dummy_i` is boolean; `leaf_index_i = sum_k path_bit_k * 2^k` with boolean path bits; if `is_dummy_i == 0` the Merkle path from `cm_in_i` reaches `root` and `nf_i = Poseidon(4)([DOMAIN_REAL_NF, sk_i, cm_in_i, leaf_index_i])`; if `is_dummy_i == 1` then `in_i == 0` and `nf_i = Poseidon(2)([DOMAIN_DUMMY_NF, dummy_nonce_i])`.
3. `(nf_0 - nf_1) * inv_nf_diff === 1` (distinct nullifiers).
4. A single boolean `is_terminal_exit`: `is_terminal_exit * out_0 === 0`, `is_terminal_exit * out_1 === 0`, `cm_j <== (1 - is_terminal_exit) * Poseidon(4)([DOMAIN_CM, out_j, pk_j, blind_out_j])`. No per-output zero flags.
5. `extHashSquare <== ext_hash * ext_hash` so `ext_hash` is constrained.

The circuit is verified compositionally with `Picus` (zero under-constrained signals) in Phase 1. The Poseidon and domain-constant vectors in `vectors/v3_test_vectors.json` are the differential reference for `sol_poseidon`.

## 14. Note Ciphertexts

- **FROZEN:** each note ciphertext is exactly `CT_LEN = 89` bytes: `32 B` X25519 ephemeral public key `|| 1 B view_tag || 40 B ChaCha20 ciphertext of [u64_le(amount) || 32 B blinding] || 16 B Poly1305 tag`. `transact` carries `ct_0[89] || ct_1[89]` (178 bytes) and binds them through `ext_hash` and the sync accumulator.
- **DEFERRED TO PHASE 3 (SDK):** the key-derivation function, nonce derivation and `view_tag` derivation. The pool never interprets ciphertext bytes, so these choices cannot affect on-chain validity. Phase 3 MUST publish them with independent test vectors before the SDK freeze.

## 15. Security Invariants (Verification Obligations)

| ID | Invariant | Enforced by | Verified by (phase) |
| :--- | :--- | :--- | :--- |
| P-1 | All seven public inputs `< R_BN254` before PDA derivation, root lookup and Groth16 | 5.2.3 step 6 | Kani `kani_bn254_scalar_and_packing_bijection` (2); vectors `bn254_canonical.*` |
| P-2 | `unpack(pack(a, b, c)) == (a, b, c)` | 7.1 | Kani (2); `ref-state-machine` |
| P-3 | `!(public_in > 0 && public_out > 0)` | 5.2.3 step 3 | Kani `kani_pool_solvency_and_rent_floor` (2) |
| P-4 | `vault >= tracked_tvl + vault_rent_floor`; `tracked_tvl' = tracked_tvl + public_in - public_out - fee` exactly | 4.2, 5.2.3 steps 12 to 13 | Kani (2); `ref-state-machine` `solvency_and_conservation` |
| P-5 | Cap monotone, `100 SOL` at deploy, `u64::MAX` after 90 days, never rejects `new_tvl <= tracked_tvl` | 8 | Kani `kani_tvl_ramp_unix_timestamp` (2); vectors `tvl_cap*` |
| P-6 | Root lookup O(1); index `>= 4096` or zero root rejects; same-slot update vs advance | 10 | Kani `kani_root_history_4096` (2); `ref-state-machine` `root_history_ring` |
| P-7 | `next_leaf_index` even and `<= 2^32`; `+2` leaves below capacity with non-zero commitments, `+0` at capacity with zero commitments | 9 | Kani `kani_terminal_exit_boundary` (2); `ref-state-machine` |
| P-8 | `nf_0 != nf_1`; canonical nullifier PDAs; no double-spend | 4.4, 5.2.3 steps 7, 11 | Kani `kani_aliasing_and_scoped_borrows` (2); `LiteSVM` (2) |
| P-9 | Account aliasing restrictions (`payer` and used `depositor` / `recipient` / `fee_recipient` disjoint from accounts #0 to #4) and exact lamport conservation under every permitted aliasing, with the live step order of step 13 | 5.2.1, 5.2.3 steps 3, 13 | Kani `kani_aliasing_and_scoped_borrows` (2); `ref-state-machine` `aliasing_signer_rule_and_live_step_order`, `deposit_with_fee` |
| P-10 | 1-lamport griefing immunity on nullifier PDAs, `pool_state`, `pool_vault`; last-lamport withdrawal | 4.2, 4.4, 5.1 | `LiteSVM` (2); `ref-state-machine` |
| P-11 | `flags & !0x03 == 0`; fixed 89 B ciphertexts | 5.2.3 step 2, 6 | vectors `ext_hash.*` |
| P-12 | Sync accumulator parity across top-level and CPI `innerInstructions` | 11 | `LiteSVM` (2) |
| P-13 | Pairing result buffer compared in full; `vk.ic[j] != 0`; `< 2^15` constraints | 7.3 | Phase 1 CI; `LiteSVM` (2) |
| P-14 | `public_out > 0 && (flags & 0x02 != 0)` executes only with `recipient` as signer; a ripped top-level copy fails without spending the nullifiers | 5.2.1 rule 4, 5.2.3 step 3 | `ref-state-machine` `adapter_bound_withdrawal_requires_recipient_signer`; vectors `ext_hash.*` (`recipient_signer_required`); `LiteSVM` instruction-ripping test (2) |

## 16. Compute Budget (KS1 Reference)

Measured on a mainnet-parity validator and live Devnet (identical): the composite worst case (7-input guard, packing, `ext_hash`, 128 B decompression plus 7-input Groth16, 32-hash pair insert, two canonical nullifier PDAs, return data) used **157,920 CU** within a `280,000 CU` budget. Phase 2 MUST reserve 20,000 to 30,000 CU of tail headroom for canonical bump search (1,500 CU per failed attempt, roughly geometric), leaving about 92,000 CU for nullifier creation CPIs, `PoolState` writes, root lookup and TVL logic. A **single-signer** transaction carrying `transact` (top-level or through an adapter CPI) MUST fit `<= 920 B` as Tx v0 with the frozen address lookup table; the KS1 composite spike transaction measured `899 B`, which is the planning budget. Each additional signer adds `96 B` (a 64-byte signature and a 32-byte static key), so the two-signer budget is `995 B`, which exceeds `920 B` by design and MUST stay below the `1,232 B` packet limit. Tx v1 (`4,096 B`) is also supported. The per-transaction table is in [`CPI_INTERFACE.md`](CPI_INTERFACE.md) Section 7.

## 17. Test Vectors

`vectors/v3_test_vectors.json` families covering this document: `domain_constant`, `poseidon`, `bn254_canonical`, `truncate248`, `packed_amounts`, `ext_hash` (all four flag combinations plus deposit, public withdrawal and private transfer, each with `recipient_signer_required`), `merkle_zeros`, `merkle_order`, `merkle_insert`, `tvl_cap`, `tvl_cap_decision`, `sync_accumulator`, `pda`, `groth16_encoding`.
