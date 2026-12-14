# Parnote v3: `parnote-escrow-secp256k1` Specification

- **Status:** DRAFT (Phase 5 PEX, v2.3 pre-freeze; daytime audit input, not frozen)
- **License:** CC0-1.0
- **Programs:** `parnote-escrow-secp256k1` (host-testable `rlib`, Kani target) and `parnote-escrow-secp256k1-program` (thin SBPF `cdylib` entrypoint), Pinocchio, SBPFv3, deployed `--final`
- **Reference:** [`ref-state-machine-pex/src/escrow_secp256k1.rs`](ref-state-machine-pex/src/escrow_secp256k1.rs); **Vectors:** [`vectors/escrow_secp256k1_v2_vectors.json`](vectors/escrow_secp256k1_v2_vectors.json)
- **Changes to `parnote-pool`, `parnote-cpi` or `circuits`:** none (byte-identical to `main`). `parnote-escrow-ed25519` received the separate v2.3 clock-halt hardening ([`ESCROW_ED25519.md`](ESCROW_ED25519.md)); this program shares no code or account with it.
- **Target chains:** `litecoin:LTC`, `litecoin:tLTC`, `bitcoin:BTC`, `bitcoin:tBTC`, `bitcoin:sBTC`, and any future secp256k1 Taproot chain

## 1. Scope and Dependencies

`parnote-escrow-secp256k1` is the Taproot Key-Handover atomic swap adapter between native `SOL` and LTC or BTC.

- `chains/solana/parnote-escrow-secp256k1`: host-testable `rlib` with all logic and the Kani harnesses.
- `chains/solana/parnote-escrow-secp256k1-program`: thin SBPF `cdylib` with `no_allocator!`, `program_entrypoint!({ MAX_IX_ACCOUNTS + 1 })` (`= 14`) and a `SECURITY.TXT V1` `.rodata` marker.
- Dependencies: `parnote-cpi` (frozen); `pinocchio` (`edition = "2024"`, `no_std`, `#![forbid(unsafe_code)]`, zero heap allocation); `solana-secp256k1-recover = "=3.3.1"` (`no_std`, Apache-2.0, `deny.toml`-clean, a safe wrapper over the `sol_secp256k1_recover` syscall). Curve access is abstracted behind the `Secp256k1Group` trait, so Kani never imports `k256` curve code into CBMC.

## 2. Core Architecture

1. **No `punish` (`0x04` is rejected).** On BTC and LTC, Bob has a unilateral `OP_CHECKLOCKTIMEVERIFY` Tapleaf refund; keeping `punish` would allow a 200% double payout. Alice instead has a non-expiring timeout `refund` after `t_claim_deadline`.
2. **Taproot Key Handover (no MuSig2 nonce sessions, full RBF freedom).**
   - Bob locks LTC or BTC to a P2TR output whose internal key is BIP327 `KeyAgg([U_a, U_b])` (fixed order `[U_a, U_b]`), with the single Tapleaf `<terms_hash> OP_DROP <t_target_refund> OP_CHECKLOCKTIMEVERIFY OP_DROP <bob_refund_xonly> OP_CHECKSIG`.
   - `claim(u_b)` reveals Bob's key share `u_b` in `EscrowState.revealed_secret`. Alice then computes the full tweaked Taproot private key `d_Q` and signs (and RBFs) her key-path sweep freely.
   - `refund(u_a)` reveals Alice's key share `u_a` in `EscrowState.revealed_secret`. Bob then recovers his LTC or BTC immediately through the key path with full RBF freedom (no wait for the CLTV).
   - **Secretless post-CLTV fallback (`refund` with 1 byte of data).** Once `now >= t_target_refund.saturating_add(3_600)` (one hour after Bob's CLTV Tapleaf is live), Alice may call `refund` without `u_a`, so a lost ephemeral `u_a` or an off-curve `U_a` can never lock Alice's `SOL` permanently.
3. **Cluster features and deployer fee.** Identical to `parnote-bond` ([`BOND.md`](BOND.md) Sections 3 and 4): `devnet = ["parnote-cpi/devnet-test-id"]`, `mainnet = []` (tested with `expect_failure` against `parnote-cpi`'s unprovisioned-mainnet guard), and the exact `parnote-escrow-ed25519/src/config.rs` port (`PARNOTE_DEPLOYER_FEE_BPS` in `0..=200`, `PARNOTE_DEPLOYER_FEE_RECIPIENT`, the denylist, `is_unpayable` and the `rent_min` rule). The fee is escrowed on top, `vault_required = payout_amount + deployer_fee + claim_stipend`, and is paid ONLY on `Claimed` (`0` on `Refunded` and `Cancelled`).

## 3. Constants and Domain Separation

| Name | Value |
| :--- | :--- |
| `TERMS_TAG` | `b"parnote-secp-v02"` (16 bytes) |
| `ESCROW_STATE_SEED` | `b"escrow-secp-st"` (`[b"escrow-secp-st", terms_hash]`) |
| `ESCROW_VAULT_SEED` | `b"escrow-secp-vt"` (`[b"escrow-secp-vt", terms_hash]`) |
| `STATE_VERSION`, `KIND_FULL`, `KIND_SETTLED` | `1`, `1`, `2` |
| `MIN_CLAIM_WINDOW_S` | `1_200` (20 min on-chain floor; SDK and maker defaults `>= 1_800` s for LTC, `>= 3_600` s for BTC) |
| `MIN_TARGET_REFUND_GAP_S` | `86_400` (24 h immutable on-chain floor between `t_ready_deadline + claim_window` and `t_target_refund`, above Solana's longest historical halt of about 19 h; raised from the v2.2 value `43_200`) |
| `SDK_TARGET_REFUND_GAP_POLICY_S` (off chain) | `172_800` (48 h SDK and maker policy default for LTC and BTC, Section 8.1) |
| `SECRETLESS_REFUND_MARGIN_S` | `3_600` (1 h after `t_target_refund`) |
| `RETENTION_S` | `2_592_000` (30 days after `settled_at`) |
| `MAX_DEPLOYER_FEE_BPS` | `200` (2.00%) |

## 4. `SwapTermsSecp256k1` (312 Bytes, 8-Byte Aligned)

Parsed strictly with `from_le_bytes`.

| Offset | Length | Field | Type | On-chain invariant |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `16` | `asset_chain_tag` | `[u8; 16]` | Non-empty printable ASCII (`0x21..=0x7E`) containing `:`, followed strictly by `0x00` bytes (for example `litecoin:LTC`, `litecoin:tLTC`, `bitcoin:BTC`, `bitcoin:tBTC`, `bitcoin:sBTC`). |
| `16` | `32` | `alice_refund_auth` | `[u8; 32]` | Solana Ed25519 public key. |
| `48` | `32` | `bob_claim_auth` | `[u8; 32]` | Solana Ed25519 public key. |
| `80` | `33` | `U_a` | `[u8; 33]` | SEC1 compressed (`0x02` or `0x03`, `1 <= x < P_BE`). |
| `113` | `33` | `U_b` | `[u8; 33]` | SEC1 compressed (`0x02` or `0x03`, `1 <= x < P_BE`, `U_a != +/- U_b`). |
| `146` | `32` | `bob_refund_xonly` | `[u8; 32]` | `1 <= x < P_BE`, `!= U_a[1..33]`, `!= U_b[1..33]`. |
| `178` | `6` | `_pad` | `[u8; 6]` | Must be `[0; 6]`. |
| `184` | `16` | `alice_salt` | `[u8; 16]` | Random swap salt. |
| `200` | `16` | `bob_salt` | `[u8; 16]` | Random swap salt. |
| `216` | `8` | `target_height_hint` | `u64` LE | Target-chain block height hint. |
| `224` | `8` | `payout_amount` | `u64` LE | `payout_amount >= Rent::get()?.minimum_balance(0)`. |
| `232` | `8` | `claim_stipend` | `u64` LE | `0` or `>= Rent::get()?.minimum_balance(0)`. |
| `240` | `8` | `target_amount` | `u64` LE | `> 0` (the SDK enforces the P2TR dust and fee floor `>= 10_000` sats or litoshis). |
| `248` | `8` | `t0` | `i64` LE | `open_ts < t0 < t_ready_deadline`. |
| `256` | `8` | `t_ready_deadline` | `i64` LE | `t0 < t_ready_deadline`. |
| `264` | `8` | `t_target_refund` | `i64` LE | `500_000_000 <= t_target_refund <= u32::MAX as i64` and `t_target_refund >= t_ready_deadline + claim_window + MIN_TARGET_REFUND_GAP_S` (checked `i64` arithmetic). |
| `272` | `4` | `claim_window` | `u32` LE | `>= MIN_CLAIM_WINDOW_S` (`1_200`). |
| `276` | `4` | `target_min_conf` | `u32` LE | `>= 1`. |
| `280` | `32` | `target_network_id` | `[u8; 32]` | Non-zero (the target-chain genesis block hash). |

`assert!(SWAP_TERMS_LEN == 312);`

`terms_hash = SHA256(b"parnote-secp-v02" || program_id[32] || swap_terms_bytes[312])` (a 360-byte preimage that binds the runtime `program_id`, exactly like `parnote-escrow-ed25519`).

## 5. `EscrowState` Layouts (Full `448 B`, Settled `312 B`, 8-Byte Aligned)

Both layouts keep every field that seed-only Taproot Key-Handover recovery needs (`terms_hash`, `t_target_refund`, `bob_refund_xonly`, the 33-byte `counterparty_U`, `recovery_salt`, `revealed_secret`, `target_height_hint`, `alice_refund_auth`, `bob_claim_auth`, `asset_chain_tag`), even after `settle_*` shrinks `Full -> Settled` and RPCs prune the transaction history.

### 5.1 `EscrowStateFull` (`448` Bytes, `kind = 1`)

| Offset | Length | Field | Type |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` (`1`) | `u8` |
| `1` | `1` | `kind` (`1 = Full`) | `u8` |
| `2` | `1` | `status` (`0 = Open`, `1 = Ready`, `2 = Claimed`, `3 = Refunded`, `5 = Cancelled`, `7 = Unfunded`) | `u8` |
| `3` | `1` | `flags` (`0x01 = STIPEND_DISBURSED`, `0x02 = VAULT_SETTLED`) | `u8` |
| `4` | `1` | `state_bump` | `u8` |
| `5` | `1` | `vault_bump` | `u8` |
| `6` | `2` | `_pad0` (`[0; 2]`) | `[u8; 2]` |
| `8` | `32` | `terms_hash` | `[u8; 32]` |
| `40` | `32` | `alice_refund_auth` (`memcmp` discovery offset `40`) | `[u8; 32]` |
| `72` | `32` | `bob_claim_auth` (`memcmp` discovery offset `72`) | `[u8; 32]` |
| `104` | `33` | `U_a` | `[u8; 33]` |
| `137` | `33` | `U_b` | `[u8; 33]` |
| `170` | `32` | `bob_refund_xonly` | `[u8; 32]` |
| `202` | `6` | `_pad1` (`[0; 6]`) | `[u8; 6]` |
| `208` | `16` | `alice_salt` | `[u8; 16]` |
| `224` | `16` | `bob_salt` | `[u8; 16]` |
| `240` | `32` | `revealed_secret` (`[0; 32]` until `claim` or `refund`) | `[u8; 32]` |
| `272` | `8` | `payout_amount` | `u64` LE |
| `280` | `8` | `deployer_fee` (fixed at opening) | `u64` LE |
| `288` | `8` | `claim_stipend` | `u64` LE |
| `296` | `8` | `target_amount` | `u64` LE |
| `304` | `8` | `target_height_hint` | `u64` LE |
| `312` | `8` | `t0` | `i64` LE |
| `320` | `8` | `t_ready_deadline` | `i64` LE |
| `328` | `8` | `t_claim_deadline` (`0` until `set_ready`) | `i64` LE |
| `336` | `8` | `t_target_refund` | `i64` LE |
| `344` | `8` | `settled_at` (`0` until `settle_public` or `settle_to_pool`) | `i64` LE |
| `352` | `4` | `claim_window` | `u32` LE |
| `356` | `4` | `target_min_conf` | `u32` LE |
| `360` | `16` | `asset_chain_tag` | `[u8; 16]` |
| `376` | `32` | `target_network_id` | `[u8; 32]` |
| `408` | `40` | `_reserved` (`[0; 40]`, zero-checked on decode; identical to v2.2, `STATE_VERSION = 1`) | `[u8; 40]` |

### 5.2 `EscrowStateSettled` (`312` Bytes, `kind = 2`, Written by `settle_public` and `settle_to_pool`)

| Offset | Length | Field | Type |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` (`1`) | `u8` |
| `1` | `1` | `kind` (`2 = Settled`) | `u8` |
| `2` | `1` | `status` (`2 = Claimed`, `3 = Refunded`, `5 = Cancelled`) | `u8` |
| `3` | `1` | `flags` (with `VAULT_SETTLED`) | `u8` |
| `4` | `4` | `_pad0` (`[0; 4]`) | `[u8; 4]` |
| `8` | `8` | `settled_at` (set during `settle_*`) | `i64` LE |
| `16` | `8` | `target_height_hint` | `u64` LE |
| `24` | `32` | `alice_refund_auth` (`memcmp` discovery offset `24`) | `[u8; 32]` |
| `56` | `32` | `bob_claim_auth` (`memcmp` discovery offset `56`) | `[u8; 32]` |
| `88` | `32` | `terms_hash` (required to rebuild the Tapleaf) | `[u8; 32]` |
| `120` | `32` | `bob_refund_xonly` (required to rebuild the Tapleaf) | `[u8; 32]` |
| `152` | `8` | `t_target_refund` (required to rebuild the Tapleaf) | `i64` LE |
| `160` | `33` | `counterparty_U` (`U_b` on `Claimed`, `U_a` on `Refunded` or `Cancelled`) | `[u8; 33]` |
| `193` | `7` | `_pad1` (`[0; 7]`) | `[u8; 7]` |
| `200` | `16` | `recovery_salt` (`alice_salt` on `Claimed`, `bob_salt` on `Refunded` or `Cancelled`) | `[u8; 16]` |
| `216` | `32` | `revealed_secret` (`u_b` on `Claimed`, `u_a` or `[0; 32]` on `Refunded`, `[0; 32]` on `Cancelled`) | `[u8; 32]` |
| `248` | `16` | `asset_chain_tag` | `[u8; 16]` |
| `264` | `32` | `target_network_id` | `[u8; 32]` |
| `296` | `16` | `_reserved` (`[0; 16]`) | `[u8; 16]` |

Compile-time assertions: `assert!(ESCROW_STATE_FULL_LEN == 448);` and `assert!(ESCROW_STATE_SETTLED_LEN == 312);`

## 6. Instructions

`0x04` (`punish`) is unconditionally rejected with `InvalidInstructionData`. `MAX_IX_ACCOUNTS = 13`; `program_entrypoint!({ 14 })`. `create_swap` (`0x09`) and `fund_swap_from_pool` (`0x0a`) are a **2-transaction flow** (they cannot fit in one `1,232 B` legacy packet, as in `parnote-escrow-ed25519`).

| Disc | Instruction | Data | Accounts |
| :--- | :--- | :--- | :--- |
| `0x00` | `open_swap_public` | `313 B`: `[0x00, terms(312)]` | `#0 payer (w, s)`, `#1 escrow_state (w)`, `#2 escrow_vault (w)`, `#3 system_program` |
| `0x01` | `set_ready` | `1 B` | `#0 escrow_state (w)`, `#1 escrow_vault (w)`, `#2 alice_refund_auth (s)`, `#3 bob_claim_auth (w if stipend > 0)`, `#4 system_program` |
| `0x02` | `claim` | `33 B`: `[0x02, u_b(32)]` | exactly `#0 escrow_state (w)`, `#1 bob_claim_auth (s)` |
| `0x03` | `refund` | `33 B`: `[0x03, u_a(32)]`, or `1 B`: `[0x03]` | exactly `#0 escrow_state (w)`, `#1 alice_refund_auth (s)` |
| `0x05` | `cancel_mutual` | `1 B` | `#0 escrow_state (w)`, `#1 alice_refund_auth (s)`, `#2 bob_claim_auth (s)` |
| `0x06` | `settle_public` | `1 B` | 7 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 winner auth (s)`, `#2 escrow_vault (w)`, `#3 destination (w, System-owned)`, `#4 deployer_fee_recipient`, `#5 fee_payer (w, s)`, `#6 system_program` |
| `0x07` | `settle_to_pool` | `494 B`: `[0x07, transact_fields(493)]` | 13 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 winner auth (s)`, `#2 escrow_vault (w)`, `#3 deployer_fee_recipient`, `#4 fee_payer (w, s)`, `#5 system_program`, `#6 pool_program`, `#7 pool_state`, `#8 root_history`, `#9 pool_vault`, `#10 nf_0`, `#11 nf_1`, `#12 fee_recipient` |
| `0x08` | `close_settled_state` | `1 B` | 3 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 alice_refund_auth (w; signer for an early close)`, `#2 bob_claim_auth (signer for an early close)` |
| `0x09` | `create_swap` | `313 B`: `[0x09, terms(312)]` | `#0 payer (w, s)`, `#1 escrow_state (w)`, `#2 system_program` |
| `0x0a` | `fund_swap_from_pool` | `494 B` (`526 B` CPI with `adapter_data_hash = terms_hash`) | 11 accounts mirroring `parnote-escrow-ed25519::fund_swap_from_pool`: `#0 payer (w, s)`, `#1 escrow_state (w)`, `#2 escrow_vault (w)`, `#3 system_program`, `#4 pool_program`, `#5 pool_state`, `#6 root_history`, `#7 pool_vault`, `#8 nf_0`, `#9 nf_1`, `#10 fee_recipient` |
| `0x0b` | `close_unfunded` | `1 B` | 4 accounts mirroring `parnote-escrow-ed25519::close_unfunded`: `#0 escrow_state (w)`, `#1 escrow_vault (w)`, `#2 alice_refund_auth (w)`, `#3 system_program` |

### 6.1 Transition Rules

- **`open_swap_public`:** single-transaction public opening (`Open`); no `point_check` syscall.
- **`set_ready`:** `Open -> Ready` while `now < t_ready_deadline`; disburses `claim_stipend`; sets `t_claim_deadline = now + claim_window`.
- **`claim`:** strictly while `Ready && now < t_claim_deadline`; verifies `mul_base_eq(u_b, U_b)`, writes `revealed_secret = u_b`, sets `status = Claimed`. `settled_at` stays `0` and no lamports move. Compute ceiling: `<= 40,000 CU`. There is deliberately **no** `LastRestartSlot` gate (`SECP-D15`): a cluster restart can roll back an unfinalized `claim(u_b)` after `u_b` became public, and Bob MUST then be able to re-claim. Clock-halt safety comes from the `86_400` s on-chain gap and the SDK signing rules of Section 8.1.
- **`refund`:** no upper `t2` expiry; `settled_at` stays `0` and no lamports move.
  - **33-byte form (with `u_a`):** valid when `(Open && now >= t0) || (Ready && now >= t_claim_deadline)`; verifies `mul_base_eq(u_a, U_a)`, writes `revealed_secret = u_a`, sets `status = Refunded`. Compute ceiling: `<= 40,000 CU`.
  - **1-byte secretless fallback:** valid when `(Open || Ready) && now >= t_target_refund.saturating_add(SECRETLESS_REFUND_MARGIN_S)`; writes `revealed_secret = [0; 32]`, sets `status = Refunded`.
- **`cancel_mutual`:** valid while `Open || Ready`; sets `status = Cancelled` (`settled_at` stays `0`).
- **`settle_public`, `settle_to_pool`:** deadline-free settlement from `Claimed`, `Refunded` or `Cancelled`. Pays the winner, pays `deployer_fee` ONLY on `Claimed` (with the `BOND-D7` `is_unpayable` and `rent_min` guard), sweeps the remaining `escrow_vault` dust to `0` lamports, builds the `312 B` `EscrowStateSettled` layout in a buffer, writes it into `escrow_state`, and resizes `448 B -> 312 B` (the excess shrink rent stays in `escrow_state` until `close_settled_state`, which always returns all remaining `escrow_state` lamports to `alice_refund_auth`, see `SECP-D1`; never assert an exact upper bound `escrow_state.lamports() == rent_min(448)`), and sets `settled_at = now`. `settle_to_pool` requires `has_adapter_data_hash == 0` and stays `<= 280,000 CU`.
- **Vault CPI compatibility:** `open_swap_public`, `set_ready`, `claim`, `refund`, `cancel_mutual`, `settle_public`, and `close_settled_state` permit `payer == alice_refund_auth` and `destination == winner_auth` (aliasing is rejected strictly against `escrow_state` and `escrow_vault` only: `fee_payer`, `destination`, the pool `fee_recipient` and `deployer_fee_recipient` equal to either PDA fail with `ForbiddenAlias` before any lamport moves), with zero stack-height or `Instructions`-sysvar checks, so v2 `parnote-maker-vault` PDA signers (`invoke_signed`) work seamlessly.
- **`close_settled_state`:** after `now >= settled_at + RETENTION_S`, or earlier with both signatures, closes `EscrowStateSettled` to `alice_refund_auth`.
- **`create_swap`:** creates the `448 B` `Unfunded` state (`open_ts < t0`).
- **`fund_swap_from_pool`:** `Unfunded -> Open` while `now < t0`; `<= 280,000 CU`.
- **`close_unfunded`:** permissionless once `now >= t0` on `Unfunded`; sweeps `escrow_vault` dust to `0` and closes `escrow_state` to `alice_refund_auth`.

## 7. On-Chain `sol_secp256k1_recover` Algebra (`curve.rs`)

`mul_base_eq(u, U)`:

1. Check `scalar_is_canonical(u)`: `1 <= u256_be(u) < N_BE`.
2. Compute `sig_s = (u * G_X_BE) mod N_BE` with a schoolbook `4 x 4 -> 8` limb (512-bit) multiplication and 3 folding rounds with the 3-limb `c = 2^256 - N_BE = 0x1_45512319_50B75FC4_402DA173_2FC9BEBF`.
   - **Mandatory 257th-bit carry check after Round 3.** The Round 3 sum `P_3` can lie in `[2^256, 2^256 + 2c) < 2 * N`, so the implementation MUST check `if carry != 0 || ge_256(&limbs, &N_BE)` before subtracting `N_BE`. Truncating to `[u64; 4]` first would drop bit 256 and be off by `c`.
3. **Unconditional low-S normalization:** if `sig_s <= HALF_N_BE`, call with `(call_s = sig_s, v = 0)`; otherwise with `(call_s = N_BE - sig_s, v = 1)`.
4. Invoke `solana_secp256k1_recover::secp256k1_recover(&[0u8; 32], v, &sig_64)` with `sig_64 = G_X_BE || call_s`. Any `Err` returns `false`.
5. The recovered 64-byte `(qx, qy)` must satisfy `qx == expected[1..33]` and `(qy[31] & 1) == (expected[0] & 1)`.

With `z = 0` and `r = G_x`, recovery returns `r^-1 * (s * R)`, where `R = G` for `v = 0` (`G_y` is even) and `R = -G` for `v = 1`, i.e. exactly `u * G`.

## 8. Target-Chain Taproot Key-Handover Protocol (LTC and BTC)

1. **Deterministic P2TR reconstruction** (verified locally by Alice before `set_ready`):
   - Internal key: BIP327 `KeyAgg([U_a, U_b])` (fixed order `[U_a, U_b]`, fresh ephemeral per-swap keys).
   - Single Tapleaf (leaf version `0xc0`): `<32-byte terms_hash> OP_DROP <minimal CScriptNum(t_target_refund)> OP_CHECKLOCKTIMEVERIFY OP_DROP <bob_refund_xonly> OP_CHECKSIG`.
   - **Minimal BIP-342 `CScriptNum` encoding of `t_target_refund`** (`500_000_000 <= t <= 0xFFFF_FFFF`):
     - `500_000_000 ..= 0x7FFF_FFFF`: 4-byte push `0x04 || t.to_le_bytes()[0..4]`.
     - `0x8000_0000 ..= 0xFFFF_FFFF`: 5-byte push `0x05 || t.to_le_bytes()[0..4] || 0x00` (otherwise bit 31 would parse as a negative locktime).
   - Output key: the BIP341 Taproot tweak `Q = P_even + H_TapTweak(P_x || tapleaf_hash) * G`.
   - Alice reconstructs the exact P2TR `scriptPubKey`, checks Bob's confirmed UTXO (`>= target_min_conf`, exact `target_amount`, non-duplicate `(txid, vout)`), then calls `set_ready`.
2. **Happy path (`claim(u_b)`):** Bob calls `claim(u_b)` on Solana while `now < t_claim_deadline` under the signing rules of Section 8.1. Alice reads `u_b` from `EscrowState.revealed_secret` (Full or Settled), reconstructs `d_Q`, and broadcasts a BIP340 Schnorr key-path sweep with full RBF freedom (minimum on-chain margin 24 h on LTC and BTC).
3. **Timeout path (`refund(u_a)`):** Alice's SDK gates `refund(u_a)` strictly on the **on-chain Solana `Clock` at finalized commitment plus a state re-read** (`status == Ready && clock.unix_timestamp >= t_claim_deadline`, never the local wall clock), which prevents a premature `u_a` leak. Bob reads `u_a` from `EscrowState.revealed_secret` and sweeps his LTC or BTC back immediately through the key path with full RBF freedom. Only if Alice disappears completely does Bob use the `OP_CHECKLOCKTIMEVERIFY` Tapleaf at `t_target_refund` (`nLockTime = t_target_refund`, `nSequence = 0xFFFFFFFE`).

### 8.1 Normative SDK Signing Rules (Clock Halts and Cluster Restarts)

Every SDK, wallet daemon and maker that drives this program MUST implement these rules. They are off chain (the program cannot observe them) and deterministic: each rule is a fixed bound, never a best-effort heuristic.

1. **Target refund gap policy.** Quotes and terms default to `t_target_refund - (t_ready_deadline + claim_window) >= SDK_TARGET_REFUND_GAP_POLICY_S = 172_800` s (48 h). This policy is normative for **both** parties. Alice's SDK MUST reject any terms below this policy bound before signing `create_swap`, `open_swap_public` or `set_ready`, and Bob's SDK MUST reject them before locking LTC or BTC. The gap protects Alice above all: it keeps Bob's `OP_CHECKLOCKTIMEVERIFY` Tapleaf unspendable long enough after `t_claim_deadline` that, even after a long Solana halt, Alice can still observe `u_b` and sweep the LTC or BTC output before Bob can spend that leaf early. The on-chain floor `MIN_TARGET_REFUND_GAP_S = 86_400` s (unchanged) is the last line of defense only.
2. **Write-ahead log before the first broadcast.** Bob's SDK MUST durably persist (`fsync`) a `SECRET_BROADCAST(Claim)` WAL record holding the fully signed `claim(u_b)` transaction bytes, its `recent_blockhash` and `t_claim_deadline` BEFORE the first `sendTransaction`. A process restart resumes from this record and never re-derives a different `u_b`.
3. **`broadcast_claim`.** Every `claim(u_b)` send (initial, re-signed, or rebroadcast) MUST use `sendTransaction` with `skipPreflight: false` and `maxRetries: 0`, so the RPC node neither relays a transaction that fails simulation nor retries it past the SDK's own cutoffs. Transactions carry a `recent_blockhash` only (no durable nonce).
4. **Clock cutoffs.** Both the quorum (finalized) `Clock` and the local wall clock MUST satisfy each bound:
   - Initial broadcast: `< t_claim_deadline - 600` s (`SDK_CLAIM_CUTOFF`).
   - Re-sign with a fresh `recent_blockhash` after the WAL record exists: `< t_claim_deadline - 120` s (`SDK_CLAIM_RETRY_CUTOFF`).
   - Rebroadcast of the identical already-signed bytes: `< t_claim_deadline`.
5. **`u_b` is public from the first broadcast.** A `claim(u_b)` that fails, expires, is dropped, or is rolled back by a cluster restart has still exposed `u_b` (RPC nodes, leaders, logs). From the first broadcast Bob's SDK MUST treat `u_b` as leaked: it keeps re-claiming within rule 4 until the `claim` is finalized (the program has no restart gate, so a rolled-back `claim` can always be re-submitted while `now < t_claim_deadline`), and it MUST re-read `escrow_state` at finalized commitment after any `LastRestartSlot` change. Alice can sweep the target-chain output with `u_b` as soon as she observes it, so a `claim` that never lands before `t_claim_deadline` loses Bob's LTC or BTC; rules 1 to 4 bound that window.
6. **Alice's timeout path.** Alice's SDK gates `refund(u_a)` on the finalized on-chain `Clock` plus a state re-read (Section 8, step 3), never on the local wall clock, and never reveals `u_a` while the state is `Ready` with `clock.unix_timestamp < t_claim_deadline`.

## 9. Draft Resolutions (Daytime Audit Input)

The v2.2 source leaves the following points open. The draft implementation resolves them as stated; each is an explicit audit item and none weakens a stated invariant.

| ID | Point | Draft resolution |
| :--- | :--- | :--- |
| `SECP-D1` | Excess state rent of the `448 B -> 312 B` shrink during `settle_*`. | The `settle_*` account matrices mirror `parnote-escrow-ed25519` and carry no `alice_refund_auth` account when Bob settles a `Claimed` swap (`MAX_IX_ACCOUNTS = 13`). Settlement builds `EscrowStateSettled` in a buffer, writes it, and resizes `escrow_state` to `312 B`; the excess shrink rent stays in `escrow_state` and reaches `alice_refund_auth` at `close_settled_state`. Never assert an exact upper bound `escrow_state.lamports() == rent_min(448)`. |
| `SECP-D2` | `set_ready` when `bob_claim_auth` is unpayable (executable or Sysvar-owned) or would stay below its rent minimum. | Mirrors `parnote-escrow-ed25519`: the stipend is skipped, `STIPEND_DISBURSED` stays clear, and the stipend is returned to Alice on `Refunded` or `Cancelled` settlement. |
| `SECP-D3` | `open_swap_public` over an `Unfunded` state created by a front-running `create_swap` with the same `terms_hash`. | Mirrors `parnote-escrow-ed25519` Section 5.5: funds the existing `Unfunded` state before `t0` instead of failing. |
| `SECP-D4` | Numeric error codes (none specified). | Implementation-defined, `0x7000` base (`SecpEscrowError`), distinct from `parnote-escrow-ed25519` (`0x6000`) and `parnote-bond` (`0x1000`). |
| `SECP-D5` | The settled layout has no `state_bump` or `vault_bump`. | A settled state is authenticated by program ownership and a strictly valid layout (as in `parnote-escrow-ed25519`); `close_settled_state` never touches the vault. |
| `SECP-D6` | `winner_amount` per terminal status. | Mirrors `parnote-escrow-ed25519` Section 7.2: `Claimed` pays `payout_amount` to Bob; `Refunded` and `Cancelled` pay `payout_amount + deployer_fee + (claim_stipend if not disbursed)` to Alice. |
| `SECP-D7` | `U_a != +/- U_b` on compressed encodings. | `U_a[1..33] != U_b[1..33]` (equal x-coordinates are exactly `U_b = +/- U_a` for points on the curve; off-curve encodings are rejected the same way). |
| `SECP-D8` | Position of `:` in `asset_chain_tag`. | Any position inside the non-empty printable prefix. |
| `SECP-D9` | Reachability of the Round-3 257th-bit carry (`KS_SECP256K1_REPORT.md` finding `KS-SECP-F1`). | Unreachable on the on-chain path (`u < N`, multiplicand `G_x`): `P_2 < 2^257 - c`. The check stays mandatory for `mul_mod_n` in general; vectors exercise it with general operands. |
| `SECP-D10` | Time bound of `cancel_mutual`. | None (`Open || Ready` only), since the design has no `t2`. |
| `SECP-D11` | `flags` of the settled layout. | `VAULT_SETTLED` plus the `STIPEND_DISBURSED` bit kept from the full layout. |
| `SECP-D12` | Settlement of a `Refunded` swap by the secretless fallback. | `counterparty_U = U_a`, `recovery_salt = bob_salt`, `revealed_secret = [0; 32]` (Bob uses the CLTV Tapleaf, already live). |
| `SECP-D13` | `is_unpayable` for `DEPLOYER_FEE_RECIPIENT` (`settle_*`) vs `bob_claim_auth` (`set_ready`). | Unified onto `BOND-D7` for `DEPLOYER_FEE_RECIPIENT`: `dfr.executable() || !dfr.is_owned_by(&SYSTEM_PROGRAM_ID)`, applied strictly to `deployer_fee_recipient` and never to winner payout recipients. `set_ready` stipend disbursement keeps `bob.executable() || bob.is_owned_by(&SYSVAR_OWNER)`. |
| `SECP-D14` | Disambiguation of the two `refund` forms. | By exact data length: `33` bytes is `refund(u_a)`, `1` byte is the secretless form; any other length is `InvalidInstructionData`. |
| `SECP-D15` | Cluster-restart gate on `claim` (the v2.3 draft `ready_slot` and `RestartDetected` `0x7026`). | Removed. `ready_slot` was never re-anchored after `set_ready`, so any restart that rolled back an unfinalized `claim(u_b)` after Alice observed `u_b` blocked Bob's re-claim permanently and let Alice take both the target-chain output (with `u_b`) and the `SOL` (with `refund(u_a)`). Bytes `408..448` are zero-checked reserved bytes again (v2.2 layout, `STATE_VERSION = 1`); restart safety relies on the `86_400` s on-chain gap and Section 8.1. |
