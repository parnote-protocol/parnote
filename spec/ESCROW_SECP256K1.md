# Parnote v3: `parnote-escrow-secp256k1` Specification

- **Status:** DRAFT (Phase 5 PEX, v2.3 pre-freeze; daytime audit input, not frozen)
- **License:** CC0-1.0
- **Programs:** `parnote-escrow-secp256k1` (host-testable `rlib`, Kani target) and `parnote-escrow-secp256k1-program` (thin SBPF `cdylib` entrypoint), Pinocchio, SBPFv3, deployed `--final`
- **Reference:** [`ref-state-machine-pex/src/escrow_secp256k1.rs`](ref-state-machine-pex/src/escrow_secp256k1.rs); **Vectors:** [`vectors/escrow_secp256k1_v2_vectors.json`](vectors/escrow_secp256k1_v2_vectors.json) and the seed-only Taproot recovery vectors [`vectors/escrow_secp256k1_recovery_v1.json`](vectors/escrow_secp256k1_recovery_v1.json) (Section 10)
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
   - **Secretless post-CLTV fallback (`refund` with 1 byte of data).** Once the Solana clock satisfies `now >= t_target_refund.saturating_add(3_600)`, Alice may call `refund` without `u_a`, so a lost ephemeral `u_a` or an off-curve `U_a` can never lock Alice's `SOL` permanently. The margin is a Solana-clock condition only: it is not an on-chain proof that Bob's CLTV Tapleaf is already spendable on the target chain, which is governed by that chain's median time past (Section 8.4).
3. **Cluster features and deployer fee.** Cluster features identical to `parnote-bond` ([`BOND.md`](BOND.md) Section 3): `devnet = ["parnote-cpi/devnet-test-id"]`, `mainnet = []` (tested with `expect_failure` against `parnote-cpi`'s unprovisioned-mainnet guard). The deployer fee (absent from the zero-fee `parnote-bond`, `BOND-D12`) is the exact `parnote-escrow-ed25519/src/config.rs` port (`PARNOTE_DEPLOYER_FEE_BPS` in `0..=200`, `PARNOTE_DEPLOYER_FEE_RECIPIENT`, the denylist, `is_unpayable` and the `rent_min` rule). The fee is escrowed on top, `vault_required = payout_amount + deployer_fee + claim_stipend`, and is paid ONLY on `Claimed` (`0` on `Refunded` and `Cancelled`).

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
| `ADAPTER_ID` (off chain) | `"escrow-secp256k1"` (16 bytes; WAL headers, key derivation) |
| Key-derivation roles (off chain) | `5` (`alice_refund_auth`, `u_a`), `6` (`bob_claim_auth`, `u_b`, `bob_refund_sk`) (Section 8.2) |
| `SECP_KEY_TAG` (off chain) | `b"parnote-secp-key-v1"` (19 bytes, Section 8.2) |
| `SECP_POK_TAG` (off chain) | `"parnote-secp-pok-v1"` (BIP340 tagged-hash tag, Section 8.6) |
| `SDK_CLAIM_CUTOFF_S` / `SDK_CLAIM_RETRY_CUTOFF_S` (off chain) | `600` / `120` (Section 8.1 rule 4) |
| `SDK_REFUND_START_DELAY_S` (off chain) | `60` (Section 8.3) |
| `SDK_MTP_FUTURE_MARGIN_S` (off chain) | `7_200` (2 h; Alice's latest target-chain sweep confirmation is `t_target_refund - 7_200` wall clock, Section 8.4) |
| `MAX_DEPLOYER_FEE_BPS` | `200` (2.00%) |

## 4. `SwapTermsSecp256k1` (316 Bytes, Naturally Aligned)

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
| `312` | `4` | `integrator_id` | `u32` LE | None: every value is valid (`0` = no integrator). |

`assert!(SWAP_TERMS_LEN == 316);`

`terms_hash = SHA256(b"parnote-secp-v02" || program_id[32] || swap_terms_bytes[316])` (a 364-byte preimage that binds the runtime `program_id`, exactly like `parnote-escrow-ed25519`).

`integrator_id` is an opaque attribution tag for off-chain integrator and affiliate accounting (`SECP-D16`). The program applies no validation rule to it and reads it only to copy it into both `EscrowState` layouts (Section 5), so indexers can read it from live and settled accounts without transaction history. It is a term rather than instruction data because `fund_swap_from_pool` is permissionless and relayer-submittable: inside the terms it is bound in `terms_hash`, hence in both PDAs, the Tapleaf and the pool proof's `adapter_data_hash`, so no relayer or third party can change it after the parties agreed on the terms. It moves no lamports and never affects authorization, timing or amounts.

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
| `408` | `4` | `integrator_id` (copied from the terms; every value decodes) | `u32` LE |
| `412` | `36` | `_reserved` (`[0; 36]`, zero-checked on decode; `STATE_VERSION = 1`) | `[u8; 36]` |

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
| `296` | `4` | `integrator_id` (copied from the full layout) | `u32` LE |
| `300` | `12` | `_reserved` (`[0; 12]`) | `[u8; 12]` |

Compile-time assertions: `assert!(ESCROW_STATE_FULL_LEN == 448);` and `assert!(ESCROW_STATE_SETTLED_LEN == 312);`

## 6. Instructions

`0x04` (`punish`) is unconditionally rejected with `InvalidInstructionData`. `MAX_IX_ACCOUNTS = 13`; `program_entrypoint!({ 14 })`. `create_swap` (`0x09`) and `fund_swap_from_pool` (`0x0a`) are a **2-transaction flow** (they cannot fit in one `1,232 B` legacy packet, as in `parnote-escrow-ed25519`).

| Disc | Instruction | Data | Accounts |
| :--- | :--- | :--- | :--- |
| `0x00` | `open_swap_public` | `317 B`: `[0x00, terms(316)]` | `#0 payer (w, s)`, `#1 escrow_state (w)`, `#2 escrow_vault (w)`, `#3 system_program` |
| `0x01` | `set_ready` | `1 B` | `#0 escrow_state (w)`, `#1 escrow_vault (w)`, `#2 alice_refund_auth (s)`, `#3 bob_claim_auth (w if stipend > 0)`, `#4 system_program` |
| `0x02` | `claim` | `33 B`: `[0x02, u_b(32)]` | exactly `#0 escrow_state (w)`, `#1 bob_claim_auth (s)` |
| `0x03` | `refund` | `33 B`: `[0x03, u_a(32)]`, or `1 B`: `[0x03]` | exactly `#0 escrow_state (w)`, `#1 alice_refund_auth (s)` |
| `0x05` | `cancel_mutual` | `1 B` | `#0 escrow_state (w)`, `#1 alice_refund_auth (s)`, `#2 bob_claim_auth (s)` |
| `0x06` | `settle_public` | `1 B` | 7 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 winner auth (s)`, `#2 escrow_vault (w)`, `#3 destination (w, System-owned)`, `#4 deployer_fee_recipient`, `#5 fee_payer (w, s)`, `#6 system_program` |
| `0x07` | `settle_to_pool` | `494 B`: `[0x07, transact_fields(493)]` | 13 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 winner auth (s)`, `#2 escrow_vault (w)`, `#3 deployer_fee_recipient`, `#4 fee_payer (w, s)`, `#5 system_program`, `#6 pool_program`, `#7 pool_state`, `#8 root_history`, `#9 pool_vault`, `#10 nf_0`, `#11 nf_1`, `#12 fee_recipient` |
| `0x08` | `close_settled_state` | `1 B` | 3 accounts mirroring `parnote-escrow-ed25519`: `#0 escrow_state (w)`, `#1 alice_refund_auth (w; signer for an early close)`, `#2 bob_claim_auth (signer for an early close)` |
| `0x09` | `create_swap` | `317 B`: `[0x09, terms(316)]` | `#0 payer (w, s)`, `#1 escrow_state (w)`, `#2 system_program` |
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
3. **Timeout path (`refund(u_a)`):** Alice's SDK gates `refund(u_a)` strictly on the **on-chain Solana `Clock` at finalized commitment plus a state re-read** (`status == Ready && clock.unix_timestamp >= t_claim_deadline`, never the local wall clock), which prevents a premature `u_a` leak. Bob reads `u_a` from `EscrowState.revealed_secret` and sweeps his LTC or BTC back immediately through the key path with full RBF freedom. Only if Alice disappears completely does Bob use the `OP_CHECKLOCKTIMEVERIFY` Tapleaf (`nLockTime = t_target_refund`, `nSequence = 0xFFFFFFFE`), which a target-chain block accepts only once that chain's median time past exceeds `t_target_refund` (Section 8.4).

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

### 8.2 Deterministic Seed-Only Key Derivation (Adapter `"escrow-secp256k1"`, Roles `5` and `6`)

This section assigns the key-derivation roles `5` and `6` that `MIRROR_AND_REGISTRY.md` Section 8.2 reserves for the next swap adapter. Every key below is a pure function of the 64-byte wallet root and public on-chain data, so a party that lost its device rebuilds all of them from its seed and the live or settled `EscrowState` (Section 8.5).

**Solana authorities.** SLIP-0010 Ed25519, exactly as `MIRROR_AND_REGISTRY.md` Section 8.2 (same account `20558'`, same gap limit and allocation rule of Section 8.3 there):

| Key | Derivation |
| :--- | :--- |
| `alice_refund_auth` index `i` | `m/44'/501'/20558'/5'/i'` |
| `bob_claim_auth` index `i` | `m/44'/501'/20558'/6'/i'` |

Recovery discovery uses `getProgramAccounts` on this program with `dataSize = 448` and `memcmp` at `40` (Alice) or `72` (Bob), and `dataSize = 312` with `memcmp` at `24` or `56`.

**Target-chain secrets.** With `seed_X = HMAC-SHA512(key = "parnote-swap-seed-v3", data = root)[0..32]` (`MIRROR_AND_REGISTRY.md` Section 8.2, the same value for both roles):

```text
ctx(role, label, salt) = "parnote-secp-key-v1"                 (19 bytes, SECP_KEY_TAG)
                      || u8(16) || "escrow-secp256k1"          (17 bytes, ADAPTER_ID)
                      || u32_be(role)                          ( 4 bytes)
                      || u8(len(label)) || label               (ASCII, no NUL)
                      || escrow_program_id[32]
                      || asset_chain_tag[16]                   (the 16-byte NUL-padded terms field)
                      || target_network_id[32]                 (the terms field, Section 8.7)
                      || salt[16]
k_ctr = HMAC-SHA256(key = seed_X, data = ctx(role, label, salt) || u8(ctr))      for ctr = 0, 1, 2, ..., 255
x     = the first k_ctr that, read as a 256-bit big-endian integer, satisfies 1 <= k_ctr < N
```

| Secret | `role` | `label` | `salt` | Public value in the terms |
| :--- | :--- | :--- | :--- | :--- |
| `u_a` | `5` | `"u_a"` | `alice_salt` | `U_a = u_a * G` (SEC1 compressed) |
| `u_b` | `6` | `"u_b"` | `bob_salt` | `U_b = u_b * G` (SEC1 compressed) |
| `bob_refund_sk` | `6` | `"bob_refund"` | `bob_salt` | `bob_refund_xonly = x(bob_refund_sk * G)` (BIP340 x-only) |

- **Rejection.** A candidate `0` or `>= N` (probability about `2^-128` per draw) is rejected and the counter byte is replaced (never accumulated) by `ctr + 1`. Exhausting all `256` counters is unreachable in practice; the SDK then aborts and draws a fresh salt. The counter is not stored: recovery repeats the same deterministic search.
- **Binding.** `ADAPTER_ID` separates these keys from every other adapter; `role` and `label` separate Alice's share, Bob's share and Bob's CLTV key; `escrow_program_id` separates deployments; `asset_chain_tag` and `target_network_id` separate chains and networks (a testnet swap never shares a key with a mainnet swap); the per-swap 16-byte CSPRNG salt makes every key single-use, even when two devices share a seed. A party never reuses a salt; a fresh negotiation always draws fresh salts.
- **Terms checks.** Before signing any terms the deriving party checks its own public value against the terms field byte for byte, that `U_a` and `U_b` are canonical compressed points on the curve, `x(U_a) != x(U_b)` (`U_a != +/- U_b`, `SECP-D7`), and `bob_refund_xonly` differs from both x-coordinates (the on-chain open rules of Section 4).

**Taproot key reconstruction.** With `[U_a, U_b]` in this fixed order:

1. `P = KeyAgg([U_a, U_b]) = a_1 * U_a + a_2 * U_b` (BIP327, no tweaks; `a_2 = 1` because `U_b != U_a`), and `P != O`.
2. `g = 1` if `P` has an even `y`, else `g = N - 1` (BIP341 uses `P_even = lift_x(x(P))`, that is `g * P`).
3. `t = int(H_TapTweak(x(P) || tapleaf_hash))` with `t < N` (else the output is invalid and the swap is refused), and `Q = P_even + t * G != O`.
4. `d_Q = (g * (a_1 * u_a + a_2 * u_b) + t) mod N`, `d_Q != 0`, and `x(d_Q * G) == x(Q)`.
5. BIP340 signing with `d_Q` applies the BIP340 rule itself: the signer negates `d_Q` when `Q` has an odd `y`. The tweak parity is therefore never applied twice: `g` corrects the parity of `P` only, and BIP340 corrects the parity of `Q` only.

**Recovery-time validation.** Before any target-chain signature, the recovering party checks, failing closed on the first violation:

1. `U_self == u_self * G` against the stored own key (full layout), or, in the settled layout (which stores only `counterparty_U`), that the rebuilt `scriptPubKey` equals the `scriptPubKey` of the target-chain output it is about to spend.
2. `counterparty_U` is a canonical SEC1 compressed encoding of a point on the curve, and `x(U_a) != x(U_b)`.
3. A non-zero `revealed_secret` is a canonical scalar (`1 <= r < N`) with `r * G == counterparty_U` exactly (compressed equality, so the parity matches).
4. `P != O`, `t < N`, `Q != O`, `d_Q != 0`, and `x(d_Q * G) == x(Q)`.
5. For a CLTV sweep: `x(bob_refund_sk * G) == bob_refund_xonly` and the control block commits to `Q` (Section 8.7).

### 8.3 Off-Chain Lifecycle of the Secret-Bearing Transitions

The shared SDK rules of `ESCROW_ED25519.md` Section 6.4 apply to this adapter unchanged where they concern Solana transactions: item 1 (`recent_blockhash` only, never a durable nonce), item 2 (`"finalized"` view across `>= 2` independent RPC legs with byte-identical `EscrowState`, `SDK_RPC_CLOCK_SPREAD_MAX = 30` s, `now_lo` / `now_hi`, `SDK_CLOCK_SKEW_MAX = 120` s vetoing new risk entry only), and item 5 (the `SECRET_BROADCAST(kind)` WAL record appended and `fsync`ed **before** the first network send; in-flight tracking from signing until the transaction is observed `"finalized"` or the `"finalized"` tip passes its `lastValidBlockHeight`; at most one escrow instruction kind in flight; retries never vetoed early). This program has no `t2` and no `punish`, so every `t2` bound of that section is void here.

**Alice: `refund(u_a)`.**

| Step | Rule |
| :--- | :--- |
| From `Open` | Initial broadcast iff the quorum view shows `Open`, `t0 <= now_lo`, and the clock-spread veto passes. While `now_lo <= t_ready_deadline` and a lock output that matches the terms (exact `scriptPubKey` of Section 8, exact `target_amount`) is visible in the target-chain mempool or chain, Alice MUST NOT refund automatically: she waits for `target_min_conf` confirmations and signs `set_ready` instead (the analogue of `ESCROW_ED25519.md` Section 6.4 item 9). |
| From `Ready` | Initial broadcast iff the quorum view shows `Ready` and `t_claim_deadline + SDK_REFUND_START_DELAY_S <= now_lo` (`60` s), with a `"finalized"` state re-read immediately before signing, and the monotonic timer of `ESCROW_ED25519.md` Section 6.4 item 2 (`claim_window + 60` s since this process observed `Ready`, or a fresh timer after a restart). The local wall clock never allows the broadcast. Since `claim` requires `now < t_claim_deadline` on chain and the `"finalized"` clock already passed it, no `claim(u_b)` can land after this point. There is no upper bound: the timer always completes, so no interactive confirmation is ever needed. |
| WAL | `SECRET_BROADCAST(refund)` holds the signed bytes, the `recent_blockhash` and `lastValidBlockHeight`. After it exists Alice MUST NEVER sign `set_ready` for this swap (Bob would hold `u_a` and `u_b`). |
| Retry | Re-sign with a fresh `"finalized"` `recent_blockhash` from any reachable RPC, and rebroadcast identical bytes, until `>= 2` RPCs report a terminal state at `"finalized"`. No deadline applies (no `t2`, no `punish`). |
| Recovered, no WAL | Alice assumes `u_a` may already be public: she never signs `set_ready`, and her first `refund` is an initial broadcast under the rows above (fresh timer from `Ready`). |

**Bob: `claim(u_b)`.** Section 8.1 rules 2 to 5 apply. In addition, after broadcasting `claim(u_b)` Bob MUST NEVER co-sign `cancel_mutual` for this swap (Alice could recover her `SOL` while holding `u_b`); a recovered Bob without a WAL never co-signs `cancel_mutual` either, and his first `claim` is an initial broadcast (`< t_claim_deadline - 600` s on both clocks).

**`refund_secretless` and Alice's WAL.** The 1-byte form carries no secret and creates no `SECRET_BROADCAST` record, but it is an escrow transaction subject to in-flight tracking. Alice signs it only if all of the following hold:

1. the quorum view shows `Open` or `Ready` and `t_target_refund + SECRETLESS_REFUND_MARGIN_S <= now_lo`;
2. no `SECRET_BROADCAST(refund)` record exists for the swap. Once `u_a` was broadcast, Alice keeps using the 33-byte form: `u_a` is already public, and landing it on chain gives Bob the key-path sweep with full RBF freedom;
3. `u_a` is unavailable (the re-derived `U_a` of Section 8.2 does not match the stored key, or the terms were not made by this wallet) or Alice chooses not to reveal it (for example because Bob never locked).

Both forms end in `Refunded`; the settled layout then carries `revealed_secret = u_a` or `[0; 32]` (`SECP-D12`).

### 8.4 Cross-Chain Clocks and CLTV Timing

Three independent conditions are involved; none implies another.

1. **Solana eligibility (on chain).** `refund_secretless` is valid when the Solana `Clock::unix_timestamp >= t_target_refund + 3_600`. It is evaluated by the program on the Solana clock alone.
2. **Target-chain CLTV validity (consensus of the target chain).** Bob's script-path spend carries `nLockTime = t_target_refund` and `nSequence = 0xFFFFFFFE`. `OP_CHECKLOCKTIMEVERIFY` requires a time-based `nLockTime >= t_target_refund` and a non-final `nSequence`; BIP113 then admits the transaction into a block only when the median time past (MTP) of the previous 11 blocks is strictly greater than `nLockTime` (`IsFinalTx`), that is `MTP > t_target_refund`. MTP lags UTC by about `6` block intervals: about `1` h on BTC (`600` s blocks) and about `15` min on LTC (`150` s blocks). Bob's SDK reads the target node's tip `mediantime` and broadcasts the CLTV sweep only once `mediantime > t_target_refund`.
3. **Target-chain finality.** A sweep counts as done only after `target_min_conf` confirmations (reorg exposure, as for the lock).

**Two-clock assumption.** The ordering of 1 and 2 relies on the Solana clock tracking UTC (its stake-weighted timestamp stays within the cluster's drift bounds) and on the target-chain MTP tracking UTC minus the lag above, with independent stalls: a Solana halt freezes condition 1 while the target chain keeps advancing, and a target-chain hash-rate stall freezes condition 2. Hence `now >= t_target_refund + 3_600` on Solana does **not** prove that the CLTV leaf is spendable; it only makes that likely under normal operation. The safety argument never relies on this ordering: after any `Refunded` transition Alice holds no path to the target-chain output (the key path needs `u_b`, the script path needs `bob_refund_sk`), so a lag only delays Bob.

**Alice's sweep deadline on `Claimed`.** The CLTV leaf stays a live alternative for Bob after `Claimed`. Block timestamps may run up to `2` h ahead of network time, so in the adversarial worst case MTP can lead UTC. Alice's SDK therefore MUST get her key-path sweep confirmed before the wall clock reaches `t_target_refund - SDK_MTP_FUTURE_MARGIN_S` (`7_200` s); `SDK_TARGET_REFUND_GAP_POLICY_S = 172_800` s leaves her at least `165_600` s after `t_claim_deadline` for that sweep, including RBF fee bumps.

### 8.5 Seed-Only Recovery and the Retention Period

Dispatch on `(role, status)` from the strictly decoded full (`448 B`) or settled (`312 B`) layout; `asset_chain_tag` and `target_network_id` MUST map to a supported row of Section 8.7, otherwise the SDK aborts and never guesses a chain.

| Party and state | Seed + on-chain account alone | Needs `SwapTermsSecp256k1` |
| :--- | :--- | :--- |
| (Alice, `Claimed`): key-path sweep with `d_Q` | Complete: own salt (`alice_salt` or `recovery_salt`), `u_a` (Section 8.2), `U_b` or `counterparty_U`, `revealed_secret = u_b`, `terms_hash`, `t_target_refund`, `bob_refund_xonly`, `target_height_hint` | Nothing |
| (Bob, `Refunded` with `u_a`): key-path sweep with `d_Q` | Complete: own salt, `u_b`, `U_a` or `counterparty_U`, `revealed_secret = u_a`, and the Tapleaf fields | Nothing |
| (Bob, `Refunded` secretless or `Cancelled`): CLTV script-path sweep | Complete: own salt, `u_b` (for `P`), `bob_refund_sk`, `U_a` or `counterparty_U`, `terms_hash`, `t_target_refund` | Nothing |
| `SOL` settlement, `close_settled_state` | Complete | Nothing |
| (Alice, `Open` or `Ready`): lock check, `refund(u_a)` | Complete: the full layout stores `target_amount`, `target_min_conf`, both keys and `terms_hash` | Nothing |
| (Bob, `Open` or `Ready`): own-lock check, `claim(u_b)` | Complete (full layout) | Nothing |

The `312 B` settled layout is retained until at least `settled_at + RETENTION_S` (30 days); afterwards anyone may close it to `alice_refund_auth`. The target-chain obligations relate to it as follows:

- **(Alice, `Claimed`)**: the binding deadline is `t_target_refund - SDK_MTP_FUTURE_MARGIN_S` (Section 8.4), not the retention period. Bob may settle at once, so the settled record outlives this deadline by construction (`RETENTION_S` is far above `SDK_TARGET_REFUND_GAP_POLICY_S`).
- **(Bob, `Refunded` or `Cancelled`)**: Alice holds no path to the output, so there is no race; the only deadline is the record itself. Bob MUST complete his sweep (`target_min_conf` confirmations) before `settled_at + RETENTION_S`. After a close, `bob_salt` and `u_a` survive only in archival `open_swap_public` / `create_swap` and `refund` calldata, which RPC operators may prune.
- A live (unsettled) full layout has no retention limit. Settlement is deadline-free, so a sweeper that recovers late can still find the full layout if nobody settled.
- The early `close_settled_state` co-signing rule of `ESCROW_ED25519.md` Section 6.4 item 12 applies: the sweeper co-signs an early close only after its sweep has `target_min_conf` confirmations.

### 8.6 Negotiation Proof of Knowledge (`"parnote-secp-pok-v1"`)

Each party proves knowledge of the secret behind its key share before the counterparty signs any terms or locks funds:

```text
ctx = asset_chain_tag[16] || target_network_id[32] || escrow_program_id[32] || alice_salt[16] || bob_salt[16]
   || U_a[33] || U_b[33] || bob_refund_xonly[32]                                                      (210 bytes)
msg = H_tag("parnote-secp-pok-v1", role[1] || ctx)          (BIP340 tagged hash; role 0x01 = Alice proves U_a, 0x02 = Bob proves U_b)
pok = BIP340_sign(u_self, msg, aux_rand)                    (64 bytes)
valid iff BIP340_verify(x(U_self), msg, pok) and U_self is a canonical compressed point on the curve
```

The proof binds the deployment, both salts and every key that enters the Taproot output, so it cannot be replayed into another swap or into a key set substituted after seeing it. BIP327 `KeyAgg` coefficients already defeat rogue-key aggregation; the proof additionally refuses counterparties that cannot sign for their share. Any other role byte is invalid.

### 8.7 Target Networks, Addresses and Sweep Transactions

`target_network_id` is the target chain's genesis block hash in the byte order displayed by `getblockhash 0` (big-endian display order). The SDK supports exactly these rows; mainnet rows stay disabled in SDK releases until this adapter is frozen and audited:

| `asset_chain_tag` | Network | `target_network_id` (display order) | Segwit HRP | Enabled |
| :--- | :--- | :--- | :--- | :--- |
| `bitcoin:BTC` | mainnet | `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f` | `bc` | no |
| `bitcoin:tBTC` | testnet3 | `000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943` | `tb` | yes |
| `bitcoin:tBTC` | testnet4 | `00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043` | `tb` | yes |
| `bitcoin:tBTC` | regtest | `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206` | `bcrt` | yes |
| `bitcoin:sBTC` | signet | `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6` | `tb` | yes |
| `litecoin:LTC` | mainnet | `12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2` | `ltc` | no |
| `litecoin:tLTC` | testnet4 | `4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0` | `tltc` | yes |
| `litecoin:tLTC` | regtest | `530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9` | `rltc` | yes |

**Lock output.** `scriptPubKey = 0x51 0x20 || x(Q)` (P2TR, witness version 1), shown as a BIP350 Bech32m address with the row's HRP. Bob's lock pays exactly `target_amount >= 10_000` units to it.

**Sweep transaction.** Version `2`, exactly one input (the lock outpoint), exactly one output (a P2TR destination `0x51 0x20 || x32`, or a P2WPKH destination `0x00 0x14 || h20` from a BIP173 Bech32 address), no annex:

| Path | `nSequence` | `nLockTime` | Witness | Weight units | `vsize` (P2TR / P2WPKH output) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Key path (`d_Q`) | `0xFFFFFFFD` | `0` | `[sig64]` | `4 * base + 68` | `111` / `99` |
| Script path (CLTV) | `0xFFFFFFFE` | `t_target_refund` | `[sig64, leaf_script, control_block]` | `4 * base + 178` (4-byte `CScriptNum`) or `+ 179` (5-byte) | `139` / `127` (4-byte), `139` / `127` (5-byte) |

with `base = 94` (P2TR output) or `82` (P2WPKH output) non-witness bytes and `vsize = ceil(weight / 4)`. Signatures use `SIGHASH_DEFAULT` (`0x00`, 64-byte BIP340 signature, no sighash byte) over the BIP341 `TapSighash` of the single input (`spend_type = 0` key path; `spend_type = 2` script path with `tapleaf_hash`, `key_version = 0x00`, `codesep_pos = 0xFFFFFFFF`). The control block is `(0xc0 | parity(Q)) || x(P)` (33 bytes: a single leaf, empty Merkle path). The SDK refuses a sweep unless `1 <= fee_rate` (sat/vB), `fee = fee_rate * vsize`, and the output stays at or above the dust floor (`330` for P2TR, `294` for P2WPKH). Production signing uses fresh `aux_rand`; vectors use `aux_rand = [0; 32]`.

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
| `SECP-D12` | Settlement of a `Refunded` swap by the secretless fallback. | `counterparty_U = U_a`, `recovery_salt = bob_salt`, `revealed_secret = [0; 32]`. Bob sweeps through the CLTV Tapleaf (Section 8.7) once the target-chain condition `MTP > t_target_refund` holds. Under normal operation it already holds when the Solana clock reaches `t_target_refund + 3_600` (BTC MTP lags UTC by about 1 h, LTC by about 15 min), but this is a two-clock assumption, not an on-chain guarantee (Section 8.4): Bob's SDK checks the target-chain MTP and waits if necessary, which delays but never endangers his sweep. |
| `SECP-D13` | `is_unpayable` for `DEPLOYER_FEE_RECIPIENT` (`settle_*`) vs `bob_claim_auth` (`set_ready`). | Unified onto `BOND-D7` for `DEPLOYER_FEE_RECIPIENT`: `dfr.executable() || !dfr.is_owned_by(&SYSTEM_PROGRAM_ID)`, applied strictly to `deployer_fee_recipient` and never to winner payout recipients. `set_ready` stipend disbursement keeps `bob.executable() || bob.is_owned_by(&SYSVAR_OWNER)`. |
| `SECP-D14` | Disambiguation of the two `refund` forms. | By exact data length: `33` bytes is `refund(u_a)`, `1` byte is the secretless form; any other length is `InvalidInstructionData`. |
| `SECP-D15` | Cluster-restart gate on `claim` (the v2.3 draft `ready_slot` and `RestartDetected` `0x7026`). | Removed. `ready_slot` was never re-anchored after `set_ready`, so any restart that rolled back an unfinalized `claim(u_b)` after Alice observed `u_b` blocked Bob's re-claim permanently and let Alice take both the target-chain output (with `u_b`) and the `SOL` (with `refund(u_a)`). Bytes `408..448` became zero-checked reserved bytes again (v2.2 layout, `STATE_VERSION = 1`); `SECP-D16` later assigns `408..412` to `integrator_id`. Restart safety relies on the `86_400` s on-chain gap and Section 8.1. |
| `SECP-D16` | Integrator (affiliate) attribution for relayer-submitted openings. | Opaque `integrator_id: u32` appended to the terms at offset `312` (`SWAP_TERMS_LEN = 316`), bound in `terms_hash` and therefore in the `fund_swap_from_pool` proof, and copied into the first 4 formerly reserved bytes of both layouts (full `408`, settled `296`; both sizes and `STATE_VERSION = 1` unchanged). No on-chain rule reads it; `0` means no integrator. The SDK defaults it to `0` unless the caller sets it. |

## 10. Test Vectors

- [`vectors/escrow_secp256k1_v2_vectors.json`](vectors/escrow_secp256k1_v2_vectors.json): `mul_base_eq`, `mul_mod_n`, `CScriptNum`, `asset_chain_tag`, terms, `terms_hash`, PDAs and Key-Handover vectors of Sections 4 to 8.
- [`vectors/escrow_secp256k1_recovery_v1.json`](vectors/escrow_secp256k1_recovery_v1.json): seed-only Taproot recovery of Sections 8.2 to 8.7 for `bitcoin:*` and `litecoin:*` (mainnet, testnet and regtest rows) across the `Claimed` key-path sweep (Alice), the `Refunded` key-path sweep with `u_a` (Bob) and the secretless `Refunded` CLTV script-path sweep (Bob, 4-byte and 5-byte `CScriptNum`): wallet root, `seed_X`, the SLIP-0010 role `5` / `6` authority seeds, every derived secret with its counter, the terms, the full and settled layouts, `KeyAgg`, Tapleaf, tweak, output key, addresses for every network row, the lock and sweep transactions with their BIP341 sighash, BIP340 signature (`aux_rand = [0; 32]`), `vsize`, `fee` and `txid`, the negotiation proofs of Section 8.6, and negative Bech32 / Bech32m cases.

Both files are generated by [`vectors/gen/gen_pex_vectors.py`](vectors/gen/gen_pex_vectors.py) from plain Python big integers and `hashlib` (self-checked against published BIP340, BIP327, BIP341 and BIP350 vectors), verified independently by [`ref-vectors/tests/secp_recovery.rs`](ref-vectors/tests/secp_recovery.rs) (`num-bigint` arithmetic) and consumed by `sdk/parnote-sdk-core` (`k256`). `python3 -I vectors/gen/gen_pex_vectors.py --check` fails if a committed file differs from a fresh generation.
