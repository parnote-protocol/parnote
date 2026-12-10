# Parnote Oracle and Bilateral Quote Memo (`ADR-005`)

- **Status:** `DRAFT` (Phase 3.3, pending Gate review; Phase 3.5b asset table update, Section 2)
- **License:** `CC0-1.0`
- **Dependencies:** `ESCROW_ED25519.md` (`FROZEN`, Gate 0), `MIRROR_AND_REGISTRY.md` (`FROZEN`, Phase 3.1 rev 4)

## 1. Scope and Non-Goals

This document specifies:

1. The bilateral on-chain `spl-memo` v2 quote commitment format (`PNQ1`) attached to `set_ready` and `claim` transactions without modifying any frozen `parnote-pool` or `parnote-escrow-ed25519` ELF.
2. The deterministic integer-only `PRICE_E8` formula, the `50 bps` logarithmic tick grid, and the `SwapTermsV3` realized-ratio cross-check.
3. The normative SDK negotiation, WAL persistence, instruction ordering, omission, re-sign, and co-sign refusal rules.
4. The `parnote-oracle-v1` signed snapshot schema, two-tier key delegation, curated adapter list (`oracle-adapters.json`), continuous ELF and deploy-slot verification, anti-wash aggregation, and deterministic replay verification.

All calculations in this specification are strictly integer-only. Floating-point arithmetic MUST NOT be used in encoding, snapping, ratio validation, aggregation, or snapshot canonicalization.

## 2. Canonical Asset Mapping

Memo asset tokens are distinct from `ADR-004` cross-wallet seed derivation `chain_tag` values. Every supported escrow `asset_chain_tag` (`ESCROW_ED25519.md` Section 1) maps to a canonical uppercase ASCII memo token (`<ASSET>`) and target-chain decimal count (`D_target`):

| Escrow `asset_chain_tag` | Memo `<ASSET>` | Target Decimals (`D_target`) | Status |
| :--- | :--- | ---: | :--- |
| `zephyr:ZPH` | `ZPH` | `12` | Enabled |
| `zephyr:ZSD` | `ZSD` | `12` | Enabled (Phase 3.5b) |
| `zephyr:ZRS` | `ZRS` | `12` | Enabled (Phase 3.5b) |
| `zephyr:ZYS` | `ZYS` | `12` | Enabled (Phase 3.5b) |
| `monero:XMR` | `XMR` | `12` | Reserved |

`zephyr:ZYS` (Zephyr yield share) is not among the Gate 0 reserved tags of `ESCROW_ED25519.md` Section 1; the escrow program is asset-agnostic, and the tag is added here with the same `12` decimals as every other Zephyr asset. The oracle indexer still counts only the assets enabled in its own configuration: `oracle-collector` tracks the four Zephyr assets (`ZPH`, `ZRS`, `ZSD`, `ZYS`) by default and `XMR` only when explicitly enabled. Replay verification takes the asset set from the signed `payload.assets` (with `ZPH` always included), so a snapshot signed by a `ZPH`-only collector keeps replaying byte-for-byte.

Parsers MUST validate `<ASSET>` matches `^[A-Z0-9]{1,8}$` and equals the exact mapped token for `SwapTermsV3.asset_chain_tag`.

## 3. Wire Format (`PNQ1`)

### 3.1 SPL Memo v2 Envelope

- **Program ID:** `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (SPL Memo v2)
- **Accounts:** Strictly `0` accounts (`accounts = []`). Signer binding is provided by Solana's transaction-wide `Message` signature of `alice_refund_auth` on `set_ready` and `bob_claim_auth` on `claim`.
- **Instruction position:** Top-level instruction ONLY (never inner CPI, never parsed from `meta.logMessages`), strictly on transactions with `meta.err == null`.
- **SDK canonical instruction order:**
  ```text
  [SetComputeUnitLimit, SetComputeUnitPrice, escrow_ix, spl_memo_v2_ix]
  ```
  The escrow instruction (`set_ready` or `claim`) is at top-level index `i` and the SPL Memo v2 instruction is at top-level index `i + 1`.
- **Transaction exclusivity:** A memo-bearing transaction MUST contain at most one escrow instruction, at most one SPL Memo v2 instruction, and zero non-ComputeBudget auxiliary instructions (any Jito bundle tip MUST live in a separate bundle transaction).
- **Compute unit constants (measured on frozen `d01e224` ELF in mainnet-parity LiteSVM, worst-case low PDA bump `249`/`249`, 0-lamport `bob_claim_auth` `claim_stipend = 5_000_000` transfer CPI, and max-90-byte `PNQ1` memo):**
  - `DEADLINE_IX_CU_LIMIT = 20_000` (non-memo ceiling for `claim`, `refund`, `punish`; LiteSVM measured `3,543 CU` for `claim` with `SetComputeUnitLimit` + `SetComputeUnitPrice`).
  - `SET_READY_CU_LIMIT = 20_000` (non-memo ceiling for `set_ready`; LiteSVM measured `2,832 CU` with `claim_stipend` transfer CPI to a 0-lamport `bob_claim_auth` and `SetComputeUnitLimit` + `SetComputeUnitPrice`).
  - `ORACLE_MEMO_EXTRA_CU = 15_000` (conservative headroom over LiteSVM-measured `+287 CU` for a max-90-byte 0-account SPL Memo v2 instruction and `~5,000-8,000 CU` on legacy SPL Memo v2 builds).
  - `DEADLINE_IX_WITH_MEMO_CU_LIMIT = 35_000` (`DEADLINE_IX_CU_LIMIT + ORACLE_MEMO_EXTRA_CU`; LiteSVM measured `3,830 CU` for `claim` + 90-byte `PNQ1` memo).
  - `SET_READY_WITH_MEMO_CU_LIMIT = 35_000` (`SET_READY_CU_LIMIT + ORACLE_MEMO_EXTRA_CU`; LiteSVM measured `3,119 CU` for `set_ready` + `claim_stipend` transfer CPI + 90-byte `PNQ1` memo).

### 3.2 Payload Encoding

The SPL Memo v2 instruction data is strict 7-bit printable ASCII with no leading/trailing whitespace, no NUL byte, and total length `<= 90` bytes:

```text
PNQ1:<ASSET>:<STATE_PDA_B58>:<BID_E8>:<ASK_E8>
```

| Field | Grammar / Bounds |
| :--- | :--- |
| Prefix | Exact literal `PNQ1` (4 bytes) |
| Delimiter | Exact literal `:` (4 occurrences, 5 fields total) |
| `<ASSET>` | `1..=8` uppercase ASCII `[A-Z0-9]` characters matching Section 2 |
| `<STATE_PDA_B58>` | Canonical base58 encoding of the 32-byte `EscrowState` PDA (`32..=44` chars; must decode to 32 bytes and re-encode byte-identically) |
| `<BID_E8>` | Canonical base-10 integer `[1-9][0-9]{0,14}` (`1..=15` digits, no leading zeros, no sign) |
| `<ASK_E8>` | Canonical base-10 integer `[1-9][0-9]{0,14}` (`1..=15` digits, no leading zeros, no sign) |

Maximum wire byte length:

```text
len("PNQ1:") + max_len(ASSET) + 1 + max_len(STATE_PDA_B58) + 1 + max_len(BID_E8) + 1 + max_len(ASK_E8)
= 5 + 8 + 1 + 44 + 1 + 15 + 1 + 15 = 90 bytes
```

### 3.3 Numeric Value and Spread Invariants

Let `MIN_PRICE_E8 = 1` and `MAX_PRICE_E8 = 999_999_999_999_999` (`10^15 - 1`).

Every valid `PNQ1` payload MUST satisfy all of:

1. `MIN_PRICE_E8 <= bid_e8 <= ask_e8 <= MAX_PRICE_E8`.
2. Both `bid_e8` and `ask_e8` lie on the canonical `50 bps` logarithmic tick grid (Section 5).
3. Spread bound `<= 500 bps` (exact integer check in `u128`):
   ```text
   (ask_e8 - bid_e8) * 10_000 <= bid_e8 * 500
   ```
   (equivalently `ask_e8 * 20 <= bid_e8 * 21`).

## 4. Realized `PRICE_E8` Formula

`PRICE_E8` represents the integer `1e8`-scaled whole target-asset units per `1 SOL` (`10^9` lamports), fee-adjusted symmetrically for the adapter's compile-time `DEPLOYER_FEE_BPS` (and strictly excluding `claim_stipend`).

Given:
- `target_amount: u64` (`> 0`, target-chain atomic units from `SwapTermsV3`)
- `payout_amount: u64` (`> 0`, net `SOL` lamports received by Bob from `SwapTermsV3`)
- `D_target: u8` (target-chain decimals from Section 2; `12` for `zephyr:ZPH`)
- `deployer_fee_bps: u16` (`0..=200`, compile-time adapter fee from `ADR-003`)

Compute using exact integer arithmetic (`u128` / arbitrary precision):

```text
deployer_fee = floor(payout_amount * deployer_fee_bps / 10_000)
```

Note that Alice commits `payout_amount + deployer_fee` lamports (excluding `claim_stipend`), while Bob receives `payout_amount` lamports. Using the exact midpoint SOL basis `payout_amount + deployer_fee / 2` (expressed without halving loss as `2 * payout_amount + deployer_fee`) removes directional fee bias across `SOL -> ZPH` and `ZPH -> SOL` swaps on any adapter fee tier (`0..=200 bps`) and reduces identically to `target_amount / payout_amount` when `deployer_fee_bps == 0`:

```text
If D_target <= 17:
    num = target_amount * 2 * 10^(17 - D_target)
    den = 2 * payout_amount + deployer_fee
Else:
    num = target_amount * 2
    den = (2 * payout_amount + deployer_fee) * 10^(D_target - 17)

realized_price_e8 = round_half_even(num, den)
```

where `round_half_even(num, den)` is exact IEEE-754 ties-to-even integer division:

```text
q = num / den
r = num % den
if 2 * r > den:
    return q + 1
elif 2 * r < den:
    return q
else:
    return q + (q % 2)
```

For `zephyr:ZPH` (`D_target = 12`), `17 - D_target = 5`, so `num = target_amount * 200_000`.

A swap whose `realized_price_e8` is `0` or `> MAX_PRICE_E8` MUST NOT carry an oracle memo and MUST be rejected by the indexer.

## 5. Integer-Only `50 bps` Logarithmic Tick Grid

The global canonical tick grid `G` is a strictly increasing sequence of integers in `[1, MAX_PRICE_E8]` anchored at `T(0) = 100_000_000` (`1.00000000` in `E8`):

- **Anchor:** `T(0) = 100_000_000`.
- **Upward recurrence (`k >= 0`):**
  ```text
  next = (T(k) * 201 + 100) / 200
  stop when next > MAX_PRICE_E8
  T(k + 1) = next
  ```
- **Downward recurrence (`k <= 0`):**
  ```text
  prev = min(T(k) - 1, (T(k) * 200 + 100) / 201)
  stop when prev < 1
  T(k - 1) = prev
  ```

Properties:
- Strictly increasing (`T(k) < T(k + 1)` for all `k`).
- Every value in `1..=99` is a tick; integer rounding widens relative steps on small ticks (`100..99_999`) and converges to `49.96-50.05 bps` for all ticks `>= 100_000` (`1e5`).
- Total grid size is `6,077` ticks with `G[0] = 1` and `G[len(G) - 1] = 996_656_552_585_840` (small enough to materialize in memory in `< 1 ms` and search in `O(log N)` with zero floats).
- **Snapping helpers:**
  - `snap_bid(raw)`: largest tick `t in G` with `t <= raw` (rejects `raw < 1` or `raw > MAX_PRICE_E8`).
  - `snap_ask(raw)`: smallest tick `t in G` with `t >= raw` (rejects `raw < 1` or `raw > G[len(G) - 1]` = `996_656_552_585_840`, since no tick exists in `(996_656_552_585_840, 999_999_999_999_999]`).
  - `prev_tick(t)`: if `t = G[i]` and `i > 0`, `G[i - 1]`; if `i == 0`, `G[0]` (`1`).
  - `next_tick(t)`: if `t = G[i]` and `i + 1 < len(G)`, `G[i + 1]`; else `G[len(G) - 1]`.

## 6. `SwapTermsV3` Realized-Ratio Cross-Check

Both SDKs (before signing `set_ready` or `claim`) and the oracle indexer (when validating matched memos against the opening transaction `create_swap` or `open_swap_public`) MUST verify:

1. `memo.asset` equals the Section 2 mapping of `terms.asset_chain_tag`.
2. `memo.state_pda` equals the canonical `EscrowState` PDA derived from `terms` and `adapter.program_id`.
3. `memo.bid_e8` and `memo.ask_e8` satisfy Section 3.3 (in range, on tick grid, `bid <= ask`, spread `<= 500 bps`).
4. Let `realized = realized_price_e8(terms.target_amount, terms.payout_amount, D_target, adapter.deployer_fee_bps)`.
   Let `lo = prev_tick(memo.bid_e8)` and `hi = next_tick(memo.ask_e8)`.
   Verify:
   ```text
   lo <= realized && realized <= hi
   ```

Any failure MUST refuse signing (in the SDK) or reject the swap from oracle aggregation (in the indexer) with a deterministic reason code.

## 7. Normative SDK Memo Rules

1. **Default-ON, Bilaterally Negotiated:** SDKs default `include_oracle_memo = true`. Both parties exchange their opt-in boolean during `POST /swap/init`. Effective inclusion is `alice_opt_in && bob_opt_in`. If either party opts out, NEITHER party attaches a memo. An SDK MUST reject a session configuration that supplies a memo string when `include_oracle_memo == false`, or omits a memo string when `include_oracle_memo == true`.
2. **WAL Persistence Before Signing & Liveness-Safe Revalidation:** `include_oracle_memo` and the exact canonical `PNQ1:...` string MUST be persisted in `SwapWal` (`Negotiated` record) before any escrow transaction is signed. Hard validation failures apply ONLY at negotiation time (before `Negotiated` is persisted). On `resume`, `set_ready`, or `claim`, if a persisted memo fails revalidation, the SDK MUST log a warning and degrade cleanly to memo-off so swap liveness never depends on oracle memo parsing. Recovered sessions without WAL history default to `include_oracle_memo = false`.
3. **Claim Liveness Priority & Constant Per-CU Priority Price (Strict Omission Rules):**
   - The per-CU `SetComputeUnitPrice` on a memo-bearing `claim(s_b)` MUST be computed against the non-memo ceiling (`DEADLINE_IX_CU_LIMIT`) so a memo-bearing `claim` NEVER bids less per CU than the memo-less variant. If scaling the total priority-fee budget by `DEADLINE_IX_WITH_MEMO_CU_LIMIT / DEADLINE_IX_CU_LIMIT` would exceed the payout-relative total fee cap (`min(2 % of payout, 0.05 SOL)` or the fee payer's available fee headroom), the SDK MUST omit `spl_memo_v2_ix` on that attempt instead of lowering per-CU priority price.
   - On the initial `claim(s_b)` (`attempt == 0`, before `SECRET_BROADCAST(claim)` is durable), the SDK MUST omit `spl_memo_v2_ix` if:
     - `quorum_clocks` or `t_claim_deadline` is unavailable, OR
     - `now_hi > t_claim_deadline - 900` (`< 15 min` remaining before refund timeout), OR
     - the serialized transaction with memo exceeds `1,232` bytes.
   - Identical-bytes rebroadcasts (`Action::Rebroadcast`) resend the exact original signed transaction bytes.
   - **ANY re-sign of `claim(s_b)` with a new blockhash** (`attempt > 0` or `SECRET_BROADCAST(claim)` already durable) MUST omit `spl_memo_v2_ix` and escalate priority fees per `MIRROR_AND_REGISTRY.md` Section 5.5.
4. **`set_ready` Fee & Re-Sign Rules:**
   - The first signed attempt of `set_ready` uses the SDK's normal `SetComputeUnitPrice` (unchanged by the memo) and attaches `spl_memo_v2_ix` when enabled and `<= 1,232` bytes.
   - If `set_ready` must be re-signed near `t_ready_deadline` (`now_hi > t_ready_deadline - 900` or clocks unavailable), fee escalation is permitted and `spl_memo_v2_ix` is omitted so swap liveness always dominates.
5. **Strictly Forbidden Instructions & Co-Sign Refusal:**
   - Memos MUST NEVER be attached to `refund`, `punish`, `cancel_mutual`, `close_settled_state`, `create_swap`, `fund_swap_from_pool`, `open_swap_public`, `close_unfunded`, `settle_public`, or `settle_to_pool`.
   - Co-signers (`authorize_cancel`, `authorize_close`, `inspect_cosign_message`) MUST explicitly refuse any `cancel_mutual` or early `close_settled_state` message containing an SPL Memo v2 instruction (or any non-escrow, non-ComputeBudget instruction).

## 8. Curated Adapter List (`oracle-adapters.json`)

The oracle indexes ONLY adapters explicitly listed in `oracle-adapters.json` (distinct from `parnote-registry.json`). Its canonical JCS hash `registry_sha256 = SHA256(JCS(oracle-adapters.json))` is committed inside every signed snapshot.

Each adapter entry specifies:
- `adapter_id`: unique ASCII slug (e.g. `"parnote-escrow-ed25519-50bps"`)
- `program_id`: base58 Solana program ID
- `deployer_fee_bps`: integer (`0..=200`)
- `upgrade_authority`: `null` (immutable `--final`) or pinned base58 authority pubkey
- `elf_sha256`: 64-char lowercase hex pinned audited ELF SHA-256
- `elf_len`: integer ELF byte length
- `pinned_deploy_slot`: integer expected `ProgramData.slot`
- `tier`: `"ESTABLISHED" | "PROBATION" | "INFORMATIONAL"`

### Continuous On-Chain Verification & Retroactive Quarantine

At every snapshot cycle, the oracle reads `Program` and `ProgramData` for every adapter from `>= 2` independent finalized Solana RPCs:
- Verifies `ProgramData` upgrade authority equals `upgrade_authority` (`None` if `null`, or exact pinned pubkey).
- Verifies `SHA256(ProgramData[45 .. 45 + elf_len]) == elf_sha256` and all trailing slack bytes are `0x00`.
- Verifies `ProgramData.slot == pinned_deploy_slot`.
- If ANY check fails (including an unpinned `ProgramData.slot` change after an intra-cycle flip-flop upgrade+restore):
  - The adapter is immediately marked `status = "QUARANTINED"` with `weight_applied_bps = 0`.
  - All swap datapoints for that adapter with `slot >= min(observed_program_data_slot, last_verified_clean_slot + 1)` are retroactively excluded (catching intra-cycle flip-flop upgrades where a malicious ELF was deployed at slot `X > last_verified_clean_slot` and restored at slot `Y > X` before the next poll, so swaps executed in `[X, Y)` are excluded alongside swaps `>= Y`).
  - Quarantine persists across subsequent cycles until `oracle-adapters.json` is explicitly updated with a newly audited pin.

## 9. Signed Oracle Snapshot Schema (`parnote-oracle-v1`)

### 9.1 Canonical JSON (Integer-Only JCS)

Both `delegation.payload` and `payload` use RFC 8785 JCS restricted strictly to integers, booleans, null, arrays, objects, and strings. Floating-point numbers (any JSON number containing `.`, `e`, or `E`) MUST be rejected by signers and verifiers.

### 9.2 Two-Tier Key Delegation

Separate `dev` and `prod` offline Ed25519 root keys are pinned in clients and `parnote-oracle-verify`. The offline root key signs a short-lived delegation certificate for the online `oracle-signer`:

```json
{
  "payload": {
    "cluster_genesis_hash": "<base58>",
    "delegated_pubkey": "<base58>",
    "domain": "parnote-oracle-delegation-v1",
    "env": "dev",
    "expires_at": 1797000000,
    "key_id": "dev-2026-12",
    "not_before": 1796000000,
    "root_pubkey": "<base58>"
  },
  "root_signature": "<128-char hex>"
}
```

Signature preimage:

```text
b"parnote-oracle-delegation-v1\x00" || utf8(JCS(delegation.payload))
```

All Ed25519 signatures MUST be verified with strict RFC 8032 validation (non-small-order public key, canonical `S`).

### 9.3 Snapshot Envelope and Payload

```json
{
  "delegation": { "...": "..." },
  "payload": {
    "assets": [
      {
        "adapter_divergence_bps": 0,
        "asset": "ZPH",
        "bilateral_memo_swap_count": 4,
        "cost_to_move_sol_lamports": "15000000000",
        "eligible_swap_count": 4,
        "ma_24h_sol_e8": "5000000000",
        "ma_24h_usd_e8": "300000000",
        "memo_coverage_bps": 10000,
        "one_sided_memo_count": 0,
        "sol_drift_bps": 12,
        "sol_drift_since_last_swap": false,
        "sources": [
          {
            "adapter_id": "parnote-escrow-ed25519-50bps",
            "avg_7d_daily_volume_lamports": "20000000000",
            "bilateral_memo_swaps": 4,
            "capped_volume_lamports": "12000000000",
            "deployer_fee_bps": 50,
            "elf_sha256": "<64-char hex>",
            "eligible_swaps": 4,
            "ma_24h_sol_e8": "5000000000",
            "program_data_slot": 1000,
            "program_id": "<base58>",
            "quarantine_reason": null,
            "quarantine_since_slot": null,
            "spot_sol_e8": "5000000000",
            "status": "ACTIVE",
            "upgrade_authority": null,
            "volume_24h_lamports": "12000000000",
            "weight_applied_bps": 10000
          }
        ],
        "spot_sol_e8": "5000000000",
        "spot_usd_e8": "300000000",
        "spot_vs_ma_divergence_bps": 0,
        "status": "OK"
      }
    ],
    "claims_root_sha256": "<64-char hex>",
    "cluster_genesis_hash": "<base58>",
    "cross_rates": [],
    "domain": "parnote-oracle-v1",
    "env": "dev",
    "expires_at": 1796350240,
    "finalized_blockhash": "<base58>",
    "finalized_slot": 250000,
    "min_payout_lamports": "500000000",
    "prev_snapshot_sha256": "<64-char hex>",
    "registry_sha256": "<64-char hex>",
    "sequence": 1,
    "sol_usd": {
      "feeds_used": [
        { "price_e8": "15000000000", "source": "coinbase", "timestamp": 1796349990 },
        { "price_e8": "15005000000", "source": "kraken", "timestamp": 1796349991 },
        { "price_e8": "14998000000", "source": "pyth", "timestamp": 1796349992 }
      ],
      "price_e8": "15000000000",
      "pyth_cluster": "devnet",
      "pyth_price_e8": "14998000000",
      "pyth_slot": 249995,
      "status": "OK"
    },
    "timestamp": 1796350000,
    "version": 1,
    "window_start_slot": 200000
  },
  "signature": "<128-char hex>"
}
```

Snapshot signature preimage:

```text
b"parnote-oracle-v1\x00" || utf8(JCS(payload))
```

Verification rules (`parnote-oracle-verify`):
1. Reject any JSON float anywhere in `delegation` or `payload`.
2. Verify `delegation.payload.root_pubkey` equals the pinned root key for the expected `env` (`"dev"` or `"prod"`).
3. Verify `delegation.payload.env == payload.env` and `delegation.payload.cluster_genesis_hash == payload.cluster_genesis_hash == expected_genesis_hash`.
4. Verify `delegation.root_signature` strictly over `b"parnote-oracle-delegation-v1\x00" || utf8(JCS(delegation.payload))`.
5. Verify `delegation.payload.not_before <= payload.timestamp <= delegation.payload.expires_at`.
6. Verify `payload.domain == "parnote-oracle-v1"`, `payload.version == 1`, `180 <= payload.expires_at - payload.timestamp <= 300`, and `now_utc < payload.expires_at`.
7. Verify `signature` strictly under `delegation.payload.delegated_pubkey` over `b"parnote-oracle-v1\x00" || utf8(JCS(payload))`.
8. Verify monotonic `sequence > last_seen_sequence` (or `== 1` initially) and `prev_snapshot_sha256 == SHA256(prev_payload_jcs)` (or `00..00` for `sequence == 1`).

### 9.4 `claims_root_sha256` Deterministic Commitment

Every eligible bilateral-memo claim in `[window_start_slot, finalized_slot]` is represented as a canonical ASCII record sorted lexicographically by `(claim_slot, state_pda_b58, adapter_program_id_b58)`:

```text
<claim_slot>:<init_slot>:<adapter_program_id_b58>:<state_pda_b58>:<asset>:<payout_lamports>:<target_amount>:<bid_e8>:<ask_e8>:<mid_e8>
```

where `mid_e8 = (bid_e8 + ask_e8) / 2` (integer floor division).

`claims_root_sha256` is computed as:

```text
h = SHA256(b"parnote-oracle-claims-v1\x00")
for each sorted record r:
    h = SHA256(h || u32_be(len(r)) || utf8(r))
claims_root_sha256 = hex(h)
```

### 9.5 Eligibility, Anti-Wash Aggregation & Status State Machine

1. **Eligibility:** Finalized `Claim` with `meta.err == null`, `payout_amount >= min_payout_lamports` (`500_000_000` = `0.5 SOL` in prod), `claim_slot >= init_slot + 150` (`init_slot` = finalized slot of `create_swap` or `open_swap_public`), exact matching `set_ready` and `claim` `PNQ1` memos, passing Section 6 `SwapTermsV3` cross-check, from a non-quarantined adapter.
2. **Coverage Metrics:** `memo_coverage_bps` and `one_sided_memo_count` are computed strictly over otherwise-eligible swaps (`payout_amount >= min_payout_lamports`, `claim_slot - init_slot >= 150`).
3. **Within-Adapter 2-Tier Capped Volume-Weighted Median:**
   - Swap cap: `w_swap = min(payout_amount, 15_000_000_000)` (`15 SOL`).
   - Deterministic `15-minute` buckets: `bucket_id = claim_slot / 2_250`.
   - Bucket weight cap: if sum of `w_swap` in a bucket exceeds `30_000_000_000` (`30 SOL`), scale each swap weight in that bucket down proportionally (`w_eff = floor(w_swap * 30_000_000_000 / bucket_sum)`).
   - Compute exact integer lower-weighted median of `mid_e8` weighted by `w_eff`.
4. **Cross-Adapter Weighting:**
   - `DEPLOYER_FEE_BPS < 10`: `status = "INFORMATIONAL"`, `weight_applied_bps = 0`.
   - `DEPLOYER_FEE_BPS >= 10`: fee scale `fee_num = min(deployer_fee_bps, 50)`, `fee_den = 50`.
   - Trailing-7d surge cap: `capped_vol = min(vol_24h, 3 * avg_7d_daily_vol)` (when `avg_7d_daily_vol > 0`).
   - Raw weight `W_i = capped_vol * fee_num / fee_den`.
   - `PROBATION` cap: normalized weight capped at `2_000 bps` (`0.20`), redistributed proportionally to non-probation adapters.
   - Aggregate across weighted adapters via integer weighted median.
5. **Dual Lines (`spot` and `ma_24h`):**
   - `ma_24h`: integer median of non-empty hourly (`9_000-slot`) bucket medians over the trailing 24h (`216_000` slots).
   - `spot`: short-window (`4h` / `36_000` slots) weighted median with `10 SOL` (`10_000_000_000` lamports) Bayesian shrinkage toward `ma_24h`:
     ```text
     spot_shrunk = (raw_spot * V_spot + ma_24h * 10_000_000_000) / (V_spot + 10_000_000_000)
     ```
     (when `ma_24h` is present; otherwise `raw_spot`).
6. **Status State Machine:**
   - `UNINITIALIZED`: `0` eligible bilateral-memo swaps ever observed (`spot = null`, `ma = null`). The collector carries "ever observed" forward from the immediately preceding snapshot (trusted only when its `SHA256(JCS(payload))` equals the chain head `prev_snapshot_sha256`): every asset listed there with a status other than `UNINITIALIZED`, plus every asset with an eligible bilateral-memo swap in the current window.
   - `STALE`: no fresh eligible bilateral-memo swap within stale horizon (`> 24h` / `216_000` slots) (`spot = null`, `ma = null`).
   - `DIVERGENT`: `adapter_divergence_bps > 300` or `spot_vs_ma_divergence_bps > 500` or any active adapter newly quarantined.
   - `DEGRADED`: `memo_coverage_bps < 5_000` (with `>= 4` eligible swaps) or `sol_usd.status != "OK"` or `sol_drift_since_last_swap == true`.
   - `OK`: all health checks pass.

## 10. Test Vectors

`spec/vectors/oracle_memo_v1.json` provides positive and negative vectors covering:
- `PRICE_E8` calculation across `0`, `5`, `50`, and `200` bps adapter fees and ties-to-even rounding.
- Tick grid snapping (`snap_bid`, `snap_ask`, `prev_tick`, `next_tick`) around `T(0) = 100_000_000`, small values, and large 15-digit boundaries.
- Valid `PNQ1` encodings (`<= 90 B`) and realized-ratio cross-check edge cases (exact `bid - 1_tick`, exact `ask + 1_tick`, and 1-unit outside rejections).
- Complete negative corpus (non-ASCII, `91 B`, leading zeros, `bid > ask`, spread `> 500 bps`, off-tick, wrong `STATE_PDA`, wrong `ASSET`, zero values).
- Canonical `claims_root_sha256` and `parnote-oracle-v1` JCS snapshot preimage vectors.

Cross-checked independently by `spec/vectors/gen/xcheck_oracle_memo.py`.
