# Parnote Maker and Mirror HTTP API (`DRAFT`)

- **Status:** `DRAFT` (Phase 3.3, pending Gate review; Phase 3.5b multi-asset update, Section 4.1)
- **License:** `CC0-1.0`
- **Dependencies:** `ESCROW_ED25519.md` (`FROZEN`, Gate 0), `MIRROR_AND_REGISTRY.md` (`FROZEN`, Phase 3.1 rev 4), `ORACLE_AND_MEMO.md` (`DRAFT`)

## 1. Scope and General Conventions

This document defines the canonical HTTP/JSON wire interfaces for:

1. Headless swap makers (`parnote-maker`): `GET /announcement`, `GET /quote`, `GET /quote/indicative`, `POST /swap/init`, `POST /swap/init?probe=1`, `POST /swap/cosign`, and `POST /swap/sponsor`.
2. Pool mirrors: `GET /health` (consumed by `parnote-directory` and clients).

### 1.1 Wire Hygiene Rules

- **Zero JSON Floats:** Every price, lamport amount, target-chain atomic amount, and fee MUST be encoded as a base-10 integer or canonical base-10 integer string (`^[0-9]+$`). Any JSON floating-point number MUST be rejected.
- **Canonical Signatures:** Every Ed25519 signature uses strict RFC 8032 verification (rejecting small-order keys and non-canonical `S`). JSON-signed payloads use integer-only RFC 8785 JCS (`MIRROR_AND_REGISTRY.md` Section 5.2).
- **Transport:** Production makers MUST serve HTTPS (with valid TLS) and/or Tor `.onion` (`http://*.onion`). Rate limits MUST key on PoW-bound session tokens; `CF-Connecting-IP` MAY be used only as a soft signal on HTTPS and MUST NOT break Tor clients.
- **Error Envelope:** All non-2xx responses return JSON:
  ```json
  {
    "error": {
      "code": "PRICE_STALE",
      "message": "upstream reference price exceeds max_feed_age"
    }
  }
  ```

| HTTP Status | Code | Meaning |
| :--- | :--- | :--- |
| `400` | `INVALID_REQUEST` | Malformed JSON, an asset the maker does not serve (Section 4.1), invalid terms/floors, or unilateral memo mismatch |
| `401` | `POW_INVALID` | Missing, expired (`> 120 s`), reused, or insufficient PoW solution |
| `404` | `NOT_FOUND` | Unknown swap or quote |
| `409` | `CONFLICT` | Duplicate swap state or conflicting transition |
| `429` | `RATE_LIMITED` | Session or global rate limit exceeded; includes `Retry-After` header |
| `503` | `PRICE_STALE` | Reference feed of the requested asset exceeds `max_feed_age` |
| `503` | `SPONSOR_UNAVAILABLE` | No atomic sponsorship path (Tx v1 or Jito bundle) available; fail-closed |
| `503` | `PAUSED` | Target chain paused, dual-daemon divergence, operator kill switch active, or the requested asset paused by the maker's reserve-ratio policy (Section 4.1) |
| `503` | `CAPACITY_EXHAUSTED` | `max_pending_negotiations`, `max_locked_sol`, `max_open_swaps`, or inventory floor reached |

## 2. `GET /announcement`

Returns the maker's current Ed25519-signed `MakerAnnouncementV1` (`MIRROR_AND_REGISTRY.md` Section 6).

- If `Accept: application/octet-stream`, returns raw binary `MakerAnnouncementV1` bytes.
- Otherwise returns `application/json`:
  ```json
  {
    "announcement_hex": "<hex-encoded MakerAnnouncementV1>",
    "escrow_program_id": "<base58>",
    "expires_at": 1796353600,
    "maker_key": "<base58>",
    "sequence": 42
  }
  ```

Clients MUST verify the raw `announcement_hex` bytes using `parnote-sdk-core`'s `MakerAnnouncementV1` decoder and strict signature verifier; JSON helper fields are informational only.

## 3. `GET /quote` (Stateless)

Stateless quote endpoint. MUST allocate zero swap key indices and persist zero state.

### Request Query Parameters

| Parameter | Required | Description |
| :--- | :--- | :--- |
| `direction` | Yes | `"sol_to_zph"` (taker is Alice, maker is Bob) or `"zph_to_sol"` (taker is Bob, maker is Alice). The names are historical: `zph` denotes the swap's target asset `asset` |
| `asset` | Yes | Escrow `asset_chain_tag` of a served asset: `"zephyr:ZPH"`, `"zephyr:ZSD"`, `"zephyr:ZRS"` or `"zephyr:ZYS"` (Section 4.1) |
| `payout_amount` | One of `payout_amount` or `target_amount` | Desired net `SOL` payout in lamports (base-10 integer string) |
| `target_amount` | One of `payout_amount` or `target_amount` | Desired target-chain atomic units (base-10 integer string) |

### Response (`200 OK`)

```json
{
  "ask_e8": "5041090935",
  "asset": "zephyr:ZPH",
  "asset_status": "OK",
  "bid_e8": "4966224481",
  "claim_stipend_lamports": "5000000",
  "claim_window_s": 1800,
  "deployer_fee_bps": 50,
  "deployer_fee_lamports": "5000000",
  "direction": "sol_to_zph",
  "escrow_program_id": "<base58>",
  "expires_at": 1796350120,
  "include_oracle_memo_default": true,
  "maker_key": "<base58>",
  "payout_amount": "1000000000",
  "pow_challenge": {
    "expires_at": 1796350120,
    "maker_key": "<base58>",
    "nonce_hex": "<32-char hex (16 bytes)>",
    "pow_bits": 16
  },
  "price_e8": "4966224481",
  "quote_id": "<32-char hex>",
  "t0_offset_s": 3600,
  "t2_offset_s": 14400,
  "target_amount": "49786400422025",
  "target_min_conf": 10
}
```

`bid_e8` and `ask_e8` MUST already be snapped to the `ORACLE_AND_MEMO.md` Section 5 `50 bps` tick grid with spread `<= 500 bps`. Prices are in whole units of the requested `asset` per `1 SOL`, scaled by `1e8`.

`asset_status` is `"OK"` or `"RESERVE_RATIO_WIDENED"` (Section 4.1). `reserve_ratio_bps` (base-10 integer string) is present when the maker's feed for the asset reports a Zephyr reserve ratio.

### Signed Quote Echo

The response also carries `signed_quote`, an object with `quote_id`, `direction`, `asset`, `bid_e8`, `ask_e8`, `price_e8`, `payout_amount`, `target_amount` (strings), `expires_at` (integer) and `signature_hex` (`128`-char hex). The taker echoes it in `POST /swap/init`.

- Signing preimage: `b"parnote-maker-quote-v1\x00" || utf8(JCS(p))`, where `p` holds the echoed `ask_e8`, `asset`, `bid_e8`, `direction`, `expires_at`, `payout_amount`, `price_e8`, `quote_id` and `target_amount`, plus the maker's `cluster_genesis_hash`, `deployer_fee_bps`, `env`, `escrow_program_id` and `maker_key`.
- Key: `maker_key` (Ed25519, verified with `verify_strict`).
- A taker MUST verify the signature with the maker key it pinned (never one taken from the response) and with its own pinned `env`, `cluster_genesis_hash`, `escrow_program_id` and `deployer_fee_bps`, and MUST require every echoed field to equal the same field of the response, before it shows the quote for confirmation and again before it signs or funds anything. A missing, malformed or invalid signature fails closed.

## 4. `GET /quote/indicative` (Per Served Asset)

Signed indicative two-sided quote for `parnote-directory`, quote aggregators and wallets. The optional `asset` query parameter selects one served asset (Section 4.1); it defaults to `"zephyr:ZPH"`. If the query names an asset the maker does not serve, the maker MUST return `400 INVALID_REQUEST`. A stale feed of the requested asset is `503 PRICE_STALE`; a reserve-ratio pause of the requested asset is `503 PAUSED`. Neither affects the other assets.

### Response (`200 OK`)

```json
{
  "payload": {
    "ask_e8": "5041090935",
    "asset": "zephyr:ZPH",
    "asset_status": "OK",
    "bid_e8": "4966224481",
    "cluster_genesis_hash": "<base58>",
    "deployer_fee_bps": 50,
    "domain": "parnote-indicative-quote-v1",
    "env": "dev",
    "escrow_program_id": "<base58>",
    "expires_at": 1796350060,
    "maker_key": "<base58>",
    "max_payout_lamports": "5000000000",
    "min_payout_lamports": "100000000",
    "timestamp": 1796350000
  },
  "signature": "<128-char hex>"
}
```

### Signature Rule

- Domain separator: `b"parnote-indicative-quote-v1\x00"`
- Signing preimage: `b"parnote-indicative-quote-v1\x00" || utf8(JCS(payload))`
- Key: `maker_key` (`m/44'/501'/20558'/4'/0'`, matching `MakerAnnouncementV1.maker_key`).
- Zero floats allowed; `bid_e8` and `ask_e8` MUST be integer-scaled base-10 strings on the `50 bps` tick grid (`0 < bid_e8 <= ask_e8`, spread `<= 500 bps`).
- `env` MUST be `"dev"` or `"prod"` and `cluster_genesis_hash` MUST match the cluster genesis hash.
- `asset` MUST equal the requested asset. A client MUST reject a quote whose `asset` differs from the asset it asked for. `asset_status` and the optional `reserve_ratio_bps` (base-10 integer string) are part of the signed payload.

### 4.1 Multi-Asset Rules (Phase 3.5b)

1. **Served assets:** a maker serves a configured subset of the enabled Zephyr assets `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS` and `zephyr:ZYS` (wire asset types `ZPH`, `ZSD`, `ZRS`, `ZYS`, all with 12 decimals, one shared chain and standard-address prefix). `MakerAnnouncementV1.assets` lists exactly the served assets.
2. **Independent pricing:** each served asset has its own reference feed, single-sample jump guard, regime-shift confirmation, staleness limit and unlocked inventory. A failure of one asset's feed or inventory MUST NOT change the quotes of another asset.
3. **Reserve-ratio policy (optional):** for the assets it covers, a maker MAY widen its half-spread below a configured Zephyr reserve ratio and MUST pause quotes and new swaps (`503 PAUSED`) below a lower threshold or while the ratio is unknown. Open swaps always continue. The total snapped spread stays `<= 500 bps`.
4. **Per-asset lock isolation (`Neg-2`):** a swap's target-chain lock MUST carry exactly the wire asset type of `SwapTermsV3.asset_chain_tag` in both the on-chain `tagged_key.asset_type` and the wallet's view (`ESCROW_ED25519.md` Section 10.2). A `zephyr:ZSD` swap accepts only `ZSD` outputs and rejects `ZPH`, `ZRS` and `ZYS` outputs at the same split address, and symmetrically for every other asset. A maker sends its own lock with `source_asset == destination_asset ==` that wire asset.
5. **Memo:** the `PNQ1` memo of a swap carries the token of its asset (`ORACLE_AND_MEMO.md` Section 2).
6. **Scope note:** `ESCROW_ED25519.md` Section 1 (`FROZEN`) reserves `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS` and `monero:XMR` and records only `zephyr:ZPH` as live-verified at Gate 0. Enabling `zephyr:ZSD`, `zephyr:ZRS` and `zephyr:ZYS` relies on the asset-agnostic escrow program and the per-asset lock predicate above; their Devnet verification is recorded in the Phase 3.5b report, pending a Gate review of that frozen section.

## 5. `POST /swap/init` and Dry-Run `POST /swap/init?probe=1`

### 5.1 PoW Challenge Binding

Before reserving a swap key index on `POST /swap/init` (when `probe != 1`), the taker MUST solve the single-use PoW challenge returned by `GET /quote`:

1. `request_hash = SHA256(JCS(request_body_with_pow_solution_hex_removed))` (32 bytes). Specifically, clone the parsed JSON request object, remove ONLY the `"solution_hex"` key from the nested `"pow"` object while keeping the `"pow"` object and all other fields inside `"pow"` (such as `"nonce_hex"`), serialize using integer-only RFC 8785 JCS, and take SHA-256 over the UTF-8 bytes.
2. Find `pow_solution` (`8..=32` bytes, hex-encoded) such that:
   ```text
   digest = SHA256(b"parnote-pow-v1" || maker_key[32] || nonce[16] || request_hash[32] || pow_solution)
   ```
   has at least `pow_bits` leading zero bits.
3. The maker enforces:
   - `nonce` was issued by this maker and has not expired (`now_utc <= challenge.expires_at`, lifetime `<= 120 s`),
   - `nonce` has NEVER been used before (single-use consumption BEFORE allocating a key index),
   - `pow_bits >= current_pow_bits`,
   - `digest` satisfies the leading-zero-bit check.

#### Deterministic `request_hash` and PoW Test Vector

Verified by `spec/vectors/gen/xcheck_oracle_memo.py`:

```json
{
  "maker_key_b58": "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4",
  "pow_bits": 16,
  "request_body": {
    "asset": "zephyr:ZPH",
    "direction": "sol_to_zph",
    "include_oracle_memo": true,
    "opening": "open_swap_public",
    "payout_amount": "1000000000",
    "pow": {
      "nonce_hex": "0123456789abcdef0123456789abcdef",
      "solution_hex": "90f2010000000000"
    },
    "quote_id": "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
    "taker_auth_pubkey": "5bV6jUfhDHCQVA1WfKBUnXUsboJgoKgkzkKcxr3joew5",
    "taker_offer": {
      "salt_hex": "11111111111111111111111111111111",
      "spend_pub_hex": "2222222222222222222222222222222222222222222222222222222222222222",
      "view_pub_hex": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    "target_amount": "49786400422025"
  },
  "expected_request_hash_hex": "09ba86036e501ace271e04c429a4dd951251466ce3196d2b58e965eb6ce49d34",
  "expected_pow_digest_hex": "000023bbb95e61d0a898c124873d81e1457f8ffabc783fb556441f53fd432943"
}
```

### 5.2 Request Body

`asset` is a served asset (Section 4.1); the maker rejects any other with `400 INVALID_REQUEST`.

```json
{
  "asset": "zephyr:ZPH",
  "direction": "sol_to_zph",
  "include_oracle_memo": true,
  "opening": "open_swap_public",
  "payout_amount": "1000000000",
  "pow": {
    "nonce_hex": "<32-char hex>",
    "solution_hex": "<16-char hex>"
  },
  "quote_id": "<32-char hex>",
  "taker_auth_pubkey": "<base58>",
  "taker_offer": {
    "salt_hex": "<32-char hex>",
    "spend_pub_hex": "<64-char hex>",
    "view_pub_hex": "<64-char hex>"
  },
  "target_amount": "49786400422025"
}
```

- `include_oracle_memo` is optional on the wire and defaults to `true` when omitted.
- Effective bilateral setting: `effective_memo = taker_include_oracle_memo && maker_include_oracle_memo`.

### 5.3 Response (`200 OK`)

```json
{
  "bid_e8": "4966224481",
  "ask_e8": "5041090935",
  "expires_at": 1796350060,
  "include_oracle_memo": true,
  "maker_poks": {
    "spend_pok_hex": "<128-char hex>",
    "view_pok_hex": "<128-char hex>"
  },
  "oracle_memo": "PNQ1:ZPH:<STATE_PDA_B58>:4966224481:5041090935",
  "session_token": "<opaque base64url token>",
  "state_pda": "<base58>",
  "swap_id_hex": "<64-char hex>",
  "terms_hex": "<608-char hex (304 bytes)>"
}
```

When `include_oracle_memo == false`, `oracle_memo` MUST be `null`.
When `include_oracle_memo == true`, `oracle_memo` MUST be the exact canonical `PNQ1` string validated against `terms_hex` and `state_pda` per `ORACLE_AND_MEMO.md` Section 6.

### 5.4 Dry-Run Probe (`POST /swap/init?probe=1`)

Used by `parnote-directory` and clients to verify maker liveness, PoW verification, quote consistency, and memo negotiation without consuming swap key indices or WAL storage.

- MUST NOT allocate any swap key index (`KeyAllocatorManager` untouched).
- MUST NOT create or modify any WAL file or open-swap reservation.
- Returns `200 OK`:
  ```json
  {
    "deployer_fee_bps": 50,
    "escrow_program_id": "<base58>",
    "include_oracle_memo_default": true,
    "maker_key": "<base58>",
    "probe": true,
    "status": "ready"
  }
  ```

## 6. `POST /swap/confirm` (Taker PoKs Handoff)

After verifying `terms_hex` and `maker_poks`, the taker posts its own `PartyPoks` (and `session_token`) so the maker verifies `check_agreed_terms` before opening (when maker is Alice) or before locking (when maker is Bob):

```json
{
  "session_token": "<opaque token>",
  "swap_id_hex": "<64-char hex>",
  "taker_poks": {
    "spend_pok_hex": "<128-char hex>",
    "view_pok_hex": "<128-char hex>"
  }
}
```

## 7. `POST /swap/cosign` and `POST /swap/sponsor`

### 7.1 `POST /swap/cosign`

Requests counterparty co-signature on `cancel_mutual` (`ESCROW_ED25519.md` Section 6.4 item 7) or early `close_settled_state` (item 12). The maker MUST run `SwapSession::authorize_cancel` / `SwapSession::authorize_close` (which refuses any message containing a Memo instruction or foreign program) before returning its 64-byte Ed25519 signature.

### 7.2 `POST /swap/sponsor` (`NEW-3` Atomic Sponsorship)

Requests atomic sponsorship of a shielded `create_swap` + `fund_swap_from_pool` opening (`ESCROW_ED25519.md` Section 6.4 item 13):

```json
{
  "create_swap_terms_hex": "<608-char hex>",
  "fund_transact_args_hex": "<hex-encoded TransactArgs>",
  "root_history": "<base58>",
  "session_token": "<opaque token>"
}
```

The maker MUST verify off-chain:
1. Groth16 proof validity against the pinned verifying key,
2. Root membership in `RootHistory`,
3. Both nullifiers unspent,
4. `bind_fee_recipient == 1` and `fee_recipient == maker_fee_recipient`,
5. `recipient == escrow_vault_pda` and `adapter_data_hash == terms_hash`,
6. `public_out >= vault_required`,
7. `fee >= state_rent + 2 * rent_min_0 + gas_and_tip` (using live queried rent floors).

Submission MUST be strictly atomic (single Solana Tx v1 if supported by cluster, or Jito bundle with any tip in a separate bundle transaction). If no atomic path is available, the maker MUST fail closed with `503 SPONSOR_UNAVAILABLE` and NEVER fall back to non-atomic sequential submission.

## 8. Mirror `GET /health`

Served by pool mirror nodes and probed by `parnote-directory`:

```json
{
  "budget_remaining_pct": 92,
  "checked_at": 1796350000,
  "next_leaf_index": 1248,
  "pool_program_id": "<base58>",
  "rps_avg_60s": 14,
  "rps_cap": 100,
  "slot": 250000,
  "sync_accumulator_hex": "<64-char hex>",
  "version": 1
}
```

`parnote-directory` verifies `sync_accumulator_hex` and `next_leaf_index` against on-chain `PoolState` read via quorum RPC before listing a mirror as healthy.
