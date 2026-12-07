# Parnote Agent Skill Contract (`SKILL.md`)

This document is the deterministic machine contract for agents, bots, and SDK integrators interacting with Parnote (L0-L3).

## 1. Core Invariants

- **Settlement:** Native `SOL` on Solana and native `ZPH`, `ZSD`, `ZRS`, `ZYS` on Zephyr. No bridge, no wrapped asset, no shared vault.
- **Atomicity:** Every swap either completes (`Claimed` + swept) or refunds (`Refunded` after `t2`).
- **Determinism:** All L0-L3 APIs use explicit numeric bounds, canonical integer encoding (no floating-point JSON numbers in Maker requests), strict state transitions, and typed JSON error envelopes.
- **Custody Boundary:** Agents MUST NOT hold raw spend keys, seeds, swap scalars (`s_a`, `s_b`), or Groth16 witnesses in prompt context or logs. All signing happens inside an isolated wallet daemon (`parnote-cli` / `parnote-walletd`) with explicit human or policy confirmation.

## 2. Swap State Machine (`CommonSwapStatus`)

```text
Open -> Lock (target chain) -> Ready (escrow set_ready) -> Claim (reveal secret) -> Sweep (target chain)
                                                        \-> Refund (after t2)    -> Sweep (if locked)
```

| State | Meaning | Required Action |
| :--- | :--- | :--- |
| `Open` | Solana escrow funded (`t0` active). | Verify peer lock on target chain before `t0`. |
| `Ready` | Both legs locked and verified (`set_ready` called, `claim_stipend` paid). | Claim on Solana before `t2` to reveal scalar. |
| `Claimed` | Secret revealed on-chain; SOL settled. | Sweep target-chain split output using revealed scalar. |
| `Refunded` | `t2` expired without claim; SOL returned to funder. | Sweep own target-chain lock if previously broadcast. |
| `Punished` / `Cancelled` / `Unfunded` | Terminal non-executed states. | Stop driver and release view-only resources. |

### Safety Rules
1. **Price Bounds:** Always pass explicit `min_target_amount` (for `sol_to_zph`), `max_target_amount` (for `zph_to_sol`), and `max_claim_stipend_lamports` derived from an indicative quote. Reject any binding `/quote` or `/init` response outside bounds before opening an escrow.
2. **Crash Safety:** Write WAL intent before broadcasting any lock or sweep. On restart with an in-doubt broadcast, observe chain state first; never re-send a lock or sweep without confirming absence on-chain.
3. **Dual-Leg Verification:** Confirm target-chain locks across independent Zephyr daemons (Leg A and Leg B) and treat single-leg divergence as unsafe.

## 3. Maker HTTP Wire Contract (`spec/MAKER_API.md`)

All responses use `Content-Type: application/json`. Floating-point JSON numbers in request payloads are rejected with `400 INVALID_REQUEST`.

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/announcement` | `GET` | Signed maker identity, supported assets, limits, and fee schedule. |
| `/quote/indicative` | `GET` | Non-binding indicative bid/ask quote for price-bound construction. |
| `/quote` | `POST` | Binding quote + PoW challenge (`quote_id == pow.nonce_hex`). |
| `/init` | `POST` | Submit PoW + signed swap terms; returns confirmed parameters. |

### Typed Error Envelope

```json
{"error":{"code":"<CODE>","message":"<summary>","correlation_id":"<id>"}}
```

| HTTP | Code | Retryable | Handling |
| :--- | :--- | :--- | :--- |
| `400` | `INVALID_REQUEST` | No | Fix payload schema, integer formatting, or bounds. |
| `408` | `REQUEST_TIMEOUT` | Yes | Back off using `Retry-After` header. |
| `413` | `PAYLOAD_TOO_LARGE` | No | Request body exceeds 256 KiB hard cap. |
| `429` | `RATE_LIMITED` | Yes | Wait `retry_after` seconds before retrying. |
| `431` | `HEADERS_TOO_LARGE` | No | Request headers exceed 8 KiB hard cap. |
| `503` | `PAUSED` / `CAPACITY_EXHAUSTED` | Yes | Maker paused (e.g. reserve ratio or circuit breaker); switch maker or wait `retry_after`. |
| `500` | `INTERNAL_ERROR` | Yes (bounded) | Treat as transient; inspect chain before any state-changing retry. |

## 4. Public Devnet Endpoints

- **Zephyr RPC (Leg A / Leg B):** `https://zph-dev.parnote.org` and `https://zph-dev-b.parnote.org`
- **Directory:** `https://directory-dev.parnote.org`
- **Mirror:** `https://mirror-dev.parnote.org`
- **Faucet:** `https://faucet-dev.parnote.org`
- **Canonical Specs:** See [`spec/`](./spec/) (`ESCROW_ED25519.md`, `POOL.md`, `MAKER_API.md`, `MIRROR_AND_REGISTRY.md`).
