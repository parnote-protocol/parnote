# Parnote v3: Mirror and Registry (DRAFT)

- **Status:** DRAFT (refined and frozen in Phase 3). Nothing in this document is part of the Gate 0 freeze; every field below may change before the Phase 3 gate.
- **License:** CC0-1.0

## 1. Scope

This document sketches the off-chain data formats that clients use to synchronize pool state and to discover makers. They never affect on-chain validity: the on-chain interface is fixed by [`PROTOCOL_POOL.md`](PROTOCOL_POOL.md), [`CPI_INTERFACE.md`](CPI_INTERFACE.md) and [`ESCROW_ED25519.md`](ESCROW_ED25519.md).

## 2. Mirror Transport (DRAFT)

### 2.1 Source of Truth

A mirror reconstructs every pool event from `transact` instruction data, parsing both top-level instructions and CPI `meta.innerInstructions`, and recomputes the sync accumulator of `PROTOCOL_POOL.md` Section 11. A mirror response is valid only if its final accumulator equals `PoolState.sync_accumulator` read from at least two independent RPC providers.

### 2.2 Sync Record (draft)

One record per successful `transact`, in chain order:

| Field | Size | Notes |
| :--- | ---: | :--- |
| `slot` | 8 | `u64` LE |
| `signature` | 64 | transaction signature |
| `inserted_flag` | 1 | `0x01` inserted, `0x00` terminal exit |
| `leaf_idx` | 8 | `u64` LE (from return data) |
| `cm_0`, `cm_1` | 64 | BE |
| `nf_0`, `nf_1` | 64 | BE |
| `ct_0`, `ct_1` | 178 | fixed 89 B each |
| `acc_after` | 32 | sync accumulator after this record |

Draft transports: a length-prefixed binary stream of these records over HTTPS or `.onion`, and an equivalent JSON form (hex strings) for debugging. Paging is by `leaf_idx`.

### 2.3 Open Questions for Phase 3

- Compression and range-proof style paging for mobile clients.
- Whether mirrors also serve `RootHistory` snapshots.
- Rate limiting and privacy (private information retrieval, decoy fetches).

## 3. `MakerAnnouncementV1` (DRAFT)

An Ed25519-signed blob a maker publishes over `.onion` / HTTPS (Nostr transport deferred to v1.1).

| Field | Type | Notes |
| :--- | :--- | :--- |
| `version` | `u8` | `1` |
| `maker_key` | 32 B | Ed25519 public key that signs the blob |
| `endpoints` | list of strings | `.onion` and HTTPS URLs |
| `assets` | list of `asset_chain_tag` | for example `zephyr:ZPH` |
| `escrow_program_id` | 32 B | MUST match the SDK-pinned deployment |
| `deployer_fee_bps` | `u16` | MUST match the deployment's compile-time value |
| `limits` | object | min / max `payout_amount`, soft buckets, global reorg-exposure cap |
| `timelock_profiles` | object | `t0`, `claim_window`, `t2` offsets per direction |
| `conf_tiers` | list | confirmation tiers per `payout_amount` band |
| `pow` | object | adaptive proof-of-work parameters for `OPEN` anti-spam |
| `sequence` | `u64` | strictly increasing |
| `expires_at` | `i64` | unix time |
| `signature` | 64 B | Ed25519 over the canonical serialization of all fields above |

Canonical serialization (length-prefixed little-endian, or canonical JSON) is an open Phase 3 decision.

## 4. `parnote-registry.json` (DRAFT)

```json
{
  "version": 1,
  "sequence": 1,
  "expires_at": 0,
  "pinned": {
    "parnote_pool": { "program_id": "<base58>", "elf_sha256": "<hex>" },
    "parnote_escrow_ed25519": { "program_id": "<base58>", "elf_sha256": "<hex>" }
  },
  "makers": [ { "announcement": "<base64 MakerAnnouncementV1>" } ],
  "external_adapters_enabled": false,
  "signature": "<hex Ed25519 over the canonical body>"
}
```

- Core program IDs and ELF hashes are hardcoded in `parnote-sdk`; the registry can only confirm them, never override them.
- Anti-rollback: clients reject any registry whose `sequence` is lower than the highest seen or whose `expires_at` has passed, and they cross-check on-chain facts against multiple RPC providers.
- External adapters are disabled by default.
- The registry signing key, rotation policy and hosting are open Phase 3 decisions.
