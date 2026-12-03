# Parnote v3: Mirror and Registry

- **Status:** FROZEN (Phase 3.1, verified against `parnote-sdk-core`)
- **License:** CC0-1.0
- **Reference implementation:** `sdk/parnote-sdk-core` (`MIT OR Apache-2.0`)

## 1. Scope

This document fixes the off-chain formats that Parnote clients exchange and verify. None of them affects on-chain validity, which is fixed by [`PROTOCOL_POOL.md`](PROTOCOL_POOL.md), [`CPI_INTERFACE.md`](CPI_INTERFACE.md) and [`ESCROW_ED25519.md`](ESCROW_ED25519.md). It covers:

| Section | Content | Origin |
| :--- | :--- | :--- |
| 2 to 4 | Hybrid mirror sync: immutable chunks, direct-RPC tail, accumulator verification, root selection | Gate 0 draft |
| 5 | `parnote-registry.json`, community nodes, weighted selection, quorum diversity | Gate 0 draft |
| 6 | `MakerAnnouncementV1` canonical encoding | Gate 0 draft |
| 7 | Note encryption inside the frozen `89 B` ciphertexts, shielded addresses | `ND-25` (`PROTOCOL_POOL.md` Section 14) |
| 8 | Wallet key derivation and recovery gap limit | `ND-24` (`ESCROW_ED25519.md` Section 9.2) |
| 9 | Read-Only Origin Receipt v1 | ADR-001 |

The key words of `README.md` Section 3 apply. Integers are little-endian unless a field says otherwise.

## 2. Verification Model

1. **Source of truth.** Every pool event is a successful `transact` (`PROTOCOL_POOL.md` Section 5.2), either a top-level instruction or a CPI recorded in `meta.innerInstructions`. The only on-chain commitment to the event history is `PoolState.sync_accumulator` (`PROTOCOL_POOL.md` Section 11).
2. **Authentication.** A client accepts replayed history only when its recomputed accumulator equals `PoolState.sync_accumulator` read at commitment `"finalized"` from at least two observations with distinct `operator_id` **and** distinct host keys (Section 5.4). One observation authenticates nothing.
3. **Unauthenticated hints.** `slot` and `signature` in mirror records are locator hints: they are not covered by the accumulator. A client that needs them for a decision (for example an Origin Receipt, Section 9) fetches the transaction itself at `"finalized"`.
4. **Independence from mirrors.** Chunks are an optimisation. A client with no reachable mirror replays the whole history over RPC (Section 4) and reaches the same verified state.

## 3. Mirror Chunks

A chunk holds exactly `2,048` consecutive `transact` events (`4,096` notes) in accumulator order. Chunk `k` holds events `2,048 * k` to `2,048 * k + 2,047`. A chunk exists only when complete and never changes afterwards, so it can be served from any static host (CDN, object storage, IPFS, Arweave, a Git repository) under the content address `SHA256(chunk file)`. Chunking is by event count, not by leaf index, so terminal exits (`PROTOCOL_POOL.md` Section 9) chunk the same way.

### 3.1 Chunk File (`858,288` bytes)

A `176`-byte header followed by `2,048` records of `419` bytes.

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 8 | magic, ASCII `PNMIRR01` |
| 8 | 32 | `parnote-pool` program ID |
| 40 | 8 | `chunk_index` (`u64`) |
| 48 | 8 | `first_event` = `chunk_index * 2,048` (`u64`) |
| 56 | 4 | `record_count` = `2,048` (`u32`) |
| 60 | 4 | reserved, zero |
| 64 | 8 | `first_slot` (`u64`, slot of record 0) |
| 72 | 8 | `last_slot` (`u64`, slot of record 2,047) |
| 80 | 32 | `acc_before`: accumulator before record 0 (`[0u8; 32]` for chunk 0) |
| 112 | 32 | `acc_after`: accumulator after record 2,047 |
| 144 | 32 | `records_sha256`: `SHA256` of the 858,112 record bytes |

### 3.2 Sync Record (`419` bytes)

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 8 | `slot` (`u64`, hint) |
| 8 | 64 | `signature` (hint) |
| 72 | 1 | `inserted_flag`: `0x01` inserted, `0x00` terminal exit |
| 73 | 8 | `leaf_idx` (`u64`): leaf of `cm_0`, `2^32` for a terminal exit |
| 81 | 32 | `cm_0` (BE) |
| 113 | 32 | `cm_1` (BE) |
| 145 | 32 | `nf_0` (BE) |
| 177 | 32 | `nf_1` (BE) |
| 209 | 89 | `ct_0` |
| 298 | 89 | `ct_1` |
| 387 | 32 | `acc_after`: accumulator after this event |

### 3.3 Replay Rules

A client keeps a replay head `(acc, next_leaf_index, events)`, starting at `([0u8; 32], 0, 0)`. It applies each record in order and rejects the chunk (and the mirror) on any violation:

1. `inserted_flag == 0x00` iff `next_leaf_index == 2^32`;
2. `leaf_idx == next_leaf_index` for an inserted record and `leaf_idx == 2^32` for a terminal exit;
3. both commitments non-zero for an inserted record, both zero for a terminal exit;
4. `nf_0 != nf_1`;
5. `acc_after == SHA256("parnote-sync-v3" || acc || inserted_flag || cm_0 || cm_1 || nf_0 || nf_1 || ct_0 || ct_1)`, recomputed and never trusted;
6. slots never decrease inside a chunk, `first_slot` and `last_slot` equal the slots of the first and last record;
7. the header checks: magic, program ID, reserved bytes, `first_event == events` of the head, `acc_before == acc` of the head, `record_count == 2,048`, `records_sha256`, and `acc_after` equal to the replayed accumulator.

Then `acc = acc_after`, `next_leaf_index += 2` for an inserted record, `events += 1`. The leaf indices are therefore derived, not trusted.

## 4. Direct-RPC Tail Sync

### 4.1 Fetching

The tail is every event after the last record of the newest complete chunk. The client pages `getSignaturesForAddress(pool_state_pda)` at `"finalized"` (newest first, `until` = the last chunk signature), reverses the list into execution order, skips entries with a non-null `err`, and fetches each transaction with `getTransaction` (`"finalized"`, `encoding = "base64"`, `maxSupportedTransactionVersion = 0`). `pool_state` is writable in every `transact`; RPC nodes index addresses loaded through lookup tables as well as static keys.

### 4.2 Parsing

For a successful transaction, the account list is the static keys followed by `meta.loadedAddresses.writable` and then `meta.loadedAddresses.readonly`; its length MUST equal the static keys plus the lookup entries of the message. Events are collected in execution order: for each top-level instruction `i`, first instruction `i` itself if its program is `parnote-pool` and its data starts with `0x01`, then every inner instruction recorded under index `i` whose program is `parnote-pool` and whose data starts with `0x01`. Each event MUST have exactly 10 accounts and 494 or 526 bytes of data whose length matches flags bit 1 (`PROTOCOL_POOL.md` Section 5.2.2). A failed transaction contributes nothing. The resulting records follow Section 3.3; the client computes `leaf_idx` and `acc_after` itself.

### 4.3 Verification Against the Chain

The client reads `PoolState` at `"finalized"` with `getMultipleAccounts` from at least two quorum operators (Section 5.4); each answer gives a context slot and `sync_accumulator`. With `accs[n]` the accumulator after the first `n` replayed records (`accs[0]` the starting head):

1. if at least two observations from distinct operators and distinct host keys equal the final accumulator, the whole replay is verified;
2. an observation equal to some `accs[n]` is lagging: it authenticates only the first `n` records, and the client fetches newer observations or more tail;
3. an observation that equals no `accs[n]` while its slot is at or before the slot of the last replayed record proves a missed or forged event: the client discards the mirror data and replays from RPC;
4. an observation that equals no `accs[n]` and is ahead of the replayed slots means more events exist: the client syncs further.

A wrong in-slot ordering of the RPC signature list can only produce a mismatch, never a false acceptance.

### 4.4 Root Selection for Proofs

A `RootHistory` entry is overwritten in place by later inserts in the same slot (`PROTOCOL_POOL.md` Section 10), so a proof against the root of a slot that is still being produced can fail. Clients prove only against roots read at `"finalized"`: every finalized slot is complete and its root stays at the same index until the ring wraps after 4,096 inserting slots. The client reads `PoolState` (and, if needed, `RootHistory`) at `"finalized"` in one `getMultipleAccounts` call; if its verified tree root equals `PoolState.current_root` it uses `root_index = root_head`, otherwise it searches `RootHistory` backwards from `root_head` for its root, and otherwise syncs further. A client never chains a withdrawal on a root created in the same slot.

### 4.5 Full RPC Fallback

With no mirror, the tail starts at the first signature of `pool_state` and covers the whole history. The verification of Section 4.3 is unchanged.

## 5. `parnote-registry.json`

### 5.1 Document

```json
{
  "version": 1,
  "sequence": 7,
  "expires_at": 1900086400,
  "pinned": {
    "parnote_pool": { "program_id": "<base58>", "elf_sha256": "<hex>" },
    "parnote_escrow_ed25519": { "program_id": "<base58>", "elf_sha256": "<hex>" }
  },
  "makers": [ { "announcement": "<base64 signed MakerAnnouncementV1>" } ],
  "mirrors": [
    {
      "id": "n1",
      "operator_id": "example-operator",
      "kind": "rpc",
      "url": "https://rpc.example.org",
      "capabilities": ["bulk", "gpa"],
      "rps_avg_60s": 5,
      "rps_cap": 50,
      "budget_remaining_pct": 90,
      "latency_ms": 80,
      "checked_at": 1900000000
    }
  ],
  "external_adapters_enabled": false,
  "signature": "<hex Ed25519 signature>"
}
```

| Field | Rule |
| :--- | :--- |
| `version` | `1` |
| `sequence` | `u64`; clients reject a value below the highest seen (anti-rollback) |
| `expires_at` | unix seconds; clients reject a document with `expires_at <= now` |
| `pinned` | confirms the SDK-pinned program IDs and ELF hashes; it can never override them |
| `makers` | signed announcements (Section 6), each verified on its own |
| `mirrors` | optional list of community nodes (Section 5.3) |
| `external_adapters_enabled` | third-party adapters stay disabled unless this is `true` **and** the user opts in |
| `signature` | 64-byte Ed25519 signature, hex |

### 5.2 Canonical Form and Signature

The signature covers `"parnote-registry-v1" || JCS(body)`, where `body` is the document without the `signature` member and JCS is RFC 8785 restricted to integer numbers: object keys MUST be ASCII and are sorted by byte value, no insignificant whitespace, strings escape only `"`, `\`, and control characters (`\b`, `\f`, `\n`, `\r`, `\t`, otherwise `\u00XX` in lower-case hex), integers in shortest decimal form. A document containing a non-integer number is rejected. The registry signing key is pinned in the SDK and rotates only through an SDK release; the document is hosted on any static host or `.onion` service, and every copy verifies the same way.

### 5.3 Community Nodes

`kind` is `"rpc"` (Solana JSON-RPC) or `"chunks"` (static chunk host). `capabilities` uses the router tags of Section 5.5. Every metric is self-reported, so clients clamp and weight it:

```text
age       = now - checked_at; weight = 0 unless 0 <= age <= 3,600 and rps_cap > 0
cap       = min(rps_cap, 500)
headroom  = (cap - min(rps_avg_60s, cap)) * 1,000 / cap                  (0 to 1,000)
budget    = min(budget_remaining_pct, 100) * 10                          (0 to 1,000)
latency   = 1,000,000 / (1,000 + min(latency_ms, 10,000))                (about 91 to 1,000)
fresh     = 1,000 if age <= 600, else 1,000 - (age - 600) * 1,000 / 3,000
weight    = headroom * budget / 1,000 * latency / 1,000 * fresh / 1,000  (integer division)
```

Each weight is then capped at 4 times the median of the positive weights. Clients draw nodes by weighted random selection with a CSPRNG, without replacement, keeping at most one node per `operator_id` and per host key. A client replaces self-reported latency and failure data with its own measurements as soon as it has them.

### 5.4 Quorum Diversity (Anti-Sybil)

A `"finalized"` safety read (`ESCROW_ED25519.md` Section 6.4 item 2, Section 4.3 here, program pinning) needs at least two legs with distinct `operator_id` and distinct host keys, at most one leg per operator. The host key of a URL is its host with the port removed, reduced to its last two DNS labels. Registry nodes never receive the `quorum` capability automatically: quorum operators come from the user's own configuration, and a registry node becomes a quorum leg only if the user explicitly allows it.

### 5.5 Router Capabilities

| Tag | Meaning |
| :--- | :--- |
| `quorum` | may serve one leg of a `"finalized"` quorum read |
| `bulk` | tolerates history reads (`getSignaturesForAddress`, `getTransaction`) |
| `gpa` | serves `getProgramAccounts` with filters |
| `wss` | serves WebSocket subscriptions |
| `private` | submits transactions without public mempool gossip |

`gpa`, `wss` and `quorum` are scarce. Generic and bulk reads go to the eligible endpoints with the fewest scarce tags; `getProgramAccounts` goes only to `gpa` endpoints; quorum legs go only to `quorum` endpoints; a failed WebSocket subscription falls back to HTTP polling. Each endpoint has a local token bucket at 80 % of its `rps_cap`, optional daily and monthly budgets, and a circuit breaker: HTTP `429` opens it at once for at least `Retry-After`, three consecutive timeouts, `5xx` answers or provider-side JSON-RPC errors (`-32004`, `-32005`, `-32007`, `-32014`, `-32429`, `-32603`) open it with a doubling cool-down, and a failed call moves to the next eligible endpoint. Only immutable answers are cached: `getTransaction` at `"finalized"`, the rent-exempt minimum for a short time-to-live (10 minutes by default, since SIMD-0437 lowers it at epoch boundaries), and verified ELF hashes. Quorum reads are never cached.

## 6. `MakerAnnouncementV1`

An announcement is the canonical body below followed by a 64-byte Ed25519 signature by `maker_key` over `"parnote-maker-announcement-v1" || body`. Lists carry a one-byte count; strings carry a `u16` byte length.

| Field | Encoding |
| :--- | :--- |
| `version` | `u8` = `1` |
| `maker_key` | 32 bytes |
| `endpoints` | `u8` count, then per entry `u16` length and UTF-8 bytes (`.onion` and HTTPS URLs) |
| `assets` | `u8` count, then 16-byte `asset_chain_tag` values |
| `escrow_program_id` | 32 bytes; MUST equal the SDK-pinned deployment |
| `deployer_fee_bps` | `u16`; MUST equal the deployment's compile-time value |
| `min_payout`, `max_payout` | `u64` each |
| `exposure_cap` | `u64`, the maker's global reorg-exposure cap |
| `timelock_profiles` | `u8` count, then per entry `u8` direction (`0` maker is Alice, `1` maker is Bob), `u32` `t0` offset, `u32` `claim_window`, `u32` `t2` offset |
| `conf_tiers` | `u8` count, then per entry `u64` inclusive upper `payout_amount` bound and `u32` confirmations |
| `pow_bits` | `u8`, adaptive proof-of-work difficulty for `OPEN` requests |
| `sequence` | `u64`, strictly increasing |
| `expires_at` | `i64` unix seconds |

A client rejects an announcement whose signature fails, whose program ID or fee differs from the pins, that has expired, or that has trailing bytes. Announced profiles never relax the normative SDK floors of `ESCROW_ED25519.md` Section 6.4 item 10.

## 7. Note Encryption (`ND-25`)

### 7.1 Construction

The layout `epk[32] || view_tag[1] || ChaCha20-Poly1305 ciphertext[40] || tag[16]` is frozen by `PROTOCOL_POOL.md` Section 14. The derivations are:

```text
esk      = 32 bytes from a CSPRNG, fresh for every ciphertext
epk      = X25519(esk, 9)
shared   = X25519(esk, view_pub)                 an all-zero (non-contributory) result rejects
okm      = HKDF-SHA256(salt = "parnote-note-v3", ikm = shared, info = epk || view_pub, L = 45)
key      = okm[0..32]
nonce    = okm[32..44]
view_tag = okm[44]
pt       = u64_le(amount) || blind[32]           blind big-endian, < R_BN254
aad      = "parnote-note-v3" || epk || view_tag
ct       = epk || view_tag || ChaCha20-Poly1305(key, nonce, pt, aad)
```

The KDF tag `parnote-note-v3` is distinct from `parnote-ct-v3`, the tag of the ciphertext digest inside `ext_hash`. Each key is single-use, so the derived nonce never repeats under one key. Unused output slots and terminal exits carry a ciphertext of a zero-value note to a throwaway key, indistinguishable from a real note.

### 7.2 Decryption and Scanning

The recipient computes `shared = X25519(view_secret, epk)`, rejects a non-contributory result, derives `okm`, compares `view_tag` before running the AEAD, decrypts, and rejects a blind `>= R_BN254`. The plaintext does not name the owner key: the wallet recomputes `cm = Poseidon(DOMAIN_CM, amount, owner_pk_j, blind)` for the one-time owner keys `owner_pk_j` in its gap window (Section 8) and accepts the note only if `cm` equals the on-chain commitment.

### 7.3 Shielded Address

A payment address is `(owner_pk_j, view_pub)`, encoded as base58 of `0x50 || owner_pk[32] || view_pub[32] || SHA256(SHA256(0x50 || owner_pk || view_pub))[0..4]` (69 bytes). `owner_pk` MUST be a canonical BN254 scalar. A wallet issues a fresh index `j` for every payment request.

### 7.4 Vectors

`sdk/parnote-sdk-core/vectors/note_encryption_v1.json` holds six vectors (zero, one lamport, `2 SOL`, `u64::MAX`, blind `R_BN254 - 1`, and the current `rent_min_0` amount) with the intermediate `shared`, `key`, `nonce` and `view_tag`. They are cross-checked by `xcheck/note_xcheck.py` (CPython standard library only, X25519, HKDF and ChaCha20-Poly1305 written from the RFCs) and `xcheck/note_xcheck.mjs` (Node built-in OpenSSL primitives).

## 8. Key Derivation (`ND-24`)

### 8.1 Wallet Root

A 64-byte root drives every key.

| Source | Root |
| :--- | :--- |
| BIP-39 mnemonic (English, 24 words, optional passphrase) | the BIP-39 seed (PBKDF2-HMAC-SHA512, 2,048 rounds) |
| External Solana wallet (Wallet Standard `signMessage`) | `HMAC-SHA512(key = "parnote-ext-signer-root-v3", data = signature[64] \|\| wallet_pubkey[32])` |

The external-wallet message is the UTF-8 text below, with the wallet address in base58:

```text
Parnote wallet key derivation

Sign this message to derive your Parnote shielded keys. It is not a transaction and costs nothing. Only sign it on a Parnote client.

Wallet: <base58 wallet address>
Domain: parnote-derive-v3
```

The client verifies the signature against the wallet key before using it. At first setup it requests the signature twice and refuses a wallet whose two signatures differ (Ed25519 is deterministic; a non-deterministic signer cannot hold a root).

### 8.2 Keys

| Key | Derivation |
| :--- | :--- |
| `alice_refund_auth` index `i` | SLIP-0010 Ed25519 `m/44'/501'/20558'/1'/i'` |
| `bob_claim_auth` index `i` | SLIP-0010 Ed25519 `m/44'/501'/20558'/2'/i'` |
| maker announcement key | SLIP-0010 Ed25519 `m/44'/501'/20558'/4'/0'` |
| main Solana account (optional) | SLIP-0010 Ed25519 `m/44'/501'/0'/0'` (the common wallet path) |
| `seed_X` of `ESCROW_ED25519.md` Section 9.2 | `HMAC-SHA512(key = "parnote-swap-seed-v3", data = root)[0..32]`, one value for both roles |
| pool spending key `sk_j` | `HMAC-SHA512(key = "parnote-pool-sk-v3", data = root \|\| u32_be(j))` read as a 512-bit big-endian integer, `mod R_BN254`; zero is rejected |
| note view secret | X25519 secret `HMAC-SHA512(key = "parnote-note-view-v3", data = root)[0..32]` |
| write-ahead-log key | `HMAC-SHA512(key = "parnote-wal-key-v3", data = root)[0..32]` |

`20558 = 0x504e`. Swap authorities live on their own account so that a shielded Alice never links a funded wallet to her swap keys. Every received note uses its own index `j` (one-time owner keys), which Section 9 relies on.

### 8.3 Recovery Gap Limit

Seed-only recovery (`ESCROW_ED25519.md` Section 11) scans each role from index 0 and stops after 20 consecutive indices without an escrow account (default gap limit 20, configurable). Note scanning keeps a window of 20 unused pool key indices beyond the highest used one.

## 9. Read-Only Origin Receipt v1

### 9.1 Model

A receipt proves that the value leaving the pool in one target `transact` (normally a public withdrawal) originated from specific deposits. It needs no new circuit and exposes no key that still controls funds: for every spent note on the path from the deposits to the target, it discloses the note opening **and** the note's spent one-time key `sk_j`. A spent note's key controls nothing (its nullifier is on chain). The generator MUST refuse to disclose `sk_j` while any note owned by index `j` is unspent. A disclosed index is burned: the wallet never issues its address again and spends any note that later arrives for it at once, because every holder of the receipt can spend such a note. A payer who reuses an old payment address after a disclosure exposes that payment, which is one more reason the address of Section 7.3 is single-use.

### 9.2 Encoding

| Field | Encoding |
| :--- | :--- |
| magic | ASCII `PNRCPT01` |
| `pool_program` | 32 bytes |
| `target` | 64-byte signature of the target transaction |
| notes | `u32` count, then per note: `created_in` (64-byte signature), `leaf_index` (`u64`), `amount` (`u64`), `blind` (32 bytes, BE), `sk` (32 bytes, BE), then `0x00`, or `0x01 \|\| view_pub[32] \|\| shared[32]` (ciphertext disclosure) |
| dummies | `u32` count, then per dummy input: `spent_in` (64-byte signature), `dummy_nonce` (32 bytes) |
| attestation | `0x00`, or `0x01 \|\| depositor[32] \|\| signature[64]` |

`binding = SHA256("parnote-receipt-v1" || bytes before the attestation)`. The optional attestation is an Ed25519 signature by one of the traced depositors over `binding`. Trailing bytes are rejected.

### 9.3 Verification

The verifier obtains every cited transaction at `"finalized"` and reconstructs its events (Section 4.2). For each disclosed note it computes `owner_pk = Poseidon(DOMAIN_PK, sk)`, `cm = Poseidon(DOMAIN_CM, amount, owner_pk, blind)` and `nf = Poseidon(DOMAIN_REAL_NF, sk, cm, leaf_index)`; for each dummy it computes `nf = Poseidon(DOMAIN_DUMMY_NF, dummy_nonce)`. Starting at the target event (the one whose nullifiers the receipt opens), each nullifier must be a disclosed dummy of that transaction or a disclosed note; the note's `cm` must appear in its `created_in` transaction at `leaf_index` (as `cm_0` at the event's leaf index or `cm_1` at the next), created no later than it is spent; tracing continues from the creating event. An event whose inputs are all dummies MUST be a deposit (`public_in > 0`) and is reported as an origin with its depositor and `public_in`. A ciphertext disclosure MUST decrypt the cited ciphertext to exactly the disclosed amount and blind. Every disclosed note must lie on the traced path. Nullifiers left unopened are reported, and the receipt is then partial. The result names the target, the origins, whether coverage is complete, and the attesting depositor if the attestation verifies.

### 9.4 Vectors

`sdk/parnote-sdk-core/vectors/origin_receipt_v1.json` holds a deposit, a transfer and a withdrawal with the receipt bytes, its binding, and the cited events. `xcheck/note_xcheck.py` recomputes the binding and the ciphertext disclosures; `xcheck/note_xcheck.mjs` recomputes the disclosures and the Poseidon linkage with circomlibjs, the library that generated the frozen spec vectors.

## 10. Conformance

`parnote-sdk-core` implements this document. Its test suite verifies every family of [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json), the vector files of Sections 7.4 and 9.4 with both independent cross-checkers, and the wire fixture `tests/fixtures/elf_conformance.json`. `sdk/conformance/litesvm-elf` produced that fixture by running the SDK encoders against the Gate 2 frozen ELFs: it compares 119 instructions with the Gate 2 harness, lands every escrow instruction and `transact` on the ELFs for the three fee builds, and reproduces `PoolState.sync_accumulator` from top-level and inner `transact`s with the Section 4.2 parser. With the prover enabled, it also lands an SDK-proved deposit and withdrawal.
