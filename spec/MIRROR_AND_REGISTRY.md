# Parnote v3: Mirror and Registry

- **Status:** FROZEN (Phase 3.1, revision 4: Round-3 sign-off conditions remediation, verified against `parnote-sdk-core`)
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

Revision 2 (Phase 3.1 Round-1 blind audit remediation) changed, before any release: the tail-sync transaction version (Section 4.1 and 4.2, Tx v1), the prefix rule of Section 4.3, the `pinned` entry and ELF hash definition (Section 5.1), the host key (Section 5.4), quorum agreement and the safety route (Sections 5.4 and 5.5), announcement validation (Section 6), the external-wallet root (Section 8.1), view accounts and reserved roles (Sections 7.3 and 8.2), the recovery gap limit (Section 8.3), and the Origin Receipt encoding and verification (Section 9). The vector files of Sections 7.4 and 9.4 moved under `spec/vectors/` and are pinned by `SHA256SUMS`.

Revision 3 (Phase 3.1 Round-2 blind audit remediation) refined, before any release: automatic `maxSupportedTransactionVersion: 1 -> 0` fallback on `-32602` and post-verification transaction caching (Section 4.1), harmonization of Section 4.3 item 3 with Section 5.4's non-veto quorum rule, `.onion` subdomain collapsing and slot-bound quorum checks (Section 5.4), live-account-first seed recovery gap detection (Section 8.3), and explicit rejection of non-zero `challenge` on unattested Origin Receipts (Section 9.2).

Revision 4 (Phase 3.1 Round-3 sign-off conditions remediation) clarified, before any release: corrected the Section 8.3 parenthetical for `close_unfunded` (finalized signature history survives for `alice_refund_auth`, not `bob_claim_auth`), added the normative swap key-index allocation rule in Section 8.3 (recycling abandoned/unopened indices and refusing allocation `>= gap_limit` past the highest on-chain-evidenced index), and added a negative test vector in `spec/vectors/origin_receipt_v1.json` for a non-zero `challenge` on an unattested Origin Receipt (Section 9.4).

## 2. Verification Model

1. **Source of truth.** Every pool event is a successful `transact` (`PROTOCOL_POOL.md` Section 5.2), either a top-level instruction or a CPI recorded in `meta.innerInstructions`. The only on-chain commitment to the event history is `PoolState.sync_accumulator` (`PROTOCOL_POOL.md` Section 11).
2. **Authentication.** A client accepts replayed history only when its recomputed accumulator equals `PoolState.sync_accumulator` read at commitment `"finalized"` from at least two observations with distinct `operator_id` **and** distinct host keys (Section 5.4). One observation authenticates nothing.
3. **Unauthenticated hints.** `slot` and `signature` in mirror records are locator hints: they are not covered by the accumulator. Neither are the `transact` fields outside it (`depositor`, `recipient`, `public_in`, `public_out`, `fee`). A client that needs any of them for a decision (for example an Origin Receipt, Section 9) authenticates them separately: byte-identical `getTransaction` answers from at least two observations with distinct `operator_id` and distinct host keys, or a Groth16 verification of the event against the pinned pool key with the reconstructed `ext_hash`.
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

The tail is every event after the last record of the newest complete chunk. The client pages `getSignaturesForAddress(pool_state_pda)` at `"finalized"` (newest first, `until` = the last chunk signature), reverses the list into execution order, skips entries with a non-null `err`, and fetches each transaction with `getTransaction` (`"finalized"`, `encoding = "base64"`, `maxSupportedTransactionVersion = 1`, the JSON integer). If an RPC node rejects `maxSupportedTransactionVersion = 1` with JSON-RPC error `-32602` (`Invalid params`, pre-SIMD-0385 gateways), the client automatically retries that request with `maxSupportedTransactionVersion = 0` (which decodes all Legacy and v0 transactions identically, failing over to another endpoint only if an on-chain v1 transaction is encountered). Legacy, v0 and v1 (SIMD-0385, `4,096 B`) transactions are all accepted: `PROTOCOL_POOL.md` Section 16 and `CPI_INTERFACE.md` Section 7 allow a `transact` in a v1 transaction, and a reader limited to v0 would halt at the first one. `pool_state` is writable in every `transact`; RPC nodes index addresses loaded through lookup tables as well as static keys.

A client caches a `getTransaction` answer only after its first signature equals the requested one, every signature verifies strictly against the message bytes, and (during tail sync) transaction and metadata parsing and accumulator verification succeed. On an invalid signature, tampered metadata parse failure, or accumulator mismatch (Section 4.3 item 3) the client trips the serving endpoint's circuit breaker immediately, evicts every cached transaction of the tail, and fetches them again (preferring non-registry bulk endpoints on retry).

### 4.2 Parsing

For a successful transaction, the account list is the static keys followed by `meta.loadedAddresses.writable` and then `meta.loadedAddresses.readonly`; its length MUST equal the static keys plus the lookup entries of the message (legacy and v1 messages carry no lookups, so they load no addresses). A v1 transaction starts with the version byte `0x81` and carries its signatures after the message: `0x81 || header[3] || u32_le(config_mask) || lifetime[32] || u8(instruction_count) || u8(key_count) || keys[32 * key_count] || config values (one u32_le per set mask bit; the priority fee uses bits 0 and 1 together) || per instruction (u8 program index, u8 account count, u16_le data length) || per instruction (account indices, data) || signatures[64 * num_required_signatures]`. A decoder rejects unknown mask bits, a half-set priority fee, duplicate keys, a length above `4,096 B`, and trailing bytes. Every decoder (legacy, v0, v1) checks the header invariants (`num_required_signatures >= 1`, `num_readonly_signed < num_required_signatures`, `num_required_signatures + num_readonly_unsigned <= key_count`), reads shortvec counts only as canonical `compact-u16` values `<= 65,535`, and bounds every count by the remaining input before allocating. Events are collected in execution order: for each top-level instruction `i`, first instruction `i` itself if its program is `parnote-pool` and its data starts with `0x01`, then every inner instruction recorded under index `i` whose program is `parnote-pool` and whose data starts with `0x01`. Each event MUST have exactly 10 accounts and 494 or 526 bytes of data whose length matches flags bit 1 (`PROTOCOL_POOL.md` Section 5.2.2). A failed transaction contributes nothing. The resulting records follow Section 3.3; the client computes `leaf_idx` and `acc_after` itself.

### 4.3 Verification Against the Chain

The client reads `PoolState` at `"finalized"` with `getMultipleAccounts` from at least two quorum operators (Section 5.4); each answer gives a context slot and `sync_accumulator`. With `accs[n]` the accumulator after the first `n` replayed records (`accs[0]` the starting head):

1. if at least two observations from distinct operators and distinct host keys equal the final accumulator (and fewer than two distinct-operator, distinct-host observations contradict the replayed history at or before the last replayed slot), the whole replay is verified;
2. an observation equal to `accs[k]` supports every prefix `n <= k`; the verified prefix is the largest `n` supported by at least two observations from distinct operators and distinct host keys (`0` if none: one observation authenticates nothing), and the client fetches newer observations or more tail;
3. consistent with Section 5.4 (one lagging or hostile leg is never a veto), when at least two observations from distinct operators and distinct host keys equal no `accs[n]` while their slots are at or before the slot of the last replayed record (or when no `>= 2` diverse prefix is supported and contradicting observations at or before the last replayed slot tie or outnumber matching ones), a missed or forged event is proved: the client discards the mirror data and replays from RPC. With no tail record the last replayed slot is the `last_slot` of the replay head (the slot of the last chunk record), so a forged chunk is caught even when no tail follows it;
4. an observation that equals no `accs[n]` and is ahead of the replayed slots means more events exist: the client syncs further.

The replay head of Section 3.3 therefore also tracks `last_slot`, the slot of the last applied record.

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
    "parnote_pool": { "program_id": "<base58>", "elf_len": 42896, "elf_sha256": "<hex>" },
    "parnote_escrow_ed25519": { "program_id": "<base58>", "elf_len": 50640, "elf_sha256": "<hex>" }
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
| `pinned` | confirms the SDK-pinned programs; it can never override them. An entry whose name matches an SDK pin MUST equal it exactly (`program_id`, `elf_len`, `elf_sha256`), otherwise the document is rejected; unknown names are ignored |
| `makers` | signed announcements (Section 6), each verified on its own |
| `mirrors` | optional list of community nodes (Section 5.3); a node whose URL fails the policy of Section 5.4 or whose numeric field is out of range (`u32` fields, `budget_remaining_pct <= 100`) is dropped on its own |
| `external_adapters_enabled` | third-party adapters stay disabled unless this is `true` **and** the user opts in |
| `signature` | 64-byte Ed25519 signature, hex |

**Program pins.** A pin is `(program_id, elf_len, elf_sha256)` with `elf_sha256 = SHA256(.so file)` and `elf_len` the file length; an SBF ELF ends in its section header table and legitimately ends in zero bytes, so nothing is stripped. A client verifies a pin on the upgradeable-loader accounts read from at least two observations with distinct `operator_id` and distinct host keys: the `Program` account names the `ProgramData` account, `ProgramData` is `u32_le(3) || slot u64 || Option<Pubkey> (1 + 32 bytes) || ELF || slack`, the authority option is `None` (`--final`), `SHA256(ProgramData[45 .. 45 + elf_len])` equals the pin, and every byte after `45 + elf_len` is zero. A verified `--final` pin may be cached.

### 5.2 Canonical Form and Signature

The signature covers `"parnote-registry-v1" || JCS(body)`, where `body` is the document without the `signature` member and JCS is RFC 8785 restricted to integer numbers: object keys MUST be ASCII and are sorted by byte value, no insignificant whitespace, strings escape only `"`, `\`, and control characters (`\b`, `\f`, `\n`, `\r`, `\t`, otherwise `\u00XX` in lower-case hex), integers in shortest decimal form. A document containing a non-integer number is rejected. Every Ed25519 signature this specification defines (registry, announcements, receipt attestations, external-wallet roots) is verified strictly: the public key MUST NOT be a small-order point and the signature MUST pass `verify_strict` (RFC 8032 with canonical `S` and no small-order components). The registry signing key is pinned in the SDK and rotates only through an SDK release; the document is hosted on any static host or `.onion` service, and every copy verifies the same way.

### 5.3 Community Nodes

`kind` is `"rpc"` (Solana JSON-RPC) or `"chunks"` (static chunk host). `capabilities` uses the router tags of Section 5.5; an unknown tag is ignored (a future capability never disables an older client), and the tags `quorum`, `gpa` and `private` are always stripped from registry nodes: those roles come only from the user's own configuration. Every metric is self-reported, so clients clamp and weight it:

```text
age       = now - checked_at; weight = 0 unless 0 <= age <= 3,600 and rps_cap > 0
cap       = min(rps_cap, 500)
headroom  = (cap - min(rps_avg_60s, cap)) * 1,000 / cap                  (0 to 1,000)
budget    = min(budget_remaining_pct, 100) * 10                          (0 to 1,000)
latency   = 1,000,000 / (1,000 + min(latency_ms, 10,000))                (about 91 to 1,000)
fresh     = 1,000 if age <= 600, else 1,000 - (age - 600) * 1,000 / 3,000
weight    = headroom * budget / 1,000 * latency / 1,000 * fresh / 1,000  (integer division)
```

Each weight is then capped at 4 times the median of the positive weights. Clients draw nodes by weighted random selection with a CSPRNG, without replacement, keeping at most one node per `operator_id` and per host key; a drawn node is accepted only if **both** its operator and its host key are new (checking one before recording the other would let a host collision exclude an operator's other nodes). A client replaces self-reported latency and failure data with its own measurements as soon as it has them.

### 5.4 Quorum Diversity (Anti-Sybil)

A `"finalized"` safety read (`ESCROW_ED25519.md` Section 6.4 item 2, Section 4.3 here, program pinning, recovery candidates, receipt events) queries every eligible operator, at most one leg per operator **and** per host key, and accepts the largest set of at least two legs with distinct `operator_id` and distinct host keys that agree byte for byte (and, for the escrow view, whose clocks spread at most `30 s`). Legs outside that set are reported as dissenters; one lagging or hostile leg is never a veto. Two disagreeing sets of equal size fail closed. Clock arithmetic is checked (no overflow on any `i64`).

The **quorum block height** is the largest set of at least two distinct-operator, distinct-host `getEpochInfo` answers at `"finalized"` whose `blockHeight` values lie within `75` blocks and whose `absoluteSlot` values lie within `150` slots; it reports the minimum and maximum height and the maximum `absoluteSlot` (equal-size disjoint splits fail closed). A transaction counts as expired only when the minimum height exceeds its `lastValidBlockHeight` **and** the escrow view used for the decision was read at a context slot at or after that maximum slot (`minContextSlot`, filtered per leg before largest-agreeing subset selection): a landing before expiry is then visible in the view (the causal barrier against torn reads). A signature counts as landed only when at least two distinct-operator, distinct-host `getSignatureStatuses` answers report it `"finalized"` without error.

The **host key** of an endpoint URL: the URL is parsed per RFC 3986; a scheme other than `http`, `https`, `ws`, `wss`, any userinfo (`user:pass@`) and any fragment are rejected; a DNS host is lower-cased (IDNA ASCII form) without a trailing dot and reduced to its registrable domain: the last two labels, or the last three when the last two form a multi-label public suffix or a shared hosting domain whose subdomains belong to different owners (for example `co.uk`, `com.au`, `workers.dev`, `pages.dev`, `github.io`); a `.onion` host is reduced to its last two labels (`<id>.onion`, rejecting bare `.onion`) so subdomains of one Tor hidden service share one host key; an IPv4 literal is grouped by its `/24` and an IPv6 literal by its `/48`. Registry and announcement URLs MUST use `https` (or `wss`) to a public host, or `http(s)` to an `.onion` host; loopback, private-network (RFC 1918, RFC 4193), link-local, CGNAT and `localhost` hosts are refused outside development builds.

Registry nodes never receive the `quorum` capability automatically: quorum operators come from the user's own configuration, and a registry node becomes a quorum leg only if the user explicitly allows it.

### 5.5 Router Capabilities

| Tag | Meaning |
| :--- | :--- |
| `quorum` | may serve one leg of a `"finalized"` quorum read |
| `bulk` | tolerates history reads (`getSignaturesForAddress`, `getTransaction`) |
| `gpa` | serves `getProgramAccounts` with filters |
| `wss` | serves WebSocket subscriptions |
| `private` | submits transactions without public mempool gossip |

`gpa`, `wss` and `quorum` are scarce. Generic and bulk reads go to the eligible endpoints with the fewest scarce tags; `getProgramAccounts` goes only to `gpa` endpoints (never registry nodes); quorum legs go only to `quorum` endpoints; a failed WebSocket subscription falls back to HTTP polling.

**Safety route.** `sendTransaction`, `getLatestBlockhash`, `getBlockHeight` and `getSignatureStatuses` use their own route: `quorum` endpoints first, then the other user-configured endpoints, and registry nodes only if the user opted in. On this route every JSON-RPC error fails over to the next endpoint, and a `sendTransaction` answer counts only if the returned signature equals the transaction's own first signature. A secret-carrying transaction (`claim`, `refund`) is fanned out to every reachable endpoint of the route, and its identical signed bytes are rebroadcast every few seconds while its blockhash is valid; fee-escalated re-signs follow on a monotonic cadence (`ESCROW_ED25519.md` Section 6.4 item 5 permits overlapping retries of the same instruction). Each endpoint has a local token bucket at 80 % of its `rps_cap`, optional daily and monthly budgets, and a circuit breaker: HTTP `429` opens it at once for at least `Retry-After`, three consecutive timeouts, `5xx` answers or provider-side JSON-RPC errors (`-32004`, `-32005`, `-32007`, `-32014`, `-32429`, `-32603`) open it with a doubling cool-down, and a failed call moves to the next eligible endpoint. Only immutable answers are cached: `getTransaction` at `"finalized"` after its signatures verified (Section 4.1), the rent-exempt minimum for a short time-to-live (10 minutes by default, since SIMD-0437 lowers it at epoch boundaries), and verified ELF hashes. Quorum reads are never cached.

## 6. `MakerAnnouncementV1`

An announcement is the canonical body below followed by a 64-byte Ed25519 signature by `maker_key` over `"parnote-maker-announcement-v1" || body`. Lists carry a one-byte count; strings carry a `u16` byte length; an encoder MUST refuse (never truncate) a list longer than 255 entries or a string longer than 65,535 bytes.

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

A client rejects an announcement whose signature fails (strict verification), whose program ID or fee differs from the pins, that has expired, that has trailing bytes, or that breaks an invariant: `0 < min_payout <= max_payout`, every `direction` is `0` or `1`, `pow_bits <= 32`, every endpoint passes the URL policy of Section 5.4. For each `maker_key` the client persists the highest `sequence` seen and rejects a lower one (equal is a re-read). Announced profiles never relax the normative SDK floors of `ESCROW_ED25519.md` Section 6.4 item 10.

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

A payment address is `(owner_pk_j, view_pub)`, encoded as base58 of `0x50 || owner_pk[32] || view_pub[32] || SHA256(SHA256(0x50 || owner_pk || view_pub))[0..4]` (69 bytes). `owner_pk` MUST be a canonical BN254 scalar. A wallet issues a fresh index `j` for every payment request and never issues a burned index (Section 9.1).

**Linkability.** Every address of one view account carries the same `view_pub`, so payers who compare addresses, and any receipt with a ciphertext disclosure, learn that those addresses belong to one wallet. A wallet that needs unlinkable personas uses one view account per persona (Section 8.2) and scans every account it uses; the scan cost grows linearly with the number of active accounts. The address carries no network or pool identifier.

### 7.4 Vectors

[`vectors/note_encryption_v1.json`](vectors/note_encryption_v1.json) holds six vectors (zero, one lamport, `2 SOL`, `u64::MAX`, blind `R_BN254 - 1`, and the current `rent_min_0` amount) with the intermediate `shared`, `key`, `nonce` and `view_tag`, and five negative vectors every implementation MUST reject (an all-zero `epk`, a wrong `view_tag`, a flipped Poly1305 tag, a ciphertext for another view key, a decrypted blind equal to `R_BN254`). They are cross-checked by `sdk/parnote-sdk-core/xcheck/note_xcheck.py` (CPython standard library only, X25519, HKDF and ChaCha20-Poly1305 written from the RFCs) and `sdk/parnote-sdk-core/xcheck/note_xcheck.mjs` (Node built-in OpenSSL primitives). A disclosed shared secret of all zero bytes never decrypts.

## 8. Key Derivation (`ND-24`)

### 8.1 Wallet Root

A 64-byte root drives every key.

| Source | Root |
| :--- | :--- |
| BIP-39 mnemonic (English, 24 words, optional passphrase) | the BIP-39 seed (PBKDF2-HMAC-SHA512, 2,048 rounds) |
| External Solana wallet (Wallet Standard `signMessage`) | `HMAC-SHA512(key = "parnote-ext-signer-root-v3", data = signature[64] \|\| binding \|\| stretched)` |

with `binding = wallet_pubkey[32] || u8(len(network)) || network || pool_program_id[32]` (`network` is the ASCII cluster name `mainnet-beta` or `devnet`) and `stretched = scrypt(password = passphrase, salt = SHA256("parnote-ext-passphrase-v1" || binding), N = 2^16, r = 8, p = 1, dkLen = 32)`. The external-wallet message is the UTF-8 text below, with the wallet and pool addresses in base58:

```text
Parnote wallet key derivation

Sign this message to derive your Parnote shielded keys. It is not a transaction and costs nothing. Only sign it on a Parnote client.

Wallet: <base58 wallet address>
Network: <mainnet-beta or devnet>
Pool: <base58 parnote-pool program ID>
Domain: parnote-derive-v3
```

The client verifies the signature strictly against the wallet key (a small-order key is refused) before using it. At first setup it requests the signature twice and refuses a wallet whose two signatures differ (Ed25519 is deterministic; a non-deterministic signer cannot hold a root). The network and pool lines make a signature given to a devnet or third-party demo useless for a mainnet root.

**Residual risk.** Wallet Standard `signMessage` carries no origin a wallet enforces: any website can request the same text, and a user who approves hands it the signature. The signature alone MUST therefore not be the root: the passphrase is mixed in, so a phished signature without the passphrase derives nothing. A client MAY offer a signature-only root (`stretched` omitted) only behind an explicit user opt-in that states it is phishable. Hardware wallets that wrap `signMessage` in the off-chain message envelope produce a different signature and cannot use this path.

### 8.2 Keys

| Key | Derivation |
| :--- | :--- |
| `alice_refund_auth` index `i` | SLIP-0010 Ed25519 `m/44'/501'/20558'/1'/i'` |
| `bob_claim_auth` index `i` | SLIP-0010 Ed25519 `m/44'/501'/20558'/2'/i'` |
| maker announcement key | SLIP-0010 Ed25519 `m/44'/501'/20558'/4'/0'` |
| main Solana account (optional) | SLIP-0010 Ed25519 `m/44'/501'/0'/0'` (the common wallet path) |
| `seed_X` of `ESCROW_ED25519.md` Section 9.2 | `HMAC-SHA512(key = "parnote-swap-seed-v3", data = root)[0..32]`, one value for both roles |
| pool spending key `sk_j` | `HMAC-SHA512(key = "parnote-pool-sk-v3", data = root \|\| u32_be(j))` read as a 512-bit big-endian integer, `mod R_BN254`; zero is rejected |
| note view secret, view account `0` (default) | X25519 secret `HMAC-SHA512(key = "parnote-note-view-v3", data = root)[0..32]` |
| note view secret, view account `a > 0` (persona) | X25519 secret `HMAC-SHA512(key = "parnote-note-view-v3", data = root \|\| u32_be(a))[0..32]` |
| write-ahead-log key | `HMAC-SHA512(key = "parnote-wal-key-v3", data = root)[0..32]` |

Roles under account `20558` are reserved per swap adapter so that a future adapter never collides with existing keys:

| Role | Use |
| :--- | :--- |
| `1`, `2` | `parnote-escrow-ed25519`: `alice_refund_auth`, `bob_claim_auth` |
| `3` | reserved |
| `4` | maker announcement key (adapter-independent) |
| `5`, `6` | reserved for the next swap adapter (for example a secp256k1 / Bitcoin Taproot adapter) |

`20558 = 0x504e`. Swap authorities live on their own account so that a shielded Alice never links a funded wallet to her swap keys. Every received note uses its own index `j` (one-time owner keys), which Section 9 relies on.

### 8.3 Recovery Gap Limit

Seed-only recovery (`ESCROW_ED25519.md` Section 11) scans each role from index 0 and stops after 20 consecutive **unused** indices (default gap limit 20, configurable). For every candidate index, the client first queries `getProgramAccounts` on up to two distinct user-configured `gpa` operators (never registry nodes) for both the 400-byte and 216-byte layouts, takes the deduplicated candidate pubkey union (skipping malformed legs while at least one parses), and re-reads every candidate through the quorum of Section 5.4 (propagating quorum errors rather than skipping them), decoding only agreed bytes owned by the escrow program that match the role key. An index is **used** if either (a) a quorum-confirmed live or retained 400-byte or 216-byte escrow account currently stores that authority key (necessary because `open_swap_public`, `create_swap`, `fund_swap_from_pool`, `refund`, and Alice-won `settle_*` do not include both authority keys in their Solana transaction account lists), or (b) when no live or retained account matched, at least one of up to two distinct user-configured bulk operators (never registry nodes) reports finalized signature history (`getSignaturesForAddress`) for that authority key (which survives `close_settled_state` for both roles and `close_unfunded` for `alice_refund_auth`, preventing 20 closed swaps from hiding later ones; note `close_unfunded` does not list `bob_claim_auth`). Note scanning keeps a window of 20 unused pool key indices beyond the highest used one.

**Key-index allocation.** Because negotiations that never reach the chain and `create_swap -> close_unfunded` cancellations for Bob leave no on-chain trace on `bob_claim_auth`, a wallet MUST enforce a deterministic per-role key-index allocation rule: indices from abandoned or never-opened negotiations MUST be recycled for reuse, and the allocator MUST refuse to allocate a fresh index `>= gap_limit` past the highest index with confirmed on-chain evidence (or `>= gap_limit` from `0` before any index has on-chain evidence).

## 9. Read-Only Origin Receipt v1

### 9.1 Model

A receipt proves that the value leaving the pool in one target `transact` (normally a public withdrawal) originated from specific deposits. It needs no new circuit and exposes no key that still controls funds: for every spent note on the path from the deposits to the target, it discloses the note opening **and** the note's spent one-time key `sk_j`. A spent note's key controls nothing (its nullifier is on chain). The generator MUST refuse to disclose `sk_j` while any note owned by index `j` is unspent **or its spend is not yet finalized** (a rolled-back spend would hand the note to every receipt holder).

A disclosed index is **burned** and the wallet persists the burned set: it never issues the address of a burned index again, and it never credits a note that arrives for a burned index. Such a note is shown as unsafe until the wallet has moved it to a fresh key and that move is finalized, because every holder of the receipt, and the payer of the note (who knows its opening), can spend it first. A payment to a burned address is not a payment.

**Disclosure.** A receipt reveals, besides the traced notes, the amount of each sibling output on the path (by subtraction from the public amounts and fees) and, with a ciphertext disclosure, the wallet's `view_pub`, which links every address of that view account (Section 7.3).

### 9.2 Encoding

| Field | Encoding |
| :--- | :--- |
| magic | ASCII `PNRCPT01` |
| `pool_program` | 32 bytes |
| `target` | 64-byte signature of the target transaction |
| `target_event` | `u32` index of the target `transact` among the pool events of that transaction, in execution order (Section 4.2) |
| `challenge` | 32 bytes: the verifier's challenge (audience nonce) the attestation is bound to; MUST be all zero when `attestation == 0x00` (decoders and verifiers MUST reject a non-zero `challenge` on an unattested receipt) |
| notes | `u32` count, then per note: `created_in` (64-byte signature), `leaf_index` (`u64`), `amount` (`u64`), `blind` (32 bytes, BE), `sk` (32 bytes, BE), then `0x00`, or `0x01 \|\| view_pub[32] \|\| shared[32]` (ciphertext disclosure) |
| dummies | `u32` count, then per dummy input: `spent_in` (64-byte signature), `dummy_nonce` (32 bytes) |
| attestation | `0x00`, or `0x01 \|\| depositor[32] \|\| signature[64]` |

`binding = SHA256("parnote-receipt-v1" || bytes before the attestation)`. The optional attestation is an Ed25519 signature by one of the traced depositors over `binding`, which covers the verifier's `challenge`, so an attestation is valid for one verifier only. Trailing bytes are rejected.

### 9.3 Verification

The verifier rejects a receipt whose `pool_program` is not the pinned pool. It obtains every cited transaction at `"finalized"`, reconstructs its events (Section 4.2), checks each event's `(cm_0, cm_1, nf_0, nf_1, ct_0, ct_1)` against mirror-verified sync records (which also fix the leaf indices), and authenticates the fields outside the accumulator as Section 2 item 3 requires; events from a single unauthenticated endpoint are refused.

For each disclosed note it computes `owner_pk = Poseidon(DOMAIN_PK, sk)`, `cm = Poseidon(DOMAIN_CM, amount, owner_pk, blind)` and `nf = Poseidon(DOMAIN_REAL_NF, sk, cm, leaf_index)`; for each dummy it computes `nf = Poseidon(DOMAIN_DUMMY_NF, dummy_nonce)`; duplicate notes or dummies are rejected. Tracing starts at event `target_event` of `target`, which must have at least one input opened by the receipt. Each nullifier of a traced event must be a disclosed dummy of that transaction or a disclosed note; the note's `cm` must appear in its `created_in` transaction as `cm_0` of the event whose leaf index equals `leaf_index`, or as `cm_1` of the event whose leaf index is `leaf_index - 1` (the output slot follows from the leaf index, never from commitment equality alone), created no later than it is spent; tracing continues from the creating event. An event whose inputs are all dummies MUST be a deposit (`public_in > 0`). **Every** traced event with `public_in > 0` is reported as an origin with its depositor and `public_in`, whatever its inputs (a `transact` may spend real notes and deposit at once). Every traced event whose inputs are all disclosed MUST conserve value: the disclosed input amounts plus `public_in` are at least `public_out + fee` plus the traced notes it created. A ciphertext disclosure MUST decrypt the cited ciphertext to exactly the disclosed amount and blind. Every disclosed note and every disclosed dummy must lie on the traced path. Nullifiers left unopened are reported, and the receipt is then partial.

The result names the target event, the origins, whether coverage is complete, the totals (`sum(origin.public_in)`, the sum of the traced fees, the target `public_out`, and whether conservation was checked on every traced event), and, if the attestation verifies with the verifier's own challenge and its key is one of the origin depositors, the attesting depositor together with whether every origin has that depositor (one attestation speaks for one key only).

### 9.4 Vectors

[`vectors/origin_receipt_v1.json`](vectors/origin_receipt_v1.json) holds two receipts with their bytes, binding, challenge, cited events and expected report: `basic` (a deposit, a transfer and a withdrawal) and `mixed_deposit` (a dust deposit, then a `transact` that spends that note **and** deposits `100 SOL` from a second depositor, then the withdrawal; both deposits are origins and the attestation of the first depositor does not cover the second). It also holds six negative receipts every verifier MUST reject (a tampered amount, a wrong disclosure key, an unused dummy, an out-of-range `target_event`, another pool program, and a non-zero `challenge` on an unattested receipt). `sdk/parnote-sdk-core/xcheck/note_xcheck.py` re-parses the layout and recomputes the bindings, the ciphertext disclosures and the origin rule; `sdk/parnote-sdk-core/xcheck/note_xcheck.mjs` recomputes the disclosures and the Poseidon linkage with circomlibjs, the library that generated the frozen spec vectors.

## 10. Conformance

`parnote-sdk-core` implements this document. Its test suite verifies every family of [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json), the vector files of Sections 7.4 and 9.4 (pinned in `spec/SHA256SUMS`) with both independent cross-checkers, and the wire fixture `sdk/parnote-sdk-core/tests/fixtures/elf_conformance.json` (a regression fixture produced by the SDK harness, not part of this definition). `sdk/conformance/litesvm-elf` produced that fixture by running the SDK encoders against the Gate 2 frozen ELFs: it compares 119 instructions with the Gate 2 harness, lands every escrow instruction and `transact` on the ELFs for the three fee builds, and reproduces `PoolState.sync_accumulator` from top-level and inner `transact`s with the Section 4.2 parser. With the prover enabled, it also lands an SDK-proved deposit and withdrawal.
