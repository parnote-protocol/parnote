# Parnote v3 Specification

This directory is the canonical, byte-exact specification of Parnote v3: a modular shielded native `SOL` pool (`parnote-pool`), its CPI interface (`parnote-cpi`), and a primitive-named Ed25519 atomic swap adapter (`parnote-escrow-ed25519`).

Everything in `spec/` is dedicated to the public domain under [`CC0-1.0`](LICENSE).

## 1. Documents and Freeze Status

| Path | Status | Content |
| :--- | :--- | :--- |
| [`PROTOCOL_POOL.md`](PROTOCOL_POOL.md) | **FROZEN** (Gate 0) | `parnote-pool` accounts, `transact`, `ext_hash`, Groth16 statement and encoding, TVL cap, Merkle tree, root history, sync accumulator |
| [`CPI_INTERFACE.md`](CPI_INTERFACE.md) | **FROZEN** (Gate 0) | `parnote-cpi` types, the rules for adapters that invoke `transact` (CPI-only withdrawals into adapter vaults), transaction size budgets |
| [`ESCROW_ED25519.md`](ESCROW_ED25519.md) | **FROZEN** (Gate 0) | `parnote-escrow-ed25519` terms, curve rules, the 2-transaction shielded opening and `open_swap_public`, window guards, state machine, normative SDK signing rules, ADR-003 payouts, key derivation, target-chain lock verification, seed-only recovery, scope of the TLA+ proof |
| [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json) | **FROZEN** (Gate 0) | Independent-provenance test vectors |
| [`MIRROR_AND_REGISTRY.md`](MIRROR_AND_REGISTRY.md) | **FROZEN** (Phase 3.1, revision 4) | Mirror chunks and tail sync, `parnote-registry.json`, `MakerAnnouncementV1`, note encryption (`ND-25`), key derivation (`ND-24`), Read-Only Origin Receipt |
| [`vectors/note_encryption_v1.json`](vectors/note_encryption_v1.json) | **FROZEN** (Phase 3.1, revision 2) | Note encryption vectors with negative vectors (`MIRROR_AND_REGISTRY.md` Section 7.4) |
| [`vectors/origin_receipt_v1.json`](vectors/origin_receipt_v1.json) | **FROZEN** (Phase 3.1, revision 4) | Origin Receipt vectors, including the mixed-deposit receipt and negative receipts (`MIRROR_AND_REGISTRY.md` Section 9.4) |
| [`ORACLE_AND_MEMO.md`](ORACLE_AND_MEMO.md) | **DRAFT** (Phase 3.3) | `ADR-005` bilateral `PNQ1` SPL Memo v2 encoding, integer-only `PRICE_E8` formula, `50 bps` tick grid, `SwapTermsV3` ratio cross-check, SDK omission rules, and `parnote-oracle-v1` snapshot schema |
| [`MAKER_API.md`](MAKER_API.md) | **DRAFT** (Phase 3.3) | Canonical HTTP/JSON wire API for `parnote-maker` (`/announcement`, `/quote`, `/quote/indicative`, `/swap/init`, `?probe=1`, `/swap/cosign`, `/swap/sponsor`) and mirror `/health` |
| [`vectors/oracle_memo_v1.json`](vectors/oracle_memo_v1.json) | **DRAFT** (Phase 3.3) | Independent-provenance `PNQ1` memo, tick grid, `PRICE_E8`, ratio cross-check, negative corpus, and `claims_root_sha256` vectors (`vectors/gen/xcheck_oracle_memo.py`) |
| [`ref-state-machine/`](ref-state-machine/) | Supporting | Pure-Rust reference state machines with property tests (zero crypto dependencies) |
| [`ref-vectors/`](ref-vectors/) | Supporting | Rust verifier for every vector (never generates them) |
| [`vectors/gen/`](vectors/gen/) | Supporting | Independent JavaScript generator and Python cross-checker, plus the recorded KS1 / KS2 evidence they assert against |
| [`model/`](model/) | Supporting | Two-chain TLA+ model (`escrow_two_chain.tla`) checked exhaustively with TLC (3 positive and 6 mutation configurations) |

Note encryption (KDF, nonce and `view_tag` derivation inside the fixed `89 B` ciphertexts), deferred from Gate 0 to Phase 3, is fixed in [`MIRROR_AND_REGISTRY.md`](MIRROR_AND_REGISTRY.md) Section 7 with independent test vectors. The `89 B` wire length and its field layout are **FROZEN** by `PROTOCOL_POOL.md` Section 14.

## 2. Freeze Mechanics

- The Gate 0 freeze is the GPG-signed commit in this repository that introduces this directory, together with [`SHA256SUMS`](SHA256SUMS), which pins every file under `spec/` at that commit.
- **Revision 2 (Gate 0 audit remediation):** the blind dual cross-model audit of the first freeze commit found issues that required normative changes (recipient signer rule in `transact`, the 2-transaction shielded opening, the `400 B` / `216 B` `EscrowState` layouts, `MIN_REFUND_WINDOW = 7,200 s`, the context-bound PoK transcript and the hardened SDK signing rules). They were made under the same gate, with the maintainer's recorded decisions, in one further signed commit that regenerates `SHA256SUMS`.
- **Revision 3 (final Gate 0 revision):** the blind re-check of revision 2 closed every earlier finding and asked for one prose clarification and three minor items: the clock vetoes of `ESCROW_ED25519.md` Section 6.4 item 2 bind only the initial broadcast of a secret and never a retry, with a fresh monotonic timer after a restart; a co-signing rule for early `close_settled_state`; an atomic-bundle requirement for relayers that sponsor `create_swap`; and four surgical fixes. No wire format, layout, constant or on-chain rule changed in revision 3. The headers of the three normative documents say "audit remediation revision 3". The freeze is the latest signed commit that touches `SHA256SUMS`.
- **Phase 3.1 revision 2 (Round-1 blind audit remediation):** two independent blind cross-model audits of the Phase 3.1 freeze found normative defects in `MIRROR_AND_REGISTRY.md` (Origin Receipt soundness, Tx v1 tail sync, prefix authentication, the ELF pin definition, the host key, the external-wallet root, the recovery gap limit). They were fixed before any release in one signed commit that also moves the SDK normative vector files under `vectors/` and regenerates `SHA256SUMS`. The four Gate 0 baseline files (`PROTOCOL_POOL.md`, `CPI_INTERFACE.md`, `ESCROW_ED25519.md`, `vectors/v3_test_vectors.json`) are unchanged.
- **Phase 3.1 revision 3 (Round-2 blind audit remediation):** refined `MIRROR_AND_REGISTRY.md` with `maxSupportedTransactionVersion: 1 -> 0` fallback on `-32602` and post-verification caching (Section 4.1), non-veto quorum harmonization (Section 4.3), `.onion` subdomain collapsing and slot-bound quorum checks (Section 5.4), live-account-first seed recovery gap detection (Section 8.3), and explicit rejection of non-zero `challenge` on unattested Origin Receipts (Section 9.2).
- **Phase 3.1 revision 4 (Round-3 sign-off conditions remediation):** corrected the Section 8.3 `close_unfunded` parenthetical (`alice_refund_auth` only), added the normative swap key-index allocation rule in Section 8.3, added the `unattested_nonzero_challenge` negative vector to `vectors/origin_receipt_v1.json`, and regenerated `SHA256SUMS`. The four Gate 0 baseline files remain byte-identical.
- **Phase 3.5b (DRAFT update, multi-asset Zephyr swaps):** `ORACLE_AND_MEMO.md` Section 2 marks `zephyr:ZSD` and `zephyr:ZRS` enabled and adds `zephyr:ZYS` (`12` decimals); `MAKER_API.md` serves `GET /quote/indicative` per served asset and adds Section 4.1 (served assets, independent per-asset pricing, the optional reserve-ratio policy and the per-asset lock isolation rule); `vectors/gen/xcheck_oracle_memo.py` maps `zephyr:ZYS`. `SHA256SUMS` is regenerated. The `FROZEN` files are byte-identical; `ESCROW_ED25519.md` Section 1 still records only `zephyr:ZPH` as live-verified at Gate 0, which `MAKER_API.md` Section 4.1 item 6 notes for a later gate review.
- A `FROZEN` file MUST NOT change without a new gate review. `DRAFT` and supporting files may change in later phases; any such change regenerates `SHA256SUMS` in the same signed commit.
- Verify a checkout with `sha256sum -c --strict SHA256SUMS` from inside `spec/`.

### 2.1 Notes on the Gate 0 Baselines

These notes record known editorial issues of frozen Gate 0 files. They change no rule; the files stay byte-identical until a future gate review.

- `ESCROW_ED25519.md` Section 9.3 says the view-key preimage is 110 bytes and the counter retry 111 bytes. The formula in the same section gives `15 + 32 + 32 + 32 = 111` bytes and `112` with the counter byte; the frozen vectors and every implementation follow the formula.
- `ESCROW_ED25519.md` Section 2 quotes `rent_min_0` as "currently `890,880` lamports". SIMD-0437 lowers it at epoch boundaries (`650,240` lamports at the Phase 3.1 freeze); clients always query it (`MIRROR_AND_REGISTRY.md` Section 5.5).
- `ESCROW_ED25519.md` Section 12 does not state whether the caller of `fund_swap_from_pool` may send `flags` with bit 1 set; the reference SDK clears it.

## 3. Conventions

- The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT and MAY are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.
- `||` is byte concatenation. `[0u8; n]` is `n` zero bytes. `u64_le(x)` is the 8-byte little-endian encoding of `x`.
- BN254 scalars (`r = 21888242871839275222246405745257275088548364400416034343698204186575808495617`) are 32-byte **big-endian** and canonical (`< r`).
- Ed25519 scalars (`l = 2^252 + 27742317777372353535851937790883648493`) are 32-byte **little-endian** and canonical (`< l`). Ed25519 points are 32-byte compressed Edwards-Y (RFC 8032), canonical.
- Integers stored in Solana account data or instruction data are little-endian unless a section says otherwise.
- ASCII domain tags never include a NUL terminator.
- Timestamps are Solana `Clock::unix_timestamp` values (`i64` seconds). Durations are seconds.
- The protocol name is `Parnote`. The name `parnote-protocol` refers only to the GitHub organization and the contact handle.

## 4. Reproducing the Gate 0 Checks

```bash
# Vectors: regenerate (JavaScript), cross-check (Python), verify (Rust)
(cd vectors/gen && npm ci && node gen_vectors.mjs)
python3 -I vectors/gen/xcheck_vectors.py
(cd ref-vectors && cargo test)

# Reference state machines (property tests)
(cd ref-state-machine && cargo test)

# Two-chain model (tla2tools.jar v1.7.4, kept outside the repository)
(cd model && for c in escrow_two_chain escrow_two_chain_wide escrow_two_chain_unlanded; do
   java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config $c.cfg escrow_two_chain.tla; done)
# Mutation configurations (each MUST report a violation): model/mutations/*.cfg
```

Both Rust crates are host-only, use `edition = "2024"`, and declare their own empty `[workspace]` so they are never absorbed into a `programs/*` SBPF workspace.

## 5. Contact

Security disclosures and protocol contact: `parnote-protocol@pm.me` (see `../SECURITY.md`).
