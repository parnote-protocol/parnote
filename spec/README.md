# Parnote v3 Specification

This directory is the canonical, byte-exact specification of Parnote v3: a modular shielded native `SOL` pool (`parnote-pool`), its CPI interface (`parnote-cpi`), and a primitive-named Ed25519 atomic swap adapter (`parnote-escrow-ed25519`).

Everything in `spec/` is dedicated to the public domain under [`CC0-1.0`](LICENSE).

## 1. Documents and Freeze Status

| Path | Status | Content |
| :--- | :--- | :--- |
| [`PROTOCOL_POOL.md`](PROTOCOL_POOL.md) | **FROZEN** (Gate 0) | `parnote-pool` accounts, `transact`, `ext_hash`, Groth16 statement and encoding, TVL cap, Merkle tree, root history, sync accumulator |
| [`CPI_INTERFACE.md`](CPI_INTERFACE.md) | **FROZEN** (Gate 0) | `parnote-cpi` types and the rules for adapters that invoke `transact` |
| [`ESCROW_ED25519.md`](ESCROW_ED25519.md) | **FROZEN** (Gate 0) | `parnote-escrow-ed25519` terms, curve rules, window guards, state machine, ADR-003 payouts, key derivation, target-chain lock verification, seed-only recovery |
| [`vectors/v3_test_vectors.json`](vectors/v3_test_vectors.json) | **FROZEN** (Gate 0) | Independent-provenance test vectors |
| [`MIRROR_AND_REGISTRY.md`](MIRROR_AND_REGISTRY.md) | **DRAFT** (refined in Phase 3) | Mirror transport, `MakerAnnouncementV1`, `parnote-registry.json` |
| [`ref-state-machine/`](ref-state-machine/) | Supporting | Pure-Rust reference state machines with property tests (zero crypto dependencies) |
| [`ref-vectors/`](ref-vectors/) | Supporting | Rust verifier for every vector (never generates them) |
| [`vectors/gen/`](vectors/gen/) | Supporting | Independent JavaScript generator and Python cross-checker, plus the recorded KS1 / KS2 evidence they assert against |
| [`model/`](model/) | Supporting | Two-chain TLA+ model (`escrow_two_chain.tla`) checked exhaustively with TLC |

Note encryption (KDF, nonce and `view_tag` derivation inside the fixed `89 B` ciphertexts) is **DEFERRED TO PHASE 3 (SDK)**. The `89 B` wire length and its field layout are **FROZEN** (`PROTOCOL_POOL.md` Section 14).

## 2. Freeze Mechanics

- The Gate 0 freeze is the GPG-signed commit in this repository that introduces this directory, together with [`SHA256SUMS`](SHA256SUMS), which pins every file under `spec/` at that commit.
- A `FROZEN` file MUST NOT change without a new gate review. `DRAFT` and supporting files may change in later phases; any such change regenerates `SHA256SUMS` in the same signed commit.
- Verify a checkout with `sha256sum -c SHA256SUMS` from inside `spec/`.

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
(cd model && java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config escrow_two_chain.cfg escrow_two_chain.tla)
```

Both Rust crates are host-only, use `edition = "2024"`, and declare their own empty `[workspace]` so they are never absorbed into a `programs/*` SBPF workspace.

## 5. Contact

Security disclosures and protocol contact: `parnote-protocol@pm.me` (see `../SECURITY.md`).
