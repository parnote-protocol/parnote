# AGENTS.md: parnote

Rules for AI agents working in `parnote-protocol/parnote`. Read this whole file before you edit anything. `spec/` is the source of truth.

## Layer model

Dependencies point downward only. A lower layer never imports from a higher layer.

| Layer | Paths | Role |
| :--- | :--- | :--- |
| L0/L1 | `spec/`, `circuits/`, `chains/solana/parnote-pool`, `chains/solana/parnote-escrow-ed25519` | Frozen spec, proofs, on-chain programs |
| L2 | `sdk/parnote-sdk-core`, `sdk/parnote-ffi-common`, `sdk/parnote-ffi-uniffi`, `sdk/parnote-sdk-wasm` | Deterministic SDK and bindings |
| L3 | `maker/`, `walletd/`, `web/`, `oracle/`, `directory/`, `mirror/` | Apps and services. All I/O happens here. |

- L2 is deterministic. The same inputs always give the same outputs. L2 has no clock, no implicit randomness and no network access.
- `parnote-sdk-core`, `parnote-ffi-common` and `parnote-ffi-uniffi` keep Maker HTTP out of the deterministic FFI core. They expose pure functions over bytes and structs. L3 callers own all transport.
- `client/`, `tests/` and `sdk/conformance` are support directories. Do not put logic in them that belongs in a layer.

## Hard rules

1. **Frozen `spec/` wins.** If code, docs or tests disagree with `spec/`, the code is wrong. Never edit `spec/` to match an implementation. A spec change is its own explicit task.
2. **No `unsafe` in `sdk/` or `walletd/`.** This covers `unsafe` blocks, `unsafe impl` and `#[allow(unsafe_code)]`.
3. **Immutable programs.** `parnote-pool` and the canonical adapters are deployed with `--final`, with no admin key and no upgrade authority. Never add upgrade hooks, admin instructions or privileged signers.
4. **`signed_quote` echo rule (L3 clients).** Copy `signed_quote` byte for byte from the `/quote` response into `POST /swap/init`. Never re-serialize, reorder, normalize or edit it. It is bound to `pow.nonce_hex`, so a changed or mismatched nonce must be rejected.
5. **`walletd/` key isolation.**
   - Key material exists only inside the `walletd` process. No other crate or process reads it.
   - The no-IPC-confirm rule is enforced by the compiler: the IPC surface has no confirm method. Spends are approved only through walletd's own out-of-band confirmer. Never add a confirm path, feature flag or test hook that approves a spend over IPC.
   - All network egress goes through embedded `arti` Tor and fails closed. If Tor is not ready, return the error and make no network call. There is no clearnet fallback.
6. Never log secrets, seeds, keys or full signed payloads.
7. Every new dependency needs a stated reason and must pass `deny.toml`.

## Working rules

- Keep diffs minimal and scoped to the task. Do not reformat unrelated files.
- Match the surrounding style, naming and comment density.
- Every behavior change comes with new or updated tests. The vectors in `sdk/conformance` must keep passing unchanged unless the spec changed.
- Never weaken a test to make it pass. Fix the cause.
- Report a failing gate with its actual output. Never claim that a skipped gate passed.

## Verification gates

Run these from the relevant workspace root before you declare the work done:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

For `walletd/`, run clippy and the tests in both feature configurations:

```sh
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test
cargo test --no-default-features
```

A `walletd` change that passes in only one configuration is not done.

## When unsure

Take the stricter reading of `spec/`. Ask before you touch L0/L1, key handling or the IPC surface. See `SECURITY.md` for vulnerability reporting and `CONTRIBUTING.md` for process.
