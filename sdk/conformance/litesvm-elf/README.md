# `parnote-sdk-elf-conformance`

Runs `parnote-sdk-core` against the Gate 2 ELFs (frozen at `d01e224`, re-pinned at `39cd766` for the embedded `SECURITY.TXT V1`, and again for the v2.3 `integrator_id` builds with the 308-byte `SwapTermsV3`) in the mainnet-parity `LiteSVM` runtime of `tests/litesvm`:

1. pins the pool ELF and the 0 / 5 / 200 bps escrow ELFs by SHA-256;
2. compares every SDK instruction encoder with the independent Gate 2 harness encoder (program, every account meta, every data byte);
3. lands full swap lifecycles and top-level `transact`s built only from SDK encoders, with SDK compute limits from simulation, and decodes the ELF-written `EscrowState` and `PoolState` with the SDK;
4. reproduces `PoolState.sync_accumulator` with the SDK tail parser (top-level and CPI inner instructions);
5. checks that SDK-signed Tx v0 transactions are byte-identical to the harness and match `CPI_INTERFACE.md` Section 7;
6. with `--features prove` and `PARNOTE_PROVER_ARTIFACTS`, lands an SDK-proved deposit and withdrawal;
7. writes `../../parnote-sdk-core/tests/fixtures/elf_conformance.json`.

It is a separate workspace so the SDK never depends on the Solana runtime crates. `Cargo.lock` started from the `tests/litesvm` lock (`litesvm 0.18.1`).

```bash
cargo run --release
```
