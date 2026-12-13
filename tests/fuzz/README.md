# Gate 2 Stateful Differential Fuzzer

A `cargo-fuzz` / `libFuzzer` target that runs arbitrary interleaved instruction sequences simultaneously on the **compiled SBPFv3 ELFs** of `parnote-pool` and `parnote-escrow-ed25519` in `LiteSVM` (the mainnet-parity runtime of [`../litesvm/`](../litesvm/README.md)) and on the frozen reference state machines in [`spec/ref-state-machine/`](../../spec/ref-state-machine/), and fails on the first disagreement. It is Task 2 of Gate 2 (Phase 2.4). No production code is changed or stubbed: the ELFs, the syscalls and the runtime are the real ones.

## What Is Compared

After every action the engine asserts exact parity of:

- the transaction status, including the exact custom error code (or the exact runtime error);
- every byte of `PoolState` (`next_leaf_index`, `tracked_tvl`, `vault_rent_floor`, `root_head`, `last_root_slot`, `current_root`, all 31 `filled_subtrees`, `sync_accumulator`, ...) and of the whole 131,072-byte `RootHistory`;
- the `(leaf_idx, new_root)` return data of every top-level `transact`;
- every byte of every `EscrowState` (400-byte full and 216-byte settled layouts), and the ownership of every nullifier PDA, escrow PDA and pool PDA;
- the lamport balance of every tracked account: all actors, the pool vault and state, `RootHistory`, the nullifier PDAs of all fixture proofs, every escrow state and vault, `DEPLOYER_FEE_RECIPIENT` and a fresh destination.

## Actions

An input is a configuration byte (fee build `0`, `5` or `200 bps`; start before `initialize` or after the canonical prefix; one of four `LastRestartSlot` regimes in bits 3 and 4: no restart, `punish` grace active for the whole run, grace elapsing six slots into the run, or a long-elapsed non-zero restart) followed by up to 64 actions ([`src/input.rs`](src/input.rs); the format is total, every byte string decodes). Every transaction action ends with a two-byte processor-guard fault (see [Processor-Guard Faults](#processor-guard-faults)):

| Action | Notes |
| :--- | :--- |
| `initialize` | Once (`AlreadyInitialized` afterwards); in the fresh mode after arbitrary dust on the pool PDAs and nullifier PDAs |
| `transact` | Any fixture proof, any account in each of the `payer`, `depositor`, `recipient` and `fee_recipient` positions (actors, pool accounts #0 to #4, escrow PDAs, `DEPLOYER_FEE_RECIPIENT`), signer choices, and one of 12 calldata mutations: flag bits, `root_index`, amounts, `+ r` on each of `root`, `nf_0`, `nf_1`, `cm_0`, `cm_1`, `root` set to `0`, `R_BN254` or `0xff..ff`, zero commitment, `nf_1 = nf_0`, proof bytes, ciphertext bytes, data length, adapter-hash presence, G2 sign bit |
| `open_swap_public`, `create_swap` | On the three fixture swaps or on two custom swaps defined by the input |
| `fund_swap_from_pool` | Any fixture proof, any funded or unfunded signer as `payer`, any pool `fee_recipient`, caller flags with and without bit 1 and with a reserved bit |
| `set_ready`, `claim`, `refund`, `punish`, `cancel_mutual` | `claim` and `refund` with `s_b`, `s_a`, `0`, `l`, `s_b + l` or 32 input bytes |
| `settle_public` | Destinations including the escrow PDAs, the pool vault, the fee recipient itself and a 0-lamport account; any funded `fee_payer`; recipient writable or not |
| `settle_to_pool` | Any fixture proof (all `winner_amount` variants), any pool `fee_recipient`, flag bit 1 and a reserved bit |
| `close_settled_state` | 0, 1 or 2 signers; wrong account counts and data lengths |
| `close_unfunded` | Correct and wrong destination |
| Clock warp, same-slot transaction | Window edges (`t0`, `tcd`, `t2`, retention), the TVL ramp, same-slot root updates |
| Griefer dust | 1 lamport to `rent_min_0 + 1` and more on the pool vault and state, nullifier PDAs, escrow PDAs, `DEPLOYER_FEE_RECIPIENT`, Alice, Bob, a fresh account |
| Custom swap terms | Special points (`-S_a`, identity, torsion, `S_a + T`, `y = p + 1`, `-0`, off-curve), payouts and stipends around `rent_min_0` and `u64::MAX`, window edges and `i64::MAX` |
| `Batch2` | Two transaction actions in one transaction: one slot, signer and writable privileges merged across both instructions (as the runtime does), the rent rule on the whole transaction, and an atomic rollback when the second instruction fails (the error is expected at instruction index 2) |

### Processor-Guard Faults

The fault bytes `(fault, arg)` of a transaction action mutate its instruction; `fault % 32` selects the class, and `0` or `14` to `31` mean no fault, so most mutated inputs still make progress. The reference side predicts the resulting `[ext]` error in the documented check order of the program, so every guard that the reference model abstracts is fuzzed for exact parity of the error code (Gate 2 audit B-P1-1 / B-P1-2).

| Class | Mutation | Instructions |
| :--- | :--- | :--- |
| 1 | read-only flip of an account the program requires writable (never a CPI-tail account, which would fail as a runtime privilege error) | all |
| 2, 3 | one account more (a read-only wallet) or one fewer | all |
| 4 | System program replaced (wallet, escrow program, pool program, fresh account) | all with a System program account |
| 5 | stored authority, `payer` or `fee_payer` unsigned; one-sided `cancel_mutual` | all with a signer |
| 6 | authority replaced by another signing actor; on settlement the loser or a third party; wrong `bob_claim_auth`; wrong close keys | escrow |
| 7 | escrow vault replaced by the vault of the swap in slot `arg` (possibly its own) | `open_swap_public`, `set_ready`, `fund_swap_from_pool`, `settle_*`, `close_unfunded` |
| 8 | `parnote-pool` program replaced | `fund_swap_from_pool`, `settle_to_pool` |
| 9, 10, 11 | `pool_state`, `root_history` or `pool_vault` replaced (wallet, another pool account, an escrow vault, an untracked address, a non-canonical vault PDA, a fresh account, a spent nullifier PDA) | `initialize`, `transact` and both pool CPIs |
| 12 | calldata of 526, 493, 495 or 1 bytes | `fund_swap_from_pool`, `settle_to_pool` |
| 13 | nullifier accounts swapped, `nf_0` or `nf_1` at a non-canonical bump, another proof's PDA, `nf_0` twice | `transact` and both pool CPIs |

## Driving Valid Proofs at Fuzzing Speed

Proving is far too slow for a fuzzing loop, so valid `transact`, `fund_swap_from_pool` and `settle_to_pool` steps use the precomputed pool of 38 real proofs in [`../litesvm/fixtures/proofs.json`](../litesvm/README.md#proof-fixtures). The pool is built so that valid proofs remain valid in any order: withdrawals spend notes of one prefix deposit against a root that stays at a fixed `RootHistory` index, and deposits use dummy inputs against the empty root at index 0. Alternative proofs over the same notes share nullifiers, so their mutual exclusion is itself fuzzed. Each fuzz iteration starts from a cloned snapshot (about 20 microseconds), either fresh or after the canonical prefix, which the engine itself replays and checks once per process.

Malformed `transact` inputs are generated by the 12 mutations above and run on the real ELF; on the reference side the Groth16 check is an oracle that accepts exactly the fixture proofs with exactly their public inputs. Because the `DEVNET_TEST_ONLY` key is sound, the oracle and the real verifier agree on every input the fuzzer can produce; a malleated proof that the ELF accepted would surface as a divergence.

## The Reference Side

[`src/engine.rs`](src/engine.rs) composes one reference `pool::PoolState` with one reference `escrow::Escrow` per swap through a lamport ledger of every tracked account, and supplies what the reference crate abstracts:

- **Cryptography.** Poseidon from `solana-poseidon` (the validator's implementation), `ext_hash` and the sync accumulator re-written from `PROTOCOL_POOL.md` Sections 6 and 11, the Ed25519 rules of `ESCROW_ED25519.md` Section 4 on `curve25519-dalek`, and the Groth16 oracle.
- **CPI composition.** `fund_swap_from_pool` and `settle_to_pool` run the escrow pre-CPI checks, then the reference pool `transact` with the escrow's account substitutions (`recipient` or `depositor` = vault, signed), then the escrow post-CPI steps, with all-or-nothing atomicity.
- **Account-level checks** that the reference model assumes (existence of the state, settled versus full layout, reserved flag bits, data lengths, account counts, the System program, the `parnote-pool` program, the pool accounts, the escrow vault, authorities and their signatures, writability, nullifier PDA identity at step 11, and signer and writable privileges merged across every account meta of the transaction) are predicted in the programs' documented check order.
- **The runtime.** A System `Transfer` that cannot be covered fails with System error `1`; the post-transaction rent-state rule with SIMD-0392 (active on `mainnet-beta`) rejects a transaction that leaves a credited empty account below rent or debits a sub-rent account.

The `transact` planner is total: `transact_planner_totality_sweep` plans every mutation (with five parameters), fault class, fault argument `0..6` and account-menu selector `8` to `15` (215,040 plans), and the Round-2 reproducer `r2_key_menu_reproducer_agrees` (menu entry 11 after `+ r` on `nf_0` with a non-canonical `nf_0` account) is a regression test and a seed. Menu entries 11 and 12 always name the instruction's nullifier accounts #3 and #4.

The engine is checked against itself: `tests/replay.rs` injects fourteen deliberate reference faults (rent rule ignored, an error code off by one, `tracked_tvl` off by one, an extra lamport at settlement, a perturbed sync accumulator, a Groth16 oracle that accepts everything, a point check that accepts torsion, a flipped layout byte, an unsigned winner settlement accepted, a substituted vault accepted, a non-canonical nullifier PDA accepted, read-only metas ignored, trailing accounts ignored, a failed `Batch2` that keeps its first instruction) and requires each to be reported as a divergence.

Transactions are sent unsigned (one default signature per required signer): the fuzzing runtime does not verify signatures, and the programs see the signer flags of the message header only. `unsigned_sends_match_signed_sends` checks that the status, error, compute units and return data of every transaction of the seeds and of 200 pseudo-random inputs are identical with signed transactions.

## Running

Stable toolchain, no libFuzzer (seed sequences, pseudo-random inputs, the fault-injection self-test):

```bash
cargo test --release --locked --test replay
PARNOTE_FUZZ_REPLAY_N=5000 cargo test --release --locked --test replay pseudo_random
```

libFuzzer (nightly and `cargo install --locked cargo-fuzz`; the devnet ELFs must be built by `chains/solana/scripts/check.sh`, or point `PARNOTE_SOLANA_TARGET` at a directory holding them):

```bash
cd tests
cargo +nightly fuzz run --fuzz-dir fuzz differential fuzz/corpus/differential fuzz/seeds/differential -- \
    -max_len=1024 -rss_limit_mb=2048 -detect_leaks=0
```

Campaign runner (builds both binaries for the nightly host triple, runs plain workers on `corpus/differential` and AddressSanitizer workers on their own `<campaign>/corpus-asan`, merges the new ASan coverage back into `corpus/differential` with `-merge=1`, and prints executions, exec/s and every artifact):

```bash
tests/fuzz/scripts/run_campaign.sh --jobs 30 --asan-jobs 2 --seconds 36000 --rss-mb 2048
tests/fuzz/scripts/run_campaign.sh --jobs 30 --asan-jobs 2 --seconds 36000 --fork   # multi-hour: -fork=N, crashes do not stop the run
```

The runner fails closed: it exits `2` on invalid arguments (`--jobs 0 --asan-jobs 0`, a missing option value, a number with a leading zero, a missing ELF or binary under `--no-build`, a non-empty `--out`, `--detect-leaks` where `ptrace` is unavailable, or leftover artifacts in a sibling `campaign-*` directory unless `--allow-existing-artifacts` is passed) and `1` unless every supervisor and the merge exited `0`, every expected worker log reports its executions, the total is non-zero, no log mentions `DIVERGENCE` and no artifact was written. In `--fork` mode the supervisor log must also report no failed job (`exited with exit code`) and a final `oom/timeout/crash: 0/0/0`; divergence panics start with `ERROR: DIVERGENCE`, which the fork supervisor copies from the failing job into its log. Artifacts are scoped to `<campaign>/artifacts/`. `<campaign>/manifest.txt` records the git commit, the SHA-256 of the four ELFs under test and of both fuzz binaries, and the command line; `<campaign>/STATUS` reads `RUNNING`, then `PASSED` or `FAILED`. `SIGINT` and `SIGTERM` stop every supervisor and its workers, after which the summary still runs and `STATUS` is `FAILED`.

Triage: `PARNOTE_FUZZ_INPUT=<artifact or directory> cargo test --release --test replay replay_input -- --ignored --nocapture` prints the full step trace with every expectation. `seeds/differential/` is the committed seed corpus (rewrite it with `write_seed_corpus`); `corpus/`, `artifacts/` and `campaign-*/` are working directories and are not committed. Minimize a grown corpus with `cargo +nightly fuzz cmin --fuzz-dir fuzz differential fuzz/corpus/differential`.

LeakSanitizer needs `ptrace` (`kernel.yama.ptrace_scope <= 1`); leak detection is off unless `--detect-leaks` is passed, which the runner refuses on hosts where LeakSanitizer cannot run. Leaks are not a finding for this target.

## Measured Throughput and Campaign Sizing

Local smoke run on a 14 vCPU, 24 GiB host (`scripts/run_campaign.sh --jobs 8 --asan-jobs 2 --seconds 120`, starting from the 42 committed seeds and an empty `corpus/differential`):

| Build | Workers | Executions | Per worker | Peak RSS per worker | Edge coverage (`cov` / `ft`) |
| :--- | ---: | ---: | ---: | ---: | :--- |
| plain (`--sanitizer none`) | 8 | 12,476 | 12.2 exec/s | 95 to 104 MiB | 9,850 to 9,874 / about 35,300 |
| AddressSanitizer | 2 | 2,417 | 9.5 exec/s | 527 to 546 MiB | 18,086 to 18,089 / about 61,000 |

Result: `CAMPAIGN PASSED`, 0 crashes, 0 divergences, 0 timeouts, 0 out-of-memory, 0 artifacts; the plain corpus grew to 1,165 entries and the merge of the ASan corpus (684 entries) added 128 more. ASan instruments more code, so its `cov` figure is not comparable with the plain build. Inputs are longer than before the fault bytes and the corpus started cold, so the early exec/s per plain worker (12.2) is below the 17.3 of the 240 s smoke of the first harness version.

Cost per step on the stable build (`timing_probe` in `tests/replay.rs`, unsigned transactions): snapshot clone 0.01 ms, a cheap escrow transaction 0.07 ms, a valid `transact` 5.0 ms (the ELF's Groth16 verification plus 32 Poseidon hashes on both sides), a failing pairing 3.1 ms. Back-to-back runs with `PARNOTE_FUZZ_SIGNED=1` cost 0.10 ms per cheap escrow transaction and the same for Groth16-bound steps; this host also shows a second, slower timing mode (a valid `transact` at 10.7 ms) in either setting. The real alt_bn128 syscalls dominate, so exec/s falls slowly as the corpus deepens.

Sizing for a 32 vCPU GCP Spot VM with 30 plain and 2 ASan workers, from the earlier steady-state measurement: about `30 x 17 + 2 x 8 = 530` exec/s, that is about 1.9 million executions per hour, with about 5.3 GiB of worker RSS. One such VM needs about 52 hours for `10^8` executions; 8 VMs with independent corpora need about 6.5 hours (merge the corpora at the end with `-merge=1`). Re-measure exec/s in the first hour of the campaign and resize if it stays near the cold-corpus figure above. After a preemption, rerunning the same command with a new `--out` resumes from the corpus on disk.

```bash
# on each VM, after building the devnet ELFs (or copying them and setting PARNOTE_SOLANA_TARGET)
tests/fuzz/scripts/run_campaign.sh --jobs 30 --asan-jobs 2 --seconds 23400 --rss-mb 2048 --fork
```

## License

`MIT OR Apache-2.0`.
