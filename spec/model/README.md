# Two-Chain Swap Model (TLA+)

[`escrow_two_chain.tla`](escrow_two_chain.tla) couples the `parnote-escrow-ed25519` state machine with the Zephyr side of a swap: the `Unfunded` state left by `create_swap`, funding (`fund_swap_from_pool` or `open_swap_public`, only before `t0`) and `close_unfunded` (from `t0`); Bob's lock transaction (mempool, confirmations, reorg below `K`); a reused view-only `wallet2` whose confirmation count goes stale across a reorg; daemon `/get_transactions` facts; honest or malicious Alice and Bob (chosen nondeterministically); a same-block front-runner that sees every broadcast secret immediately; `recent_blockhash` expiry; honest transactions that are dropped and retried (unlanded variant); and one crash per honest party followed by seed-only recovery from `EscrowState`.

One tick is 300 s. `MIN_CLAIM_WINDOW = 4` ticks (`1,200 s`) and `MIN_REFUND_WINDOW = 24` ticks (`7,200 s`).

## Properties

| Property | Kind | Meaning |
| :--- | :--- | :--- |
| `NoDoubleTheft` | invariant | The counterparty of an honest party never ends holding both `SOL` and the target-chain funds |
| `WindowsDisjoint` | invariant | `claim` / `refund` / `punish` are never enabled at the same time |
| `RefundWindowNonEmpty` | invariant | In `Ready`, the honest SDK refund signing window `[tcd + start, t2 - cutoff]` is non-empty |
| `RevealedConsistent` | invariant | The revealed scalar matches the terminal state that wrote it |
| `FundingConsistent` | invariant | No swap funds exist in `Unfunded` or after `close_unfunded`, and an honest Bob never has funds locked against an escrow that was never `Open` |
| `TypeOK` | invariant | Variable domains |
| `AliceExits`, `BobExits` | liveness (`<>[]`) | Every honest party eventually and permanently holds one side of the swap, including after a crash and seed-only recovery |

## Assumptions (Scope of the Proof)

The full table, with the SDK rule behind each assumption and the residual risk if it is violated, is in [`../ESCROW_ED25519.md`](../ESCROW_ED25519.md) Section 13.1. In the module they appear as follows.

| ID | Assumption | Encoding |
| :--- | :--- | :--- |
| A1 | An honest broadcast transaction lands before its blockhash expires | guard on `Tick` when `UnlandedBroadcast = FALSE` |
| A1u | Honest transactions may be dropped any number of times; the retry that is valid at the last tick of its on-chain window (`refund`: `t2 - 1`, `claim`: `tcd - 1`) lands, and an honest SDK notices expiry before time moves on | guard on `Tick` when `UnlandedBroadcast = TRUE` |
| A2 | An honest crashed Alice is back by her last refund-signing tick | guard on `Tick` |
| A3 | No target-chain reorg at depth `>= K` | guard `zConf < K` in `BobReorg` |
| A4 | Honest Alice signs `refund` no later than `t2 - RefundCutoff` | guard on `Tick` |
| A5 | Seed-only recovery happens within the 30-day retention of the settled `EscrowState` | abstraction: `stateAlive` never expires (unless `NoRetention`) |
| A6 | Honest parties read the true chain time and `EscrowState` (`"finalized"`, `>= 2` independent RPCs, local clock guard) | abstraction: honest guards use the exact `now` and `esc` |
| A7 | The WAL survives between a secret broadcast and its landing | guard in `AliceCrash` / `BobCrash` when `UnlandedBroadcast = TRUE` |

Residual risks, all outside the proven scope: censorship of one party's Solana transactions sustained to the end of its window after its secret is public (A1u); Alice offline past `t2 - 900 s` (A2, A4); a target-chain reorg at or beyond `target_min_conf` (A3); recovery later than 30 days after settlement (A5); every queried RPC endpoint colluding while the device clock is also wrong by more than `120 s` (A6); device loss between a secret broadcast and its landing combined with sustained dropping (A7).

Remaining abstractions: one swap; at most one crash per honest party; 300 s ticks with SDK cutoffs rounded up; no lamport amounts, fees, dust or rent (covered by `ref-state-machine`); `create_swap` is the initial state and funding is one atomic step; `cancel_mutual` is one atomic step (sound because of `ESCROW_ED25519.md` Section 6.4 item 7); the target chain is one lock transaction with a confirmation counter.

## Configurations

| Config | Expected |
| :--- | :--- |
| [`escrow_two_chain.cfg`](escrow_two_chain.cfg) (tightest accepted windows, A1) | no error |
| [`escrow_two_chain_wide.cfg`](escrow_two_chain_wide.cfg) (wider windows, `K = 3`, A1) | no error |
| [`escrow_two_chain_unlanded.cfg`](escrow_two_chain_unlanded.cfg) (tightest windows, dropped honest broadcasts, A1u and A7) | no error |
| [`mutations/mut_unlanded_set_ready.cfg`](mutations/mut_unlanded_set_ready.cfg) (dropped broadcasts, and Alice may sign `set_ready` after broadcasting `refund(s_a)`) | `NoDoubleTheft` violated: the dropped `refund(s_a)` leaks `s_a`, Bob locks and immediately sweeps the output back with `s_a + s_b`, the lock still verifies for a view-only wallet, Alice signs `set_ready`, Bob claims |
| [`mutations/mut_durable_nonce.cfg`](mutations/mut_durable_nonce.cfg) | `NoDoubleTheft` violated |
| [`mutations/mut_overlap_windows.cfg`](mutations/mut_overlap_windows.cfg) | `WindowsDisjoint` violated (reported first); `NoDoubleTheft` is violated too when it is the only invariant listed |
| [`mutations/mut_stale_wallet.cfg`](mutations/mut_stale_wallet.cfg) | `NoDoubleTheft` violated |
| [`mutations/mut_short_refund.cfg`](mutations/mut_short_refund.cfg) (`MIN_REFUND_WINDOW` of 900 s) | `RefundWindowNonEmpty` violated; with that invariant removed from the list, the temporal properties are violated (ransom deadlock) |
| [`mutations/mut_no_retention.cfg`](mutations/mut_no_retention.cfg) | temporal properties violated (`BobExits` in the reported trace; `AliceExits` fails too when checked alone); all invariants hold |

The mutation configurations re-introduce rejected designs and show that the model is able to find each corresponding attack. Every configuration lists the invariants individually, so TLC names the one that fails.

## Running

```bash
java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config escrow_two_chain.cfg escrow_two_chain.tla
java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config escrow_two_chain_unlanded.cfg escrow_two_chain.tla
java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config mutations/mut_unlanded_set_ready.cfg escrow_two_chain.tla
```

Gate 0 used `tla2tools.jar` v1.7.4 (TLC 2.19), kept outside the repository.
