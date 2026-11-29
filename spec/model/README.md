# Two-Chain Swap Model (TLA+)

[`escrow_two_chain.tla`](escrow_two_chain.tla) couples the `parnote-escrow-ed25519` state machine with the Zephyr side of a swap: Bob's lock transaction (mempool, confirmations, reorg below `K`), a reused view-only `wallet2` whose confirmation count goes stale across a reorg, daemon `/get_transactions` facts, honest or malicious Alice and Bob (chosen nondeterministically), a same-block front-runner that sees every broadcast secret immediately, `recent_blockhash` expiry, and one crash per honest party followed by seed-only recovery from `EscrowState`.

## Properties

| Property | Kind | Meaning |
| :--- | :--- | :--- |
| `NoDoubleTheft` | invariant | The counterparty of an honest party never ends holding both `SOL` and the target-chain funds |
| `WindowsDisjoint` | invariant | `claim` / `refund` / `punish` (and `cancel_mutual` / `punish`) are never enabled at the same time |
| `RefundWindowNonEmpty` | invariant | In `Ready`, the honest SDK refund signing window `[tcd + start, t2 - cutoff]` is non-empty |
| `RevealedConsistent` | invariant | The revealed scalar matches the terminal state that wrote it |
| `AliceExits`, `BobExits` | liveness (`<>[]`) | Every honest party eventually and permanently holds one side of the swap, including after a crash and seed-only recovery |

Assumptions encoded as guards on `Tick` (documented in the module): A1 an honest broadcast transaction lands before its blockhash expires; A2 an honest crashed Alice is back by her last refund-signing tick; A3 (in `BobReorg`) no reorg at depth `>= K`; A4 honest Alice signs `refund` no later than `t2 - RefundCutoff`.

## Configurations

| Config | Expected |
| :--- | :--- |
| [`escrow_two_chain.cfg`](escrow_two_chain.cfg) (tightest accepted windows) | no error |
| [`escrow_two_chain_wide.cfg`](escrow_two_chain_wide.cfg) (wider windows, `K = 3`) | no error |
| [`mutations/mut_durable_nonce.cfg`](mutations/mut_durable_nonce.cfg) | `NoDoubleTheft` violated |
| [`mutations/mut_overlap_windows.cfg`](mutations/mut_overlap_windows.cfg) | `NoDoubleTheft` (and `WindowsDisjoint`) violated |
| [`mutations/mut_stale_wallet.cfg`](mutations/mut_stale_wallet.cfg) | `NoDoubleTheft` violated |
| [`mutations/mut_short_refund.cfg`](mutations/mut_short_refund.cfg) | `AliceExits` (and `RefundWindowNonEmpty`) violated |
| [`mutations/mut_no_retention.cfg`](mutations/mut_no_retention.cfg) | `BobExits` violated (all invariants hold) |

The mutation configurations re-introduce rejected designs and show that the model is able to find each corresponding attack.

## Running

```bash
java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config escrow_two_chain.cfg escrow_two_chain.tla
java -cp <path>/tla2tools.jar tlc2.TLC -workers auto -config mutations/mut_stale_wallet.cfg escrow_two_chain.tla
```

Gate 0 used `tla2tools.jar` v1.7.4 (TLC 2.19), kept outside the repository.
