# parnote-walletd

`parnote-walletd` is the L3 wallet daemon behind Parnote Studio (`PARNOTE_STUDIO_M2_PLAN.md`). Parnote Studio (L4) builds requests and renders state. walletd holds the keys, owns all swap network traffic, and is the only process that can approve a spend, through its own out-of-band confirmer.

Status: Milestone 2.5, Devnet preview (Linux first). Milestone 2 Part 1 (WP1 skeleton, keystore, framed IPC and peer checks; WP2 out-of-band confirmer and intent lifecycle; WP3 strict fail-closed `arti` Tor transport), the Part 2 wiring (Devnet HTTPS over Tor, dual Zephyr daemons, the Linux dialog confirmer, maker fee semantics in the spend summary), and Milestone 2.5: the swap executor over `parnote-ffi-common` (open, lock, ready, claim or refund, sweep, settle, with resume from the WAL), the `ZephyrWalletBackend` trait with a `zephyr-wallet-rpc` backend, real `status` balances, the signed `OriginReceipt` of every finished swap, `receipt.verify`, and the Tor-only `telemetry.nodes` and `maker.market` views that let Parnote Studio open no network connection of its own. Milestone 3 adds the embedded pure-Rust Zephyr wallet (zephyr-rs, the default backend: no external `zephyr-wallet-rpc` binary on any platform) and the macOS and Windows platform layers (native confirmers, Windows named pipe, owner-only ACLs, process hardening). Mainnet has no swap profile yet: walletd refuses to execute a swap there.

License: `AGPL-3.0-or-later` (standalone application, like `maker/` and `client/`).

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features      # without the arti transport (always BLOCKED)
cargo deny check
cargo +nightly fuzz run frame         # framing fuzzer (fuzz/)
cargo test --test live_tor -- --ignored --nocapture   # live arti smoke test (network)
```

The `tor-arti` feature (default) embeds `arti-client` with rustls (no OpenSSL). Without it walletd has no transport and its Tor state stays `BLOCKED`. The `devnet` feature (default) enables the SDK's Devnet program-ID and ELF-hash override for the `v0.1.0-devnet-rc2` pins; without it every confirmed intent fails closed (`devnet_engine_not_built`).

The live smoke test bootstraps `arti` from empty directories, waits for `READY`, and fetches `https://maker-api-dev.parnote.org/health` and `https://zph-dev.parnote.org/get_info` through walletd's HTTP client (TLS over a Tor stream, the name resolved by the exit). It also checks that both URLs route to the Tor gate and that a gate without a transport refuses them with `E_TOR_DOWN` (no local fallback exists).

## Command line

| Command | Effect |
| :--- | :--- |
| `parnote-walletd init [--data-dir DIR] [--passphrase-file FILE]` | Creates the encrypted keystore (passphrase from the terminal with echo off, or from a `0600` file) |
| `parnote-walletd serve [--data-dir DIR] [--config FILE] [--confirmer tty\|hook\|none] [--confirm-hook PATH] [--unlock-tty \| --passphrase-file FILE] [--no-tor] [--network devnet\|mainnet] [--allow-devnet-https-over-tor] [--zephyr-node-a URL] [--zephyr-node-b URL]` | Serves the IPC socket |
| `parnote-walletd confirm` | The hook dialog program: one prompt line on stdin, the answer in a desktop dialog (Linux `/usr/bin/zenity` or `/usr/bin/kdialog`) or on the controlling terminal, one verdict line on stdout |
| `parnote-walletd verify-receipt FILE (--pubkey HEX \| --allow-self-signed)` | Offline `OriginReceipt` verification against the device key pinned at pairing (exit `0` valid and signed by `--pubkey`, `3` invalid); `--allow-self-signed` only checks self-consistency (exit `4`, `valid` `false`, `trusted_key_verified` `false`) |
| `parnote-walletd version` | Prints the version |

`--network` overrides the policy's `network`. `--allow-devnet-https-over-tor` is a usage error unless the resulting network is `devnet`. `--zephyr-node-a` and `--zephyr-node-b` override the policy's node URLs. With `--network devnet --allow-devnet-https-over-tor`, walletd adds the default Devnet maker (`Fy3ebqc8XAYfUe1q5X9ah29aE5rst7KMCjQrYBX3cJBU` at `https://maker-api-dev.parnote.org`), the public Solana RPC leg `https://api.devnet.solana.com` and the mirror `https://mirror-dev.parnote.org`, unless `walletd.json` sets them (see Policy).

Exit codes, for every subcommand: `0` success, `1` runtime failure, `2` usage error (unknown command or option, missing or malformed value, `verify-receipt` without `--pubkey` or `--allow-self-signed`), `3` receipt verification failure, `4` a self-consistent receipt whose signer is not a trusted key (`--allow-self-signed`).

Files that may hold secrets (`walletd.json`, `--passphrase-file`) are opened once with `O_NOFOLLOW` and checked on the open descriptor: a regular file owned by walletd's user, no group or other permission bits, at most 64 KiB, read into a buffer wiped on drop. A terminal passphrase is read byte by byte into such a buffer. `init` and `serve` create the data root `0700` (or refuse a loose one) before anything else. On Linux the process sets `PR_SET_DUMPABLE` to `0` and `RLIMIT_CORE` to `0` at start.

The keystore is unlocked out of band at start (`--unlock-tty` or `--passphrase-file`); there is no unlock method on the socket. Logs are one JSON object per line on stderr.

## Filesystem layout

Everything lives under the Tier-3 deny root `~/.local/share/parnote/`, which the agent in Parnote Studio can never read or write.

| Path | Mode | Holds |
| :--- | :--- | :--- |
| `run/` | `0700` | `walletd.sock` (`0600`) |
| `walletd/` | `0700` | `keystore.json` (`0600`), `walletd.json` (optional policy), `arti/state`, `arti/cache` |
| `walletd/swaps/` | `0700` | Per swap: `<swap_id>.wal`, `<swap_id>.head` and the resume sidecar `<swap_id>.job.json` (all `0600`); `key_allocator.json`, `burned_keys.bin` |
| `walletd/receipts/` | `0700` | Signed receipts: `<swap_id>.json` and `intent-<intent_id>.json` (`0600`) |
| `walletd/zephyr/` | `0700` | The embedded Zephyr wallet: `wallet.json` (scanned outputs, history, transaction keys), `locks.json` (every lock built, written before it is relayed), `split/` (ephemeral split-address view and sweep wallets), all `0600` |

An existing directory with group or other permission bits, owned by another user, or replaced by a symlink is refused, never repaired. A live socket at the path makes a second instance refuse to start; a stale one is replaced.

On Windows the root is `%LOCALAPPDATA%\parnote` with the same subdirectories. Every private directory gets an owner-only DACL from the fixed system binary `C:\Windows\System32\icacls.exe` (inheritance removed, full control for the user SID inherited by every file inside, Everyone, Authenticated Users, Users, Administrators, SYSTEM and Creator Owner removed); a failure refuses to start. The keystore, `walletd.json`, receipts and the Zephyr wallet written there inherit it.

## Transport and peer checks

| Platform | Endpoint | Peer check |
| :--- | :--- | :--- |
| Linux | `run/walletd.sock` | `SO_PEERCRED`: peer `uid` must equal walletd's effective `uid`; `pid` and `/proc/<pid>/exe` logged |
| macOS | `run/walletd.sock` | `LOCAL_PEERCRED`: `uid` match; `LOCAL_PEERPID` logged |
| Windows | `\\.\pipe\parnote-walletd-<user SID>` | A security descriptor owned by the user SID with a protected DACL granting only that SID (`O:<sid>G:<sid>D:P(A;;GA;;;<sid>)`), enforced by the kernel when a client opens the pipe; `PIPE_REJECT_REMOTE_CLIENTS`; `FILE_FLAG_FIRST_PIPE_INSTANCE` (a squatter makes walletd refuse to start); client `pid` (`GetNamedPipeClientProcessId`) logged. The SID comes from `C:\Windows\System32\whoami.exe`, never from `PATH` |

Process hardening at start: Linux `PR_SET_DUMPABLE 0` and `RLIMIT_CORE 0`; macOS `PT_DENY_ATTACH` and `RLIMIT_CORE 0`; Windows a protected process DACL without `PROCESS_VM_READ` (through `secmem-proc`, so walletd stays `forbid(unsafe_code)`). A step that fails is logged as a `hardening_failed` warning (`step`, `error`). The Windows pipe server uses `interprocess` for the same reason; reading the client token's SID a second time would need unsafe FFI, so the kernel's DACL check is the peer check there.

The Windows pipe is overlapped: interprocess hands each instance to tokio's named pipe on one small `walletd-pipe-io` runtime, and walletd starts no thread per connection. A pending read never blocks a response; writes have real deadlines (a client that does not drain its pipe within `WRITE_TIMEOUT` is disconnected); `close` wakes any read or write in flight and closes the handle with the last reference.

The executable path is an audit signal only. The security boundary is the out-of-band confirmation. At most 16 connections are served. A new connection at that limit closes the connection idle the longest (between frames and not subscribed); only when every connection is busy or subscribed does it get `E_CAPACITY` with `id` `0`. Once the first byte of a frame arrives, the rest of the header and the payload must follow within one `10 s` wall-clock deadline (not a per-read timeout), so a client dripping bytes cannot hold a connection.

## Wire contract

### Framing

A frame is a `u32` big-endian length followed by that many bytes of one UTF-8 JSON object, `1` to `65536` bytes. A zero length, an oversized length (checked on the header alone), invalid UTF-8, invalid JSON, a non-object, a repeated key at any depth, or a non-integer number is answered with `E_FRAME` (`id` `0`, `detail.reason` one of `empty`, `oversized`, `not_utf8`, `not_json`, `not_object`, `duplicate_key`, `non_integer_number`, `bad_id`) and the connection closes. Once a header has arrived, its payload must follow within 10 s.

### Envelope

```json
{"v":1,"id":7,"method":"swap.prepare","idem":"0123456789abcdef0123456789abcdef","params":{}}
{"v":1,"id":7,"ok":{}}
{"v":1,"id":7,"err":{"code":"E_BOUNDS","detail":{"field":"amount_in","reason":"above_max","limit":"100000000000"}}}
{"v":1,"event":"net.state","params":{"tor":"BLOCKED","seq":2,"since_ms":1796350000000,"reason":"transport_lost","transport":"arti","mode":"strict_fail_closed"}}
```

- `id` is a `u64 >= 1`; `0` is reserved for connection-level errors. A request without a usable `id` is a frame error.
- `idem` is 32 lowercase hex characters (128 bits). It is required on `swap.prepare` and `swap.cancel`, optional but validated elsewhere.
- Unknown envelope keys and unknown `params` keys are `E_PARAMS`, never ignored.
- Amounts are base-10 integer strings without sign or leading zeros (the `MAKER_API.md` convention); small counts and timestamps are JSON integers.

### Methods

There is deliberately no `swap.confirm`, and no method approves, signs or unlocks anything.

| Method | Params | Result |
| :--- | :--- | :--- |
| `hello` | optional `client`, `client_version` (1 to 64 chars), `proto` (array, must contain `1`) | `walletd_version`, `proto`, `network`, `tor` (snapshot), `methods`, `events`, `max_frame`, `intent_ttl_ms`, `locked`, `device_pubkey`, `confirmer`, `net_policy` (`onion_only` or `devnet_https_over_tor`) |
| `status` | none | `locked`, `network`, `tor`, `balances` (see Balances; `null` means unknown, never zero), `active_swaps` |
| `subscribe` | none | `subscribed`, `events`, `net` (current snapshot); then `swap.state` and `net.state` pushes |
| `swap.prepare` | `pair` (escrow `asset_chain_tag`, such as `zephyr:ZPH`), `direction` (`sol_to_zph` or `zph_to_sol`), `amount_in`, `min_out`, `max_slippage_bps`, `maker_id` (base58 maker key), `quote_id` (32 hex) | `intent_id`, `state` (`prepared`), `summary`, `summary_digest`, `confirm_code`, `expires_at_ms`, `confirm_via` |
| `swap.cancel` | `intent_id` | `intent_id`, `state` (`cancelled`). Only the client that prepared the intent (the same connection, or the same process after a reconnect, by `SO_PEERCRED` pid) may cancel it; any other gets `E_STATE` (`not_intent_owner`). A cancel drops the intent's queued confirmer prompt and stops a confirmer asking about it (a hook's process group is killed) |
| `swap.status` | `intent_id` | `intent_id`, `state`, `reason`, `summary`, `summary_digest`, `confirm_code`, `created_at_ms`, `expires_at_ms`, `escrow` (`null` until the executor takes the intent; see Swap executor). A swap resumed after a restart answers with `state` `confirmed`, `reason` `resumed_from_wal` and the `confirm_code` recomputed from its confirmed digest (display only), and is listed in `status.active_swaps` |
| `maker.inventory` | none | `enabled` (`false` until the maker backend), `reason`, `balances`, `open_escrows` |
| `receipt.get` | `swap_id` (the swap id or the intent id) | The signed `OriginReceipt` envelope |
| `receipt.verify` | `receipt` (the envelope object), optional `pubkey` (64 lowercase hex pin) | `valid` (the signature verifies and the signer is the pinned key or this walletd's device key), `signature_valid`, `trusted_key_verified`, `pinned`, `device_key_match`, `device_pubkey`, then `swap_id`, `summary_digest` and `outcome` when the signature verifies, and `error` (`Parse`, `Format`, `Version`, `Pubkey`, `UnexpectedSigner`, `Signature`, `Canonical`, or `UntrustedSigner` for a self-consistent receipt by an unknown key) when not valid |
| `telemetry.nodes` | none | Node A, Node B and mirror view (see Telemetry) |
| `maker.market` | optional `maker_id` (base58), optional `asset` (default `zephyr:ZPH`) | `maker_id`, `asset`, `observed_at_ms`, `announcement` and `indicative` (strict JSON bodies or `null`) with `announcement_error` and `indicative_error` (`{code, reason, http_status}` or `null`) |

### Pushes

| Event | Params |
| :--- | :--- |
| `net.state` | `tor` (`BOOTSTRAPPING`, `READY`, `BLOCKED`), `seq` (gap-free per daemon), `since_ms`, `reason`, `transport`, `mode` |
| `swap.state` | `intent_id`, `state`, `reason`, `summary_digest`, `at_ms`, `seq`, and `escrow` (the escrow object) on executor progress, where `state` stays `confirmed` |

A subscriber whose 64-frame queue is full is disconnected, so a client never misses an event without knowing it. A transition that races `subscribe` may arrive twice with the same `seq`, never zero times.

### Error codes

| Code | Meaning | Detail keys |
| :--- | :--- | :--- |
| `E_FRAME` | Malformed frame; connection closes | `reason`, `len`, `max` |
| `E_VERSION` | Unsupported `v` or `proto` | `supported` |
| `E_METHOD` | Unknown method (including any `swap.confirm`) | `method` |
| `E_PARAMS` | Missing, extra or ill-typed field | `field`, `reason` |
| `E_LOCKED` | Keystore locked | none |
| `E_BOUNDS` | Outside policy | `field`, `reason`, `limit` (and `quoted_out` for `quote_below_min_out`) |
| `E_QUOTE_STALE` | Firm quote mismatched, expiring or expired | `reason` (`signed_quote_missing`, `signed_quote_maker_key_mismatch`, `signed_quote_deployment_mismatch`, `signed_quote_fields_differ`, `signed_quote_bad_signature`, `signed_quote_bad_maker_key`, `signed_quote_signature_invalid`, `signed_quote_no_profile`, `terms_mismatch`, `amount_mismatch`, `bad_quote_id`, `fee_mismatch`, `fee_overflow`, `expiring`, `maker_unavailable`, `expired_before_confirmation`) |
| `E_NODES_DIVERGED` | Node A and Node B disagree, or none configured | `reason` (`zero_height`, `zero_top_hash`, `same_height_different_top`, `height_skew`, `common_hash_mismatch`, `common_hash_unavailable`, `common_hash_empty`, `lower_tip_reorganized`, `no_common_height`, `unconfigured`), `node_a`, `node_b`, `max_height_skew`, and `common_height`, `common_hash_a`, `common_hash_b` for the common-height checks |
| `E_TOR_DOWN` | Tor not `READY`; no network attempt was made | `tor`, `reason` |
| `E_DEADLINE` | Quote timelocks unsafe | `reason` (`t0_too_short`, `claim_window_too_short`, `windows_not_disjoint`) |
| `E_IDEMPOTENT_REPLAY` | `idem` already used by a request that changed state | `idem`, `method`, `intent_id` |
| `E_INTENT_EXPIRED` | Intent older than `120 s` | `intent_id`, `expires_at_ms` |
| `E_CONFIRM_MISMATCH` | Confirmer returned a wrong code | `intent_id` |
| `E_CONFIRM_DENIED` | Confirmer denied, timed out or is unavailable | `intent_id`, `reason` |
| `E_NOT_FOUND` | Unknown intent or receipt | `intent_id` or `swap_id` |
| `E_STATE` | Intent not in a state that allows the operation | `intent_id`, `state` |
| `E_CAPACITY` | Bounded table full | `table`, `limit` |
| `E_MAKER_UNREACHABLE` | Tor is `READY` but the maker failed | `reason`, `http_status`, `maker_code` |
| `E_NODE_UNREACHABLE` | Tor is `READY` but a Zephyr node failed or answered badly | `node` (`a` or `b`), `reason`, `http_status` (when not `200`) |
| `E_INTERNAL` | Unexpected internal failure | `reason` |

## `swap.prepare`

Checks run in this fixed order, so the same request in the same state always yields the same code:

1. Params (`E_PARAMS`).
2. `idem` replay (`E_IDEMPOTENT_REPLAY`).
3. Keystore unlocked (`E_LOCKED`).
4. Static policy: served `pair`, `amount_in` range per direction, `min_out > 0`, `max_slippage_bps` cap, known `maker_id` (`E_BOUNDS`).
5. Tor `READY` (`E_TOR_DOWN`).
6. Firm quote re-fetched by walletd over Tor from the maker's endpoint (`GET /quote`): `E_TOR_DOWN`, `E_MAKER_UNREACHABLE`, or `E_QUOTE_STALE` on `503`.
7. The maker's Ed25519 signature over the `signed_quote` echo (`MAKER_API.md` Section 3), verified with the pinned maker key and walletd's own pinned `env`, cluster genesis hash, escrow program and fee tier, every echoed field equal to the answer's own (`signed_quote_*`; Mainnet, with no pinned profile, is `signed_quote_no_profile`), then quote terms, amount and `quote_id`, then the fee math (`fee_mismatch` unless `deployer_fee_lamports == floor(payout_amount * deployer_fee_bps / 10000)` with `deployer_fee_bps <= 200`; `fee_overflow` if `vault_required` overflows `u64`), then remaining validity (all `E_QUOTE_STALE`), quoted output against `min_out` (`E_BOUNDS`), timelock windows (`E_DEADLINE`).
8. Node A and Node B tips over Tor (`E_TOR_DOWN`, `E_NODE_UNREACHABLE`), then their agreement (`E_NODES_DIVERGED`): a height of `0` or an all-zero top hash never agrees, even when both nodes report it; when the heights differ within `max_node_height_skew`, both nodes' block hashes at the common height (`get_block_header_by_height` at `min(hA, hB) - 1`) must be present, non-zero, equal and equal to the lower node's top hash.
9. Tor still `READY` after the round trips (`E_TOR_DOWN`).
10. Capacity (`E_CAPACITY`, at most 8 `prepared` intents), then the intent is recorded and its prompt queued for the confirmer.

A request that fails does not consume its `idem`; a retry with the same `idem` after fixing the cause succeeds. Idempotency records are kept for 24 h (at most 4096).

### Summary fields

Amounts are base-10 strings; counts, offsets, bps and timestamps are integers.

| Key | Meaning |
| :--- | :--- |
| `intent_id`, `network`, `pair`, `direction` | The intent and its request |
| `amount_in`, `min_out`, `max_slippage_bps`, `maker_id`, `quote_id` | The request as sent by Parnote Studio (`amount_in` is `payout_amount` for `sol_to_zph`, `target_amount` for `zph_to_sol`) |
| `quoted_out` | The firm quote's output for the request |
| `firm_quote_id`, `quote_expires_at` | The re-fetched firm quote |
| `payout_lamports` | `payout_amount`: the SOL Bob receives on `Claimed` |
| `target_amount` | Target asset atomic units |
| `deployer_fee_bps` | The adapter's fee tier (`0` to `200`) |
| `deployer_fee_lamports` | `floor(payout_amount * deployer_fee_bps / 10000)`; paid by Alice and only on `Claimed` (returned to Alice on `Refunded` or `Cancelled`, to Bob on `Punished`) |
| `claim_stipend_lamports` | Funded by Alice, disbursed to Bob's claim key inside `set_ready` for his claim fees (`0` allowed) |
| `vault_required_lamports` | `payout_amount + deployer_fee + claim_stipend`: what Alice locks |
| `taker_role` | `alice` (`sol_to_zph`: the taker locks SOL) or `bob` (`zph_to_sol`: the taker receives SOL) |
| `taker_sol_debit_lamports` | SOL leaving the taker: `vault_required_lamports` for Alice, `0` for Bob |
| `taker_sol_credit_lamports` | SOL reaching the taker: `0` for Alice, `payout_amount + claim_stipend` for Bob |
| `t0_offset_s`, `claim_window_s`, `t2_offset_s`, `target_min_conf` | The quote's timelocks and confirmation depth |
| `node_a`, `node_b` | Each node's `height` and `top_hash` at decision time |
| `created_at_ms`, `expires_at_ms` | The intent's lifetime (`120 s`) |

These semantics match `maker/src/pricing.rs` and `spec/ESCROW_ED25519.md` Sections 2 and 7.2. Both confirmers print the fee lines in plain words after the sorted key list.

### Summary digest and confirm code

```text
summary_digest = SHA-256("parnote-walletd-summary-v1" || 0x00 || JCS(summary))
confirm_code   = format("{:06}", u64_be(summary_digest[0..8]) mod 1000000)
```

`JCS` is the integer-only RFC 8785 subset shared with `parnote-maker`. The summary carries a fresh 128-bit `intent_id`, so two intents never share a code. Parnote Studio can recompute both values from the returned `summary`.

## Out-of-band confirmation

1. `swap.prepare` returns `confirm_code`; Parnote Studio shows it with the summary.
2. walletd's confirmer shows the same summary outside Studio, never the code nor the `summary_digest` (the code is a public function of the digest), and the user types the code Studio shows. Only an exact match approves; three mismatches cancel the intent (`confirm_mismatch`, `E_CONFIRM_MISMATCH`).
3. Only the confirmer can move the intent to `confirmed`: `IntentStore::confirm` requires an `OobGesture`, a type only `src/confirmer.rs` can construct, so the IPC dispatcher cannot express the transition at all.
4. An intent gets exactly one confirmation attempt. A wrong code (`confirm_mismatch`), a quote that expired meanwhile (`quote_stale`), Tor not `READY` (`tor_down`), a denial, a confirmer timeout or an unavailable confirmer cancels it. An intent unconfirmed after `120 s` (strictly more than `120000` ms after `created_at_ms`) is `expired`.

| Confirmer | Use |
| :--- | :--- |
| `tty` (default) | Prompts on `/dev/tty` (never stdin); up to three typed attempts; Enter, `n`, `no` or `deny` denies. Not available on Windows |
| `hook` | Runs `--confirm-hook PATH confirm` (default: `parnote-walletd confirm`) per prompt, in a process group of its own (Windows: `CREATE_NEW_PROCESS_GROUP`, the tree ended with `C:\Windows\System32\taskkill.exe /T /F`). The desktop confirmer on macOS and Windows |
| `none` | Approves nothing; every intent is cancelled (`confirmer_unavailable`) |

Hook protocol (`v` `2`): walletd writes one line to the program's stdin. It never contains the `confirm_code` nor the `summary_digest` (`confirm_code` is derived from `summary_digest`, so either would let a hook approve on its first try); the human-readable `summary` carries what the user approves:

```json
{"attempt":0,"expires_at_ms":1796350120000,"intent_id":"...","kind":"parnote-walletd-confirm-prompt","summary":{},"v":2}
```

and reads one line from its stdout, within the intent's remaining lifetime: what the user typed,

```json
{"verdict":"entered","code":"042917"}
```

or `{"verdict":"deny"}`, `{"verdict":"timeout"}` or `{"verdict":"unavailable","reason":"..."}`. The program only collects input; walletd itself compares the entered code with the expected `confirm_code` in constant time. On a mismatch walletd runs the program again with `attempt` `1`, then `2` (the program should say the previous code did not match); the third mismatch cancels the intent (`confirm_mismatch`). All attempts share the intent's `120 s` lifetime. A hook therefore never learns the code and cannot approve on its own: a malicious or compromised hook can only guess, three times. A prompt that carries a `confirm_code` or `summary_digest` key, a version other than `2` or an `attempt` above `2` is refused by `parnote-walletd confirm`. The protocol `1` replies `approve` and `mismatch`, a non-zero exit, unparsable output or a timeout never approve (`hook_bad_output`, `hook_exit_status`, `timeout`). stdin stays open while the program runs: its end of file (a cancel, a timeout, walletd gone) tells the program to give up. The wait never blocks: walletd polls the exit with `try_wait`, reads one newline-terminated line of at most 4096 bytes (a background process that inherited stdout cannot hold it), and at the deadline or on `swap.cancel` closes stdin, gives the program `500 ms` to tidy up, then kills its process group with `SIGKILL`. The program's own dialogs are killed with no grace when its stdin closes, so they are always gone before walletd's grace ends: no dialog is left on screen.

### Linux desktop dialog

`parnote-walletd confirm` shows a native dialog when `$DISPLAY` or `$WAYLAND_DISPLAY` is set. The dialog program is taken only from the fixed paths `/usr/bin/zenity`, then `/usr/bin/kdialog`, never from `$PATH`, and only if it is a regular executable owned by root (`uid 0`) that its group and others cannot write (`mode & 0o022 == 0`), in a directory with the same properties: a same-user fake `~/.local/bin/zenity` is never run. The dialog runs with `PATH=/usr/bin:/bin` in a process group of its own:

- `zenity`: a `--text-info` window with the exact summary lines and the fee lines (never the `summary_digest`) as plain text (read from stdin, so no markup is interpreted), then an `--entry` window for the code (its fixed label is Pango-escaped).
- `kdialog`: one `--inputbox` with the same text and the code entry.

### macOS and Windows desktop dialogs

With `--confirmer hook`, `parnote-walletd confirm` shows the platform's native dialog (no display variable is needed in a desktop session):

- macOS: `/usr/bin/osascript`, accepted only if root-owned and not group- or world-writable (the Linux check), runs a fixed AppleScript `display dialog` with a text entry, Approve and Deny buttons. The summary and the title are passed as `argv`, never as script text. `PATH=/usr/bin:/bin`.
- Windows: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive` runs a fixed Windows Forms dialog (read-only summary, code entry, Approve, Deny) passed with `-EncodedCommand`; the summary and title reach it only through `PARNOTE_CONFIRM_TEXT` and `PARNOTE_CONFIRM_TITLE`. Its environment is cleared and holds only `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`, `USERPROFILE`, `LOCALAPPDATA`, `APPDATA` (from walletd's), `PATH=C:\Windows\System32` and those two variables, so `PSModulePath`, `COR_PROFILER*` or `DOTNET_STARTUP_HOOKS` cannot load code into it.

Neither shows the `confirm_code`, and the hook process never has it: the user types the code Parnote Studio shows, the dialog returns the entry, and walletd compares it in constant time, up to three tries (one hook run per try; `zenity` shows its summary window on the first try only). Only an exact match approves, and the third mismatch cancels the intent (the intent store, the authority, checks the code again in constant time). Cancel, an empty entry, `n`, `no` or `deny` denies. A dialog still open at the intent's deadline is killed (`timeout`). A dialog that cannot be started or exits abnormally falls back to the terminal prompt; with no terminal either the verdict is `unavailable`. The dialog only produces a verdict inside the hook child process: only `src/confirmer.rs` can create the `OobGesture`. Debug builds also honor `PARNOTE_WALLETD_TEST_DIALOG` (a fake dialog script for the integration tests); release builds do not contain that code.

## Strict fail-closed Tor

- Every outbound connection to another host goes through `NetMonitor::connect`, which refuses with `E_TOR_DOWN` unless the state is `READY`, before touching the transport, and accepts only v3 onion hosts. walletd contains no clear-net socket code (a source scan test enforces it, and `deny.toml` bans clear-net HTTP clients).
- The one non-Tor socket is `src/loopback.rs`: a TCP connection to the constant `127.0.0.1` or `::1`, for the operator's own `zephyr-wallet-rpc` processes, and only to ports registered from the policy (`zephyr_wallet_rpc`, `zephyr_ephemeral_wallet_rpc`). Its functions take a port and nothing else, so no byte can leave the machine; the source scan allows the socket type in that file only.
- The swap engine's HTTP (Solana RPC legs, maker API) and the `wallet2` backend's daemon calls use the same client (`src/http.rs`): `http://<onion>` and Devnet `https://<dns name>` through the gate, registered loopback ports through `src/loopback.rs`, everything else refused before a socket exists. `parnote-ffi-common` is built without its `native` stack, so the SDK has no network path of its own.
- State machine: `BOOTSTRAPPING -> READY`; loss of readiness while `READY` is `BLOCKED`; recovery from `BLOCKED` always passes through `BOOTSTRAPPING`. Every transition is a `net.state` push.
- When Tor drops mid-lifecycle, new prepares fail with `E_TOR_DOWN`, quote fetches are never attempted, and a pending intent cannot be confirmed (cancelled with `tor_down`).

### Endpoints and Devnet HTTPS over Tor

An endpoint is either `http://<56 base32>.onion[:port]` (plaintext inside the onion circuit, always allowed) or `https://<dns name>[:port]` (TLS through a Tor exit, Devnet only). Plaintext to a clear-net name cannot be expressed.

- Mainnet is onion only.
- With `--network devnet --allow-devnet-https-over-tor`, makers and nodes may be DNS names such as `https://maker-api-dev.parnote.org`. The stream still comes only from the `arti` transport, after the same `READY` check; the exit relay resolves the name (no local DNS); walletd then runs TLS 1.2 or 1.3 with rustls (`ring` provider) against the Mozilla web PKI roots (`webpki-roots`). IP literals, `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.onion` over `https` and single-label names are refused.
- Without the flag an `https` endpoint is refused at startup, and at run time the gate answers `E_BOUNDS` (`field` `host`, `reason` `clearnet_https_not_allowed`) before touching the transport.

### Zephyr nodes

walletd decides on the Zephyr leg only when its two independent daemons agree. It reads `GET /get_info` from Node A and Node B through the Tor gate (in parallel, at most 64 KiB each, chunked encoding refused) and takes `height` and `top_block_hash` (64 hex characters) from the top level or a JSON-RPC `result` object.

| Configuration | Nodes |
| :--- | :--- |
| `--zephyr-node-a` / `--zephyr-node-b` or policy `zephyr_node_a` / `zephyr_node_b` | As given (both required, and different) |
| Devnet with `--allow-devnet-https-over-tor`, nothing configured | `https://zph-dev.parnote.org` and `https://zph-dev-b.parnote.org` |
| Otherwise | Unconfigured: every prepare fails closed with `E_NODES_DIVERGED` (`unconfigured`) |

Tor not `READY` is `E_TOR_DOWN`; a node unreachable or answering badly while Tor is `READY` is `E_NODE_UNREACHABLE`; only a genuine disagreement (`same_height_different_top`, or heights more than `max_node_height_skew` apart) is `E_NODES_DIVERGED`.

## Telemetry (`telemetry.nodes`)

walletd reads Node A and Node B `GET /get_info` and the mirror's `GET /health` through the Tor gate, so Parnote Studio's Telemetry pane and `ZPH:` pill never contact a node themselves. Tor not `READY` is `E_TOR_DOWN` with no connection attempted; no node pair configured is `E_NODES_DIVERGED` (`unconfigured`). A fresh observation is taken at most once per `2000` ms; inside that window the same observation comes back with `cached: true` and its original `observed_at_ms`.

```json
{"tor":"READY","observed_at_ms":1796350000000,"cached":false,"min_interval_ms":2000,"max_height_skew":2,
 "agreement":"agree","agreement_reason":null,
 "node_a":{"url":"https://zph-dev.parnote.org","ok":true,"height":639126,"top_hash":"<64 hex>","error":null},
 "node_b":{"url":"https://zph-dev-b.parnote.org","ok":false,"height":null,"top_hash":null,"error":{"code":"E_NODE_UNREACHABLE","reason":"connect_failed","http_status":null}},
 "mirror":{"url":"https://mirror-dev.parnote.org","ok":true,"slot":250000,"next_leaf_index":1248,"error":null}}
```

`agreement` is `agree`, `diverged` (with `agreement_reason` `same_height_different_top` or `height_skew`) or `unknown` (`node_unavailable`). `mirror` is `null` when no mirror is configured.

## Balances

`status.balances` is `null` (unknown) or the last observation, refreshed in the background at most every 15 s while the wallet is unlocked and Tor is `READY` (the request never blocks on the network):

```json
{"observed_at_ms":1796350000000,"stale":false,
 "sol":{"address":"<base58>","lamports":"2500000000"},
 "zephyr":{"backend":"embedded-zephyr-rs","ZPH":"7000000000000","ZSD":"0","ZRS":"0","ZYS":"0"},
 "errors":{"sol":null,"zephyr":null}}
```

`sol` comes from the swap engine's RPC quorum (the wallet's public Solana address), `zephyr` from the `ZephyrWalletBackend` (atomic units, 12 decimals). Either is `null` with a reason token in `errors` when unavailable. A snapshot older than 60 s is `stale: true`; when both sources fail the last snapshot is kept and turns stale.

## Swap executor

Only the out-of-band confirmer can move an intent to `confirmed`; that transition, and nothing else, queues the job (no IPC method reaches the executor). The executor hands the job to the engine and turns its progress into the escrow object and `swap.state` pushes.

The engine (`src/engine.rs`) is `parnote-ffi-common`'s `CommonClient` and `CommonSwapSession`, the driver of the mobile and browser wallets, wired to walletd's transport, clock, WAL and Zephyr backend:

1. Verify the maker's signed `MakerAnnouncementV1` (escrow program and fee tier pinned) and re-check the firm quote fetched at `swap.prepare` against the confirmed summary: amounts, stipend, fee, depth, claim window, maker key and quote id must be exactly those the user approved, and the maker's signature over the quote echo is verified again (`src/negotiate.rs`).
2. Reserve a swap key index, build the offer, solve the maker's proof of work, `POST /swap/init`, check the returned terms against the quote and the offer, prove the swap keys, run `check_agreed_terms` on the RPC quorum clocks, `POST /swap/confirm`.
3. Open the durable session (WAL under `walletd/swaps/`, written and read back before every action) and write the resume sidecar.
4. Step the session to a terminal outcome: `open_swap_public`, the Zephyr lock, `set_ready`, `claim` or `refund`, the joint-output sweep and `settle_public`. Every escrow transaction is signed with a fresh `recent_blockhash` from the RPC quorum, never a durable nonce. Waits pause `swap_step_interval_s`; transient RPC or wallet errors back off and retry; anything else stops the job with a typed error.
Before anything is signed or funded, the terms of `/swap/init` are bound to the confirmed summary: `t0`, `t_ready_deadline` and `t2` must sit at the confirmed `t0_offset_s`, `t2_offset_s - claim_window_s` and `t2_offset_s` from the negotiation time, at most `300 s` earlier and `1800 s` later (`E_DEADLINE`), and the output may fall short of `quoted_out`, and the input exceed `amount_in`, by at most `max_slippage_bps` together, never below `min_out` (`E_BOUNDS`).

5. Sign the `OriginReceipt` with the swap's terminal `outcome`, write it to `walletd/receipts/` and serve it under the swap id and the intent id.

Swaps run on a pool of 4 executor workers with a per-swap lock (one swap never runs twice at once), so a stalled swap never starves the others. The workers wait on one condition variable paired with the queue's lock, so no wakeup is lost and shutdown reaches all of them. At start, walletd resumes every swap whose sidecar is not marked done, from its WAL. Any swap with a WAL (resumed, or negotiated earlier in this run) waits for Tor `READY` before it steps (`reason` `waiting_for_tor`), and an `E_TOR_DOWN` is retried by resuming from the WAL, never by negotiating again, with backoff from `1 s` doubling to `60 s` (`tor_down_retrying`), never turned into a failure. Every outbound HTTP exchange has a total wall-clock deadline (`120 s` through Tor, `600 s` to a loopback wallet RPC, `60 s` per node request) on top of the transports' per-read timeouts. The Devnet profile is `v0.1.0-devnet-rc2`: pool `3gwugYbaw7CtD1kHn4vTSo67ePhR28rvEr6JW2SEY1qG`, escrow (50 bps) `BmxMUPLYJKSsPwQtArLHwU29SdELKnvWrcLWAGR7G8mH`, frozen ALT `5uSAK9Kvsmq2G1JAdMHx4EAMotpEuKWVdj7FgDq8E7g1`; the SDK verifies both program ELFs against the chain before the first swap. The engine needs Solana RPC legs from at least two distinct operators (`solana_rpc_needs_two_operators` otherwise) and a configured Zephyr backend (`zephyr_backend_unconfigured`).

### Escrow object

`null` until the executor takes the intent, then a flat object:

| Key | Meaning |
| :--- | :--- |
| `phase` | `negotiating`, `opening`, `locking`, `waiting`, `claiming`, `sweeping`, `refunding`, `settling`, `done`, `failed` |
| `state` | `null`, `Open`, `Ready`, `Claimed`, `Refunded`, `Punished`, `Cancelled`, `Settled` |
| `reason`, `at_ms` | The last step's reason token and time |
| `swap_id`, `escrow_pda` | The terms hash and the escrow state PDA |
| `sig_open`, `sig_set_ready`, `sig_claim`, `sig_refund`, `settle_ix`, `sig_settle` | walletd's own escrow transaction signatures (base58) and the settle instruction |
| `zephyr_lock_txid`, `zephyr_sweep_txid`, `zephyr_confirmations` | The taker's Zephyr lock or sweep and the lock depth |
| `t_ready_deadline`, `t_claim_deadline`, `t2` | Unix seconds; `t_claim_deadline` is `set_ready` time plus `claim_window` on walletd's clock |
| `receipt` | Whether the `OriginReceipt` was signed |
| `error_code`, `error_reason` | Set when `phase` is `failed` |

`state` is derived from walletd's own signed instructions, the engine's decisions (a sweep after the maker's `claim`, a lock after the maker's `open`) and the final outcome. It is display only; the engine decides from its quorum observation of the chain. `Claimed`, `Refunded`, `Punished` and `Cancelled` absorb everything but `Settled`.

## `ZephyrWalletBackend`

The Zephyr side of a swap is one trait (`src/zephyr.rs`) in `parnote-sdk-core`'s protocol types, so a pure-Rust wallet crate can implement it and drop in without touching the executor: `balances`, `lock_output`, `sweep_output`, `tx_confirmations`, plus `chain_tip`, `chain_paused`, `receive_address`, `estimate_fee`, `check_lock` and the optional two-phase lock (`build_lock`, `relay_lock`, `own_outgoing`, `sweep_confirmed`).

| Backend | Use |
| :--- | :--- |
| `embedded-zephyr-rs` | The default whenever Node A and Node B are configured and `zephyr_wallet_rpc` is not: zephyr-rs (`zephyr-wallet`, `zephyr-crypto`, `zephyr-wallet-rpc`'s `WalletService`, pinned to commit `4c5143c`) inside walletd. The Zephyr code is pure Rust: no C or C++ Zephyr or RandomX dependency (`deny.toml` bans `zephyr-pow` and `randomx-rs`), no external binary. walletd's dependency tree as a whole is not C-free: `ring` (rustls) and the bundled SQLite of arti's directory cache are C |
| `zephyr-wallet-rpc` | Optional, when `zephyr_wallet_rpc` is configured: `parnote-sdk-core`'s hardened `Wallet2` per asset over the operator's `zephyr-wallet-rpc` (`zephyr_wallet_rpc`, loopback or onion) and a second loopback `zephyr-wallet-rpc` for ephemeral split wallets (`zephyr_ephemeral_wallet_rpc`); chain facts from Node A with Node B as the independent second daemon. Optional HTTP Digest login (`zephyr_wallet_rpc_login`, `--rpc-login`) |
| `mock` | Deterministic in-memory chain for tests |

### Embedded pure-Rust wallet (`src/zephyr_embedded.rs`, `src/zephyr_daemon.rs`)

- Keys: the Zephyr spend key is `Hs("parnote-walletd-zephyr-spend-v1" || seed)` of the keystore's 64-byte seed, the view key `Hs(spend)`. They are derived at unlock, live only in walletd memory (wiped on drop), are dropped when walletd locks, and never cross IPC or a log. While locked every wallet method answers `wallet_locked`. Addresses use the Zephyr standard prefix (`0x6241d18c0`), as `parnote-sdk-core` does.
- Network: every daemon request goes through walletd's Tor gate (`http::HttpClient`, onion or Devnet HTTPS over Tor). Each method asks the gate first: Tor not `READY` is `E_TOR_DOWN` with no request made. zephyr-rs's own clear-net `DaemonClient` is never constructed; only its Epee types are reused.
- Dual node: both nodes answer every chain fact (`DualDaemon`). Heights must be within `max_node_height_skew` with the same block at the lower top; every `get_blocks` batch is anchored by Node B's hash of its last block; ring members, hard fork, pricing records and transaction facts must match. A transaction known to one node only counts as pending; mined only when both agree on its height. Any disagreement is `E_NODES_DIVERGED`. The output distribution, supply and pricing history come from Node A (decoys and conversions only; walletd builds same-asset transfers).
- Balances: `ZPH`, `ZSD`, `ZRS`, `ZYS`, the unspent total of account 0 after a refresh. The first scan starts at `zephyr_restore_height`.
- Lock: `build_lock` holds one process-wide ledger lock across the one-lock-per-split check, the build and the record, so concurrent executor workers neither lock a split twice nor lose a record. It refreshes, builds exactly one output of `amount` to the split address with `unlock_time` 0 (CLSAG and Bulletproofs+, change back to the wallet), verifies it locally (rings, signatures, range proofs, balance), checks the fee policy, records it in `locks.json`, and returns it unrelayed; `relay_lock` checks the blob's hash and relays it (idempotent). `own_outgoing` answers from `locks.json`, so a split address never gets a second lock. `locks.json` is written through a fresh temporary file per write (`.<name>.<pid>.<seq>.tmp`, flushed to disk before the rename on every platform); an I/O error reading it is an error (`locks_unreadable`, `own_outgoing` `Unknown`), never an empty ledger.
- Fees: every wallet walletd opens caps the daemon's per-byte fee at `POLICY_MAX_FEE_PER_BYTE` (100 times `FEE_PER_BYTE`); the quantization mask must be the same on both nodes (else `E_NODES_DIVERGED`) and within `1..=10000` (else `E_BOUNDS`); every built lock or sweep pays at most the per-byte ceiling times its own weight, read from its RingCT bytes, checked before it is recorded or relayed.
- Lock verdict: an ephemeral view-only wallet of `(S, v)` scans from `zeph_height_hint - 10`, plus the pool; each candidate's facts come from both nodes. walletd re-checks each candidate's amount against the transaction both nodes serve: its hash, the output's key, its `ecdhInfo` decoded under the output's derivation, and the Pedersen commitment `mask * G + amount * H == outPk` (`wire_amount_ok`). Then `parnote-sdk-core`'s Section 10.2 predicate (`lock::verdict`) decides.
- Sweep: an ephemeral spend wallet of `(s, v)` scans from `restore_height - 10` and builds a `sweep_all` of the asset to the destination without relaying it; the fee policy is checked, the sweep is recorded in `split/sweep-relay-<id>.json` (`0600`), then relayed and the wallet stored. Asked again, it reports the recorded sweep while either node still has it in a pool or mined; a sweep both nodes dropped is forgotten (record and split wallet) and the output is swept anew.
- Limit: a lock relayed through `relay_lock` is not marked as a pending spend until mined, so a second lock built before then may select the same inputs; the daemons reject that transaction (fails closed).

## `OriginReceipt`

A JSON record of one swap's provenance signed with the Ed25519 device key when the swap reaches a terminal outcome: `quote_id`, maker key, announcement hash (SHA-256 of the signed `MakerAnnouncementV1` bytes) and signature, `terms_hash` (the swap id), escrow PDA, the `open`, `set_ready`, `claim`, `refund` and `settle_*` signatures, the Zephyr transaction id (the sweep, else the lock) and depth, Node A and Node B heights and top hashes at decision time, the confirmed `summary_digest`, and the terminal `outcome` (`completed`, `refunded`, `never_opened`, `punished`). Receipts are written to `walletd/receipts/` (`0600`) and loaded again at start, so a restart loses none. `receipt.verify` checks an envelope against this walletd's key; `parnote-walletd verify-receipt` checks a file offline against `--pubkey`.

```text
signed message = "parnote-walletd-origin-receipt-v2" || 0x00 || JCS(receipt)
envelope       = {"format":"parnote-walletd-origin-receipt","v":2,"receipt":{...},"device_pubkey":"<64 hex>","sig":"<128 hex>"}
```

Verification parses strictly (repeated keys are refused), checks the format and version, and verifies with `verify_strict`. The envelope's `device_pubkey` proves nothing by itself (anyone can sign a self-consistent receipt with a key of their own), so a receipt is `valid` only against a pinned key: `--pubkey` offline, the pinned or own device key over IPC. This is unrelated to the shielded-pool Read-Only Origin Receipt v1 of `parnote-sdk-core` (ADR-001); the domain tags differ.

## Policy (`walletd/walletd.json`)

Every bound lives in the local policy file, never in a request. Unknown keys are rejected. Defaults:

| Key | Default |
| :--- | :--- |
| `network` | `devnet` |
| `served_assets` | `zephyr:ZPH`, `zephyr:ZSD`, `zephyr:ZRS`, `zephyr:ZYS` |
| `sol_in` | `10000000` to `100000000000` lamports |
| `asset_in` | `1000000000` to `100000000000000000` atomic units |
| `max_slippage_bps` | `300` |
| `quote_min_remaining_ms` | `15000` |
| `min_t0_offset_s` | `1800` |
| `min_claim_window_s` | `600` |
| `max_node_height_skew` | `2` |
| `max_prepared_intents` | `8` |
| `makers` | empty (map of base58 maker key to `{"host":"<56 base32>.onion","port":N}`; `host` may be a DNS name only with `--allow-devnet-https-over-tor`; `port` `0` or absent means `80` for onion, `443` for `https`) |
| `zephyr_node_a` | `null` (Node A URL, see Zephyr nodes) |
| `zephyr_node_b` | `null` (Node B URL, different from Node A) |
| `devnet_default_maker` | `true` (on Devnet with the HTTPS flag, add the default Devnet maker unless `makers` names its key; an explicit entry wins) |
| `default_maker` | `null` (the maker `maker.market` uses when Studio names none; must be in `makers`; the Devnet maker when it was added) |
| `solana_rpc` | empty (list of `{"url", "operator_id", "rps_cap", "bearer_token"}`; `url` is `http://<onion>` or, on Devnet with the HTTPS flag, `https://<dns name>`; Devnet with the flag adds `https://api.devnet.solana.com` as `solana-public` when empty; executing needs two distinct operators) |
| `mirror_url` | `null` (Devnet with the HTTPS flag: `https://mirror-dev.parnote.org`) |
| `zephyr_wallet_rpc` | `null` (`http://127.0.0.1:<port>`, `http://[::1]:<port>`, `http://localhost:<port>` or `http://<onion>[:port]`) |
| `zephyr_ephemeral_wallet_rpc` | `null` (loopback only; required with `zephyr_wallet_rpc`, a different process) |
| `zephyr_wallet_rpc_login` | `null` (`user:password` for `--rpc-login` on both wallet RPCs) |
| `swap_step_interval_s` | `10` (`2` to `120`) |
| `zephyr_restore_height` | `0` (the embedded Zephyr wallet's first scan starts here; `0` scans from genesis) |
