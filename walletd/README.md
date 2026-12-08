# parnote-walletd

`parnote-walletd` is the L3 wallet daemon behind Parnote Studio (`PARNOTE_STUDIO_M2_PLAN.md`). Parnote Studio (L4) builds requests and renders state. walletd holds the keys, owns all swap network traffic, and is the only process that can approve a spend, through its own out-of-band confirmer.

Status: Milestone 2 Part 1 (WP1 skeleton, keystore, framed IPC and peer checks; WP2 out-of-band confirmer and intent lifecycle; WP3 strict fail-closed `arti` Tor transport) plus the Part 2 wiring: Devnet HTTPS over Tor, dual Zephyr daemons, the Linux dialog confirmer and the maker fee semantics in the spend summary. Signing and broadcasting a confirmed intent and the wallet backend remain open.

License: `AGPL-3.0-or-later` (standalone application, like `maker/` and `client/`).

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features      # without the arti transport (always BLOCKED)
cargo deny check
cargo +nightly fuzz run frame         # framing fuzzer (fuzz/)
```

The `tor-arti` feature (default) embeds `arti-client` with rustls (no OpenSSL). Without it walletd has no transport and its Tor state stays `BLOCKED`.

## Command line

| Command | Effect |
| :--- | :--- |
| `parnote-walletd init [--data-dir DIR] [--passphrase-file FILE]` | Creates the encrypted keystore (passphrase from the terminal with echo off, or from a `0600` file) |
| `parnote-walletd serve [--data-dir DIR] [--config FILE] [--confirmer tty\|hook\|none] [--confirm-hook PATH] [--unlock-tty \| --passphrase-file FILE] [--no-tor] [--network devnet\|mainnet] [--allow-devnet-https-over-tor] [--zephyr-node-a URL] [--zephyr-node-b URL]` | Serves the IPC socket |
| `parnote-walletd confirm` | The hook dialog program: one prompt line on stdin, the answer in a desktop dialog (Linux `zenity` or `kdialog`) or on the controlling terminal, one verdict line on stdout |
| `parnote-walletd verify-receipt FILE [--pubkey HEX]` | Offline `OriginReceipt` verification (exit `0` valid, `3` invalid) |
| `parnote-walletd version` | Prints the version |

`--network` overrides the policy's `network`. `--allow-devnet-https-over-tor` is a usage error (exit `2`) unless the resulting network is `devnet`. `--zephyr-node-a` and `--zephyr-node-b` override the policy's node URLs.

The keystore is unlocked out of band at start (`--unlock-tty` or `--passphrase-file`); there is no unlock method on the socket. Logs are one JSON object per line on stderr.

## Filesystem layout

Everything lives under the Tier-3 deny root `~/.local/share/parnote/`, which the agent in Parnote Studio can never read or write.

| Path | Mode | Holds |
| :--- | :--- | :--- |
| `run/` | `0700` | `walletd.sock` (`0600`) |
| `walletd/` | `0700` | `keystore.json` (`0600`), `walletd.json` (optional policy), `arti/state`, `arti/cache` |

An existing directory with group or other permission bits, owned by another user, or replaced by a symlink is refused, never repaired. A live socket at the path makes a second instance refuse to start; a stale one is replaced.

## Transport and peer checks

| Platform | Endpoint | Peer check |
| :--- | :--- | :--- |
| Linux | `run/walletd.sock` | `SO_PEERCRED`: peer `uid` must equal walletd's effective `uid`; `pid` and `/proc/<pid>/exe` logged |
| macOS | `run/walletd.sock` | `LOCAL_PEERCRED`: `uid` match; `LOCAL_PEERPID` logged |
| Windows | `\\.\pipe\parnote-walletd-<user SID>` | Design in `src/transport/windows.rs` (DACL for the user SID only, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`); the server refuses to listen until the Win32 module lands with WP4 |

The executable path is an audit signal only. The security boundary is the out-of-band confirmation. At most 16 connections are served; the next gets `E_CAPACITY` with `id` `0`.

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
| `status` | none | `locked`, `network`, `tor`, `balances` (`null` until the Part 2 wallet backend reports; `null` means unknown, never zero), `active_swaps` |
| `subscribe` | none | `subscribed`, `events`, `net` (current snapshot); then `swap.state` and `net.state` pushes |
| `swap.prepare` | `pair` (escrow `asset_chain_tag`, such as `zephyr:ZPH`), `direction` (`sol_to_zph` or `zph_to_sol`), `amount_in`, `min_out`, `max_slippage_bps`, `maker_id` (base58 maker key), `quote_id` (32 hex) | `intent_id`, `state` (`prepared`), `summary`, `summary_digest`, `confirm_code`, `expires_at_ms`, `confirm_via` |
| `swap.cancel` | `intent_id` | `intent_id`, `state` (`cancelled`) |
| `swap.status` | `intent_id` | `intent_id`, `state`, `reason`, `summary`, `summary_digest`, `confirm_code`, `created_at_ms`, `expires_at_ms`, `escrow` (`null` until Part 2) |
| `maker.inventory` | none | `enabled` (`false` until the Part 2 maker backend), `reason`, `balances`, `open_escrows` |
| `receipt.get` | `swap_id` | The signed `OriginReceipt` envelope |

### Pushes

| Event | Params |
| :--- | :--- |
| `net.state` | `tor` (`BOOTSTRAPPING`, `READY`, `BLOCKED`), `seq` (gap-free per daemon), `since_ms`, `reason`, `transport`, `mode` |
| `swap.state` | `intent_id`, `state`, `reason`, `summary_digest`, `at_ms`, `seq` |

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
| `E_QUOTE_STALE` | Firm quote mismatched, expiring or expired | `reason` (`terms_mismatch`, `amount_mismatch`, `bad_quote_id`, `fee_mismatch`, `fee_overflow`, `expiring`, `maker_unavailable`, `expired_before_confirmation`) |
| `E_NODES_DIVERGED` | Node A and Node B disagree, or none configured | `reason` (`same_height_different_top`, `height_skew`, `unconfigured`), `node_a`, `node_b`, `max_height_skew` |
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
7. Quote terms, amount and `quote_id`, then the fee math (`fee_mismatch` unless `deployer_fee_lamports == floor(payout_amount * deployer_fee_bps / 10000)` with `deployer_fee_bps <= 200`; `fee_overflow` if `vault_required` overflows `u64`), then remaining validity (all `E_QUOTE_STALE`), quoted output against `min_out` (`E_BOUNDS`), timelock windows (`E_DEADLINE`).
8. Node A and Node B tips over Tor (`E_TOR_DOWN`, `E_NODE_UNREACHABLE`), then their agreement (`E_NODES_DIVERGED`).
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
2. walletd's confirmer shows the same summary, digest and code outside Studio, and the user types the code there.
3. Only the confirmer can move the intent to `confirmed`: `IntentStore::confirm` requires an `OobGesture`, a type only `src/confirmer.rs` can construct, so the IPC dispatcher cannot express the transition at all.
4. An intent gets exactly one confirmation attempt. A wrong code (`confirm_mismatch`), a quote that expired meanwhile (`quote_stale`), Tor not `READY` (`tor_down`), a denial, a confirmer timeout or an unavailable confirmer cancels it. An intent unconfirmed after `120 s` (strictly more than `120000` ms after `created_at_ms`) is `expired`.

| Confirmer | Use |
| :--- | :--- |
| `tty` (default) | Prompts on `/dev/tty` (never stdin); up to three typed attempts; Enter, `n`, `no` or `deny` denies |
| `hook` | Runs `--confirm-hook PATH confirm` (default: `parnote-walletd confirm`) per prompt |
| `none` | Approves nothing; every intent is cancelled (`confirmer_unavailable`) |

Hook protocol: walletd writes one line to the program's stdin:

```json
{"kind":"parnote-walletd-confirm-prompt","v":1,"intent_id":"...","summary":{},"summary_digest":"...","confirm_code":"042917","expires_at_ms":1796350120000}
```

and reads one line from its stdout, within the intent's remaining lifetime:

```json
{"verdict":"approve","code":"042917"}
```

or `{"verdict":"deny"}`. A non-zero exit, unparsable output or a timeout never approves.

### Linux desktop dialog

`parnote-walletd confirm` shows a native dialog when `$DISPLAY` or `$WAYLAND_DISPLAY` is set and `zenity` or `kdialog` is found on `$PATH` (searched by walletd itself, never through a shell; `zenity` is preferred):

- `zenity`: a `--text-info` window with the exact summary lines, the fee lines, the `summary_digest` and the 6-digit `confirm_code` as plain text (read from stdin, so no markup is interpreted), then an `--entry` window for the code (its fixed label is Pango-escaped).
- `kdialog`: one `--inputbox` with the same text and the code entry.

The typed code is compared locally, up to three tries; after the third mismatch the last code is submitted so the intent store rejects it (`E_CONFIRM_MISMATCH`). Cancel, an empty entry, `n`, `no` or `deny` denies. A dialog still open at the intent's deadline is killed (`timeout`). A dialog that cannot be started or exits abnormally falls back to the terminal prompt; with no terminal either the verdict is `unavailable`. The dialog only produces a verdict inside the hook child process: only `src/confirmer.rs` can create the `OobGesture`.

## Strict fail-closed Tor

- Every outbound connection goes through `NetMonitor::connect`, which refuses with `E_TOR_DOWN` unless the state is `READY`, before touching the transport, and accepts only v3 onion hosts. walletd contains no clear-net socket code (a source scan test enforces it, and `deny.toml` bans clear-net HTTP clients).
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

## `OriginReceipt`

A JSON record of one swap's provenance signed with the Ed25519 device key: `quote_id`, maker key, announcement hash and signature, `terms_hash`, escrow PDA, the `open`, `set_ready`, `claim`, `refund` and `settle_*` signatures, the Zephyr transaction id and depth, Node A and Node B heights and top hashes at decision time, and the confirmed `summary_digest`.

```text
signed message = "parnote-walletd-origin-receipt-v1" || 0x00 || JCS(receipt)
envelope       = {"format":"parnote-walletd-origin-receipt","v":1,"receipt":{...},"device_pubkey":"<64 hex>","sig":"<128 hex>"}
```

Verification parses strictly (repeated keys are refused), checks the format and version, optionally pins the device key, and verifies with `verify_strict`. This is unrelated to the shielded-pool Read-Only Origin Receipt v1 of `parnote-sdk-core` (ADR-001); the domain tags differ.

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
