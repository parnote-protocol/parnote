# Parnote Web Wallet (`web/`)

A static, single-origin browser wallet for the Parnote shielded `SOL` pool on Devnet (`wallet-dev.parnote.org`), `AGPL-3.0-or-later`. It ships no npm package and no third-party script, font or frame. Any production hostname passes the `ADR-001` Phase 5 review gate first.

## Layout

| Path | Content |
| :--- | :--- |
| `src/index.html`, `src/styles.css`, `src/theme.js` | Swiss Banknote design system (same tokens as `oracle/ui/` and the faucet), self-hosted IBM Plex (`OFL-1.1`) |
| `src/app.js` | the page: a compact consumer wallet (the uniform Devnet header shared with parnote.org, the faucet, the oracle and the explorer; one card when locked with a wallet selector and `Unlock`, `Create new wallet`, `Open wallet file`, `Restore from phrase`; a mandatory Step 2 backup after Create; `Wallet`, `Swap`, `Faucet`, `Settings` tabs when unlocked), public data only, Wallet Standard discovery, no HTML sinks (Trusted Types enforced), views switched with `hidden` and ARIA state only (no style attribute) |
| `src/worker.js` | the wallet Worker: `parnote-sdk-wasm`, vault, OPFS write-ahead log, prover, scheduler |
| `src/lib/witness.js` | independent circom WebAssembly witness runtime (C7 parity) |
| `src/lib/jobs.js` | the Worker's two-lane job scheduler and the queued inactivity auto-lock |
| `src/lib/storage.js` | two-slot atomic OPFS state files (heads, burned keys, key allocator) and the verified WAL append |
| `src/lib/wallets.js` | the multi-wallet vault index (adoption of a legacy single vault, reconciliation, names, selection, duplicate detection) |
| `src/lib/progress.js` | streamed artifact download with progress events (the proving key; reusable for a lazily loaded Zephyr module) |
| `scripts/build-wasm.sh` | builds `sdk/parnote-sdk-wasm` with remapped paths and runs `wasm-bindgen` `0.2.130` |
| `scripts/build.mjs` | deterministic dist build: `?v=` URLs, SRI, signed `manifest.json` |
| `scripts/csp.mjs`, `deploy/headers.conf` | the HTTP security headers, media types and caching rules (the nginx include is generated; the test server uses the same module) |
| `tests/` | unit tests, Playwright suite (Chromium, Firefox, WebKit), test server, local validator harness |

## Security Boundaries

- **Keys:** the recovery phrase, the root and every derived key exist only inside the Worker's `.wasm` memory; secret inputs are wiped from linear memory, and a locked wallet handle answers every call with `LOCKED`. At rest the vault is `scrypt` (`N = 2^16`) into ChaCha20-Poly1305, wrapped again by a non-extractable WebCrypto AES-GCM device key in IndexedDB (`durability: "strict"` writes with read-back; a browser that does not grant strict durability blocks swaps). Inactivity auto-lock (a queued job, never beside a running job or while a swap secret is in flight; changed only after unlock); exports need the password again and are never copied to the clipboard. No secret in `localStorage` or `sessionStorage` (only the theme choice); the auto-lock choice (a number) is kept in IndexedDB `meta`.
- **Multiple wallets:** every wallet has its own sealed vault record (key `w-<16 hex>`); the index (names, addresses, kinds, Step 2 state) is wrapped by the same device key and is written in one strict-durability transaction with a new record. A new, restored, imported or derived wallet is always added and never replaces a saved one; a wallet whose address is already saved is refused (`WALLET_EXISTS`). The single record of older builds (key `main`) is adopted as `Wallet 1` and learns its address at its first unlock.
- **Step 2 backup:** a created wallet enters the dashboard only after its backup is confirmed (the encrypted wallet file downloaded, or the 24 words revealed in the numbered grid), both behind the password again; until then every unlock returns to Step 2. Revealed words hide after 60 s or on `Hide now`.
- **Encrypted wallet file (`parnote-wallet-v1`, `sdk/parnote-sdk-wasm/src/wallet_file.rs`):** a portable, keys-only backup of a local phrase wallet (never of a wallet derived from a Solana wallet, which is recovered with that wallet and its passphrase). The plaintext is the exact inner vault record (so the recovery phrase survives); `scrypt` (`N = 2^16`, `r = 8`, `p = 1`, fresh 32-byte salt) and ChaCha20-Poly1305 (fresh 12-byte nonce) under the wallet password, with the canonical base64 header as AAD. Export re-authenticates by opening the stored vault; the Worker returns ciphertext only and the page downloads it from a `Blob`. Import checks size (`<= 64 KiB`), strict schema, supported values and KDF bounds (`n` from `2^15` to `2^18`, `r = 8`, `p = 1`) before any KDF allocation, then decrypts, re-derives the address from the decrypted phrase and requires it to equal the authenticated header address; any failure from decryption on is the single error `Wrong password or damaged file`. All of that completes before any storage write: a refused file (or a wallet that is already saved) leaves every stored vault record, WAL and OPFS untouched. A valid file is added as a new wallet. Downloads are named `parnote-wallet-devnet-<first 4><last 4>.parnote`; `.json` files from earlier builds still open.
- **Default RPC legs:** Leg 1 is the wallet origin's own same-origin proxy `/rpc/a` (resolved by the Worker against its origin; the server adds the gateway token, so the browser never holds one and a user token is never attached to it), Leg 2 `https://api.devnet.solana.com` (operator `solana-public`): a fresh wallet meets the quorum with zero manual entry. `429` and `5xx` are transient (backed off and retried, never a revocation). The `e2e-local` build replaces Leg 2 with a loopback mock, and the Playwright fixtures abort every non-loopback request unless `PARNOTE_LIVE=1`.
- **Connect on unlock:** unlocking starts the same pin-verifying connect and a background sync without blocking the view; it is not user activity (it never stretches the auto-lock), spends stay blocked until the quorum is verified, and a lock aborts in-flight requests at once. Background work (sync slices, faucet proof-of-work chunks) never holds the queued auto-lock off.
- **Signing boundary:** a connected Wallet Standard wallet signs only the Section 8.1 derivation message and plain funding transfers to derived accounts (`solana:signTransaction`; never `signAndSendTransaction`); deposits, transfers, withdrawals and every swap transition are signed in the Worker and broadcast through the SDK safety route.
- **Fail closed:** shielded spends and swaps need `>= 2` live RPC legs with distinct operators and distinct registrable domains; with fewer, viewing stays available (an unverified single-RPC read) and the page asks for a second endpoint. A leg that answers `401`, `403` or `410` is dropped at once (every spend re-checks the live legs first); an endpoint change rebuilds the client. Tokens are `#bearer=` fragments sent as headers; RPC URLs with any query string and `http://` endpoints are refused.
- **Integrity:** every script and stylesheet has SRI; the Worker script and its imports are pre-verified with SRI before `new Worker()`; the Worker fetches the `.wasm` with SRI and checks every large artifact (circuit, proving key) against the Ed25519-signed manifest on every load, Cache API hits included; the proving key is also pinned in `parnote-sdk-core`. The proving key streams (`ReadableStream`) with progress events (`idle`, `downloading`, `ready`, `error`; loaded and total bytes, the total from the signed manifest), shown as a red, amber or green indicator in the active spend card and in Settings, Security. A published `.wasm` trusts only the Devnet manifest key and features `"none"`; the `e2e-local` `.wasm` trusts only its own ephemeral test key and features `"e2e-local"`, so neither manifest replays against the other build.
- **Test operations:** `wal-probe` (own `probe-<id>.log` namespace), `oracle-raw`, `lock-verdict`, `wipe-local`, the auto-lock test hooks, the `?autolock=` boot parameter and the loopback `?services=` override exist only in the `e2e-local` Worker; a published Worker answers `UNKNOWN_OP`.
- **Storage honesty:** a second tab is read-only (`navigator.locks` plus exclusive OPFS handles); swaps are blocked without persistent storage and in ephemeral contexts (private browsing), and a resumed swap adopts the recovered-party rules because a browser cannot prove its WAL head against rollback. WebKit deletes script-written storage after 7 days without user interaction: the recovery phrase (or the encrypted wallet file) is the only backup.

## Build

```bash
cd web
npm ci
bash scripts/build-wasm.sh
node scripts/build.mjs --pkg build/pkg --pk <transact_pk.ark> --out dist --sign-key <Devnet manifest key>
node scripts/license-check.mjs
```

The build refuses a `--sign-key` that is not the signer the `.wasm` pins for its feature set (`profile.rs`).

## Tests

```bash
# Unit tests: witness parity, storage crash injection, scheduler and
# auto-lock, the parnote-wallet-v1 known-answer vector (node:crypto), headers.conf (strict parse), and headers.conf in a real nginx
# (needs podman and a local nginx image, PARNOTE_NGINX_IMAGE, default
# docker.io/library/nginx:1.28-alpine; skipped otherwise).
PARNOTE_PROVER_ARTIFACTS=<dir> node --test tests/unit/*.test.mjs
# End-to-end build (signed with the e2e-local test key) and local chain
# (pinned Devnet ELFs as --final programs):
bash scripts/build-wasm.sh --features e2e-local --out build/pkg-e2e
node scripts/build.mjs --pkg build/pkg-e2e --pk <transact_pk.ark> --out dist-e2e --sign-key <e2e-local test key>
PARNOTE_POOL_SO=<pool.so> PARNOTE_ESCROW_SO=<escrow.so> node tests/localnet.mjs &
PARNOTE_E2E_LOCALNET=1 PARNOTE_LIVE=1 npx playwright test
```

The test server (`tests/server.mjs`) applies the production headers from `scripts/csp.mjs`; the only test deviation is that the `e2e-local` Worker may also connect to the loopback mock services. `tests/e2e/prod.spec.mjs` runs against `dist/`, `tests/e2e/harness.spec.mjs` against `dist-e2e/` without a validator, `tests/e2e/e2e.spec.mjs` against `dist-e2e/` and the local validator.
