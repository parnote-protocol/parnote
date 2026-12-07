# Parnote Web Wallet (`web/`)

A static, single-origin browser wallet for the Parnote shielded `SOL` pool on Devnet (`wallet-dev.parnote.org`), `AGPL-3.0-or-later`. It ships no npm package and no third-party font or frame; its only third-party script is the pinned browser Zephyr wallet library (`myzephyr-ts`, see [Pinned Third-Party Artifact](#pinned-third-party-artifact)), loaded lazily inside the wallet Worker. Any production hostname passes the `ADR-001` Phase 5 review gate first.

## Layout

| Path | Content |
| :--- | :--- |
| `src/index.html`, `src/styles.css`, `src/theme.js` | Swiss Banknote design system (same tokens as `oracle/ui/` and the faucet), self-hosted IBM Plex (`OFL-1.1`) |
| `src/app.js` | the page: a compact consumer wallet (the uniform Devnet header shared with parnote.org, the faucet, the oracle and the explorer; one card when locked with a wallet selector and `Unlock`, `Create new wallet`, `Open wallet file`, `Restore from phrase`; a mandatory Step 2 backup after Create; `Wallet`, `Swap`, `Faucet`, `Settings` tabs when unlocked), public data only, Wallet Standard discovery, no HTML sinks (Trusted Types enforced), views switched with `hidden` and ARIA state only (no style attribute) |
| `src/worker.js` | the wallet Worker: `parnote-sdk-wasm`, vault, OPFS write-ahead log, prover, scheduler, the lazily loaded browser Zephyr wallet |
| `src/lib/zephyr.js` | browser Zephyr wallet helpers: fail-closed SHA-256 check, shared lazy load, the outgoing-message secret guard, the write-ahead-logged lock and sweep flow |
| `src/lib/witness.js` | independent circom WebAssembly witness runtime (C7 parity) |
| `src/lib/jobs.js` | the Worker's two-lane job scheduler and the queued inactivity auto-lock |
| `src/lib/storage.js` | two-slot atomic OPFS state files (heads, burned keys, key allocator) and the verified WAL append |
| `src/lib/wallets.js` | the multi-wallet vault index (adoption of a legacy single vault, reconciliation, names, selection, duplicate detection) |
| `src/lib/progress.js` | streamed artifact download with progress events (the proving key and the Zephyr wallet library) |
| `scripts/build-wasm.sh` | builds `sdk/parnote-sdk-wasm` with remapped paths and runs `wasm-bindgen` `0.2.130` |
| `scripts/build.mjs` | deterministic dist build: `?v=` URLs, SRI, signed `manifest.json`, the verified `myzephyr-ts` files under `zephyr/` |
| `scripts/zephyr-ts.mjs` | the `myzephyr-ts` pin: fetch, size and SHA-256 check of the release tarball (before any parsing), extraction and per-file pins |
| `third_party/zephyr-ts/LICENSE-zephyr-core.txt` | the `BSD-3-Clause` license of the Zephyr core at the commit the release pins (the tarball carries only the `MIT` text) |
| `scripts/csp.mjs`, `deploy/headers.conf` | the HTTP security headers, media types and caching rules (the nginx include is generated; the test server uses the same module) |
| `tests/` | unit tests, Playwright suite (Chromium, Firefox, WebKit), test server, local validator harness |

## Security Boundaries

- **Keys:** the recovery phrase, the root and every derived key exist only inside the Worker's `.wasm` memory; secret inputs are wiped from linear memory, and a locked wallet handle answers every call with `LOCKED`. At rest the vault is `scrypt` (`N = 2^16`) into ChaCha20-Poly1305, wrapped again by a non-extractable WebCrypto AES-GCM device key in IndexedDB (`durability: "strict"` writes with read-back; a browser that does not grant strict durability blocks swaps). Inactivity auto-lock (a queued job, never beside a running job or while a swap secret is in flight; changed only after unlock); exports need the password again and are never copied to the clipboard. No secret in `localStorage` or `sessionStorage` (only the theme choice); the auto-lock choice (a number) is kept in IndexedDB `meta`.
- **Multiple wallets:** every wallet has its own sealed vault record (key `w-<16 hex>`); the index (names, addresses, kinds, Step 2 state) is wrapped by the same device key and is written in one strict-durability transaction with a new record. A new, restored, imported or derived wallet is always added and never replaces a saved one; a wallet whose address is already saved is refused (`WALLET_EXISTS`). The single record of older builds (key `main`) is adopted as `Wallet 1` and learns its address at its first unlock.
- **Step 2 backup:** a created wallet enters the dashboard only after its backup is confirmed (the encrypted wallet file downloaded, or the 24 words revealed in the numbered grid), both behind the password again; until then every unlock returns to Step 2. Revealed words hide after 60 s or on `Hide now`.
- **Encrypted wallet file (`parnote-wallet-v1`, `sdk/parnote-sdk-wasm/src/wallet_file.rs`):** a portable, keys-only backup of a local phrase wallet (never of a wallet derived from a Solana wallet, which is recovered with that wallet and its passphrase). The plaintext is the exact inner vault record (so the recovery phrase survives); `scrypt` (`N = 2^16`, `r = 8`, `p = 1`, fresh 32-byte salt) and ChaCha20-Poly1305 (fresh 12-byte nonce) under the wallet password, with the canonical base64 header as AAD. Export re-authenticates by opening the stored vault; the Worker returns ciphertext only and the page downloads it from a `Blob`. Import checks size (`<= 64 KiB`), strict schema, supported values and KDF bounds (`n` from `2^15` to `2^18`, `r = 8`, `p = 1`) before any KDF allocation, then decrypts, re-derives the address from the decrypted phrase and requires it to equal the authenticated header address; any failure from decryption on is the single error `Wrong password or damaged file`. All of that completes before any storage write: a refused file (or a wallet that is already saved) leaves every stored vault record, WAL and OPFS untouched. A valid file is added as a new wallet. Downloads are named `parnote-wallet-devnet-<first 4><last 4>.parnote`; `.json` files from earlier builds still open.
- **Default RPC legs:** Leg 1 is the wallet origin's own same-origin proxy `/rpc/a` (resolved by the Worker against its origin; the server adds the gateway token, so the browser never holds one and a user token is never attached to it), Leg 2 `https://api.devnet.solana.com` (operator `solana-public`): a fresh wallet meets the quorum with zero manual entry. `429` and `5xx` are transient (backed off and retried, never a revocation). The `e2e-local` build replaces Leg 2 with a loopback mock, and the Playwright fixtures abort every non-loopback request unless `PARNOTE_LIVE=1`.
- **Connect on unlock:** unlocking starts the same pin-verifying connect and a background sync without blocking the view; it is not user activity (it never stretches the auto-lock), spends stay blocked until the quorum is verified, and a lock aborts in-flight requests at once. Background work (sync slices, faucet proof-of-work chunks) never holds the queued auto-lock off.
- **Browser Zephyr wallet:** the pinned `myzephyr-ts` library is never fetched at boot or unlock. The first opening of the Swap tab downloads it (progress indicator, total from the signed manifest): the browser module, the library's worker script and `zephyr.wasm`, each checked against its build-stamped SHA-256 pin and the Ed25519-signed manifest before the module is imported or the WebAssembly compiled (the scripts are also fetched with SRI; `zephyr.wasm` is kept in the Cache API and re-verified on every load). The wallet Worker compiles the verified module and serves it to the library through an exact-match internal URL, so the library's own digest check runs on the same bytes. `Open Zephyr wallet` asks for the wallet password, derives the `ADR-004` Zephyr spend key of the root inside the Worker and restores the wallet from Devnet height `481,800` in the library's own worker (`zephyr/zephyr.worker.js`), a dedicated child of the wallet Worker that receives the compiled module and the key by `postMessage` inside the Worker tree, never through the page. That child gets the Worker CSP; a Trusted Types default policy in the wallet Worker admits exactly its verified, versioned URL and nothing else. (The library's direct mode cannot attach a daemon in any browser context in this release, so it is not used.) Every message the wallet Worker posts passes a guard that refuses any message containing a key it holds (`SECRET_LEAK`); only the explicit, re-authenticated exports may carry a secret. A lock terminates the child at once, mid-scan included. The daemon (`zph-dev.parnote.org`, the HTTPS compatibility gate) is attached before each scan, so an unreachable daemon shows as a failed scan, never as a wallet that cannot open. The Zephyr lock transfer and the post-claim sweep run as one write-ahead-logged sequence (`zwal-<swap id>.log`: build, intent record synced, relay, outcome record synced). An `unknown` relay outcome is reported in doubt and never rebuilt; a build that does not pay exactly the requested amount in the requested asset to the requested address is discarded before anything is logged or relayed. These two flows are internal: the page never names a destination or a key. Swaps stay disabled: `parnote-sdk-wasm` has no browser swap session yet (no escrow open, claim or refund binding), and the test build drives the flows against a scripted wallet double only.
- **Signing boundary:** a connected Wallet Standard wallet signs only the Section 8.1 derivation message and plain funding transfers to derived accounts (`solana:signTransaction`; never `signAndSendTransaction`); deposits, transfers, withdrawals and every swap transition are signed in the Worker and broadcast through the SDK safety route.
- **Fail closed:** shielded spends and swaps need `>= 2` live RPC legs with distinct operators and distinct registrable domains; with fewer, viewing stays available (an unverified single-RPC read) and the page asks for a second endpoint. A leg that answers `401`, `403` or `410` is dropped at once (every spend re-checks the live legs first); an endpoint change rebuilds the client. Tokens are `#bearer=` fragments sent as headers; RPC URLs with any query string and `http://` endpoints are refused.
- **Integrity:** every script and stylesheet has SRI; the Worker script and its imports are pre-verified with SRI before `new Worker()`; the Worker fetches the `.wasm` with SRI and checks every large artifact (circuit, proving key) against the Ed25519-signed manifest on every load, Cache API hits included; the proving key is also pinned in `parnote-sdk-core`. The proving key streams (`ReadableStream`) with progress events (`idle`, `downloading`, `ready`, `error`; loaded and total bytes, the total from the signed manifest), shown as a red, amber or green indicator in the active spend card and in Settings, Security. A published `.wasm` trusts only the Devnet manifest key and features `"none"`; the `e2e-local` `.wasm` trusts only its own ephemeral test key and features `"e2e-local"`, so neither manifest replays against the other build.
- **Test operations:** `wal-probe` (own `probe-<id>.log` namespace), `zephyr-harness` and `zephyr-guard-probe`, `oracle-raw`, `lock-verdict`, `wipe-local`, the auto-lock test hooks, the `?autolock=` boot parameter and the loopback `?services=` override exist only in the `e2e-local` Worker; a published Worker answers `UNKNOWN_OP`.
- **Storage honesty:** a second tab is read-only (`navigator.locks` plus exclusive OPFS handles); swaps are blocked without persistent storage and in ephemeral contexts (private browsing), and a resumed swap adopts the recovered-party rules because a browser cannot prove its WAL head against rollback. WebKit deletes script-written storage after 7 days without user interaction: the recovery phrase (or the encrypted wallet file) is the only backup.

## Build

```bash
cd web
npm ci
bash scripts/build-wasm.sh
node scripts/zephyr-ts.mjs fetch   # once: build/zephyr-ts/<tarball>, verified before it is kept
node scripts/build.mjs --pkg build/pkg --pk <transact_pk.ark> --out dist --sign-key <Devnet manifest key>
node scripts/license-check.mjs
```

The build refuses a `--sign-key` that is not the signer the `.wasm` pins for its feature set (`profile.rs`). It reads the `myzephyr-ts` tarball from `--zephyr-ts <tgz>`, `PARNOTE_ZEPHYR_TS_TGZ` or `build/zephyr-ts/` (offline and reproducible once cached) and stops on any pin mismatch.

## Pinned Third-Party Artifact

| Field | Value |
| :--- | :--- |
| Library | `@loki-notfound/zephyr-ts` `2.3.0-sec.2-ts.2` (a port of `monero-ts` `v0.11.22` onto the signed `zephyr-backports` core: `zephyr-cpp` `v2.3.0-sec.1` `3a2ee602ee28e6b7941b617ad4706349ad992641`, `zephyr` `v2.3.0-sec.2` `8c6a120256b4bd887d6e7167d929d76e3507e0e5`) |
| Source | `https://github.com/loki-notfound/myzephyr-ts`, release `v2.3.0-sec.2-ts.2` |
| Tarball | `loki-notfound-zephyr-ts-2.3.0-sec.2-ts.2.tgz`, `3,155,250` bytes, SHA-256 `7b4ca3d56e78dccb4af7368c7c7e3276395072dc6ec713e7d67a0a66b5e557b8` |
| Licenses | `MIT` (the library, `LICENSE.txt`), `BSD-3-Clause` (the Zephyr core compiled into `zephyr.wasm`), bundled `MIT` and `BSD-3-Clause` notices (`THIRD-PARTY-NOTICES.txt`); all compatible with `AGPL-3.0-or-later` |

Shipped files (served under `zephyr/`, recorded in the signed `manifest.json`):

| Served path | Tarball member | Bytes | SHA-256 | SRI |
| :--- | :--- | ---: | :--- | :--- |
| `zephyr/zephyr-ts.browser.js` | `package/dist/zephyr-ts.browser.mjs` | `1,834,702` | `38bf314d49d5c8f3d560fdefebe46f8fa561ea531f5e30bc0c7b1de7da7d51a8` | `sha384-rEIsj3SZzYwlJ1yLhYzq8d8VSADt9RLNVOu6D6N3sh0RQgVJH/+MUuCr9QYehIOr` |
| `zephyr/zephyr.worker.js` | `package/dist/zephyr.worker.js` | `656,527` | `8c24065537fc40f5eff572340b6ada6c51e4cd86f493f443d3cd746797b244d3` | `sha384-Grb4hn8UvEdUjcGVCJHeY2VB8xUVmMF3m+pxVjE8H7QLnphIFubDlb/8dYMzUUsm` |
| `zephyr/zephyr.wasm` | `package/dist/zephyr.wasm` | `5,728,159` | `4e1146921481f99f01b676bff3a7d07a06e0c612f8a9b99c7e78d4675a209a8d` | `sha384-ZVmdW8Eyv/dm2Swifo7oIHhgV9YGt5Prn9/GqAB3rmFvXUDukqi6CHj3pdE+rM+P` |
| `zephyr/LICENSE.txt` | `package/LICENSE.txt` | `1,058` | `1ff271e3025cb8284c3ae3091ba19ee1dd1610cd984fddb98b582776de960127` | `sha384-yaZC92UEPsdDomwNR0M56UznNoiJZJpGo64jXl0wyBoesu3J1qAlsLWg+Dwm1D7I` |
| `zephyr/THIRD-PARTY-NOTICES.txt` | `package/dist/zephyr.worker.js.LICENSE.txt` | `587` | `fc8c47d32c4234d505b96445c4cd642e8df937c1ffc1c0ad766eafc0f2bae471` | `sha384-DBeDxHOAn+8qQ0lGTDik83pAXlSkEoOSOMkU4kj76UbiTDBIVyKTgRrEA9wPuz6e` |
| `zephyr/LICENSE-zephyr-core.txt` | (committed: `third_party/zephyr-ts/LICENSE-zephyr-core.txt`) | `2,730` | `b64bf58187d7e41a97b279930f1ce8d3b1f76fbe6acd2e59179f8f5e0db6c34a` | `sha384-bbU0kfefn4UdcYG/W93LC/jr4ohIuQAfoprKoXzE1MNjVo3tPtX5iRkZvPWJAHnY` |

`package/package.json` (`3,057` bytes, SHA-256 `58d01aaca58cc9afc3368a18183f1f8dbcd7207e60d465d813cc09e68f85de0b`) is checked for name, version and license and not shipped. The browser module embeds the `zephyr.wasm` digest above; the build refuses a module that does not. `node scripts/license-check.mjs` re-verifies the pin, the notices and this table.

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

The test server (`tests/server.mjs`) applies the production headers from `scripts/csp.mjs`; the only test deviation is that the `e2e-local` Worker may also connect to the loopback mock services. `tests/e2e/prod.spec.mjs` runs against `dist/`, `tests/e2e/harness.spec.mjs` against `dist-e2e/` without a validator, `tests/e2e/e2e.spec.mjs` against `dist-e2e/` and the local validator. `tests/e2e/zephyr.spec.mjs` covers the browser Zephyr wallet: the lazy load (per-path request log of the test server), a tampered `zephyr.wasm`, the derived wallet and its per-asset rows against a mock daemon that answers `404`, determinism across profiles, the harness lock and sweep flows with their write-ahead log, and the message guard.
