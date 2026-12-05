# Parnote Web Wallet (`web/`)

A static, single-origin browser wallet for the Parnote shielded `SOL` pool on Devnet (`wallet-dev.parnote.org`), `AGPL-3.0-or-later`. It ships no npm package and no third-party script, font or frame. Any production hostname passes the `ADR-001` Phase 5 review gate first.

## Layout

| Path | Content |
| :--- | :--- |
| `src/index.html`, `src/styles.css`, `src/theme.js` | Swiss Banknote design system (same tokens as `oracle/ui/` and the faucet), self-hosted IBM Plex (`OFL-1.1`) |
| `src/app.js` | the page: public data only, Wallet Standard discovery, no HTML sinks (Trusted Types enforced) |
| `src/worker.js` | the wallet Worker: `parnote-sdk-wasm`, vault, OPFS write-ahead log, prover, scheduler |
| `src/lib/witness.js` | independent circom WebAssembly witness runtime (C7 parity) |
| `scripts/build-wasm.sh` | builds `sdk/parnote-sdk-wasm` with remapped paths and runs `wasm-bindgen` `0.2.130` |
| `scripts/build.mjs` | deterministic dist build: `?v=` URLs, SRI, signed `manifest.json` |
| `scripts/csp.mjs`, `deploy/headers.conf` | the HTTP security headers (the nginx include is generated) |
| `tests/` | unit tests, Playwright suite (Chromium, Firefox, WebKit), test server, local validator harness |

## Security Boundaries

- **Keys:** the recovery phrase, the root and every derived key exist only inside the Worker's `.wasm` memory. At rest the vault is `scrypt` (`N = 2^16`) into ChaCha20-Poly1305, wrapped again by a non-extractable WebCrypto AES-GCM device key in IndexedDB (`durability: "strict"` writes with read-back). Inactivity auto-lock; exports need the password again and are never copied to the clipboard. No secret in `localStorage` or `sessionStorage` (only the theme choice).
- **Signing boundary:** a connected Wallet Standard wallet signs only the Section 8.1 derivation message and plain funding transfers to derived accounts (`solana:signTransaction`; never `signAndSendTransaction`); deposits, transfers, withdrawals and every swap transition are signed in the Worker and broadcast through the SDK safety route.
- **Fail closed:** shielded spends and swaps need `>= 2` live RPC legs with distinct operators and distinct registrable domains; with fewer, viewing stays available (an unverified single-RPC read) and the page asks for a second endpoint. Tokens are `#bearer=` fragments sent as headers, never query strings; `http://` endpoints are refused.
- **Integrity:** every script and stylesheet has SRI; the Worker script and its imports are pre-verified with SRI before `new Worker()`; the Worker fetches the `.wasm` with SRI and checks every large artifact (circuit, proving key) against the Ed25519-signed manifest on every load, Cache API hits included; the proving key is also pinned in `parnote-sdk-core`.
- **Storage honesty:** a second tab is read-only (`navigator.locks` plus exclusive OPFS handles); swaps are blocked without persistent storage and in ephemeral contexts (private browsing), and a resumed swap adopts the recovered-party rules because a browser cannot prove its WAL head against rollback. WebKit deletes script-written storage after 7 days without user interaction: the recovery phrase is the only backup.

## Build

```bash
cd web
npm ci
bash scripts/build-wasm.sh
node scripts/build.mjs --pkg build/pkg --pk <transact_pk.ark> --out dist --sign-key <manifest key>
node scripts/license-check.mjs
```

## Tests

```bash
PARNOTE_PROVER_ARTIFACTS=<dir> node --test tests/unit/*.test.mjs
# End-to-end build and local chain (pinned Devnet ELFs as --final programs):
bash scripts/build-wasm.sh --features e2e-local --out build/pkg-e2e
node scripts/build.mjs --pkg build/pkg-e2e --pk <transact_pk.ark> --out dist-e2e --sign-key <manifest key>
PARNOTE_POOL_SO=<pool.so> PARNOTE_ESCROW_SO=<escrow.so> node tests/localnet.mjs &
PARNOTE_E2E_LOCALNET=1 PARNOTE_LIVE=1 npx playwright test
```

The test server (`tests/server.mjs`) applies the production headers; the only test deviation is that the `e2e-local` Worker may also connect to the loopback mock services.
