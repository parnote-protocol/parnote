// SPDX-License-Identifier: AGPL-3.0-or-later
// Every test gets a fresh persistent browser profile (WebKit grants OPFS
// only to persistent contexts; ephemeral contexts are tested on purpose).
// Unless PARNOTE_LIVE=1, every non-loopback request (page or Worker: the
// default Leg 2 api.devnet.solana.com, the Devnet services) is aborted in
// the browser and recorded, so the suite never reaches a live endpoint.
import { test as base, chromium, firefox, webkit } from "@playwright/test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tapWorker } from "./helpers.mjs";

const engines = { chromium, firefox, webkit };
const LIVE = process.env.PARNOTE_LIVE === "1";
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** Aborts (and records in `ctx.blockedHosts`) every request to a
 *  non-loopback host, page and Worker alike; a no-op with PARNOTE_LIVE=1. */
export async function guardNetwork(ctx) {
  ctx.blockedHosts = [];
  if (LIVE) return;
  await ctx.route(
    (u) => /^(https?|wss?):$/.test(u.protocol) && !LOOPBACK.has(u.hostname),
    (route) => {
      ctx.blockedHosts.push(new URL(route.request().url()).hostname);
      return route.abort("blockedbyclient");
    },
  );
}

/** A second, fresh persistent profile of the same engine (its own
 *  IndexedDB, OPFS and WebCrypto device key), network-guarded and tapped. */
export async function freshProfile(browserName) {
  const dir = mkdtempSync(join(tmpdir(), `parnote-pw-${browserName}-b-`));
  const ctx = await engines[browserName].launchPersistentContext(dir, { acceptDownloads: true });
  await guardNetwork(ctx);
  const page = ctx.pages()[0] || (await ctx.newPage());
  await tapWorker(page);
  return {
    ctx,
    page,
    close: async () => {
      await ctx.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

export const test = base.extend({
  context: async ({ browserName }, use) => {
    const dir = mkdtempSync(join(tmpdir(), `parnote-pw-${browserName}-`));
    const ctx = await engines[browserName].launchPersistentContext(dir, { acceptDownloads: true });
    await guardNetwork(ctx);
    await use(ctx);
    await ctx.close();
    rmSync(dir, { recursive: true, force: true });
  },
  page: async ({ context }, use) => {
    const page = context.pages()[0] || (await context.newPage());
    await tapWorker(page);
    await use(page);
  },
});
export { expect } from "@playwright/test";

/** Injects a Wallet Standard wallet backed by a WebCrypto Ed25519 key. Modes:
 *  "ok" (deterministic), "random" (second signature tampered, so invalid),
 *  "envelope" (signs inside the Solana off-chain message envelope),
 *  "fixture" (a randomized-nonce signer: returns the two individually valid
 *  but distinct signatures of `fixture` for its fixed wallet), "nochain"
 *  (an account without Solana chains). Counts every signMessage and
 *  signAndSendTransaction call (the wallet must never be asked to send). */
export async function injectWallet(page, mode = "ok", fixture = null) {
  await page.addInitScript(([m, fx]) => {
    const ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const b58 = (bytes) => {
      let n = 0n;
      for (const b of bytes) n = (n << 8n) | BigInt(b);
      let s = "";
      while (n > 0n) {
        s = ALPHA[Number(n % 58n)] + s;
        n /= 58n;
      }
      for (const b of bytes) {
        if (b !== 0) break;
        s = `1${s}`;
      }
      return s;
    };
    window.__mockWallet = { mode: m, signMessageCalls: 0, signTransactionCalls: 0, signAndSendCalls: 0, address: null };
    const ready = (async () => {
      const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
      window.__mockWallet.address = b58(pub);
      return { kp, pub };
    })();
    const sign = async (bytes) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, (await ready).kp.privateKey, bytes));
    const hex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
    const account = async () => {
      const { pub } = await ready;
      if (m === "fixture") {
        window.__mockWallet.address = fx.wallet;
        return { address: fx.wallet, publicKey: new Uint8Array(32), chains: ["solana:devnet"], features: ["solana:signMessage"] };
      }
      const chains = m === "nochain" ? ["bitcoin:mainnet"] : ["solana:devnet"];
      return { address: b58(pub), publicKey: pub, chains, features: ["solana:signMessage", "solana:signTransaction"] };
    };
    const wallet = {
      version: "1.0.0",
      name: "Test Wallet",
      icon: "data:image/svg+xml;base64,PHN2Zy8+",
      chains: ["solana:devnet"],
      get accounts() {
        return [];
      },
      features: {
        "standard:connect": { version: "1.0.0", connect: async () => ({ accounts: [await account()] }) },
        "solana:signMessage": {
          version: "1.0.0",
          signMessage: async ({ message }) => {
            const w = window.__mockWallet;
            w.signMessageCalls++;
            let bytes = message;
            if (w.mode === "envelope") {
              const head = new Uint8Array([0xff, ...new TextEncoder().encode("solana offchain"), 0, 1, message.length & 0xff, message.length >> 8]);
              bytes = new Uint8Array([...head, ...message]);
            }
            if (w.mode === "fixture") {
              return [{ signedMessage: message, signature: hex(w.signMessageCalls % 2 === 1 ? fx.sig1_hex : fx.sig2_hex) }];
            }
            let signature = await sign(bytes);
            if (w.mode === "random" && w.signMessageCalls % 2 === 0) {
              signature = signature.slice();
              signature[5] ^= 0x40;
            }
            return [{ signedMessage: message, signature }];
          },
        },
        "solana:signTransaction": {
          version: "1.0.0",
          signTransaction: async ({ transaction }) => {
            window.__mockWallet.signTransactionCalls++;
            const msg = transaction.slice(65);
            const out = transaction.slice();
            out.set(await sign(msg), 1);
            return [{ signedTransaction: out }];
          },
        },
        "solana:signAndSendTransaction": {
          version: "1.0.0",
          signAndSendTransaction: async () => {
            window.__mockWallet.signAndSendCalls++;
            throw new Error("the Parnote wallet must never call signAndSendTransaction");
          },
        },
      },
    };
    const register = (api) => api.register(wallet);
    window.addEventListener("wallet-standard:app-ready", (ev) => register(ev.detail));
    window.dispatchEvent(new CustomEvent("wallet-standard:register-wallet", { detail: register }));
  }, [mode, fixture]);
}
