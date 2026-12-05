// SPDX-License-Identifier: AGPL-3.0-or-later
// Every test gets a fresh persistent browser profile (WebKit grants OPFS
// only to persistent contexts; ephemeral contexts are tested on purpose).
import { test as base, chromium, firefox, webkit } from "@playwright/test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tapWorker } from "./helpers.mjs";

const engines = { chromium, firefox, webkit };

export const test = base.extend({
  context: async ({ browserName }, use) => {
    const dir = mkdtempSync(join(tmpdir(), `parnote-pw-${browserName}-`));
    const ctx = await engines[browserName].launchPersistentContext(dir, {});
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
 *  "ok" (deterministic), "random" (second signature differs), "envelope"
 *  (signs inside the Solana off-chain message envelope). Counts every
 *  signAndSendTransaction call (the wallet must never be asked to send). */
export async function injectWallet(page, mode = "ok") {
  await page.addInitScript((m) => {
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
    const account = async () => {
      const { pub } = await ready;
      return { address: b58(pub), publicKey: pub, chains: ["solana:devnet"], features: ["solana:signMessage", "solana:signTransaction"] };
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
  }, mode);
}
