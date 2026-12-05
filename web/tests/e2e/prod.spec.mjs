// SPDX-License-Identifier: AGPL-3.0-or-later
// The production build (dist/, production headers) in Chromium, Firefox and
// WebKit: strict CSP, Worker confinement, vault, integrity, multi-tab lock,
// WAL durability across reloads, Section 8.1, fail-closed gates, swap UX.
import { test, expect, injectWallet } from "./fixtures.mjs";
import { PASSWORD, PROD, booted, call, callErr, tapWorker } from "./helpers.mjs";

const LIVE = process.env.PARNOTE_LIVE === "1";

async function cspViolations(page) {
  return page.evaluate(() => window.__pwCsp);
}

test("boots under the strict CSP with a verified signed build and Parnote branding", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await booted(page);
  await expect(page.locator("#pill-integrity")).toHaveText(/Build verified \(\d+ files\)/);
  await expect(page.locator("#pill-worker")).toHaveText("Keys in Worker");
  await expect(page.locator("#network-badge")).toBeVisible();
  await expect(page.locator("#network-badge")).toHaveText("DEVNET");
  await expect(page.locator(".nav a").first()).toHaveText("Home");
  await expect(page.locator(".nav a").first()).toHaveAttribute("href", "https://parnote.org/");
  await expect(page.locator(".nav a").nth(1)).toHaveText("GitHub");
  expect(await page.title()).toContain("Parnote");
  expect(await page.content()).not.toContain("Parnote Protocol");
  // Every script and stylesheet carries SRI; no inline script or style.
  const assets = await page.evaluate(() => [...document.querySelectorAll("script, link[rel=stylesheet]")].map((e) => ({ i: e.integrity, inline: e.tagName === "SCRIPT" && !e.src })));
  expect(assets.length).toBe(3);
  for (const a of assets) {
    expect(a.inline).toBe(false);
    expect(a.i).toMatch(/^sha384-/);
  }
  expect(await page.evaluate(() => document.querySelectorAll("[style]").length)).toBe(0);
  // Trusted Types are enforced: a raw HTML sink throws.
  const ttBlocked = await page.evaluate(() => {
    if (!window.trustedTypes) return "unsupported";
    try {
      document.createElement("div").innerHTML = "<b>x</b>";
      return "allowed";
    } catch (_) {
      return "blocked";
    }
  });
  expect(["blocked", "unsupported"]).toContain(ttBlocked);
  // A new inline script is refused by the CSP.
  const inlineRan = await page.evaluate(() => {
    window.__inline = false;
    const s = document.createElement("script");
    try {
      s.textContent = "window.__inline = true";
    } catch (_) {
      return "tt-blocked";
    }
    document.head.append(s);
    return window.__inline ? "ran" : "blocked";
  });
  expect(inlineRan).not.toBe("ran");
  expect((await cspViolations(page)).filter((v) => !v.includes("script-src") && !v.includes("trusted-types"))).toEqual([]);
  expect(errors).toEqual([]);
  const s = await call(page, "status");
  expect(s.features).toBe("none");
  expect(s.profile.pool.program_id).toBe("DSRza3fXMUFMJZawn58Pq6rb97QoHMFczMj9s96CMfha");
  expect(s.profile.escrow.program_id).toBe("4fNuwwzj4g5uZeQYKbo3YhExmaJ9kGC9ts2rywifBj7Q");
  expect(s.profile.oracle_root_pubkey).toBe("Dbwbot2XH6J9JDhvgBZT7iJsxxMupQj1Dq5g7qHiD1zp");
});

test("vault: secrets stay in the Worker, exports need the password, nothing in web storage", async ({ page }) => {
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  const address = await page.locator("#w-address").textContent();
  expect(address).toMatch(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
  // Inputs are cleared after hand-off.
  expect(await page.inputValue("#new-pass")).toBe("");
  // Wrong password: no export.
  await page.fill("#export-pass", "wrong password!!");
  await page.click("#export-phrase-btn");
  await expect(page.locator("#status-line")).toContainText("REAUTH_FAILED");
  await expect(page.locator("#export-out")).toBeHidden();
  // Before any export, no Worker message carries 24 BIP-39-like words.
  const wordsRe = /(\b[a-z]{3,8}\b ){23}\b[a-z]{3,8}\b/;
  const before = await page.evaluate(() => window.__pwMessages.join("\n"));
  expect(wordsRe.test(before)).toBe(false);
  await page.fill("#export-pass", PASSWORD);
  await page.click("#export-phrase-btn");
  await expect(page.locator("#export-out")).toBeVisible();
  const phrase = (await page.locator("#export-out").textContent()).trim();
  expect(phrase.split(" ").length).toBe(24);
  // The phrase crossed the boundary exactly once: in the export reply.
  const msgs = await page.evaluate(() => window.__pwMessages);
  expect(msgs.filter((m) => m.includes(phrase.split(" ").slice(0, 6).join(" "))).length).toBe(1);
  // Nothing secret in localStorage / sessionStorage (only the theme choice).
  const storage = await page.evaluate(() => ({ local: Object.keys(localStorage), session: Object.keys(sessionStorage) }));
  expect(storage.session).toEqual([]);
  expect(storage.local.every((k) => k === "parnote-theme")).toBe(true);
  // The IndexedDB vault holds only ciphertext and a non-extractable key.
  const vault = await page.evaluate(
    () =>
      new Promise((resolve) => {
        const rq = indexedDB.open("parnote-wallet");
        rq.onsuccess = () => {
          const db = rq.result;
          const tx = db.transaction(["vault", "meta"]);
          const v = tx.objectStore("vault").get("main");
          const k = tx.objectStore("meta").get("device-key");
          tx.oncomplete = () => {
            const ct = v.result.ct;
            resolve({ ctLen: ct.byteLength, text: new TextDecoder("latin1").decode(ct), extractable: k.result.extractable, algo: k.result.algorithm.name });
          };
        };
      }),
  );
  expect(vault.extractable).toBe(false);
  expect(vault.algo).toBe("AES-GCM");
  expect(vault.ctLen).toBeGreaterThan(64);
  expect(vault.text).not.toContain(phrase.split(" ")[0] + " " + phrase.split(" ")[1]);
  // Lock, wrong password, unlock.
  await page.click("#lock-btn");
  await expect(page.locator("#wallet-locked")).toBeVisible();
  await page.fill("#unlock-pass", "nope nope nope");
  await page.click("#unlock-btn");
  await expect(page.locator("#status-line")).toContainText("UNLOCK_FAILED");
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  await expect(page.locator("#w-address")).toHaveText(address);
});

test("auto-lock after inactivity drops the keys", async ({ page }) => {
  await booted(page, `${PROD}?autolock=5`);
  await call(page, "create", { password: PASSWORD });
  expect((await call(page, "status")).unlocked).toBe(true);
  await page.waitForTimeout(7500);
  const s = await call(page, "status");
  expect(s.unlocked).toBe(false);
  expect(await callErr(page, "export-phrase", { password: PASSWORD })).toContain("LOCKED");
  expect((await page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"locked"')))).join()).toContain("inactivity");
});

test("multi-tab: a second tab is read-only", async ({ page, context }) => {
  await booted(page);
  expect((await call(page, "status")).writer).toBe(true);
  const second = await context.newPage();
  await tapWorker(second);
  await booted(second);
  await expect(second.locator("#pill-tab")).toHaveText("Read-only tab");
  await expect(second.locator("#create-btn")).toBeDisabled();
  expect((await call(second, "status")).writer).toBe(false);
  expect(await callErr(second, "create", { password: PASSWORD })).toContain("READ_ONLY");
  expect(await callErr(second, "wal-probe", { swapId: "ab", write: "x" })).toContain("READ_ONLY");
  // Closing the writer tab releases the lock for the next tab.
  await page.close();
  const third = await context.newPage();
  await tapWorker(third);
  await booted(third);
  await expect.poll(async () => (await call(third, "status")).writer, { timeout: 15000 }).toBe(true);
});

test("tab-reload resume: the swap WAL survives a reload, the keys do not", async ({ page }) => {
  await booted(page);
  await call(page, "create", { password: PASSWORD });
  const id = "00ab".repeat(16);
  expect((await call(page, "wal-probe", { swapId: id, write: "NEGOTIATED|" })).contents).toBe("NEGOTIATED|");
  expect((await call(page, "wal-probe", { swapId: id, write: "SECRET_BROADCAST|" })).contents).toBe("NEGOTIATED|SECRET_BROADCAST|");
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  const s = await call(page, "status");
  expect(s.unlocked).toBe(false);
  expect((await call(page, "vault-status")).exists).toBe(true);
  expect((await call(page, "wal-probe", { swapId: id })).contents).toBe("NEGOTIATED|SECRET_BROADCAST|");
  await call(page, "unlock", { password: PASSWORD });
  expect((await call(page, "status")).unlocked).toBe(true);
});

test("IndexedDB and OPFS wipe, then seed-only recovery restores the same keys", async ({ page }) => {
  await booted(page);
  const w = await call(page, "create", { password: PASSWORD });
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  await call(page, "wipe-local");
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  expect((await call(page, "vault-status")).exists).toBe(false);
  const r = await call(page, "restore", { phrase, password: `${PASSWORD} 2` });
  expect(r.solana_address).toBe(w.solana_address);
  expect((await call(page, "export-phrase", { password: `${PASSWORD} 2` })).phrase).toBe(phrase);
});

test("integrity: tampered manifest and tampered cached circuit are refused", async ({ page, request }) => {
  await booted(page);
  // A tampered Cache API entry is discarded and fetched again.
  await page.evaluate(async () => {
    const c = await caches.open("parnote-artifacts-v1");
    for (const req of await c.keys()) if (req.url.includes("circuit/transact.wasm")) await c.put(req, new Response(new Uint8Array(1000)));
  });
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  expect((await page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"integrity"')))).length).toBe(1);
  // A tampered manifest fails closed.
  await request.post(`${PROD}__test/tamper?target=manifest`);
  try {
    await page.reload();
    await page.waitForFunction(() => /failed/.test(document.getElementById("pill-integrity").textContent));
    await expect(page.locator("#status-line")).toContainText("MANIFEST");
  } finally {
    await request.post(`${PROD}__test/tamper`);
  }
});

test("integrity: a tampered page script is blocked by SRI", async ({ page, request }) => {
  await request.post(`${PROD}__test/tamper?target=app`);
  try {
    await page.goto(PROD);
    await page.waitForTimeout(3000);
    await expect(page.locator("#pill-integrity")).toHaveText("Verifying build");
    expect(await page.evaluate(() => window.__pwWorker === undefined)).toBe(true);
  } finally {
    await request.post(`${PROD}__test/tamper`);
  }
});

test("Section 8.1: deterministic wallet + passphrase derives a root; passphrase is enforced", async ({ page }) => {
  await injectWallet(page, "ok");
  await booted(page);
  await expect(page.locator("#ext-wallets option")).toHaveText("Test Wallet");
  await page.fill("#new-pass", PASSWORD);
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("PASSPHRASE_REQUIRED");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-kind")).toContainText("Section 8.1");
  const mw = await page.evaluate(() => window.__mockWallet);
  expect(mw.signMessageCalls).toBe(4);
  expect(mw.signAndSendCalls).toBe(0);
  expect(await callErr(page, "export-phrase", { password: PASSWORD })).toContain("NO_PHRASE");
  // The signed message names the wallet, Devnet and the pinned pool.
  const { message } = await call(page, "external-message", { wallet: mw.address });
  const text = new TextDecoder().decode(new Uint8Array(message));
  expect(text).toContain(`Wallet: ${mw.address}`);
  expect(text).toContain("Network: devnet");
  expect(text).toContain("Pool: DSRza3fXMUFMJZawn58Pq6rb97QoHMFczMj9s96CMfha");
});

test("Section 8.1: divergent signatures are refused", async ({ page }) => {
  await injectWallet(page, "random");
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText(/NON_DETERMINISTIC|BAD_SIGNATURE/);
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("Section 8.1: an off-chain envelope signer falls back to a local seed", async ({ page }) => {
  await injectWallet(page, "envelope");
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("OFFCHAIN_ENVELOPE");
  await expect(page.locator("#status-line")).toContainText("local recovery phrase");
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("swap UX: memo default on, non-ZPH assets disabled, closed-tab warning, swaps blocked with reasons", async ({ page }) => {
  await booted(page);
  await expect(page.locator("#memo-toggle")).toBeChecked();
  expect((await call(page, "memo-default")).include_oracle_memo).toBe(true);
  for (const v of ["ZSD", "ZRS", "ZYS"]) await expect(page.locator(`#swap-asset option[value=${v}]`)).toBeDisabled();
  await expect(page.locator("#swap")).toContainText("A closed tab cannot claim or refund");
  await expect(page.locator("#swap")).toContainText("t2");
  await expect(page.locator("#swap-btn")).toBeDisabled();
  const { blockers } = await call(page, "swap-blockers");
  expect(blockers.join("\n")).toContain("Zephyr WASM wallet layer");
  expect(blockers.join("\n")).toContain("persistent storage");
  // The ADR-005 claim-memo omission rule.
  expect((await call(page, "claim-memo-allowed", { now: 1000, tcd: 2000, resign: false })).allowed).toBe(true);
  expect((await call(page, "claim-memo-allowed", { now: 1101, tcd: 2000, resign: false })).allowed).toBe(false);
  expect((await call(page, "claim-memo-allowed", { now: 0, tcd: 2000, resign: true })).allowed).toBe(false);
});

test("an ephemeral (private) context blocks swaps with an explanation", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await tapWorker(page);
  await booted(page);
  const s = await call(page, "status");
  const { blockers } = await call(page, "swap-blockers");
  if (!s.opfs) {
    expect(s.ephemeral_reason).toContain("ephemeral");
    expect(blockers.join("\n")).toContain("storage is ephemeral");
  } else {
    expect(blockers.join("\n")).toContain("persistent storage");
  }
  await ctx.close();
});

test("fail closed with the default Devnet legs when the gateway has no token (live, read-only)", async ({ page }) => {
  test.skip(!LIVE, "set PARNOTE_LIVE=1 for checks against the public Devnet endpoints");
  await booted(page);
  await call(page, "create", { password: PASSWORD });
  const r = await call(page, "probe");
  const gw = r.endpoints.find((e) => e.url.startsWith("https://sol-dev.parnote.org"));
  expect(gw.live).toBe(false);
  expect(r.gate.swaps_allowed).toBe(false);
  expect(r.gate.shielded_spends_allowed).toBe(false);
  await expect(page.locator("#quorum-alert")).toContainText("second RPC endpoint");
  await expect(page.locator("#shield-btn")).toBeDisabled();
  expect(await callErr(page, "connect")).toMatch(/CONNECT|quorum|operator/i);
  expect(await callErr(page, "shield", { lamports: 1000 })).toContain("NOT_CONNECTED");
  // Viewing stays usable: an unverified single-RPC balance read.
  const b = await call(page, "balances");
  expect(b.view_only).toBe(true);
});

test("oracle: the live Devnet snapshot verifies in the Worker and non-OK statuses are prominent (live)", async ({ page }) => {
  test.skip(!LIVE, "set PARNOTE_LIVE=1 for checks against the public Devnet endpoints");
  await booted(page);
  await page.click("#oracle-btn");
  await expect(page.locator("#oracle-meta")).toContainText("Sequence");
  const v = await call(page, "oracle");
  expect(v.verified).toBe(true);
  if (v.alerts.length) {
    await expect(page.locator("#oracle-alert")).toBeVisible();
    await expect(page.locator("#oracle-alert")).toContainText("Non-OK status");
  }
  expect((await cspViolations(page)).length).toBe(0);
});
