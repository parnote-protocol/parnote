// SPDX-License-Identifier: AGPL-3.0-or-later
// The production build (dist/, production headers) in Chromium, Firefox and
// WebKit: strict CSP, Worker confinement, vault and overwrite guard,
// integrity, multi-tab lock, no test operations, Section 8.1, fail-closed
// gates, swap UX. Tests that need the harness-only Worker operations run
// against the e2e-local build (harness.spec.mjs).
import { readFileSync } from "node:fs";
import { test, expect, freshProfile, guardNetwork, injectWallet } from "./fixtures.mjs";
import { PASSWORD, PROD, booted, call, callErr, mode, tab, tapWorker } from "./helpers.mjs";

const NONDET = JSON.parse(readFileSync(new URL("../../../sdk/parnote-sdk-wasm/tests/fixtures/s81_nondeterministic_signer.json", import.meta.url), "utf8"));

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
  // The published .wasm pins the Devnet manifest key and features "none".
  expect(s.profile.build_features).toBe("none");
  expect(s.profile.manifest_signer_pubkey).toBe("2sqrNxSPxWFDpkTadTzKjLYgYgB7g87vDBn9Tqcf1waM");
  expect(typeof s.idb_strict).toBe("boolean");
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
  await tab(page, "settings");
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

test("auto-lock after inactivity drops the keys (set after unlock)", async ({ page }) => {
  await booted(page);
  await call(page, "create", { password: PASSWORD });
  expect((await call(page, "set-autolock", { seconds: 5 })).seconds).toBe(5);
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
  expect(await callErr(second, "add-endpoint", { url: "https://rpc.example.org", operator_id: "example" })).toContain("READ_ONLY");
  // Closing the writer tab releases the lock for the next tab.
  await page.close();
  const third = await context.newPage();
  await tapWorker(third);
  await booted(third);
  await expect.poll(async () => (await call(third, "status")).writer, { timeout: 15000 }).toBe(true);
});

test("production Worker: no test operations, no ?autolock= stretch, auto-lock only after unlock", async ({ page }) => {
  await booted(page, `${PROD}?autolock=3600`);
  const s = await call(page, "status");
  expect(s.features).toBe("none");
  expect(s.auto_lock_s).toBe(300);
  for (const op of ["wal-probe", "oracle-raw", "lock-verdict", "wipe-local", "test-busy", "test-secret-in-flight", "test-opfs-names"]) {
    expect(await callErr(page, op, { swapId: "ab", write: "x", raw: "{}" })).toContain("UNKNOWN_OP");
  }
  expect(await callErr(page, "set-autolock", { seconds: 3600 })).toContain("LOCKED");
  await call(page, "create", { password: PASSWORD });
  expect((await call(page, "set-autolock", { seconds: 3600 })).seconds).toBe(3600);
  expect((await call(page, "set-autolock", { seconds: 99999 })).seconds).toBe(3600);
  expect((await call(page, "set-autolock", { seconds: 1 })).seconds).toBe(5);
  // A published Worker writes no swap log and no probe log on its own.
  const names = await page.evaluate(async () => {
    const out = [];
    for await (const n of (await navigator.storage.getDirectory()).keys()) out.push(n);
    return out;
  });
  expect(names.filter((n) => /^(wal|probe)-/.test(n))).toEqual([]);
});

test("vault overwrite: refused without explicit confirmation, behind Replace wallet in the UI", async ({ page }) => {
  await injectWallet(page, "ok");
  await booted(page);
  // No vault yet: the create and restore frames are shown directly.
  await expect(page.locator("#wallet-new")).toBeVisible();
  await expect(page.locator("#replace-frame")).toBeHidden();
  const first = await call(page, "create", { password: PASSWORD });
  // The Worker refuses every silent overwrite.
  expect(await callErr(page, "create", { password: PASSWORD })).toContain("VAULT_EXISTS");
  expect(await callErr(page, "create", { password: PASSWORD, confirmOverwrite: "yes" })).toContain("VAULT_EXISTS");
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  expect(await callErr(page, "restore", { phrase, password: PASSWORD })).toContain("VAULT_EXISTS");
  expect(await callErr(page, "external-finish", { wallet: "11111111111111111111111111111111", sig1: [], sig2: [], password: PASSWORD })).toContain("VAULT_EXISTS");
  expect((await call(page, "status")).wallet.solana_address).toBe(first.solana_address);
  // UI: after a reload the frames are hidden behind "Replace wallet...".
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  await expect(page.locator("#replace-frame")).toBeVisible();
  await expect(page.locator("#wallet-new")).toBeHidden();
  await expect(page.locator("#create-btn")).toBeHidden();
  await page.click("#replace-toggle");
  await expect(page.locator("#wallet-new")).toBeVisible();
  await expect(page.locator("#replace-ack")).not.toBeChecked();
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#status-line")).toContainText("VAULT_EXISTS");
  // Deriving from a wallet is refused before any signature is requested.
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("VAULT_EXISTS");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(0);
  // With the acknowledgement, the replacement goes through.
  await page.check("#replace-ack");
  await mode(page, "create");
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  const second = (await page.locator("#w-address").textContent()).trim();
  expect(second).not.toBe(first.solana_address);
});

test("stale wallet data never bleeds across lock and wallet switches", async ({ page }) => {
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  // Simulate values from a connected session of this wallet.
  await page.evaluate(() => {
    for (const id of ["w-shielded", "b-public", "b-shielded", "b-notes", "b-sync"]) document.getElementById(id).textContent = `stale ${id}`;
  });
  await page.click("#lock-btn");
  await expect(page.locator("#wallet-locked")).toBeVisible();
  for (const id of ["b-public", "b-shielded", "b-notes", "b-sync"]) await expect(page.locator(`#${id}`)).toHaveText("-");
  await expect(page.locator("#w-shielded")).toHaveText("connect first");
});

test("amounts cross into Rust as exact u64 strings", async ({ page }) => {
  await booted(page);
  await call(page, "create", { password: PASSWORD });
  for (const bad of ["1e21", "-1", "1.5", "01", 9007199254740993, 1e21, "18446744073709551616"]) {
    expect(await callErr(page, "shield", { lamports: bad })).toMatch(/AMOUNT|NOT_CONNECTED/);
  }
  expect(await callErr(page, "shield", { lamports: "1e21" })).toContain("AMOUNT");
  // 2^53 + 1 lamports is compared exactly against the Devnet cap.
  const p = { direction: 1, t0_offset: 3600, claim_window: 1800, t2_offset: 259200 };
  expect((await call(page, "swap-plan", { profile: p, payout_lamports: "1000000000" })).cap_ok).toBe(true);
  expect((await call(page, "swap-plan", { profile: p, payout_lamports: "1000000001" })).cap_ok).toBe(false);
  expect((await call(page, "swap-plan", { profile: p, payout_lamports: "9007199254740993" })).cap_ok).toBe(false);
});

test("IndexedDB and OPFS wiped from outside, then seed-only recovery restores the same keys", async ({ page }) => {
  await booted(page);
  const w = await call(page, "create", { password: PASSWORD });
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  // The published Worker has no wipe operation: the harness deletes the
  // origin's storage itself, as clearing site data would.
  await call(page, "lock");
  await page.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const rq = indexedDB.deleteDatabase("parnote-wallet");
        rq.onsuccess = () => resolve();
        rq.onerror = () => reject(rq.error);
        rq.onblocked = () => reject(new Error("blocked"));
      }),
  );
  await page.evaluate(async () => {
    const dir = await navigator.storage.getDirectory();
    for await (const n of dir.keys()) await dir.removeEntry(n).catch(() => {});
  });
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
  await mode(page, "external");
  await expect(page.locator("#ext-wallets option")).toHaveText("Test Wallet");
  // Every local check runs before the wallet is asked to sign anything.
  await page.fill("#new-pass", PASSWORD);
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("PASSPHRASE_REQUIRED");
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase, typo");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("PASSPHRASE_MISMATCH");
  await page.fill("#new-pass", "short");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("PASSWORD");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(0);
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-kind")).toContainText("Section 8.1");
  expect(await page.inputValue("#ext-pass2")).toBe("");
  const mw = await page.evaluate(() => window.__mockWallet);
  expect(mw.signMessageCalls).toBe(2);
  expect(mw.signAndSendCalls).toBe(0);
  expect(await callErr(page, "export-phrase", { password: PASSWORD })).toContain("NO_PHRASE");
  // The signed message names the wallet, Devnet and the pinned pool.
  const { message } = await call(page, "external-message", { wallet: mw.address });
  const text = new TextDecoder().decode(new Uint8Array(message));
  expect(text).toContain(`Wallet: ${mw.address}`);
  expect(text).toContain("Network: devnet");
  expect(text).toContain("Pool: DSRza3fXMUFMJZawn58Pq6rb97QoHMFczMj9s96CMfha");
});

test("Section 8.1: a tampered second signature is refused as BAD_SIGNATURE", async ({ page }) => {
  await injectWallet(page, "random");
  await booted(page);
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("BAD_SIGNATURE");
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("Section 8.1: two individually valid but distinct signatures are refused as exactly NON_DETERMINISTIC", async ({ page }) => {
  await injectWallet(page, "fixture", NONDET);
  await booted(page);
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toHaveText(/^NON_DETERMINISTIC: /);
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(2);
  expect((await call(page, "status")).unlocked).toBe(false);
  // The same pair straight to the Worker: the exact code, nothing else.
  const hex = (h) => h.match(/../g).map((x) => parseInt(x, 16));
  const e = await callErr(page, "external-finish", {
    wallet: NONDET.wallet,
    sig1: hex(NONDET.sig1_hex),
    sig2: hex(NONDET.sig2_hex),
    passphrase: "my derivation passphrase",
    password: PASSWORD,
  });
  expect(e).toMatch(/^NON_DETERMINISTIC: /);
  // Either signature alone, twice, is a deterministic setup and succeeds.
  const ok = await call(page, "external-finish", {
    wallet: NONDET.wallet,
    sig1: hex(NONDET.sig1_hex),
    sig2: hex(NONDET.sig1_hex),
    passphrase: "my derivation passphrase",
    password: PASSWORD,
  });
  expect(ok.kind).toBe("external");
});

test("Section 8.1: an account without Solana chains is refused before signing", async ({ page }) => {
  await injectWallet(page, "nochain");
  await booted(page);
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("WRONG_CHAIN");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(0);
});

test("Section 8.1: an off-chain envelope signer falls back to a local seed", async ({ page }) => {
  await injectWallet(page, "envelope");
  await booted(page);
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#status-line")).toContainText("OFFCHAIN_ENVELOPE");
  await expect(page.locator("#status-line")).toContainText("local recovery phrase");
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("swap UX: memo default on, all four Zephyr assets selectable, closed-tab warning, swaps blocked with reasons", async ({ page }) => {
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await tab(page, "swap");
  await expect(page.locator("#swap")).toBeVisible();
  await expect(page.locator("#memo-toggle")).toBeChecked();
  expect((await call(page, "memo-default")).include_oracle_memo).toBe(true);
  for (const v of ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]) await expect(page.locator(`#swap-asset option[value="${v}"]`)).toBeEnabled();
  expect(await page.locator("#swap-asset option").count()).toBe(4);
  expect((await call(page, "swap-assets")).assets).toEqual(["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
  await expect(page.locator("#swap")).toContainText("A closed tab cannot claim or refund");
  await expect(page.locator("#swap")).toContainText("t2");
  await expect(page.locator("#swap-btn")).toBeDisabled();
  const { blockers } = await call(page, "swap-blockers");
  expect(blockers.join("\n")).toContain("Zephyr WASM wallet layer");
  expect(blockers.join("\n")).toContain("persistent storage");
  if (!(await call(page, "status")).idb_strict) expect(blockers.join("\n")).toContain("strict durability");
  // The ADR-005 claim-memo omission rule.
  expect((await call(page, "claim-memo-allowed", { now: 1000, tcd: 2000, resign: false })).allowed).toBe(true);
  expect((await call(page, "claim-memo-allowed", { now: 1101, tcd: 2000, resign: false })).allowed).toBe(false);
  expect((await call(page, "claim-memo-allowed", { now: 0, tcd: 2000, resign: true })).allowed).toBe(false);
});

test("an ephemeral (private) context blocks swaps with an explanation", async ({ browser }) => {
  const ctx = await browser.newContext();
  await guardNetwork(ctx);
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
  const gw = r.endpoints.find((e) => e.operator_id === "parnote-devnet");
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
  expect(b.public_lamports === null || /^\d+$/.test(b.public_lamports)).toBe(true);
});

test("oracle: the live Devnet snapshot verifies in the Worker and non-OK statuses are prominent (live)", async ({ page }) => {
  test.skip(!LIVE, "set PARNOTE_LIVE=1 for checks against the public Devnet endpoints");
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await tab(page, "settings");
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

// --------------------------------------- encrypted wallet file (Checkpoint 1)

const KAT = JSON.parse(readFileSync(new URL("../../../sdk/parnote-sdk-wasm/tests/fixtures/wallet_file_v1_kat.json", import.meta.url), "utf8"));
const WORDS_RE = /(\b[a-z]{3,8}\b ){23}\b[a-z]{3,8}\b/;

/** The stored wallet, byte for byte: the IndexedDB vault record, the device
 *  key's presence and kind, the endpoint record, and the OPFS file names. */
async function storageSnapshot(page) {
  return page.evaluate(async () => {
    const hex = (b) => (b ? [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("") : null);
    const db = await new Promise((resolve, reject) => {
      const rq = indexedDB.open("parnote-wallet");
      rq.onsuccess = () => resolve(rq.result);
      rq.onerror = () => reject(rq.error);
    });
    const out = await new Promise((resolve) => {
      const tx = db.transaction(["vault", "meta"]);
      const v = tx.objectStore("vault").get("main");
      const e = tx.objectStore("vault").get("endpoints");
      const k = tx.objectStore("meta").get("device-key");
      tx.oncomplete = () =>
        resolve({
          vault: v.result ? { iv: hex(v.result.iv), ct: hex(v.result.ct) } : null,
          endpoints: e.result ? hex(e.result.ct) : null,
          key: k.result ? { extractable: k.result.extractable, algo: k.result.algorithm.name } : null,
        });
    });
    db.close();
    const names = [];
    for await (const n of (await navigator.storage.getDirectory()).keys()) names.push(n);
    return { ...out, opfs: names.sort() };
  });
}

/** Calls import-file with bytes given as base64 (built inside the page). */
async function importBytes(page, b64, password, confirmOverwrite) {
  return page.evaluate(
    ([b, pw, c]) => {
      const bytes = Uint8Array.from(atob(b), (ch) => ch.charCodeAt(0));
      return window.__pwCall("import-file", { file: bytes.buffer, password: pw, confirmOverwrite: c }).then(
        (r) => ({ ok: r }),
        (e) => ({ err: e.message }),
      );
    },
    [b64, password, confirmOverwrite],
  );
}

function withHeader(fileText, edit) {
  const f = JSON.parse(fileText);
  const h = edit(Buffer.from(f.header_b64, "base64").toString("utf8"));
  return JSON.stringify({ header_b64: Buffer.from(h, "utf8").toString("base64"), ciphertext_b64: f.ciphertext_b64 });
}

test("wallet file: encrypted export (ciphertext only), then import into a fresh browser profile restores the same wallet", async ({ page, browserName }) => {
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  const address = (await page.locator("#w-address").textContent()).trim();
  await tab(page, "settings");
  await expect(page.locator("#export-file-btn")).toBeVisible();
  await expect(page.locator("#backup-file-warn")).toContainText("protected only by this password");
  // A wrong password downloads nothing.
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.fill("#export-pass", "wrong password!!");
  await page.click("#export-file-btn");
  await expect(page.locator("#status-line")).toContainText("REAUTH_FAILED");
  expect(downloads).toBe(0);
  await page.fill("#export-pass", PASSWORD);
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#export-file-btn")]);
  expect(await page.inputValue("#export-pass")).toBe("");
  expect(dl.suggestedFilename()).toBe(`parnote-wallet-devnet-${address.slice(0, 4)}${address.slice(-4)}.json`);
  const bytes = readFileSync(await dl.path());
  expect(bytes.length).toBeLessThan(65536);
  const file = JSON.parse(bytes.toString("utf8"));
  expect(Object.keys(file).sort()).toEqual(["ciphertext_b64", "header_b64"]);
  const header = JSON.parse(Buffer.from(file.header_b64, "base64").toString("utf8"));
  expect(header).toEqual({
    address,
    format: "parnote-wallet-v1",
    kdf: { n: 65536, name: "scrypt", p: 1, r: 8, salt_b64: header.kdf.salt_b64 },
    kind: "local",
    network: "devnet",
    nonce_b64: header.nonce_b64,
    version: 1,
  });
  expect(Buffer.from(header.kdf.salt_b64, "base64").length).toBe(32);
  expect(Buffer.from(header.nonce_b64, "base64").length).toBe(12);
  // Only ciphertext crossed the Worker boundary: no 24-word sequence in any
  // Worker message, and nothing in web storage.
  expect(WORDS_RE.test(await page.evaluate(() => window.__pwMessages.join("\n")))).toBe(false);
  const storage = await page.evaluate(() => ({ local: Object.keys(localStorage), session: Object.keys(sessionStorage) }));
  expect(storage.session).toEqual([]);
  expect(storage.local.every((k) => k === "parnote-theme")).toBe(true);
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  expect(bytes.toString("utf8")).not.toContain(phrase.split(" ").slice(0, 2).join(" "));
  const firstVault = (await storageSnapshot(page)).vault;

  // A fresh profile of the same engine: its own WebCrypto device key.
  const b = await freshProfile(browserName);
  try {
    await booted(b.page);
    expect((await call(b.page, "vault-status")).exists).toBe(false);
    await mode(b.page, "import");
    await expect(b.page.locator("#new-pass")).toBeHidden();
    await b.page.setInputFiles("#import-file", { name: dl.suggestedFilename(), mimeType: "application/json", buffer: bytes });
    await b.page.fill("#import-pass", "wrong password!!");
    await b.page.click("#import-btn");
    await expect(b.page.locator("#status-line")).toHaveText("FILE_DECRYPT: Wrong password or damaged file");
    expect((await call(b.page, "vault-status")).exists).toBe(false);
    await b.page.fill("#import-pass", PASSWORD);
    await b.page.click("#import-btn");
    await expect(b.page.locator("#wallet-open")).toBeVisible();
    await expect(b.page.locator("#w-address")).toHaveText(address);
    await expect(b.page.locator("#status-line")).toContainText("Balance and notes reappear after chain sync");
    expect(await b.page.inputValue("#import-pass")).toBe("");
    // The phrase survives (the file carries the inner vault record), and
    // the file password is now this browser's wallet password.
    expect((await call(b.page, "export-phrase", { password: PASSWORD })).phrase).toBe(phrase);
    // Re-wrapped under the new profile's own device key.
    const second = await storageSnapshot(b.page);
    expect(second.key).toEqual({ extractable: false, algo: "AES-GCM" });
    expect(second.vault.ct).not.toBe(firstVault.ct);
    await call(b.page, "lock");
    expect((await call(b.page, "unlock", { password: PASSWORD })).solana_address).toBe(address);
  } finally {
    await b.close();
  }
});

test("wallet file: refused files never touch the stored wallet; replacing it needs the acknowledgement and the verified-address dialog", async ({ page }) => {
  await booted(page);
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  const address = (await page.locator("#w-address").textContent()).trim();
  const own = await page.evaluate((pw) => window.__pwCall("export-file", { password: pw }).then((r) => btoa(String.fromCharCode(...r.file))), PASSWORD);
  const ownText = Buffer.from(own, "base64").toString("utf8");
  const before = await storageSnapshot(page);
  expect(before.vault).not.toBe(null);
  const b64 = (t) => Buffer.from(t, "utf8").toString("base64");
  const f = JSON.parse(ownText);
  const ct = Buffer.from(f.ciphertext_b64, "base64");
  ct[ct.length >> 1] ^= 0x01;
  const cases = [
    ["wrong password", own, "correct horse battery stapler", /^FILE_DECRYPT: FILE_DECRYPT: Wrong password or damaged file$/],
    ["ciphertext bit flip", b64(JSON.stringify({ header_b64: f.header_b64, ciphertext_b64: ct.toString("base64") })), PASSWORD, /^FILE_DECRYPT: FILE_DECRYPT: Wrong password or damaged file$/],
    ["header address substituted", b64(withHeader(ownText, (h) => h.replace(address, KAT.address))), PASSWORD, /^FILE_DECRYPT: FILE_DECRYPT: Wrong password or damaged file$/],
    ["kdf n = 2^30", b64(withHeader(ownText, (h) => h.replace('"n":65536', '"n":1073741824'))), PASSWORD, /^FILE_KDF: FILE_KDF: /],
    ["kdf r = 16", b64(withHeader(ownText, (h) => h.replace('"r":8', '"r":16'))), PASSWORD, /^FILE_KDF: FILE_KDF: /],
    ["version 2", b64(withHeader(ownText, (h) => h.replace('"version":1', '"version":2'))), PASSWORD, /^FILE_UNSUPPORTED: FILE_UNSUPPORTED: /],
    ["external kind", b64(withHeader(ownText, (h) => h.replace('"kind":"local"', '"kind":"external"'))), PASSWORD, /^FILE_UNSUPPORTED: FILE_UNSUPPORTED: /],
    ["unknown header field", b64(withHeader(ownText, (h) => h.replace("{", '{"x":1,'))), PASSWORD, /^FILE_FORMAT: FILE_FORMAT: /],
    ["not JSON", b64("parnote"), PASSWORD, /^FILE_FORMAT: FILE_FORMAT: /],
    ["larger than 64 KiB", b64(ownText.replace("{", `{"pad":"${"x".repeat(66000)}",`)), PASSWORD, /^FILE_TOO_LARGE: FILE_TOO_LARGE: /],
  ];
  for (const [what, bytes, pw, re] of cases) {
    // Confirmed overwrite on purpose: a refused file writes nothing even then.
    const r = await importBytes(page, bytes, pw, true);
    expect(r.err, what).toMatch(re);
    expect(await storageSnapshot(page), what).toEqual(before);
  }
  expect((await call(page, "status")).wallet.solana_address).toBe(address);
  // A valid file of another wallet, unconfirmed: verified address, no write.
  const kat = b64(KAT.file);
  const pending = await importBytes(page, kat, KAT.password, false);
  expect(pending.ok).toEqual({ needs_confirmation: true, address: KAT.address });
  expect(await storageSnapshot(page)).toEqual(before);
  // UI: an oversized file is refused before it is read.
  await page.click("#lock-btn");
  await expect(page.locator("#wallet-locked")).toBeVisible();
  await page.click("#replace-toggle");
  await mode(page, "import");
  await page.setInputFiles("#import-file", { name: "big.json", mimeType: "application/json", buffer: Buffer.alloc(70_000, 0x20) });
  await page.fill("#import-pass", PASSWORD);
  await page.click("#replace-ack");
  await page.click("#import-btn");
  await expect(page.locator("#status-line")).toContainText("FILE_TOO_LARGE");
  // Without the acknowledgement nothing is even sent to the Worker.
  await page.click("#replace-ack");
  await page.setInputFiles("#import-file", { name: "kat.json", mimeType: "application/json", buffer: Buffer.from(KAT.file, "utf8") });
  await page.click("#import-btn");
  await expect(page.locator("#status-line")).toContainText("VAULT_EXISTS");
  // With it: the dialog names the verified address; Cancel keeps the vault.
  await page.check("#replace-ack");
  await page.click("#import-btn");
  await expect(page.locator("#confirm-dialog")).toBeVisible();
  await expect(page.locator("#confirm-address")).toHaveText(KAT.address);
  await page.click("#confirm-no");
  await expect(page.locator("#status-line")).toHaveText("Import cancelled: the stored wallet was not changed.");
  expect(await storageSnapshot(page)).toEqual(before);
  // Confirm: replaced by the file's wallet.
  await page.click("#import-btn");
  await expect(page.locator("#confirm-address")).toHaveText(KAT.address);
  await page.click("#confirm-yes");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-address")).toHaveText(KAT.address);
  expect((await call(page, "export-phrase", { password: KAT.password })).phrase).toBe(KAT.phrase);
});

test("wallet file: a wallet derived from a Solana wallet offers no phrase and no wallet file", async ({ page }) => {
  await injectWallet(page, "ok");
  await booted(page);
  await mode(page, "external");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await tab(page, "settings");
  await expect(page.locator("#export-file-btn")).toBeHidden();
  await expect(page.locator("#export-phrase-btn")).toBeHidden();
  await expect(page.locator("#backup-external")).toBeVisible();
  await expect(page.locator("#export-zph-btn")).toBeVisible();
  expect(await callErr(page, "export-file", { password: PASSWORD })).toMatch(/^NO_FILE_EXPORT: /);
  expect(await callErr(page, "export-phrase", { password: PASSWORD })).toContain("NO_PHRASE");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(2);
});

// ------------------------------------------------ consumer UX (Checkpoint 2)

test("app shell: compact tabs, quorum pill opens Settings, Faucet tab sends no request until a click", async ({ page, context }) => {
  const requests = [];
  context.on("request", (r) => requests.push(r.url()));
  await booted(page);
  await expect(page.locator("#pill-quorum")).toBeVisible();
  await expect(page.locator("#lock-btn")).toBeHidden();
  await page.fill("#new-pass", PASSWORD);
  await page.click("#create-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#lock-btn")).toBeVisible();
  const address = (await page.locator("#w-address").textContent()).trim();
  // The balance card and the four tabs; nothing copied on open.
  await expect(page.locator("#b-shielded")).toBeVisible();
  for (const t of ["wallet", "swap", "faucet", "settings"]) await expect(page.locator(`#tab-${t}`)).toBeVisible();
  await page.click("#receive-btn");
  await expect(page.locator("#receive-panel")).toBeVisible();
  await expect(page.locator("#receive-panel button")).toHaveCount(3);
  for (const id of ["copy-public", "copy-shielded"]) await expect(page.locator(`#${id}`)).toHaveText("Copy");
  // Copy buttons exist for the two addresses only (never a phrase, key or file).
  await expect(page.locator("button", { hasText: /^Copy$/ })).toHaveCount(2);
  // Below the quorum the pill is red; it opens Settings, Network.
  await expect(page.locator("#pill-quorum")).toHaveClass(/pill-bad/);
  await page.click("#pill-quorum");
  await expect(page.locator("#network")).toBeVisible();
  await expect(page.locator("#tab-settings")).toHaveAttribute("aria-selected", "true");
  // Opening the Faucet tab and filling the address send nothing.
  await page.waitForTimeout(1500);
  const blockedBefore = context.blockedHosts.length;
  const n = requests.length;
  await tab(page, "faucet");
  await page.click("#faucet-use-mine");
  await expect(page.locator("#faucet-addr")).toHaveValue(address);
  await page.waitForTimeout(1500);
  expect(requests.slice(n)).toEqual([]);
  expect(context.blockedHosts.length).toBe(blockedBefore);
  expect(await page.evaluate(() => document.querySelectorAll("[style]").length)).toBe(0);
  expect(await cspViolations(page)).toEqual([]);
});
