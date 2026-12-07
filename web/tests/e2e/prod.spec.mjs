// SPDX-License-Identifier: AGPL-3.0-or-later
// The production build (dist/, production headers) in Chromium, Firefox and
// WebKit: strict CSP, Worker confinement, vault and overwrite guard,
// integrity, multi-tab lock, no test operations, Section 8.1, fail-closed
// gates, swap UX. Tests that need the harness-only Worker operations run
// against the e2e-local build (harness.spec.mjs).
import { readFileSync } from "node:fs";
import { test, expect, freshProfile, guardNetwork, injectWallet } from "./fixtures.mjs";
import { PASSWORD, PROD, booted, call, callErr, createViaUi, exportedPhrase, finishBackup, mode, newPass, tab, tapWorker } from "./helpers.mjs";

const NONDET = JSON.parse(readFileSync(new URL("../../../sdk/parnote-sdk-wasm/tests/fixtures/s81_nondeterministic_signer.json", import.meta.url), "utf8"));

const LIVE = process.env.PARNOTE_LIVE === "1";

async function cspViolations(page) {
  return page.evaluate(() => window.__pwCsp);
}

const status = (page) => page.locator("#status-line");

const NAV = [
  ["Home", "https://parnote.org/"],
  ["Docs", "https://parnote.org/docs/"],
  ["Wallet", "https://wallet-dev.parnote.org/"],
  ["Faucet", "https://faucet.parnote.org/"],
  ["Oracle", "https://oracle-dev.parnote.org/"],
  ["Explorer", "https://explorer-dev.parnote.org/"],
  ["GitHub", "https://github.com/parnote-protocol"],
];

test("boots under the strict CSP with a verified signed build and Parnote branding", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await booted(page);
  await expect(page.locator("#pill-integrity")).toHaveText(/Build verified \(\d+ files\)/);
  await expect(page.locator("#pill-worker")).toHaveText("Keys in Worker");
  await expect(page.locator("#network-badge")).toBeVisible();
  await expect(page.locator("#network-badge")).toHaveText(/^devnet$/i);
  await expect(page.locator(".nav a")).toHaveText(NAV.map(([t]) => t));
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
  await createViaUi(page);
  await expect(page.locator("#wallet-open")).toBeVisible();
  const address = await page.locator("#w-address").textContent();
  expect(address).toMatch(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
  // Inputs are cleared after hand-off.
  expect(await page.inputValue("#new-pass")).toBe("");
  // Wrong password: no export.
  await tab(page, "settings");
  await page.fill("#export-pass", "wrong password!!");
  await page.click("#export-phrase-btn");
  await expect(status(page)).toHaveAttribute("data-code", "REAUTH_FAILED");
  await expect(status(page)).toHaveText("Wrong password.");
  await expect(page.locator("#export-msg")).toHaveText("Wrong password.");
  await expect(page.locator("#export-out")).toBeHidden();
  // A refused password stays in the field for correction.
  expect(await page.inputValue("#export-pass")).toBe("wrong password!!");
  // Before any export, no Worker message carries 24 BIP-39-like words.
  const wordsRe = /(\b[a-z]{3,8}\b ){23}\b[a-z]{3,8}\b/;
  const before = await page.evaluate(() => window.__pwMessages.join("\n"));
  expect(wordsRe.test(before)).toBe(false);
  await page.fill("#export-pass", PASSWORD);
  await page.click("#export-phrase-btn");
  await expect(page.locator("#export-out")).toBeVisible();
  expect(await page.inputValue("#export-pass")).toBe("");
  // The numbered 01..24 grid, a 60 s auto-hide and Hide now.
  await expect(page.locator("#export-words .idx")).toHaveText(Array.from({ length: 24 }, (_, i) => String(i + 1).padStart(2, "0")));
  await expect(page.locator("#export-timer")).toHaveText(/^Hides automatically in \d+s$/);
  const phrase = await exportedPhrase(page);
  expect(phrase.split(" ").length).toBe(24);
  // The phrase crossed the boundary exactly once: in the export reply.
  const msgs = await page.evaluate(() => window.__pwMessages);
  expect(msgs.filter((m) => m.includes(phrase.split(" ").slice(0, 6).join(" "))).length).toBe(1);
  // Nothing secret in localStorage / sessionStorage (only the theme choice).
  const storage = await page.evaluate(() => ({ local: Object.keys(localStorage), session: Object.keys(sessionStorage) }));
  expect(storage.session).toEqual([]);
  expect(storage.local.every((k) => k === "parnote-theme")).toBe(true);
  // The IndexedDB vault holds only ciphertext and a non-extractable key.
  const walletId = (await call(page, "status")).wallet.id;
  expect(walletId).toMatch(/^w-[0-9a-f]{16}$/);
  const vault = await page.evaluate(
    (id) =>
      new Promise((resolve) => {
        const rq = indexedDB.open("parnote-wallet");
        rq.onsuccess = () => {
          const db = rq.result;
          const tx = db.transaction(["vault", "meta"]);
          const v = tx.objectStore("vault").get(id);
          const k = tx.objectStore("meta").get("device-key");
          tx.oncomplete = () => {
            const ct = v.result.ct;
            resolve({ ctLen: ct.byteLength, text: new TextDecoder("latin1").decode(ct), extractable: k.result.extractable, algo: k.result.algorithm.name });
          };
        };
      }),
    walletId,
  );
  expect(vault.extractable).toBe(false);
  expect(vault.algo).toBe("AES-GCM");
  expect(vault.ctLen).toBeGreaterThan(64);
  expect(vault.text).not.toContain(phrase.split(" ")[0] + " " + phrase.split(" ")[1]);
  await page.click("#export-hide");
  await expect(page.locator("#export-out")).toBeHidden();
  expect(await page.locator("#export-words li").count()).toBe(0);
  // Lock, wrong password (kept for correction), unlock with Enter.
  await page.click("#lock-btn");
  await expect(page.locator("#wallet-locked")).toBeVisible();
  await expect(page.locator("#ob-unlock")).toBeVisible();
  await expect(page.locator("#unlock-pass")).toBeFocused();
  await expect(status(page)).toHaveText("Wallet locked: manual lock.");
  await page.fill("#unlock-pass", "nope nope nope");
  await page.click("#unlock-btn");
  await expect(status(page)).toHaveAttribute("data-code", "UNLOCK_FAILED");
  await expect(page.locator("#unlock-msg")).toContainText("Wrong password");
  expect(await page.inputValue("#unlock-pass")).toBe("nope nope nope");
  await page.fill("#unlock-pass", PASSWORD);
  await page.press("#unlock-pass", "Enter");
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
  // A prominent banner explains why; blocked actions explain themselves inline.
  await expect(second.locator("#tab-banner")).toBeVisible();
  await expect(second.locator("#tab-banner")).toContainText("Another Parnote Wallet tab is open");
  await expect(page.locator("#tab-banner")).toBeHidden();
  await expect(second.locator("#create-btn")).toHaveAttribute("aria-disabled", "true");
  await newPass(second);
  // A click on an aria-disabled button, or Enter in the form: both explain.
  await second.press("#new-pass2", "Enter");
  await expect(second.locator("#create-msg")).toContainText("This tab is read-only");
  await expect(second.locator("#create-msg")).toHaveAttribute("data-code", "READ_ONLY");
  expect((await call(second, "vault-status")).exists).toBe(false);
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

/** Every record of the IndexedDB `vault` store, by key (hex). */
async function vaultRecords(page) {
  return page.evaluate(async () => {
    const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
    const db = await new Promise((resolve, reject) => {
      const rq = indexedDB.open("parnote-wallet");
      rq.onsuccess = () => resolve(rq.result);
      rq.onerror = () => reject(rq.error);
    });
    const out = await new Promise((resolve) => {
      const tx = db.transaction("vault");
      const st = tx.objectStore("vault");
      const keys = st.getAllKeys();
      const vals = st.getAll();
      tx.oncomplete = () => resolve(Object.fromEntries(keys.result.map((k, i) => [k, { iv: hex(vals.result[i].iv), ct: hex(vals.result[i].ct) }])));
    });
    db.close();
    return out;
  });
}

test("multi-wallet vault: new wallets are added (never replace), unlock by selection, duplicates refused, rename", async ({ page }) => {
  await booted(page);
  // No wallet yet: no Unlock tab, Create is selected.
  await expect(page.locator("#ob-tab-unlock")).toBeHidden();
  await expect(page.locator("#ob-create")).toBeVisible();
  const first = await call(page, "create", { password: PASSWORD, name: "First" });
  expect([first.name, first.backed_up, first.kind]).toEqual(["First", false, "mnemonic"]);
  await call(page, "mark-backed-up");
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  const second = await call(page, "create", { password: `${PASSWORD} 2` });
  expect(second.name).toBe("Wallet 2");
  expect(second.solana_address).not.toBe(first.solana_address);
  await call(page, "mark-backed-up");
  // The first wallet is still there, untouched.
  let v = await call(page, "vault-status");
  expect(v.wallets.map((w) => [w.name, w.address, w.backed_up])).toEqual([
    ["First", first.solana_address, true],
    ["Wallet 2", second.solana_address, true],
  ]);
  expect(v.last_used).toBe(second.id);
  const records = await vaultRecords(page);
  expect(Object.keys(records).sort()).toEqual(["index", first.id, second.id].sort());
  // A wallet that is already saved is refused (restore, file import), and nothing is written.
  expect(await callErr(page, "restore", { phrase, password: `${PASSWORD} 3` })).toMatch(/^WALLET_EXISTS: .*"First"/);
  const file = await page.evaluate((pw) => window.__pwCall("export-file", { password: pw }).then((r) => Array.from(r.file)), `${PASSWORD} 2`);
  expect(await page.evaluate(([f, pw]) => window.__pwCall("import-file", { file: new Uint8Array(f), password: pw }).then(() => null, (e) => e.message), [file, `${PASSWORD} 2`])).toMatch(/^WALLET_EXISTS: /);
  expect(await vaultRecords(page)).toEqual(records);
  // UI after a reload: the selector lists both, the last used is preselected.
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  await expect(page.locator("#ob-unlock")).toBeVisible();
  await expect(page.locator("#ob-tab-unlock")).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("#unlock-wallet option")).toHaveText([
    `First (${first.solana_address.slice(0, 4)}...${first.solana_address.slice(-4)})`,
    `Wallet 2 (${second.solana_address.slice(0, 4)}...${second.solana_address.slice(-4)})`,
  ]);
  await expect(page.locator("#unlock-wallet")).toHaveValue(second.id);
  // The other wallet's password does not open the selected one.
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  await expect(status(page)).toHaveAttribute("data-code", "UNLOCK_FAILED");
  await page.selectOption("#unlock-wallet", first.id);
  await page.click("#unlock-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-address")).toHaveText(first.solana_address);
  await expect(page.locator("#w-name")).toHaveText("First");
  // Rename in Settings (Enter submits); the selector follows.
  await tab(page, "settings");
  await page.fill("#wallet-name", "Savings");
  await page.press("#wallet-name", "Enter");
  await expect(page.locator("#rename-msg")).toHaveText("Wallet renamed.");
  await expect(page.locator("#w-name")).toHaveText("Savings");
  await page.click("#lock-btn");
  await expect(page.locator("#unlock-wallet")).toHaveValue(first.id);
  await expect(page.locator("#unlock-wallet option").first()).toContainText("Savings");
  // A new wallet from the UI is added as a third one, after its Step 2.
  await mode(page, "create");
  await createViaUi(page, { name: "Third" });
  v = await call(page, "vault-status");
  expect(v.wallets.map((w) => w.name)).toEqual(["Savings", "Wallet 2", "Third"]);
});

test("multi-wallet vault: a single vault stored by an older build is adopted and learns its address at unlock", async ({ page }) => {
  await booted(page);
  const w = await call(page, "create", { password: PASSWORD });
  await call(page, "lock");
  // Rebuild the pre-multi-wallet, pre-v2 layout of an older build: one
  // unversioned `{ iv, ct }` record (no AAD) under `main`, no index and no
  // anchor in IndexedDB `meta` or OPFS. Leave the wallet page first, so the
  // Worker releases its OPFS handles.
  await page.goto(new URL("/favicon.svg", PROD).href);
  await page.evaluate(async (id) => {
    const dir = await navigator.storage.getDirectory();
    for await (const n of dir.keys()) if (n.startsWith("vault-anchor.bin")) await dir.removeEntry(n);
    const db = await new Promise((resolve, reject) => {
      const rq = indexedDB.open("parnote-wallet");
      rq.onsuccess = () => resolve(rq.result);
      rq.onerror = () => reject(rq.error);
    });
    const get = (store, key) =>
      new Promise((resolve, reject) => {
        const rq = db.transaction(store, "readonly").objectStore(store).get(key);
        rq.onsuccess = () => resolve(rq.result);
        rq.onerror = () => reject(rq.error);
      });
    const rec = await get("vault", id);
    const key = await get("meta", "device-key");
    const aad = new TextEncoder().encode(`parnote-vault-v2:${rec.vault_seq}:${rec.address_commitment}`);
    const sealed = await crypto.subtle.decrypt({ name: "AES-GCM", iv: rec.iv, additionalData: aad }, key, rec.ct);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, sealed));
    await new Promise((resolve, reject) => {
      const tx = db.transaction(["vault", "meta"], "readwrite");
      const st = tx.objectStore("vault");
      st.put({ iv, ct }, "main");
      st.delete(id);
      st.delete("index");
      tx.objectStore("meta").delete("vault-anchor");
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  }, w.id);
  await booted(page);
  let v = await call(page, "vault-status");
  expect(v.wallets).toEqual([{ id: "main", name: "Wallet 1", address: null, kind: null, created_at: null, backed_up: null }]);
  await expect(page.locator("#unlock-wallet option")).toHaveText(["Wallet 1"]);
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  // A legacy wallet goes to the dashboard, with a quiet backup reminder.
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-address")).toHaveText(w.solana_address);
  await expect(page.locator("#backup-reminder")).toBeVisible();
  v = await call(page, "vault-status");
  expect(v.wallets[0]).toMatchObject({ id: "main", address: w.solana_address, kind: "mnemonic" });
  // The reminder opens Step 2; confirming it clears the reminder.
  await page.click("#backup-reminder-btn");
  await finishBackup(page, { backup: "phrase" });
  await expect(page.locator("#backup-reminder")).toBeHidden();
  expect((await call(page, "vault-status")).wallets[0].backed_up).toBe(true);
  // The first unlock upgraded the record to a v2 envelope on disk, so the
  // anchor pin it wrote never refuses it: a second unlock works (W-F1).
  const stored = await page.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const rq = indexedDB.open("parnote-wallet");
        rq.onsuccess = () => {
          const g = rq.result.transaction("vault", "readonly").objectStore("vault").get("main");
          g.onsuccess = () => {
            rq.result.close();
            resolve({ v: g.result.v, vault_seq: g.result.vault_seq });
          };
          g.onerror = () => reject(g.error);
        };
        rq.onerror = () => reject(rq.error);
      }),
  );
  expect(stored).toEqual({ v: 2, vault_seq: 1 });
  await call(page, "lock");
  expect((await call(page, "unlock", { password: PASSWORD })).solana_address).toBe(w.solana_address);
  await call(page, "lock");
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  expect((await call(page, "unlock", { password: PASSWORD })).solana_address).toBe(w.solana_address);
});

test("Step 2 after Create wallet is mandatory: backup choices, numbered phrase grid, explicit confirmation", async ({ page }) => {
  await booted(page);
  await newPass(page);
  await page.press("#new-pass2", "Enter");
  await expect(page.locator("#wallet-backup")).toBeVisible();
  await expect(page.locator("#wallet-open")).toBeHidden();
  await expect(page.locator("#wallet-backup .overline")).toHaveText("Step 2 of 2");
  await expect(page.locator("#backup-title")).toHaveText("Save your backup");
  await expect(page.locator("#lock-btn")).toBeVisible();
  // Nothing can be confirmed before a backup was actually made.
  await expect(page.locator("#bk-ack")).toBeDisabled();
  await expect(page.locator("#bk-continue")).toBeDisabled();
  await page.click("#bk-phrase-btn");
  await expect(page.locator("#bk-msg")).toHaveAttribute("data-code", "PASSWORD");
  await page.fill("#bk-pass", "wrong password!!");
  await page.click("#bk-phrase-btn");
  await expect(page.locator("#bk-msg")).toHaveText("Wrong password.");
  await expect(page.locator("#bk-phrase")).toBeHidden();
  await expect(page.locator("#bk-ack")).toBeDisabled();
  await page.fill("#bk-pass", PASSWORD);
  await page.click("#bk-phrase-btn");
  await expect(page.locator("#bk-words li")).toHaveCount(24);
  await expect(page.locator("#bk-words .idx").first()).toHaveText("01");
  await expect(page.locator("#bk-words .idx").last()).toHaveText("24");
  await expect(page.locator("#bk-timer")).toHaveText(/^Hides automatically in \d+s$/);
  const words = (await page.locator("#bk-words .word").allTextContents()).join(" ");
  expect((await call(page, "export-phrase", { password: PASSWORD })).phrase).toBe(words);
  await page.click("#bk-hide");
  await expect(page.locator("#bk-phrase")).toBeHidden();
  await expect(page.locator("#bk-ack")).toBeEnabled();
  expect((await call(page, "vault-status")).wallets[0].backed_up).toBe(false);
  // A reload before the confirmation brings Step 2 back after the unlock.
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  await expect(page.locator("#wallet-backup")).toBeVisible();
  await expect(page.locator("#wallet-open")).toBeHidden();
  // The wallet-file option: a .parnote download, then the confirmation.
  await page.fill("#bk-pass", PASSWORD);
  const [dl] = await Promise.all([page.waitForEvent("download"), page.press("#bk-pass", "Enter")]);
  expect(dl.suggestedFilename()).toMatch(/^parnote-wallet-devnet-[1-9A-HJ-NP-Za-km-z]{8}\.parnote$/);
  await expect(page.locator("#bk-ack-text")).toContainText("wallet file");
  await page.check("#bk-ack");
  await page.click("#bk-continue");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(status(page)).toHaveText("Backup confirmed. Your wallet is ready.");
  await expect(page.locator("#tab-wallet")).toBeFocused();
  expect((await call(page, "vault-status")).wallets[0].backed_up).toBe(true);
  await page.click("#lock-btn");
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
});

test("onboarding: local password and phrase checks before the Worker, inputs kept on errors, Enter submits", async ({ page }) => {
  await booted(page);
  await page.fill("#new-pass", "short");
  await expect(page.locator("#new-pass-hint")).toHaveText("5 more characters needed.");
  await page.fill("#new-pass", PASSWORD);
  await page.fill("#new-pass2", `${PASSWORD}!`);
  await expect(page.locator("#new-pass-hint")).toHaveText("The passwords do not match yet.");
  await page.press("#new-pass2", "Enter");
  await expect(page.locator("#create-msg")).toHaveAttribute("data-code", "PASSWORD_MISMATCH");
  expect(await page.inputValue("#new-pass")).toBe(PASSWORD);
  expect(await page.inputValue("#new-pass2")).toBe(`${PASSWORD}!`);
  expect((await call(page, "vault-status")).exists).toBe(false);
  // Restore: a textarea with a live word counter and a mask toggle.
  await mode(page, "restore");
  await expect(page.locator("#restore-phrase")).toHaveJSProperty("tagName", "TEXTAREA");
  await expect(page.locator("#ob-restore #new-pass")).toBeVisible();
  const words = (await (async () => {
    const w = await call(page, "create", { password: PASSWORD });
    const p = (await call(page, "export-phrase", { password: PASSWORD })).phrase;
    await call(page, "lock");
    return { w, p };
  })());
  await page.fill("#restore-phrase", words.p.split(" ").slice(0, 23).join("  "));
  await expect(page.locator("#restore-count")).toHaveText("23 / 24 words");
  await page.check("#restore-mask");
  await expect(page.locator("#restore-phrase")).toHaveClass(/masked/);
  await newPass(page, `${PASSWORD} 2`);
  await page.click("#restore-btn");
  await expect(page.locator("#restore-msg")).toHaveAttribute("data-code", "PHRASE");
  expect(await page.inputValue("#restore-phrase")).toContain(words.p.split(" ")[0]);
  // The full phrase of a wallet that is already saved: refused, kept.
  await page.fill("#restore-phrase", `  ${words.p.toUpperCase()}\n`);
  await expect(page.locator("#restore-count")).toHaveText("24 / 24 words");
  await page.click("#restore-btn");
  await expect(page.locator("#restore-msg")).toHaveAttribute("data-code", "WALLET_EXISTS");
  expect(await page.inputValue("#restore-phrase")).not.toBe("");
  // Unlock with a wrong password keeps the field; the busy label shows during scrypt.
  await mode(page, "unlock");
  await page.fill("#unlock-pass", "not the password");
  await page.press("#unlock-pass", "Enter");
  await expect(page.locator("#unlock-msg")).toHaveAttribute("data-code", "UNLOCK_FAILED");
  await expect(page.locator("#unlock-btn")).toHaveText("Unlock");
  await expect(page.locator("#unlock-btn")).toBeEnabled();
});

test("auto-lock choice persists across reloads; lock messages read naturally", async ({ page }) => {
  await booted(page);
  await createViaUi(page);
  await tab(page, "settings");
  await page.selectOption("#autolock-sel", "900");
  await expect(page.locator("#w-autolock")).toHaveText("15 minutes of inactivity");
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  expect((await call(page, "status")).auto_lock_s).toBe(900);
  await page.fill("#unlock-pass", PASSWORD);
  await page.click("#unlock-btn");
  await tab(page, "settings");
  await expect(page.locator("#autolock-sel")).toHaveValue("900");
  expect((await call(page, "set-autolock", { seconds: 5 })).text).toBe("5 seconds");
  await expect.poll(async () => page.locator("#status-line").textContent(), { timeout: 20000 }).toBe("Wallet locked: 5 seconds of inactivity.");
  // Every session field is cleared on lock.
  for (const id of ["export-pass", "xfer-to", "unshield-to", "faucet-addr", "faucet-zaddr", "faucet-code", "ep-url"]) expect(await page.inputValue(`#${id}`)).toBe("");
  await expect(page.locator("#tx-log li")).toHaveCount(0);
  await expect(page.locator("#faucet-out")).toHaveText("");
});

test("stale wallet data never bleeds across lock and wallet switches", async ({ page }) => {
  await booted(page);
  await createViaUi(page);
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
    await expect(status(page)).toHaveAttribute("data-code", "MANIFEST");
    await expect(status(page)).toContainText("Startup failed");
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
  await newPass(page);
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "PASSPHRASE_REQUIRED");
  await expect(page.locator("#ext-msg")).toContainText("needs a passphrase");
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase, typo");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "PASSPHRASE_MISMATCH");
  await newPass(page, "short");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "PASSWORD");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(0);
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-kind")).toContainText("derived from a Solana wallet");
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
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "BAD_SIGNATURE");
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("Section 8.1: two individually valid but distinct signatures are refused as exactly NON_DETERMINISTIC", async ({ page }) => {
  await injectWallet(page, "fixture", NONDET);
  await booted(page);
  await mode(page, "external");
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "NON_DETERMINISTIC");
  await expect(status(page)).not.toContainText("NON_DETERMINISTIC");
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
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "WRONG_CHAIN");
  expect((await page.evaluate(() => window.__mockWallet)).signMessageCalls).toBe(0);
});

test("Section 8.1: an off-chain envelope signer falls back to a local seed", async ({ page }) => {
  await injectWallet(page, "envelope");
  await booted(page);
  await mode(page, "external");
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(status(page)).toHaveAttribute("data-code", "OFFCHAIN_ENVELOPE");
  await expect(status(page)).toContainText("local recovery phrase");
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("swap UX: memo default on, all four Zephyr assets selectable, closed-tab warning, swaps blocked with reasons", async ({ page }) => {
  await booted(page);
  await createViaUi(page);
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
  await expect(page.locator("#ics-btn")).toBeDisabled();
  // The memo controls are tucked into an Advanced section; no engineering jargon in the copy.
  await expect(page.locator("#memo-toggle")).toBeHidden();
  await page.click("details.advanced:has(#memo-toggle) > summary");
  await expect(page.locator("#memo-toggle")).toBeVisible();
  const copy = await page.locator("main").innerText();
  for (const jargon of ["W-1", "Section 8.1", "ADR-004", "ADR-005", "PNQ1"]) expect(copy, jargon).not.toContain(jargon);
  // A non-number is never coerced to 0.
  await page.fill("#swap-amt", "abc");
  await expect(page.locator("#swap-amt")).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#swap-amt-msg")).toContainText("at most 9 decimals");
  await expect(page.locator("#swap-blockers")).toContainText("enter a valid SOL amount");
  await page.fill("#swap-amt", "0.5");
  await expect(page.locator("#swap-amt")).not.toHaveAttribute("aria-invalid", "true");
  const { blockers } = await call(page, "swap-blockers");
  // W-2: the build carries the browser swap session; what remains is environmental.
  expect(blockers.join("\n")).not.toContain("no browser swap session");
  expect(blockers.join("\n")).toContain("not connected");
  expect(blockers.join("\n")).toContain("browser Zephyr wallet is not open");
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
  await createViaUi(page);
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

/** The stored wallets, byte for byte: every IndexedDB vault record (wallet
 *  records, the wallet index, the endpoints), the device key's presence and
 *  kind, and the OPFS file names. */
async function storageSnapshot(page) {
  const vault = await vaultRecords(page);
  const rest = await page.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const rq = indexedDB.open("parnote-wallet");
      rq.onsuccess = () => resolve(rq.result);
      rq.onerror = () => reject(rq.error);
    });
    const key = await new Promise((resolve) => {
      const tx = db.transaction("meta");
      const k = tx.objectStore("meta").get("device-key");
      tx.oncomplete = () => resolve(k.result ? { extractable: k.result.extractable, algo: k.result.algorithm.name } : null);
    });
    db.close();
    const names = [];
    for await (const n of (await navigator.storage.getDirectory()).keys()) names.push(n);
    return { key, opfs: names.sort() };
  });
  return { vault, ...rest };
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
  await createViaUi(page);
  const address = (await page.locator("#w-address").textContent()).trim();
  await tab(page, "settings");
  await expect(page.locator("#export-file-btn")).toBeVisible();
  await expect(page.locator("#backup-file-warn")).toContainText("protected only by this password");
  // A wrong password downloads nothing.
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.fill("#export-pass", "wrong password!!");
  await page.click("#export-file-btn");
  await expect(status(page)).toHaveAttribute("data-code", "REAUTH_FAILED");
  expect(downloads).toBe(0);
  await page.fill("#export-pass", PASSWORD);
  const [dl] = await Promise.all([page.waitForEvent("download"), page.press("#export-pass", "Enter")]);
  expect(await page.inputValue("#export-pass")).toBe("");
  expect(dl.suggestedFilename()).toBe(`parnote-wallet-devnet-${address.slice(0, 4)}${address.slice(-4)}.parnote`);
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
  const firstVault = (await storageSnapshot(page)).vault[(await call(page, "status")).wallet.id];

  // A fresh profile of the same engine: its own WebCrypto device key.
  const b = await freshProfile(browserName);
  try {
    await booted(b.page);
    expect((await call(b.page, "vault-status")).exists).toBe(false);
    await mode(b.page, "import");
    await expect(b.page.locator("#new-pass")).toBeHidden();
    await b.page.setInputFiles("#import-file", { name: dl.suggestedFilename(), mimeType: "application/octet-stream", buffer: bytes });
    await b.page.fill("#import-pass", "wrong password!!");
    await b.page.click("#import-btn");
    await expect(b.page.locator("#status-line")).toHaveText("Wrong password or damaged file.");
    await expect(b.page.locator("#status-line")).toHaveAttribute("data-code", "FILE_DECRYPT");
    await expect(b.page.locator("#import-msg")).toHaveText("Wrong password or damaged file.");
    expect(await b.page.inputValue("#import-pass")).toBe("wrong password!!");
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
    const imported = (await call(b.page, "status")).wallet;
    expect(imported.backed_up).toBe(true);
    expect(second.vault[imported.id].ct).not.toBe(firstVault.ct);
    await call(b.page, "lock");
    expect((await call(b.page, "unlock", { password: PASSWORD })).solana_address).toBe(address);
  } finally {
    await b.close();
  }
});

test("wallet file: refused files never touch the stored wallets; a valid file is added as a new wallet, never over a saved one", async ({ page }) => {
  await booted(page);
  await createViaUi(page);
  const address = (await page.locator("#w-address").textContent()).trim();
  const own = await page.evaluate((pw) => window.__pwCall("export-file", { password: pw }).then((r) => btoa(String.fromCharCode(...r.file))), PASSWORD);
  const ownText = Buffer.from(own, "base64").toString("utf8");
  const before = await storageSnapshot(page);
  expect(Object.keys(before.vault).sort()).toEqual(["index", (await call(page, "status")).wallet.id].sort());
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
    // The wallet's own file: it is already saved, so nothing is stored twice.
    ["already saved", own, PASSWORD, /^WALLET_EXISTS: WALLET_EXISTS: /],
  ];
  for (const [what, bytes, pw, re] of cases) {
    // `confirmOverwrite` from older pages is ignored: a refused file writes nothing.
    const r = await importBytes(page, bytes, pw, true);
    expect(r.err, what).toMatch(re);
    expect(await storageSnapshot(page), what).toEqual(before);
  }
  expect((await call(page, "status")).wallet.solana_address).toBe(address);
  // UI: an oversized file is refused before it is read.
  await page.click("#lock-btn");
  await expect(page.locator("#wallet-locked")).toBeVisible();
  await mode(page, "import");
  await expect(page.locator("#import-file")).toHaveAttribute("accept", /\.parnote/);
  await page.setInputFiles("#import-file", { name: "big.parnote", mimeType: "application/octet-stream", buffer: Buffer.alloc(70_000, 0x20) });
  await page.fill("#import-pass", PASSWORD);
  await page.click("#import-btn");
  await expect(status(page)).toHaveAttribute("data-code", "FILE_TOO_LARGE");
  expect(await storageSnapshot(page)).toEqual(before);
  // Another wallet's file is added next to the saved wallet (a .json file from older builds still opens).
  await page.setInputFiles("#import-file", { name: "kat.json", mimeType: "application/json", buffer: Buffer.from(KAT.file, "utf8") });
  await page.fill("#import-name", "From file");
  await page.fill("#import-pass", KAT.password);
  await page.click("#import-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await expect(page.locator("#w-address")).toHaveText(KAT.address);
  await expect(page.locator("#w-name")).toHaveText("From file");
  expect((await call(page, "export-phrase", { password: KAT.password })).phrase).toBe(KAT.phrase);
  const v = await call(page, "vault-status");
  expect(v.wallets.map((w) => w.address)).toEqual([address, KAT.address]);
  // The first wallet's record is byte-identical.
  const after = await storageSnapshot(page);
  const firstId = v.wallets[0].id;
  expect(after.vault[firstId]).toEqual(before.vault[firstId]);
  // Importing the same file again is refused and writes nothing.
  expect((await importBytes(page, b64(KAT.file), KAT.password, true)).err).toMatch(/^WALLET_EXISTS: /);
  expect(await storageSnapshot(page)).toEqual(after);
});

test("wallet file: a wallet derived from a Solana wallet offers no phrase and no wallet file", async ({ page }) => {
  await injectWallet(page, "ok");
  await booted(page);
  await mode(page, "external");
  await newPass(page);
  await page.fill("#ext-pass", "my derivation passphrase");
  await page.fill("#ext-pass2", "my derivation passphrase");
  await page.click("#ext-btn");
  await expect(page.locator("#wallet-open")).toBeVisible();
  await tab(page, "settings");
  await expect(page.locator("#export-file-btn")).toBeHidden();
  await expect(page.locator("#export-phrase-btn")).toBeHidden();
  await expect(page.locator("#backup-external")).toBeVisible();
  await page.click("details.advanced:has(#export-zph-btn) > summary");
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
  await createViaUi(page);
  await expect(page.locator("#lock-btn")).toBeVisible();
  const address = (await page.locator("#w-address").textContent()).trim();
  // The balance card and the four tabs; nothing copied on open.
  await expect(page.locator("#b-shielded")).toBeVisible();
  for (const t of ["wallet", "swap", "faucet", "settings"]) await expect(page.locator(`#tab-${t}`)).toBeVisible();
  await page.click("#receive-btn");
  await expect(page.locator("#receive-panel")).toBeVisible();
  await expect(page.locator("#receive-panel button")).toHaveCount(3);
  for (const id of ["copy-public", "copy-shielded"]) await expect(page.locator(`#${id}`)).toHaveText("Copy");
  // No shielded address before the connection: nothing to copy yet.
  await expect(page.locator("#copy-shielded")).toBeDisabled();
  await expect(page.locator("#copy-public")).toHaveAttribute("aria-label", "Copy public address");
  // Without a browser wallet the funding form is replaced by a quiet note.
  await expect(page.locator("#fund-none")).toHaveText("No Solana browser wallet detected.");
  await expect(page.locator("#fund-form")).toBeHidden();
  // Copy buttons exist for the three public addresses only (SOL, shielded,
  // browser Zephyr wallet; never a phrase, key or file).
  await expect(page.locator("button", { hasText: /^Copy$/ })).toHaveCount(3);
  expect(await page.locator("button", { hasText: /^Copy$/ }).evaluateAll((bs) => bs.map((b) => b.id).sort())).toEqual(["copy-public", "copy-shielded", "zw-copy"]);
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
  // Pre-filled with this wallet's own public address; Use my address resets it.
  await expect(page.locator("#faucet-addr")).toHaveValue(address);
  await page.fill("#faucet-addr", "");
  await page.click("#faucet-use-mine");
  await expect(page.locator("#faucet-addr")).toHaveValue(address);
  // Local checks before any proof of work or request.
  await page.fill("#faucet-zaddr", "ZEPHYR3test");
  await page.click("#faucet-zph");
  await expect(page.locator("#faucet-out")).toHaveAttribute("data-code", "ADDRESS");
  await page.fill("#faucet-code", "pf-zph-1");
  await page.click("#faucet-redeem");
  await expect(page.locator("#faucet-out")).toHaveAttribute("data-code", "CODE");
  await expect(page.locator("#faucet-zph")).toBeEnabled();
  await page.waitForTimeout(1500);
  expect(requests.slice(n)).toEqual([]);
  expect(context.blockedHosts.length).toBe(blockedBefore);
  expect(await page.evaluate(() => document.querySelectorAll("[style]").length)).toBe(0);
  expect(await cspViolations(page)).toEqual([]);
});

// ---------------------------------------- UX overhaul (header, assets, a11y)

test("uniform Devnet header: lockup, badge, seven-link nav with Wallet active, theme and Lock; no overflow from 320 to 1280 px", async ({ page }) => {
  await booted(page);
  await expect(page.locator(".brand")).toHaveAttribute("href", "https://parnote.org/");
  await expect(page.locator(".brand")).toHaveAttribute("aria-label", "Parnote, home");
  await expect(page.locator(".brand-group #network-badge")).toBeVisible();
  const nav = page.locator('nav.nav[aria-label="Primary"] a');
  await expect(nav).toHaveText(NAV.map(([t]) => t));
  for (const [i, [, href]] of NAV.entries()) await expect(nav.nth(i)).toHaveAttribute("href", href);
  await expect(nav.nth(2)).toHaveAttribute("aria-current", "page");
  expect(await page.locator('nav.nav a[aria-current="page"]').count()).toBe(1);
  await expect(nav.nth(6)).toHaveAttribute("rel", "noopener");
  await expect(page.locator(".header-actions .theme-toggle")).toBeVisible();
  // The four technical pills live in Settings, Security, not at the top.
  await expect(page.locator("#pill-integrity")).toBeHidden();
  expect(await page.evaluate(() => getComputedStyle(document.documentElement).scrollbarGutter)).toContain("stable");
  await createViaUi(page);
  await expect(page.locator(".header-actions #lock-btn")).toBeVisible();
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: theme });
    for (const width of [320, 360, 414, 768, 1024, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      for (const t of ["wallet", "swap", "faucet", "settings"]) {
        await tab(page, t);
        const m = await page.evaluate(() => ({
          over: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          lockTop: document.getElementById("lock-btn").getBoundingClientRect().top,
          headerBottom: document.querySelector(".site-header").getBoundingClientRect().bottom,
        }));
        expect(m.over, `${theme} ${width}px ${t}: horizontal overflow`).toBeLessThanOrEqual(0);
        expect(m.lockTop, `${theme} ${width}px: Lock inside the header`).toBeLessThan(m.headerBottom);
      }
      await expect(nav.last()).toBeInViewport();
    }
  }
  // The swap-secret banner is part of the sticky header, below the navigation.
  const order = await page.evaluate(() => {
    const h = document.querySelector(".site-header");
    return [h.contains(document.getElementById("secret-banner")), h.lastElementChild.id];
  });
  expect(order).toEqual([true, "secret-banner"]);
  expect(await page.evaluate(() => document.querySelectorAll("[style]").length)).toBe(0);
  expect(await cspViolations(page)).toEqual([]);
});

test("proving key: streamed download with live progress events, red/amber/green indicator, cached across reloads", async ({ page, context }) => {
  await booted(page);
  const manifest = JSON.parse(await page.evaluate(() => fetch(`manifest.json?t=${Date.now()}`, { cache: "no-store" }).then((r) => r.text())));
  const total = manifest.files["prover/transact_pk.ark"].bytes;
  const s0 = await call(page, "status");
  expect(s0.assets.prover).toMatchObject({ state: "idle", totalBytes: total });
  await createViaUi(page);
  await tab(page, "settings");
  const box = page.locator("#prover-status");
  await expect(box).toHaveAttribute("data-state", "idle");
  await expect(box.locator(".dot")).toHaveClass(/dot-red/);
  await expect(box).toContainText("Proving key not downloaded yet (10.3 MB");
  // Slow the download a little so the amber state is observable in every engine.
  await context.route("**/prover/transact_pk.ark*", async (route) => {
    await new Promise((r) => setTimeout(r, 400));
    await route.continue();
  });
  await page.click("#prefetch-btn");
  await expect(box).toHaveAttribute("data-state", "downloading");
  await expect(box.locator(".dot")).toHaveClass(/dot-amber/);
  await expect(box).toContainText(/Downloading proving key: \d+\.\d \/ 10\.3 MB \(\d+%\)/);
  await expect(box).toHaveAttribute("data-state", "ready", { timeout: 120_000 });
  await expect(box.locator(".dot")).toHaveClass(/dot-green/);
  await expect(box).toHaveText("Proving key ready (cached locally)");
  await expect(page.locator("#prefetch-btn")).toBeDisabled();
  const events = (await page.evaluate(() => window.__pwMessages.map((m) => JSON.parse(m)).filter((m) => m.type === "asset" && m.name === "prover")));
  expect(events[0]).toMatchObject({ state: "downloading", loadedBytes: 0, totalBytes: total });
  const loads = events.filter((e) => e.state === "downloading").map((e) => e.loadedBytes);
  expect(loads.length).toBeGreaterThan(1);
  for (let i = 1; i < loads.length; i++) expect(loads[i]).toBeGreaterThanOrEqual(loads[i - 1]);
  expect(events.at(-1)).toMatchObject({ state: "ready", loadedBytes: total, totalBytes: total, cached: true });
  // After a reload the cached key shows green before any spend.
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  expect((await call(page, "status")).assets.prover).toMatchObject({ state: "ready", cached: true });
  await expect(page.locator("#prover-status")).toHaveAttribute("data-state", "ready");
  expect(await cspViolations(page)).toEqual([]);
});

test("accessibility: arrow keys move through the tablists, panels take focus, copy flashes Copied", async ({ page, context, browserName }) => {
  await booted(page);
  await page.focus("#ob-tab-create");
  await page.keyboard.press("ArrowRight");
  await expect(page.locator("#ob-tab-import")).toBeFocused();
  await expect(page.locator("#ob-import")).toBeVisible();
  await page.keyboard.press("End");
  await expect(page.locator("#ob-tab-restore")).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Home");
  await expect(page.locator("#ob-create")).toBeVisible();
  await createViaUi(page);
  await page.focus("#tab-wallet");
  await page.keyboard.press("ArrowLeft");
  await expect(page.locator("#tab-settings")).toBeFocused();
  await expect(page.locator("#panel-settings")).toBeVisible();
  await page.keyboard.press("ArrowRight");
  await expect(page.locator("#panel-wallet")).toBeVisible();
  await page.click("#act-shield");
  await expect(page.locator("#shield-amt")).toBeFocused();
  await expect(page.locator("#shield-avail")).toHaveText(/^Available: /);
  await expect(page.locator("#panel-shield")).toContainText("Keep ~0.005 SOL public for Solana network fees.");
  await page.click("#act-send");
  await expect(page.locator("#xfer-to")).toHaveAttribute("placeholder", "Parnote shielded address");
  await page.click("#act-unshield");
  await expect(page.locator("#unshield-to")).toHaveAttribute("placeholder", "Base58 Solana address");
  await expect(page.locator("#tx-empty")).toBeVisible();
  test.skip(browserName !== "chromium", "clipboard permissions are granted only in Chromium");
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.click("#receive-btn");
  await page.click("#copy-public");
  await expect(page.locator("#copy-public")).toHaveText("Copied");
  await expect(page.locator("#copy-public")).toHaveText("Copy", { timeout: 4000 });
});
