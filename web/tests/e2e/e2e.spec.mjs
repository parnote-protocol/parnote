// SPDX-License-Identifier: AGPL-3.0-or-later
// End-to-end flow of the `e2e-local` build against a local validator that
// runs the pinned Devnet pool and escrow ELFs (tests/localnet.mjs): faucet
// (real proof of work), Wallet Standard funding (sign only, the SDK
// broadcasts), shield, private transfer, unshield (real Groth16 proofs in
// the Worker), endpoint changes that rebuild the router, fail closed on a
// leg revoked mid-session (410, no manual re-check), local wipe and
// seed-only recovery, and the swap planning UX. One fresh wallet per browser.
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { test, expect, freshProfile, injectWallet } from "./fixtures.mjs";
import { E2E, PASSWORD, SVC, action, booted, call, callErr, createViaUi, mode, newPass, tab } from "./helpers.mjs";
import { b58encode, rpc } from "../localnet.mjs";

const ENABLED = process.env.PARNOTE_E2E_LOCALNET === "1";
const SOL = 1_000_000_000;
// A well-formed Devnet Zephyr address for the mock faucet (never a real wallet).
const ZEPHYR_TEST_ADDRESS = `ZEPHYR${"2".repeat(95)}`;

function freshAddress() {
  const { publicKey } = generateKeyPairSync("ed25519");
  return b58encode(publicKey.export({ type: "spki", format: "der" }).subarray(12));
}

async function waitFinal(page, signature) {
  await expect.poll(async () => (await call(page, "signature-status", { signature })).status, { timeout: 120_000, intervals: [1000] }).toBe("finalized");
}

async function syncNow(page) {
  const count = () => page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"type":"synced"') || m.includes('"type":"sync-error"')).length);
  await tab(page, "wallet");
  // A background sync (after unlock or after a spend) disables the button
  // until it ends: wait for it, then start a fresh one.
  await expect(page.locator("#sync-btn")).toBeEnabled({ timeout: 120_000 });
  const before = await count();
  await page.click("#sync-btn");
  await expect.poll(count, { timeout: 120_000, intervals: [500] }).toBeGreaterThan(before);
  const last = JSON.parse(await page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"type":"synced"') || m.includes('"type":"sync-error"')).at(-1)));
  if (last.type === "sync-error") throw new Error(`sync failed: ${last.message}`);
  return last;
}

async function addLocalLegs(page) {
  await tab(page, "settings");
  for (const u of ["https://sol-dev.parnote.org/a", "https://api.devnet.solana.com"]) {
    const row = page.locator("#ep-body tr", { hasText: u });
    if (await row.count()) await row.getByRole("button", { name: "Remove" }).click();
  }
  for (const [url, op] of [["http://127.0.0.1:8413/rpc-a", "local-a"], ["http://localhost:8413/rpc-b", "local-b"]]) {
    await page.fill("#ep-url", url);
    await page.fill("#ep-op", op);
    await page.click("#ep-add");
    await expect(page.locator("#ep-body")).toContainText(url);
  }
  await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
}

async function connect(page) {
  await tab(page, "settings");
  await page.click("#connect-btn");
  await expect(page.locator("#connect-btn")).toHaveText("Connect and verify pins", { timeout: 120_000 });
  await expect(page.locator("#status-line")).toHaveText("Connected. Program pins verified.");
  await expect(page.locator("#w-shielded")).toHaveText(/^[1-9A-HJ-NP-Za-km-z]{60,}$/);
}

async function sentSignature(page, label) {
  // Success names the signature; a failure colours the status line red.
  await expect.poll(async () => page.locator("#status-line").evaluate((e, l) => (e.textContent.startsWith(`${l} sent: `) ? "sent" : e.classList.contains("status-err") ? "error" : ""), label), { timeout: 180_000, intervals: [500] }).not.toBe("");
  const t = await page.locator("#status-line").textContent();
  const m = new RegExp(`${label} sent: ([1-9A-HJ-NP-Za-km-z]{64,90})`).exec(t);
  if (!m) throw new Error(`${label} failed: ${t}`);
  return m[1];
}

test("Devnet flow on the local validator: faucet, fund, shield, private transfer, unshield, fail closed, recovery", async ({ page }) => {
  test.skip(!ENABLED, "start tests/localnet.mjs and set PARNOTE_E2E_LOCALNET=1");
  test.setTimeout(900_000);
  await injectWallet(page, "ok");
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await booted(page, `${E2E}?services=${encodeURIComponent(SVC)}`);
  expect((await call(page, "status")).features).toBe("e2e-local");

  await test.step("create wallet (with its Step 2 backup) and connect to 2 diverse legs", async () => {
    await createViaUi(page);
    await addLocalLegs(page);
    await connect(page);
  });
  const mainAddress = (await page.locator("#w-address").textContent()).trim();

  await test.step("faucet: proof of work in the Worker, SOL drip", async () => {
    await tab(page, "faucet");
    // Pre-filled with the wallet's own address.
    await expect(page.locator("#faucet-addr")).toHaveValue(mainAddress);
    // (The 12-bit test proof of work finishes too fast to observe the busy label reliably.)
    await page.click("#faucet-sol");
    await expect(page.locator("#faucet-out")).toContainText("2 SOL sent", { timeout: 120_000 });
    await expect(page.locator("#faucet-sol")).toBeEnabled();
    // The page refreshes the public balance itself after the drip.
    await tab(page, "wallet");
    await expect(page.locator("#b-public")).toHaveText(/^2(\.\d+)? SOL/, { timeout: 60_000 });
    await expect.poll(async () => Number((await call(page, "balances")).public_lamports), { timeout: 120_000, intervals: [2000] }).toBeGreaterThanOrEqual(2 * SOL);
  });

  await test.step("fund from the connected wallet: sign only, the SDK broadcasts", async () => {
    const wallet = await page.evaluate(() => window.__mockWallet.address);
    const air = await rpc("requestAirdrop", [wallet, SOL]);
    await expect.poll(async () => (await rpc("getSignatureStatuses", [[air]])).value[0]?.confirmationStatus, { timeout: 90_000 }).toBe("finalized");
    const before = Number((await call(page, "balances")).public_lamports);
    // The funding destination is always the wallet's own main account: a
    // destination from the page is ignored.
    const m = await call(page, "funding-message", { from: wallet, to: freshAddress(), lamports: "1000" });
    expect(m.to).toBe(mainAddress);
    await action(page, "receive");
    await page.fill("#fund-amt", "0.1");
    await expect(page.locator("#fund-none")).toBeHidden();
    await expect(page.locator("#fund-wallet option")).toHaveText(["Test Wallet"]);
    await page.click("#fund-btn");
    await expect(page.locator("#status-line")).toContainText("Funding transfer broadcast by the SDK", { timeout: 120_000 });
    await expect(page.locator("#tx-log")).toContainText("Funding 0.1 SOL");
    await expect.poll(async () => Number((await call(page, "balances")).public_lamports), { timeout: 120_000, intervals: [2000] }).toBe(before + SOL / 10);
    const mw = await page.evaluate(() => window.__mockWallet);
    expect(mw.signTransactionCalls).toBe(1);
    expect(mw.signAndSendCalls).toBe(0);
  });

  await test.step("shield 0.05 SOL", async () => {
    await action(page, "shield");
    await page.click("#refresh-btn");
    // Local checks first: no proving-key download for an entry that can only fail.
    await expect(page.locator("#shield-avail")).toHaveText(/^Available: 2\.1\d* SOL$/);
    await page.fill("#shield-amt", "0");
    await page.click("#shield-btn");
    await expect(page.locator("#shield-msg")).toHaveAttribute("data-code", "AMOUNT");
    await page.fill("#shield-amt", "50");
    await page.press("#shield-amt", "Enter");
    await expect(page.locator("#shield-msg")).toContainText("more than your public balance");
    expect((await call(page, "status")).assets.prover.state).toBe("idle");
    await page.fill("#shield-amt", "0.05");
    await page.click("#shield-btn");
    // Inline steps in the card, every spend button busy meanwhile.
    await expect(page.locator("#shield-progress")).toBeVisible();
    await expect(page.locator("#shield-btn")).toHaveAttribute("aria-busy", "true");
    await expect(page.locator("#xfer-btn")).toBeDisabled();
    await expect(page.locator("#shield-progress .step-now")).toHaveText(/Downloading proving key|Generating zero-knowledge proof|Submitting transaction/, { timeout: 60_000 });
    const sig = await sentSignature(page, "Shield");
    // The receipt, the reset form and the session log.
    await expect(page.locator("#shield-msg")).toContainText("Shielded 0.05 SOL. Transaction");
    await expect(page.locator("#shield-progress")).toBeHidden();
    expect(await page.inputValue("#shield-amt")).toBe("");
    await expect(page.locator("#tx-log li").first()).toContainText("Shield 0.05 SOL");
    const steps = await page.evaluate(() => window.__pwMessages.map((m) => JSON.parse(m)).filter((m) => m.type === "progress" && m.what === "step").map((m) => m.step));
    expect(steps).toEqual(["download", "prove", "submit"]);
    expect((await call(page, "status")).assets.prover).toMatchObject({ state: "ready", cached: true });
    await waitFinal(page, sig);
    const s = await syncNow(page);
    expect(s.summary.verified).toBe("head");
    expect(s.balance.spendable_lamports).toBe(0.05 * SOL);
    await expect(page.locator("#b-shielded")).toHaveText("0.05 SOL");
  });

  const recipientSolana = freshAddress();
  await test.step("private transfer 0.01 SOL to a fresh shielded address", async () => {
    const { address } = await call(page, "shielded-address", { index: 3 });
    await action(page, "send");
    await page.fill("#xfer-to", recipientSolana);
    await page.fill("#xfer-amt", "0.01");
    await page.click("#xfer-btn");
    await expect(page.locator("#xfer-msg")).toHaveAttribute("data-code", "ADDRESS");
    await page.fill("#xfer-to", address);
    await page.fill("#xfer-amt", "0.01");
    await page.click("#xfer-btn");
    const sig = await sentSignature(page, "Private transfer");
    await waitFinal(page, sig);
    const s = await syncNow(page);
    expect(s.balance.spendable_lamports).toBe(0.05 * SOL);
    expect(s.balance.unspent_note_count).toBe(2);
  });

  const recipient = freshAddress();
  await test.step("unshield 0.01 SOL to a public address", async () => {
    await action(page, "unshield");
    await page.fill("#unshield-to", recipient);
    await page.fill("#unshield-amt", "1");
    await page.click("#unshield-btn");
    await expect(page.locator("#unshield-msg")).toContainText("more than your shielded balance");
    await page.fill("#unshield-amt", "0.01");
    await page.click("#unshield-btn");
    const sig = await sentSignature(page, "Unshield");
    await waitFinal(page, sig);
    expect((await rpc("getBalance", [recipient, { commitment: "finalized" }])).value).toBe(0.01 * SOL);
    const s = await syncNow(page);
    expect(s.balance.spendable_lamports).toBe(0.04 * SOL);
  });

  await test.step("an endpoint change rebuilds the router: reconnect on quorum, disconnect without", async () => {
    expect((await call(page, "status")).connected).toBe(true);
    // Re-adding a leg changes the endpoint set: the old router is dropped and,
    // with the quorum still met, the wallet reconnects at once.
    const r = await call(page, "add-endpoint", { url: "http://localhost:8413/rpc-b", operator_id: "local-b" });
    expect(r.reconnected).toBe(true);
    expect((await call(page, "status")).connected).toBe(true);
    // Removing a leg below the quorum disconnects cleanly.
    await tab(page, "settings");
    await page.locator("#ep-body tr", { hasText: "http://localhost:8413/rpc-b" }).getByRole("button", { name: "Remove" }).click();
    await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 1/2");
    await expect.poll(async () => (await call(page, "status")).connected).toBe(false);
    await expect(page.locator("#w-shielded")).toHaveText("connect first");
    expect(await callErr(page, "transfer", { to: recipient, lamports: 1000 })).toMatch(/NOT_CONNECTED|QUORUM_BLOCKED/);
    await page.fill("#ep-url", "http://localhost:8413/rpc-b");
    await page.fill("#ep-op", "local-b");
    await page.click("#ep-add");
    await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
    await connect(page);
    // The rebuilt client starts without notes; a sync recovers them from chain.
    const s = await syncNow(page);
    expect(s.summary.verified).toBe("head");
    expect(s.balance.spendable_lamports).toBe(0.04 * SOL);
    expect(s.balance.unspent_note_count).toBe(2);
  });

  await test.step("a leg revoked mid-session is dropped by the transport itself (a quorum read inside Rust hits the 410)", async () => {
    const quorumMsgs = () => page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"type":"quorum"')));
    const before = (await quorumMsgs()).length;
    await fetch(`${SVC}/control/leg?leg=b&mode=gone`, { method: "POST" });
    try {
      // No re-check: a sync's quorum reads reach leg B through the Worker's
      // synchronous XHR, which drops the leg and tells the page at once.
      await call(page, "sync", { slice: 25 });
      await expect.poll(async () => (await quorumMsgs()).length, { timeout: 60_000 }).toBeGreaterThan(before);
      const m = JSON.parse((await quorumMsgs()).at(-1));
      expect(m.dead).toBe("http://localhost:8413/rpc-b");
      expect(m.status).toBe(410);
      expect(m.gate.shielded_spends_allowed).toBe(false);
      await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 1/2");
      await expect(page.locator("#unshield-btn")).toBeDisabled();
      expect(await callErr(page, "unshield", { to: recipient, lamports: 1000 })).toMatch(/^QUORUM_BLOCKED: /);
    } finally {
      await fetch(`${SVC}/control/leg?leg=b&mode=live`, { method: "POST" });
    }
    await tab(page, "settings");
    await page.click("#probe-btn");
    await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
  });

  await test.step("fail closed mid-session: a leg revoked (410) without any re-check blocks the next spend at once", async () => {
    const { address } = await call(page, "shielded-address", { index: 4 });
    await fetch(`${SVC}/control/leg?leg=b&mode=gone`, { method: "POST" });
    try {
      // No click on #probe-btn: the spend itself discovers the revoked leg.
      expect(await callErr(page, "transfer", { to: address, lamports: 1000 })).toMatch(/^QUORUM_BLOCKED: /);
      await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 1/2");
      await expect(page.locator("#xfer-btn")).toBeDisabled();
      await expect(page.locator("#shield-btn")).toBeDisabled();
      await expect(page.locator("#ep-body")).toContainText("gone (410)");
      expect(await callErr(page, "shield", { lamports: 1000 })).toMatch(/^QUORUM_BLOCKED: /);
      expect((await call(page, "swap-blockers")).blockers.join("\n")).toContain("fewer than 2 diverse RPC legs");
    } finally {
      await fetch(`${SVC}/control/leg?leg=b&mode=live`, { method: "POST" });
    }
    await tab(page, "settings");
    await page.click("#probe-btn");
    await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
  });

  await test.step("fail closed: a revoked leg (410) blocks every shielded spend", async () => {
    await fetch(`${SVC}/control/leg?leg=b&mode=gone`, { method: "POST" });
    try {
      await tab(page, "settings");
    await page.click("#probe-btn");
      await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 1/2");
      await expect(page.locator("#quorum-alert")).toContainText("second RPC endpoint");
      await expect(page.locator("#shield-btn")).toBeDisabled();
      await expect(page.locator("#xfer-btn")).toBeDisabled();
      await expect(page.locator("#unshield-btn")).toBeDisabled();
      expect(await callErr(page, "transfer", { to: recipient, lamports: 1000 })).toContain("QUORUM_BLOCKED");
      expect(await callErr(page, "unshield", { to: recipient, lamports: 1000 })).toContain("QUORUM_BLOCKED");
      expect((await call(page, "swap-blockers")).blockers.join("\n")).toContain("fewer than 2 diverse RPC legs");
      // Viewing stays usable.
      expect((await call(page, "balances")).shielded.spendable_lamports).toBe(0.04 * SOL);
    } finally {
      await fetch(`${SVC}/control/leg?leg=b&mode=live`, { method: "POST" });
    }
    await tab(page, "settings");
    await page.click("#probe-btn");
    await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
  });

  await test.step("swap planning UX with a maker quote and the ADR-005 memo", async () => {
    await tab(page, "swap");
    await page.click("#quotes-btn");
    await expect(page.locator("#q-best")).toContainText("Bid 760.08");
    await expect(page.locator("#q-profile")).toContainText("t2 +7 d (604800 s)");
    await expect(page.locator("#q-return")).toHaveText(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC \(\d+\)/);
    await expect(page.locator("#memo-outcome")).toHaveText("on: both sides publish the same signed quote memo");
    await page.click("details.advanced:has(#memo-toggle) > summary");
    await page.uncheck("#memo-toggle");
    await expect(page.locator("#memo-outcome")).toHaveText("off because you opted out");
    await page.check("#memo-toggle");
    await page.fill("#swap-amt", "2");
    await page.locator("#swap-amt").dispatchEvent("change");
    await expect(page.locator("#q-cap")).toContainText("above the 1 SOL Devnet cap");
    // The reminder and Start swap stay disabled while any blocker remains (here: the Devnet cap).
    await expect(page.locator("#ics-btn")).toBeDisabled();
    await expect(page.locator("#swap-btn")).toBeDisabled();
    await expect(page.locator("#swap-blockers")).not.toContainText("no browser swap session");
    await expect(page.locator("#swap-blockers")).toContainText("Devnet per-swap cap");
  });

  await test.step("Starter Pack redeem code (proof of work in the Worker)", async () => {
    await tab(page, "faucet");
    await page.fill("#faucet-code", "pf-zph-ab12-cd34");
    await page.fill("#faucet-zaddr", ZEPHYR_TEST_ADDRESS);
    await page.click("#faucet-redeem");
    await expect(page.locator("#faucet-out")).toContainText("Starter Pack queued", { timeout: 120_000 });
  });

  await test.step("wipe local storage, restore from the phrase alone, recover the shielded balance", async () => {
    const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
    await call(page, "wipe-local");
    await page.reload();
    await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
    expect((await call(page, "vault-status")).exists).toBe(false);
    await mode(page, "restore");
    await page.fill("#restore-phrase", phrase);
    await expect(page.locator("#restore-count")).toHaveText("24 / 24 words");
    await newPass(page);
    await page.click("#restore-btn");
    await expect(page.locator("#w-address")).toHaveText(mainAddress);
    await addLocalLegs(page);
    await connect(page);
    const s = await syncNow(page);
    expect(s.balance.spendable_lamports).toBe(0.04 * SOL);
    expect(s.balance.unspent_note_count).toBe(2);
  });

  expect(errors).toEqual([]);
  expect(await page.evaluate(() => window.__pwCsp)).toEqual([]);
});

test("zero manual RPC entry: the default legs connect on unlock, and an encrypted wallet file restores identical Public and Shielded addresses in a fresh profile", async ({ page, browserName, request }) => {
  test.skip(!ENABLED, "start tests/localnet.mjs and set PARNOTE_E2E_LOCALNET=1");
  test.setTimeout(600_000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await request.fetch(`${E2E}__test/rpc-a-log`, { method: "DELETE" });
  await booted(page, `${E2E}?services=${encodeURIComponent(SVC)}`);
  await createViaUi(page);
  // No endpoint was added by hand: /rpc/a (same origin) plus Leg 2.
  await expect(page.locator("#b-sync")).toContainText("Connected (pins verified)", { timeout: 180_000 });
  await expect(page.locator("#pill-quorum")).toHaveText("RPC quorum 2/2");
  await expect(page.locator("#pill-quorum")).toHaveClass(/pill-ok/);
  const eps = (await call(page, "status")).endpoints;
  expect(eps.map((e) => [e.operator_id, e.live, e.same_origin])).toEqual([
    ["parnote-devnet", true, true],
    ["solana-public", true, false],
  ]);
  const address = (await page.locator("#w-address").textContent()).trim();
  await expect(page.locator("#w-shielded")).toHaveText(/^[1-9A-HJ-NP-Za-km-z]{60,}$/);
  const shielded = (await page.locator("#w-shielded").textContent()).trim();
  // Real synchronous XHRs of the Rust client reached /rpc/a, all with the
  // exact Origin, no Referer and no Authorization from the browser.
  const log = await (await request.fetch(`${E2E}__test/rpc-a-log`)).json();
  expect(log.some((e) => !e.probe && e.methods.some((m) => m !== "getEpochInfo"))).toBe(true);
  for (const e of log) {
    expect([e.origin, e.referer, e.authorization]).toEqual([E2E.replace(/\/$/, ""), null, false]);
  }
  await tab(page, "settings");
  await page.fill("#export-pass", PASSWORD);
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#export-file-btn")]);
  const bytes = readFileSync(await dl.path());

  const b = await freshProfile(browserName);
  try {
    await booted(b.page, `${E2E}?services=${encodeURIComponent(SVC)}`);
    await mode(b.page, "import");
    expect(dl.suggestedFilename()).toMatch(/\.parnote$/);
    await b.page.setInputFiles("#import-file", { name: dl.suggestedFilename(), mimeType: "application/octet-stream", buffer: bytes });
    await b.page.fill("#import-pass", PASSWORD);
    await b.page.click("#import-btn");
    await expect(b.page.locator("#wallet-open")).toBeVisible();
    await expect(b.page.locator("#w-address")).toHaveText(address);
    await expect(b.page.locator("#b-sync")).toContainText("Connected (pins verified)", { timeout: 180_000 });
    await expect(b.page.locator("#w-shielded")).toHaveText(shielded);
  } finally {
    await b.close();
  }
  expect(errors).toEqual([]);
  expect(await page.evaluate(() => window.__pwCsp)).toEqual([]);
});
