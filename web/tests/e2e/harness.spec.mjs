// SPDX-License-Identifier: AGPL-3.0-or-later
// The local end-to-end build (dist-e2e/, `e2e-local`) without a validator:
// the harness-only Worker operations, its own manifest key and feature
// binding, the auto-lock race, WAL durability across reloads in the probe
// namespace, the local wipe, and loopback-only service overrides.
import { test, expect } from "./fixtures.mjs";
import { E2E, PASSWORD, PROD, SVC, booted, call, callErr, createViaUi, tab } from "./helpers.mjs";

const lockedMessages = (page) => page.evaluate(() => window.__pwMessages.filter((m) => m.includes('"type":"locked"')));

test("the e2e-local build pins its own manifest key and features; a foreign manifest is refused both ways", async ({ page, request }) => {
  await booted(page, E2E);
  const s = await call(page, "status");
  expect(s.features).toBe("e2e-local");
  expect(s.profile.build_features).toBe("e2e-local");
  expect(s.profile.manifest_signer_pubkey).toBe("4uQDYXkaiBt7tRLg3mScsev1vjdF7L2Vu4FDpZuhhgdo");
  // The production manifest (validly signed by the Devnet key) is refused
  // by the e2e-local Worker, and the other way round.
  for (const [base, url] of [
    [E2E, E2E],
    [PROD, PROD],
  ]) {
    await request.post(`${base}__test/tamper?target=foreign-manifest`);
    try {
      await page.goto(url);
      await page.waitForFunction(() => /failed/.test(document.getElementById("pill-integrity").textContent), null, { timeout: 60000 });
      await expect(page.locator("#status-line")).toHaveAttribute("data-code", "MANIFEST");
    } finally {
      await request.post(`${base}__test/tamper`);
    }
  }
});

test("tab-reload resume: the WAL append path survives a reload in its own probe namespace", async ({ page }) => {
  await booted(page, E2E);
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
  // The probe never touched the real swap-log namespace.
  const { names } = await call(page, "test-opfs-names");
  expect(names).toContain(`probe-${id}.log`);
  expect(names.filter((n) => n.startsWith("wal-"))).toEqual([]);
  await call(page, "unlock", { password: PASSWORD });
  expect((await call(page, "status")).unlocked).toBe(true);
});

test("IndexedDB and OPFS wipe (harness operation), then seed-only recovery restores the same keys", async ({ page }) => {
  await booted(page, E2E);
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

test("auto-lock never fires mid-job or while a swap secret is in flight", async ({ page }) => {
  await booted(page, `${E2E}?autolock=5`);
  await call(page, "create", { password: PASSWORD });
  expect((await call(page, "status")).auto_lock_s).toBe(5);
  // A job suspended at an await for longer than the auto-lock window (as
  // ensureProver() is while it downloads the proving key) keeps the wallet:
  // the lock check is queued behind it, and its completion counts as
  // activity.
  expect((await call(page, "test-busy", { ms: 8000 })).unlocked).toBe(true);
  expect(await lockedMessages(page)).toEqual([]);
  // A secret in flight blocks the auto-lock however long the wait.
  await call(page, "test-secret-in-flight", { on: true });
  await expect(page.locator("#secret-banner")).toBeVisible();
  await page.waitForTimeout(8000);
  expect(await lockedMessages(page)).toEqual([]);
  // Once the secret has landed, inactivity locks as usual.
  await call(page, "test-secret-in-flight", { on: false });
  await expect(page.locator("#secret-banner")).toBeHidden();
  await expect.poll(async () => (await lockedMessages(page)).join(), { timeout: 15000, intervals: [500] }).toContain("inactivity");
  expect(await callErr(page, "export-phrase", { password: PASSWORD })).toContain("LOCKED");
});

// ------------------------------------------ Phase 3.5b multi-asset swap UI

test("multi-asset quotes: each Zephyr asset shows its tag, quote and status; non-OK notices and asset spoofing", async ({ page }) => {
  test.setTimeout(480_000);
  const open = async (mode, first) => {
    await booted(page, `${E2E}?services=${encodeURIComponent(`${SVC}/mode/${mode}`)}`);
    if (first) {
      await createViaUi(page);
    } else {
      await page.fill("#unlock-pass", PASSWORD);
      await page.click("#unlock-btn");
    }
    await tab(page, "swap");
  };
  // Mode "multi": ZSD quotes with a widened reserve-ratio spread, ZYS is paused.
  await open("multi", true);
  // First opening quotes the default asset.
  await expect(page.locator("#q-asset")).toHaveText("zephyr:ZPH");
  // Readable decimals from the 1e8 integers (BigInt), the raw values in the title.
  await expect(page.locator("#q-best")).toHaveText("Bid 760.08 / ask 779.28 ZPH per SOL (indicative)");
  await expect(page.locator("#q-best")).toHaveAttribute("title", "bid_e8 76008493934, ask_e8 77927803654 (ZPH per SOL x 1e8)");
  await expect(page.locator("#q-status")).toHaveText("OK");
  // Direction, plain roles, the indicative receive amount and readable timelocks.
  await expect(page.locator("#q-direction")).toHaveText("You send SOL and receive ZPH (you are the SOL sender)");
  await expect(page.locator("#q-receive")).toHaveText("About 380.04 ZPH for 0.5 SOL (at the bid, before the escrow fee)");
  await expect(page.locator("#q-profile")).toHaveText("t0 +1 h (3600 s), claim window 30 min (1800 s), t2 +7 d (604800 s)");
  await expect(page.locator("#q-return")).toContainText("As the SOL sender: refund before t2");
  await expect(page.locator("#q-return")).toHaveText(/ local · \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC \(\d+\)/);
  await expect(page.locator("#q-return")).not.toContainText("alice");
  await page.fill("#swap-amt", "1.25");
  await expect(page.locator("#q-receive")).toHaveText("About 950.11 ZPH for 1.25 SOL (at the bid, before the escrow fee)");
  // Never coerced: an invalid amount clears the estimate and blocks the plan.
  await page.fill("#swap-amt", "abc");
  await expect(page.locator("#q-receive")).toHaveText("-");
  await expect(page.locator("#swap-amt-msg")).toHaveAttribute("data-code", "AMOUNT");
  await expect(page.locator("#swap-blockers")).toContainText("enter a valid SOL amount");
  await expect(page.locator("#ics-btn")).toBeDisabled();
  await page.fill("#swap-amt", "0.5");
  await expect(page.locator("#q-receive")).toContainText("380.04 ZPH");
  // The calendar reminder stays disabled while any blocker remains.
  await expect(page.locator("#swap-blockers li").first()).toBeVisible();
  await expect(page.locator("#ics-btn")).toBeDisabled();
  await page.selectOption("#swap-asset", "zephyr:ZRS");
  await expect(page.locator("#q-asset")).toHaveText("zephyr:ZRS");
  await expect(page.locator("#q-best")).toHaveText("Bid 1,302.00 / ask 1,335.00 ZRS per SOL (indicative)");
  await expect(page.locator("#q-direction")).toContainText("receive ZRS");
  await expect(page.locator("#q-status")).toHaveText("OK, reserve ratio 549.59%");
  await expect(page.locator("#q-status-row")).not.toHaveClass(/row-alert/);
  // A widened reserve-ratio spread is flagged with the ratio.
  await page.selectOption("#swap-asset", "zephyr:ZSD");
  await expect(page.locator("#q-best")).toHaveText("Bid 64.28 / ask 65.90 ZSD per SOL (indicative)");
  await expect(page.locator("#q-status")).toHaveText("RESERVE_RATIO_WIDENED, reserve ratio 421.50%");
  await expect(page.locator("#q-status-row")).toHaveClass(/row-alert/);
  await expect(page.locator("#swap-btn")).toBeDisabled();
  // A paused asset shows the maker's PAUSED notice and no price.
  await page.selectOption("#swap-asset", "zephyr:ZYS");
  await expect(page.locator("#q-asset")).toHaveText("zephyr:ZYS");
  await expect(page.locator("#q-status")).toHaveText("PAUSED: asset paused: Zephyr reserve ratio below the maker threshold or unavailable");
  await expect(page.locator("#q-status-row")).toHaveClass(/row-alert/);
  await expect(page.locator("#q-best")).toHaveText("-");
  await page.selectOption("#swap-asset", "zephyr:ZPH");
  await expect(page.locator("#q-status")).toHaveText("OK");

  // Neg-2 in the UI: a quote echoing another asset is never shown as this asset's price.
  await open("zrs-mismatch", false);
  await expect(page.locator("#q-status")).toHaveText("OK");
  await page.selectOption("#swap-asset", "zephyr:ZRS");
  // A refused quote is shown in the maker status row (never swallowed), and
  // no price or status of the previous asset survives it.
  await expect(page.locator("#q-status")).toHaveText('Quote refused: quote is for "zephyr:ZPH", not zephyr:ZRS.');
  await expect(page.locator("#q-status-row")).toHaveClass(/row-alert/);
  await expect(page.locator("#q-best")).toHaveText("-");
  await expect(page.locator("#q-receive")).toHaveText("-");

  // asset_status is allowlisted to the spec values: "UNAVAILABLE" and any
  // unknown value show a fixed notice and no price, never the raw string.
  await open("status", false);
  await expect(page.locator("#q-status")).toHaveText("OK");
  const unavailable = "UNAVAILABLE: the maker reports no quote for this asset";
  for (const asset of ["zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]) {
    await page.selectOption("#swap-asset", asset);
    await expect(page.locator("#q-asset")).toHaveText(asset);
    await expect(page.locator("#q-status")).toHaveText(unavailable);
    await expect(page.locator("#q-status-row")).toHaveClass(/row-alert/);
    await expect(page.locator("#q-best")).toHaveText("-");
    await expect(page.locator("#swap-btn")).toBeDisabled();
  }
  await expect(page.locator("body")).not.toContainText("PAUSED-RAW");
  // Switching back to a healthy asset clears the alert.
  await page.selectOption("#swap-asset", "zephyr:ZPH");
  await expect(page.locator("#q-status")).toHaveText("OK");
  await expect(page.locator("#q-status-row")).not.toHaveClass(/row-alert/);

  const api = (mode) => `${SVC}/mode/${mode}/maker`;
  // A maker that serves only ZPH answers INVALID_REQUEST for the others: a notice, not a price.
  const unserved = await call(page, "quotes", { api: api("zph-only"), asset: "zephyr:ZSD" });
  expect([unserved.ok, unserved.code, unserved.notice]).toEqual([false, "INVALID_REQUEST", "invalid request parameters"]);
  // The live maker's signed `{payload, signature}` form is unwrapped and checked the same way.
  const signed = await call(page, "quotes", { api: api("signed"), asset: "zephyr:ZYS" });
  expect([signed.ok, signed.asset, signed.bid_e8, signed.reserve_ratio_bps]).toEqual([true, "zephyr:ZYS", "3080000000", "54959"]);
  expect(await callErr(page, "quotes", { api: api("zrs-mismatch"), asset: "zephyr:ZRS" })).toContain("not zephyr:ZRS");
  // The Worker passes only spec asset_status values to the page.
  for (const [asset, status] of [
    ["zephyr:ZPH", "OK"],
    ["zephyr:ZSD", "UNAVAILABLE"],
    ["zephyr:ZRS", "UNAVAILABLE"],
    ["zephyr:ZYS", "UNAVAILABLE"],
  ]) {
    expect((await call(page, "quotes", { api: api("status"), asset })).asset_status).toBe(status);
  }
  expect((await call(page, "quotes", { api: api("multi"), asset: "zephyr:ZSD" })).asset_status).toBe("RESERVE_RATIO_WIDENED");
  // The Worker accepts only the SDK profile's swap assets, never a page string.
  for (const bad of ["ZSD", "zephyr:zsd", "monero:XMR", "zephyr:ZEPH", ""]) {
    expect(await callErr(page, "quotes", { api: api("multi"), asset: bad })).toContain("not a swap asset");
  }
});

test("service overrides are loopback-only even in the e2e-local build", async ({ page }) => {
  await booted(page, E2E);
  for (const api of ["https://evil.example/maker", "http://10.0.0.1:8413/maker", "http://127.0.0.1.evil.example/maker", "http://localhost.evil.example:80/x"]) {
    expect(await callErr(page, "quotes", { api })).toContain("loopback-only");
  }
});

// ------------------------------------- same-origin /rpc/a leg (Checkpoint 3)

const ORIGIN = E2E.replace(/\/$/, "");

async function rpcLog(request, reset = false) {
  const r = await request.fetch(`${E2E}__test/rpc-a-log`, { method: reset ? "DELETE" : "GET" });
  return r.json();
}

test("default legs: the same-origin /rpc/a proxy plus an independent operator; the proxy never takes a user token", async ({ page }) => {
  await booted(page, E2E);
  const s = await call(page, "status");
  expect(s.endpoints.map((e) => [e.url, e.operator_id, e.same_origin, e.has_token])).toEqual([
    [`${ORIGIN}/rpc/a`, "parnote-devnet", true, false],
    ["http://localhost:8413/rpc-b", "solana-public", false, false],
  ]);
  expect(s.profile.default_legs.map((l) => l.url)).toEqual(["/rpc/a", "http://localhost:8413/rpc-b"]);
  await call(page, "create", { password: PASSWORD });
  for (const url of [`${ORIGIN}/rpc/a#bearer=pasted-token`, `${ORIGIN}/other#bearer=pasted-token`]) {
    expect(await callErr(page, "add-endpoint", { url, operator_id: "mine" })).toContain("same-origin RPC proxy takes no token");
  }
  expect((await call(page, "status")).endpoints.every((e) => !e.has_token)).toBe(true);
});

test("the Worker's same-origin /rpc/a requests (fetch probe and synchronous XHR) carry the exact Origin under Referrer-Policy: no-referrer", async ({ page, request }) => {
  const resp = await page.goto(E2E);
  expect(resp.headers()["referrer-policy"]).toBe("no-referrer");
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent), null, { timeout: 60000 });
  expect(await page.evaluate(() => document.querySelector('meta[name="referrer"]').content)).toBe("no-referrer");
  await rpcLog(request, true);
  await call(page, "create", { password: PASSWORD });
  await call(page, "probe");
  // `connect` builds the Rust client, whose pin verification reaches every
  // configured leg through the Worker's synchronous XMLHttpRequest (it may
  // then fail closed without a local validator; the requests are what count).
  await page.evaluate(() => window.__pwCall("connect").catch(() => null));
  const log = await rpcLog(request);
  const probes = log.filter((e) => e.probe);
  const xhr = log.filter((e) => !e.probe);
  expect(probes.length).toBeGreaterThan(0);
  expect(xhr.length, JSON.stringify(log)).toBeGreaterThan(0);
  expect(xhr.flatMap((e) => e.methods).some((m) => ["getMultipleAccounts", "getAccountInfo"].includes(m))).toBe(true);
  for (const e of log) {
    expect(e.origin).toBe(ORIGIN);
    expect(e.sec_fetch_site === null || e.sec_fetch_site === "same-origin").toBe(true);
    expect(e.referer).toBe(null);
    expect(e.authorization).toBe(false);
    expect(e.cookie).toBe(false);
  }
});

test("a lock aborts in-flight network requests at once", async ({ page }) => {
  await booted(page, E2E);
  await call(page, "create", { password: PASSWORD });
  // Adding a leg re-probes every leg; the slow one answers only after 20 s.
  const started = Date.now();
  const probe = page.evaluate(() =>
    window.__pwCall("add-endpoint", { url: "http://localhost:8413/slow-rpc", operator_id: "slow-leg" }).then(() => "resolved", (e) => e.message),
  );
  await page.waitForTimeout(500);
  await call(page, "lock");
  const outcome = await probe;
  expect(outcome).toMatch(/ABORTED/);
  expect(Date.now() - started).toBeLessThan(10_000);
  expect((await call(page, "status")).unlocked).toBe(false);
});

test("auto-connect on unlock never blocks the unlocked view, is not user activity, and a failed import leaves WAL and OPFS slots byte-identical", async ({ page }) => {
  await booted(page, `${E2E}?autolock=5`);
  await createViaUi(page);
  // The background connection reports to the sync strip (connected with a
  // local validator, else below the quorum), never over the status line.
  await expect(page.locator("#b-sync")).toHaveText(/Connected \(pins verified\)|Not connected: /, { timeout: 60_000 });
  await expect(page.locator("#status-line")).toHaveText("Backup confirmed. Your wallet is ready.");
  // Background work never keeps the wallet unlocked: idle 5 s locks it
  // (watched through the page's message tap: a Worker call would count as
  // activity).
  await expect.poll(async () => (await lockedMessages(page)).join(), { timeout: 30_000, intervals: [500] }).toContain("inactivity");
  expect((await call(page, "status")).unlocked).toBe(false);
  // A failed import changes nothing: the probe WAL log, the OPFS names and
  // the IndexedDB vault are byte-identical afterwards.
  await call(page, "unlock", { password: PASSWORD });
  await call(page, "set-autolock", { seconds: 3600 });
  const id = "00cd".repeat(16);
  await call(page, "wal-probe", { swapId: id, write: "NEGOTIATED|" });
  const snap = async () => ({
    wal: (await call(page, "wal-probe", { swapId: id })).contents,
    names: (await call(page, "test-opfs-names")).names,
    vault: await page.evaluate(
      () =>
        new Promise((resolve) => {
          const rq = indexedDB.open("parnote-wallet");
          rq.onsuccess = () => {
            const st = rq.result.transaction("vault").objectStore("vault");
            const keys = st.getAllKeys();
            const vals = st.getAll();
            vals.onsuccess = () => resolve(keys.result.map((k, i) => `${k}:${[...new Uint8Array(vals.result[i].ct)].join(",")}`).join("|"));
          };
        }),
    ),
  });
  const before = await snap();
  const file = await page.evaluate((pw) => window.__pwCall("export-file", { password: pw }).then((r) => Array.from(r.file)), PASSWORD);
  for (const [bytes, pw] of [
    [file, "correct horse battery stapler"],
    [file.map((b, i) => (i === file.length - 40 ? b ^ 1 : b)), PASSWORD],
  ]) {
    const err = await page.evaluate(([b, p]) => window.__pwCall("import-file", { file: new Uint8Array(b), password: p, confirmOverwrite: true }).then(() => null, (e) => e.message), [bytes, pw]);
    expect(err).toMatch(/^FILE_(DECRYPT|FORMAT): /);
    expect(await snap()).toEqual(before);
  }
});
