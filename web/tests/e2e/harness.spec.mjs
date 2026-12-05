// SPDX-License-Identifier: AGPL-3.0-or-later
// The local end-to-end build (dist-e2e/, `e2e-local`) without a validator:
// the harness-only Worker operations, its own manifest key and feature
// binding, the auto-lock race, WAL durability across reloads in the probe
// namespace, the local wipe, and loopback-only service overrides.
import { test, expect } from "./fixtures.mjs";
import { E2E, PASSWORD, PROD, booted, call, callErr } from "./helpers.mjs";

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
      await expect(page.locator("#status-line")).toContainText("MANIFEST");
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

test("service overrides are loopback-only even in the e2e-local build", async ({ page }) => {
  await booted(page, E2E);
  for (const api of ["https://evil.example/maker", "http://10.0.0.1:8413/maker", "http://127.0.0.1.evil.example/maker", "http://localhost.evil.example:80/x"]) {
    expect(await callErr(page, "quotes", { api })).toContain("loopback-only");
  }
});
