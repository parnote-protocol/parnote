// SPDX-License-Identifier: AGPL-3.0-or-later
// W-1: the lazily loaded browser Zephyr wallet (pinned myzephyr-ts) in the
// wallet Worker and the library's own child worker, in Chromium, Firefox and
// WebKit under the production CSP and Trusted Types. The local build points the library at the loopback mock
// services (`?services=`), whose `/zephyr` daemon answers 404, so the real
// library loads, derives the wallet and reports a failed scan. The swap leg
// (lock and sweep with their write-ahead log) runs against a scripted wallet
// double in the `e2e-local` Worker (`zephyr-harness`).
import { test, expect, freshProfile } from "./fixtures.mjs";
import { E2E, PASSWORD, PROD, SVC, booted, call, callErr, createViaUi, tab } from "./helpers.mjs";

const PAGE = `${E2E}?services=${encodeURIComponent(SVC)}`;
const ZEPHYR_ADDR = /^ZEPHYR[1-9A-HJ-NP-Za-km-z]{89,114}$/;
const ASSETS = ["ZPH", "ZSD", "ZRS", "ZYS"];

async function hits(request, base = E2E) {
  return (await request.get(`${base}__test/hits`)).json();
}

const zephyrHits = (h) => Object.entries(h).filter(([p]) => p.startsWith("/zephyr/"));

async function openZephyrUi(page) {
  await tab(page, "swap");
  await page.fill("#zw-pass", PASSWORD);
  await page.press("#zw-pass", "Enter");
  await expect(page.locator("#zw-box")).toBeVisible({ timeout: 120_000 });
  return (await page.locator("#zw-address").textContent()).trim();
}

const messages = (page) => page.evaluate(() => window.__pwMessages.slice());
const cspViolations = (page) => page.evaluate(() => window.__pwCsp.slice());

test("lazy load: nothing of the Zephyr library loads at boot or unlock; the Swap tab loads and verifies it", async ({ page, request }) => {
  await request.delete(`${E2E}__test/hits`);
  await booted(page, PAGE);
  await createViaUi(page);
  await call(page, "lock");
  await call(page, "unlock", { password: PASSWORD });
  expect(zephyrHits(await hits(request))).toEqual([]);
  let s = await call(page, "status");
  expect(s.zephyr.loaded).toBe(false);
  expect(s.assets.zephyr.state).toBe("idle");
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent));
  await page.fill("#unlock-pass", PASSWORD);
  await page.press("#unlock-pass", "Enter");
  await page.locator("#wallet-open").waitFor({ state: "visible" });
  expect(zephyrHits(await hits(request))).toEqual([]);
  // The first Swap opening starts the download; the indicator turns green.
  await tab(page, "swap");
  await expect(page.locator('.asset-status[data-asset="zephyr"]')).toHaveAttribute("data-state", "ready", { timeout: 120_000 });
  await expect(page.locator('.asset-status[data-asset="zephyr"] .asset-text')).toContainText("Zephyr wallet library ready");
  const h = Object.fromEntries(zephyrHits(await hits(request)));
  expect(h["/zephyr/zephyr-ts.browser.js"]).toBeGreaterThanOrEqual(1);
  expect(h["/zephyr/zephyr.wasm"]).toBe(1);
  expect(h["/zephyr/zephyr.worker.js"]).toBeGreaterThanOrEqual(1);
  // Progress went through "downloading" with the manifest total.
  const ev = (await messages(page)).map((m) => JSON.parse(m)).filter((m) => m.type === "asset" && m.name === "zephyr");
  expect(ev.some((m) => m.state === "downloading" && m.totalBytes === 1834702 + 656527 + 5728159)).toBe(true);
  expect(ev.at(-1).state).toBe("ready");
  s = await call(page, "status");
  expect(s.zephyr.loaded).toBe(true);
  expect(s.zephyr.state).toBe("closed");
  expect(await cspViolations(page)).toEqual([]);
});

test("a tampered zephyr.wasm is refused before it is compiled", async ({ page, request }) => {
  await request.post(`${E2E}__test/tamper?target=zephyr-wasm`);
  try {
    await booted(page, PAGE);
    await call(page, "create", { password: PASSWORD });
    const err = await callErr(page, "zephyr-prefetch");
    expect(err).toMatch(/ZEPHYR_INTEGRITY: SHA-256 .* does not match the pin/);
    expect((await call(page, "status")).assets.zephyr.state).toBe("error");
    expect((await call(page, "zephyr-status")).loaded).toBe(false);
  } finally {
    await request.post(`${E2E}__test/tamper`);
  }
  // The next request retries with the genuine bytes.
  await call(page, "zephyr-prefetch");
  expect((await call(page, "zephyr-status")).loaded).toBe(true);
});

test("open: the wallet derives in the Worker, shows its address and per-asset rows, and the scan error", async ({ page }) => {
  await booted(page, PAGE);
  await createViaUi(page);
  await tab(page, "swap");
  // A wrong password derives nothing.
  await page.fill("#zw-pass", "wrong password entirely");
  await page.press("#zw-pass", "Enter");
  await expect(page.locator("#zw-msg")).toHaveClass(/is-err/, { timeout: 120_000 });
  await expect(page.locator("#zw-box")).toBeHidden();
  const address = await openZephyrUi(page);
  expect(address).toMatch(ZEPHYR_ADDR);
  await expect(page.locator("#zw-pass")).toHaveValue("");
  // The mock daemon is not a Zephyr daemon: the scan fails visibly.
  await expect(page.locator("#zw-sync")).toContainText("Scan failed", { timeout: 120_000 });
  for (const a of ASSETS) {
    await page.selectOption("#swap-asset", `zephyr:${a}`);
    await expect(page.locator(`[data-zasset="${a}"]`)).toHaveClass(/is-selected/);
    await expect(page.locator("#q-zbal")).toHaveText("scan failed (see below)");
    await expect(page.locator(`#zw-b-${a}`)).toHaveText("not scanned yet");
  }
  const { blockers } = await call(page, "swap-blockers");
  expect(blockers.join("\n")).not.toContain("browser Zephyr wallet is not open");
  expect(blockers.join("\n")).not.toContain("no browser swap session");
  if (blockers.length) await expect(page.locator("#swap-btn")).toBeDisabled();
  const z = await call(page, "zephyr-status");
  expect(z.state).toBe("ready");
  expect(z.address).toBe(address);
  expect(z.restore_height).toBe(481800);
  expect(z.library).toBe("myzephyr-ts 2.3.0-sec.2-ts.2");
  expect(z.sync_error).toMatch(/^ZEPHYR: DAEMON_ERROR/);
  // The Wallet tab shows the state of the ZPH row.
  await tab(page, "wallet");
  await expect(page.locator("#b-zph")).toHaveText("scanning...");
  // No key crossed the boundary: compare with the explicit, re-authenticated export.
  const before = await messages(page);
  const { spend_key_hex: key } = await call(page, "export-zephyr", { password: PASSWORD });
  expect(key).toMatch(/^[0-9a-f]{64}$/);
  for (const m of before) expect(m.toLowerCase()).not.toContain(key);
  expect(await cspViolations(page)).toEqual([]);
  // Lock closes the Zephyr wallet and clears its view.
  await call(page, "lock");
  expect((await call(page, "zephyr-status")).state).toBe("closed");
  expect((await call(page, "zephyr-status")).address).toBe(null);
  await page.fill("#unlock-pass", PASSWORD);
  await page.press("#unlock-pass", "Enter");
  await page.locator("#wallet-open").waitFor({ state: "visible" });
  await tab(page, "swap");
  await expect(page.locator("#zw-box")).toBeHidden();
  await expect(page.locator("#zw-address")).toHaveText("");
});

test("deterministic: the same recovery phrase gives the same Zephyr address in another profile", async ({ page, browserName }) => {
  await booted(page, PAGE);
  await createViaUi(page);
  const a = await openZephyrUi(page);
  const { phrase } = await call(page, "export-phrase", { password: PASSWORD });
  const b = await freshProfile(browserName);
  try {
    await booted(b.page, PAGE);
    await call(b.page, "restore", { phrase, password: PASSWORD });
    const z = await call(b.page, "zephyr-open", { password: PASSWORD, api: `${SVC}/zephyr` });
    expect(z.address).toBe(a);
    // Another wallet gets another address.
    await call(b.page, "create", { password: PASSWORD });
    const other = await call(b.page, "zephyr-open", { password: PASSWORD, api: `${SVC}/zephyr` });
    expect(other.address).toMatch(ZEPHYR_ADDR);
    expect(other.address).not.toBe(a);
  } finally {
    await b.close();
  }
});

test("swap leg (harness): lock for every asset and the sweep log intent before relay; keys never cross", async ({ page }) => {
  await booted(page, PAGE);
  await createViaUi(page);
  const address = await openZephyrUi(page);
  for (const [i, a] of ASSETS.entries()) {
    const swapId = `${String(i + 1).padStart(2, "0")}${"ab".repeat(15)}`;
    const r = await call(page, "zephyr-harness", { kind: "lock", asset: `zephyr:${a}`, amount: "2000000000000", swapId, address: `ZEPHYR${"9".repeat(92)}` });
    expect(r.error).toBe(null);
    expect(r.result.status).toBe("complete");
    expect(r.calls).toEqual(["prepareTransfer", "relayPrepared"]);
    const recs = r.wal.trim().split("\n").map((l) => JSON.parse(l));
    expect(recs.map((x) => x.event)).toEqual(["lock-intent", "lock-relayed"]);
    expect(recs[0].asset).toBe(a);
    expect(recs[0].amount).toBe("2000000000000");
  }
  const steps = (await messages(page)).map((m) => JSON.parse(m)).filter((m) => m.type === "zephyr-step");
  expect(steps.filter((s) => s.swap_id === `01${"ab".repeat(15)}`).map((s) => s.stage)).toEqual(["build", "log", "relay", "logged", "done"]);
  await expect(page.locator("#zw-msg")).toContainText("Zephyr lock: finished (complete)");
  // An unknown relay outcome stays in doubt; a split build never relays.
  const doubt = await call(page, "zephyr-harness", { kind: "lock", asset: "zephyr:ZSD", amount: "1000000000000", swapId: "cc".repeat(16), outcome: "unknown" });
  expect(doubt.result.status).toBe("in-doubt");
  await expect(page.locator("#zw-msg")).toHaveClass(/is-err/);
  const split = await call(page, "zephyr-harness", { kind: "lock", asset: "zephyr:ZRS", amount: "1000000000000", swapId: "dd".repeat(16), split: true });
  expect(split.error).toMatch(/more than one transaction/);
  expect(split.calls).toEqual(["prepareTransfer", "discardPrepared"]);
  expect(split.wal).toBe("");
  // The sweep restores the joint wallet from its key inside the Worker and
  // sweeps to the browser wallet's own address; the key is guarded meanwhile.
  const jointKey = "5e".repeat(32);
  const sweep = await call(page, "zephyr-harness", { kind: "sweep", asset: "zephyr:ZYS", swapId: "ee".repeat(16), jointKey, address });
  expect(sweep.error).toBe(null);
  expect(sweep.result.status).toBe("complete");
  expect(sweep.calls).toEqual(["sync", "prepareSweepUnlocked", "relayPrepared", "close"]);
  expect(sweep.wal).toContain(`"address":"${address}"`);
  const all = await messages(page);
  // The harness request itself carried the key from the test; no Worker message does.
  for (const m of all) expect(m).not.toContain(jointKey);
  const { names } = await call(page, "test-opfs-names");
  expect(names).toContain(`zwal-${"ee".repeat(16)}.log`);
  expect(names.filter((n) => n.startsWith("wal-"))).toEqual([]);
});

test("the message guard refuses a Worker message that carries a held secret", async ({ page }) => {
  await booted(page, PAGE);
  await call(page, "create", { password: PASSWORD });
  const secret = "7f".repeat(32);
  expect((await call(page, "zephyr-guard-probe", { secret })).posted).toBe(true);
  const all = await messages(page);
  for (const m of all) expect(m).not.toContain(secret);
  expect(all.some((m) => m.includes('"code":"SECRET_LEAK"'))).toBe(true);
});

test("the published Worker has no Zephyr harness operations and loads nothing before Swap", async ({ page, request }) => {
  await request.delete(`${PROD}__test/hits`);
  await booted(page, PROD);
  await call(page, "create", { password: PASSWORD });
  expect(await callErr(page, "zephyr-harness", { kind: "lock" })).toMatch(/^UNKNOWN_OP/);
  expect(await callErr(page, "zephyr-guard-probe", { secret: "7f".repeat(32) })).toMatch(/^UNKNOWN_OP/);
  expect((await call(page, "zephyr-status")).state).toBe("closed");
  expect(zephyrHits(await hits(request, PROD))).toEqual([]);
  const manifest = await (await request.get(`${PROD}manifest.json`)).json();
  expect(manifest.files["zephyr/zephyr.wasm"].sha256).toBe("4e1146921481f99f01b676bff3a7d07a06e0c612f8a9b99c7e78d4675a209a8d");
  expect(manifest.files["zephyr/zephyr-ts.browser.js"].sha256).toBe("38bf314d49d5c8f3d560fdefebe46f8fa561ea531f5e30bc0c7b1de7da7d51a8");
  expect(manifest.files["zephyr/zephyr.worker.js"].sha256).toBe("8c24065537fc40f5eff572340b6ada6c51e4cd86f493f443d3cd746797b244d3");
  expect(manifest.files["zephyr/LICENSE.txt"]).toBeTruthy();
  expect(manifest.files["zephyr/LICENSE-zephyr-core.txt"]).toBeTruthy();
});
