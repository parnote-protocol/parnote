// SPDX-License-Identifier: AGPL-3.0-or-later
// W-2: live browser swaps of the `e2e-local` build on the local validator
// (tests/localnet.mjs: the pinned Devnet pool and escrow ELFs) against the
// local test maker (tests/swap-maker.mjs: the same `parnote-sdk-wasm`
// engine in the maker's role, a mock Zephyr chain). In Chromium, Firefox and
// WebKit, under the production CSP:
//
// - SOL -> Zephyr (taker Alice): Start swap, quote, PoW, signed terms
//   checked in the Worker, WAL, open_swap_public, the maker's lock observed
//   to its depth, set_ready, the maker's claim, the joint sweep to the
//   wallet's own Zephyr address (WAL-logged relay flow), Complete;
// - Zephyr -> SOL (taker Bob): the maker opens, the browser locks (WAL
//   logged, adopted by reconciliation), then a reload in the middle of the
//   swap: the swap resumes from its OPFS WAL after unlock, the maker sets
//   ready, the browser claims and settles, Complete;
// - no Worker message carries a key (the exported Zephyr spend key never
//   appears), no CSP violation.
//
//   node tests/localnet.mjs & node tests/swap-maker.mjs &
//   PARNOTE_E2E_LOCALNET=1 PARNOTE_E2E_SWAP=1 npx playwright test tests/e2e/swap.spec.mjs
import { test, expect } from "./fixtures.mjs";
import { E2E, PASSWORD, SVC, booted, call, createViaUi, tab } from "./helpers.mjs";
import { rpc } from "../localnet.mjs";

const ENABLED = process.env.PARNOTE_E2E_LOCALNET === "1" && process.env.PARNOTE_E2E_SWAP === "1";
const PAGE = `${E2E}?services=${encodeURIComponent(SVC)}`;

test.skip(!ENABLED, "needs tests/localnet.mjs and tests/swap-maker.mjs (PARNOTE_E2E_LOCALNET=1 PARNOTE_E2E_SWAP=1)");
test.setTimeout(600_000);

async function airdrop(addr, lamports) {
  const sig = await rpc("requestAirdrop", [addr, lamports]);
  await expect
    .poll(async () => {
      const s = await rpc("getSignatureStatuses", [[sig]]);
      return s && s.value[0] && s.value[0].confirmationStatus;
    }, { timeout: 120_000, intervals: [500] })
    .toBe("finalized");
}

async function ready(page) {
  await booted(page, PAGE);
  await createViaUi(page);
  await expect.poll(async () => (await call(page, "status")).connected, { timeout: 180_000, intervals: [1000] }).toBe(true);
  const real = await call(page, "test-durable-grant");
  test.info().annotations.push({ type: "storage", description: `persisted=${real.persisted} idb_strict=${real.idb_strict}` });
  await call(page, "swap-zephyr-mock", { api: SVC });
  const main = (await call(page, "status")).wallet.solana_address;
  return main;
}

async function openZephyr(page) {
  await tab(page, "swap");
  await page.fill("#zw-pass", PASSWORD);
  await page.press("#zw-pass", "Enter");
  await expect(page.locator("#zw-box")).toBeVisible({ timeout: 180_000 });
  return (await page.locator("#zw-address").textContent()).trim();
}

async function start(page, asset, direction) {
  await tab(page, "swap");
  await page.selectOption("#swap-asset", asset);
  await page.selectOption("#swap-dir", direction);
  await page.fill("#swap-amt", "0.1");
  await page.locator("#swap-amt").dispatchEvent("change");
  await expect(page.locator("#swap-btn")).toBeEnabled({ timeout: 60_000 });
  await page.click("#swap-btn");
  await expect(page.locator("#swap-msg")).toContainText("started", { timeout: 180_000 });
  const card = page.locator("#swap-cards article[data-swap]:not([data-swap=negotiating])").first();
  return { card, id: await card.getAttribute("data-swap") };
}

const phaseOf = (card) => card.getAttribute("data-phase");
const messages = (page) => page.evaluate(() => window.__pwMessages.slice());

async function noLeaks(page) {
  const { spend_key_hex: key } = await call(page, "export-zephyr", { password: PASSWORD });
  const all = await messages(page);
  const before = all.filter((m) => !m.includes('"spend_key_hex"'));
  for (const m of before) expect(m.toLowerCase()).not.toContain(key);
  expect(all.some((m) => m.includes("SECRET_LEAK"))).toBe(false);
  expect(await page.evaluate(() => window.__pwCsp.slice())).toEqual([]);
}

test("SOL -> ZSD: the browser opens, sets ready after the maker's lock, sweeps after the claim, Complete", async ({ page }) => {
  const main = await ready(page);
  await airdrop(main, 2_000_000_000);
  const zaddr = await openZephyr(page);
  const { card, id } = await start(page, "zephyr:ZSD", "sol_to_zph");
  expect(id).toMatch(/^[0-9a-f]{64}$/);
  await expect(card.locator(".stepper li")).toHaveCount(7);
  // The escrow opens, the maker locks ZSD, the lock reaches its depth.
  await expect.poll(() => phaseOf(card), { timeout: 240_000, intervals: [1000] }).toMatch(/confirming|ready|claim|complete/);
  // After the maker's claim the engine waits a random sweep jitter (minutes):
  // move the Worker's device clock past it (the escrow is terminal by then).
  await expect.poll(async () => (await card.textContent()).includes("sweep jitter") || (await phaseOf(card)) === "complete", { timeout: 300_000, intervals: [1000] }).toBe(true);
  await call(page, "test-clock-offset", { seconds: 1900 });
  await expect.poll(() => phaseOf(card), { timeout: 240_000, intervals: [1000] }).toBe("complete");
  await expect(card).toContainText("Complete: the swept funds are in your browser Zephyr wallet.");
  const v = (await call(page, "swap-list")).swaps.find((s) => s.swap_id === id);
  expect(v.outcome).toBe("alice_got_target");
  expect(v.txs.map((t) => t.kind)).toEqual(expect.arrayContaining(["open_swap_public", "set_ready"]));
  expect(v.zephyr_txs.some((t) => t.kind === "sweep" && t.status === "complete")).toBe(true);
  // The sweep paid the wallet's own Zephyr address in ZSD (mock ledger).
  const chain = await (await fetch(`${SVC}/zmock/state`)).json();
  expect(chain.outputs.some((o) => o.address === zaddr && o.asset === "ZSD")).toBe(true);
  // The Solana links point at the explorer; text only, no markup injection.
  await expect(card.locator(".swap-txs a").first()).toHaveAttribute("href", /^https:\/\/explorer\.solana\.com\/tx\/[1-9A-HJ-NP-Za-km-z]+\?cluster=devnet$/);
  await noLeaks(page);
});

test("ZPH -> SOL: the browser locks, a reload resumes the swap from its WAL, the browser claims, Complete", async ({ page }) => {
  const main = await ready(page);
  await airdrop(main, 1_000_000_000);
  const zaddr = await openZephyr(page);
  const { card, id } = await start(page, "zephyr:ZPH", "zph_to_sol");
  // The maker opens the escrow; the browser's lock is relayed and adopted.
  await expect.poll(() => phaseOf(card), { timeout: 240_000, intervals: [1000] }).toMatch(/confirming|ready|claim|complete/);
  const before = (await call(page, "swap-list")).swaps.find((s) => s.swap_id === id);
  expect(before.zephyr_txs).toEqual([expect.objectContaining({ kind: "lock", status: "complete" })]);
  const chain = await (await fetch(`${SVC}/zmock/state`)).json();
  // The relayed lock pays exactly the target amount of exactly ZPH (the ledger is shared across runs).
  const lock = chain.outputs.find((o) => o.hash === before.zephyr_txs[0].hash);
  // 0.1 SOL at the ZPH ask of tests/prices.mjs (779.27803654 ZPH per SOL).
  expect(lock).toEqual(expect.objectContaining({ asset: "ZPH", amount: "77927803654000" }));

  // Reload mid-swap: the page and the Worker restart; the swap is in the
  // OPFS WAL and the sidecar only.
  await page.reload();
  await page.waitForFunction(() => /Build verified/.test(document.getElementById("pill-integrity").textContent), null, { timeout: 60_000 });
  await page.fill("#unlock-pass", PASSWORD);
  await page.press("#unlock-pass", "Enter");
  await page.locator("#wallet-open").waitFor({ state: "visible" });
  await call(page, "test-durable-grant");
  await call(page, "swap-zephyr-mock", { api: SVC });
  await tab(page, "swap");
  const resumed = page.locator(`#swap-cards article[data-swap="${id}"]`);
  await expect(resumed).toBeVisible({ timeout: 180_000 });
  await expect(resumed).toContainText("from the swap log after a reload");
  await expect.poll(() => phaseOf(resumed), { timeout: 360_000, intervals: [1000] }).toBe("complete");
  await expect(resumed).toContainText("Complete: the SOL is in your wallet.");
  const v = (await call(page, "swap-list")).swaps.find((s) => s.swap_id === id);
  expect(v.outcome).toBe("bob_got_sol");
  expect(v.resumed).toBe(true);
  expect(v.txs.map((t) => t.kind)).toEqual(expect.arrayContaining(["claim"]));
  // Exactly one lock was ever relayed (the resume never locked again).
  const after = await (await fetch(`${SVC}/zmock/state`)).json();
  expect(after.outputs.filter((o) => o.address === lock.address)).toHaveLength(1);
  expect(zaddr).toMatch(/^ZEPHYR/);
  await noLeaks(page);
});
