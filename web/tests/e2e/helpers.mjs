// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared Playwright helpers. `tapWorker` is test harness only: it records
// every message the wallet Worker posts to the page (to prove that no
// secret crosses the boundary unrequested) and lets a test call Worker
// operations directly. The published page has no such hook.

export const PROD = "http://127.0.0.1:8411/";
export const E2E = "http://127.0.0.1:8412/";
export const SVC = "http://127.0.0.1:8413";

export async function tapWorker(page) {
  await page.addInitScript(() => {
    const Native = window.Worker;
    window.__pwMessages = [];
    window.__pwCsp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__pwCsp.push(`${e.violatedDirective} ${e.blockedURI}`));
    function Tapped(url, opts) {
      const w = new Native(url, opts);
      window.__pwWorker = w;
      w.addEventListener("message", (ev) => window.__pwMessages.push(JSON.stringify(ev.data)));
      w.addEventListener("securitypolicyviolation", (e) => window.__pwCsp.push(`worker ${e.violatedDirective} ${e.blockedURI}`));
      return w;
    }
    Tapped.prototype = Native.prototype;
    window.Worker = Tapped;
    let next = 1e6;
    window.__pwCall = (op, args = {}) =>
      new Promise((resolve, reject) => {
        const id = next++;
        const h = (ev) => {
          const d = ev.data;
          if (!d || d.type !== "reply" || d.id !== id) return;
          window.__pwWorker.removeEventListener("message", h);
          if (d.ok) resolve(d.data);
          else reject(new Error(`${d.code}: ${d.message}`));
        };
        window.__pwWorker.addEventListener("message", h);
        window.__pwWorker.postMessage({ id, op, ...args });
      });
  });
}

export async function booted(page, url = PROD) {
  await page.goto(url);
  await page.waitForFunction(() => /Build verified|failed/.test(document.getElementById("pill-integrity").textContent), null, { timeout: 60000 });
}

export async function call(page, op, args = {}) {
  return page.evaluate(([o, a]) => window.__pwCall(o, a), [op, args]);
}

export async function callErr(page, op, args = {}) {
  return page.evaluate(([o, a]) => window.__pwCall(o, a).then(() => null, (e) => e.message), [op, args]);
}

export const PASSWORD = "correct horse battery staple";

// Navigation of the tabbed layout (selectors and navigation only).
/** Opens an unlocked-app tab: wallet, swap, faucet or settings. */
export async function tab(page, name) {
  await page.click(`#tab-${name}`);
}

/** Picks an onboarding mode: create, restore, import or external. */
export async function mode(page, name) {
  await page.click(`#ob-tab-${name}`);
}

/** Opens one inline action panel of the Wallet tab (receive, shield, send,
 *  unshield) if it is not open yet. */
export async function action(page, name) {
  await tab(page, "wallet");
  const btn = name === "receive" ? "#receive-btn" : `#act-${name}`;
  if ((await page.getAttribute(btn, "aria-expanded")) !== "true") await page.click(btn);
}
