// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: page (UI thread). Holds no secret: every key, proof
// and log lives in the wallet Worker. The page sends what the user types
// (passwords, a recovery phrase on restore) to the Worker and clears the
// field; it receives public data, and the recovery phrase only on an
// explicit, password re-authenticated export.

// Replaced by the build (scripts/build.mjs).
const BUILD = {
  workerUrl: "__PARNOTE_WORKER_URL__",
  workerSri: "__PARNOTE_WORKER_SRI__",
  preload: "__PARNOTE_WORKER_DEPS__",
  buildId: "__PARNOTE_BUILD_ID__",
};

const $ = (id) => document.getElementById(id);
// Loopback service override, honoured by the Worker only in the local
// end-to-end build (ignored by every published build).
const SERVICES = new URLSearchParams(location.search).get("services");
const svc = (path) => (SERVICES ? `${SERVICES}${path}` : undefined);
const LAMPORTS = 1_000_000_000;

// ------------------------------------------------------------- formatting -

export function fmtUtc(epoch) {
  if (epoch === null || epoch === undefined || !Number.isFinite(Number(epoch))) return "-";
  const d = new Date(Number(epoch) * 1000);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

function sol(lamports) {
  if (lamports === null || lamports === undefined) return "-";
  const n = Number(lamports);
  return `${(n / LAMPORTS).toFixed(9).replace(/0+$/, "").replace(/\.$/, "")} SOL`;
}

function lamportsOf(text) {
  const t = String(text).trim();
  if (!/^\d+(\.\d{1,9})?$/.test(t)) throw new Error("enter an amount in SOL with at most 9 decimals");
  const [w, f = ""] = t.split(".");
  return Number(w) * LAMPORTS + Number((f + "000000000").slice(0, 9));
}

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k === "title") e.title = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}

function metaRow(key, val, title) {
  const v = el("span", { class: "meta-val" }, val);
  if (title) v.title = title;
  return el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, key), v);
}

function timeVal(epoch) {
  // Human-readable UTC with the raw epoch for auditors.
  const span = el("span", {}, fmtUtc(epoch), " ", el("span", { class: "epoch" }, `(${epoch})`));
  return span;
}

function setPill(id, text, kind) {
  const p = $(id);
  p.textContent = text;
  p.className = `pill${kind ? ` pill-${kind}` : ""}`;
}

function say(text) {
  $("status-line").textContent = text;
}

function alertBox(id, text) {
  const a = $(id);
  a.hidden = !text;
  a.textContent = text || "";
}

// ----------------------------------------------------------------- worker -

let worker = null;
let nextId = 1;
const pending = new Map();

function call(op, args = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, ...args });
  });
}

function workerUrlPolicy() {
  if (!(self.trustedTypes && self.trustedTypes.createPolicy)) return (u) => u;
  const policy = self.trustedTypes.createPolicy("parnote-worker", {
    createScriptURL: (u) => {
      if (u !== BUILD.workerUrl) throw new TypeError("refused worker URL");
      return u;
    },
  });
  return (u) => policy.createScriptURL(u);
}

async function startWorker() {
  if (BUILD.workerSri.startsWith("__")) throw new Error("unbuilt page: run scripts/build.mjs");
  // Browsers cannot attach SRI to `new Worker()`: verify the Worker script
  // and its static imports with SRI first (same immutable `?v=` URLs).
  const deps = JSON.parse(BUILD.preload);
  await Promise.all(
    [{ url: BUILD.workerUrl, integrity: BUILD.workerSri }, ...deps].map(async (d) => {
      const r = await fetch(d.url, { integrity: d.integrity, credentials: "omit" });
      if (!r.ok) throw new Error(`${d.url}: ${r.status}`);
      await r.arrayBuffer();
    }),
  );
  const toUrl = workerUrlPolicy();
  worker = new Worker(toUrl(BUILD.workerUrl), { type: "module", name: "parnote-wallet" });
  worker.onmessage = (ev) => onWorkerMessage(ev.data);
  worker.onerror = (ev) => {
    say(`Worker failed: ${ev.message || "error"}`);
    setPill("pill-worker", "Worker failed", "bad");
  };
}

const view = { status: null, quote: null, plan: null };

function onWorkerMessage(m) {
  if (m.type === "reply") {
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.ok) p.resolve(m.data);
    else {
      const e = new Error(m.message);
      e.code = m.code;
      p.reject(e);
    }
    return;
  }
  if (m.type === "locked") {
    say(`Wallet locked: ${m.reason}.`);
    renderLocked();
  } else if (m.type === "progress") {
    say(m.message);
  } else if (m.type === "synced") {
    renderShielded(m.balance);
    $("b-sync").textContent = `${m.summary.records_applied} records, leaf ${m.summary.next_leaf_index}, verified ${m.summary.verified}`;
    say("Shielded notes synced.");
  } else if (m.type === "sync-error") {
    say(`Sync failed: ${m.message}`);
  } else if (m.type === "integrity") {
    say(`Discarded a cached artifact that failed verification: ${m.path}`);
  } else if (m.type === "error") {
    say(m.message);
  }
}

// Inactivity tracking for the Worker's auto-lock (no data, only a ping).
let lastPing = 0;
for (const ev of ["pointerdown", "keydown"]) {
  document.addEventListener(ev, () => {
    const now = Date.now();
    if (worker && now - lastPing > 2000) {
      lastPing = now;
      worker.postMessage({ op: "activity" });
    }
  }, { passive: true });
}

// ------------------------------------------------------------------ render -

function renderStatus(s) {
  view.status = s;
  setPill("pill-integrity", s.manifest ? `Build verified (${s.manifest.files} files)` : "Build unverified", s.manifest ? "ok" : "bad");
  setPill("pill-worker", "Keys in Worker", "ok");
  setPill(
    "pill-storage",
    s.opfs ? (s.persisted ? "Storage persistent" : "Storage not persistent") : "Storage ephemeral",
    s.opfs && s.persisted ? "ok" : "warn",
  );
  setPill("pill-tab", s.writer ? "This tab writes" : "Read-only tab", s.writer ? "ok" : "warn");
  $("network-badge").hidden = !(s.profile && s.profile.network === "devnet");
  renderEndpoints(s.endpoints, s.gate);
  renderIntegrity(s);
  if (!s.writer) {
    for (const id of ["create-btn", "restore-btn", "ext-btn", "ep-add", "fund-btn", "faucet-sol", "faucet-redeem"]) $(id).disabled = true;
    say("Another tab holds this wallet. This tab is read-only: you can view, but not change anything.");
  }
  if (s.unlocked) renderOpen(s.wallet, s.auto_lock_s);
  else renderLocked();
}

function renderIntegrity(s) {
  const box = $("integrity-meta");
  box.replaceChildren(
    metaRow("Build id", BUILD.buildId),
    metaRow("Signed manifest", s.manifest ? `${s.manifest.name}, ${s.manifest.files} files, signature verified` : "not verified"),
    metaRow("Manifest signer", s.profile ? s.profile.manifest_signer_pubkey : "-"),
    metaRow("Pool program", s.profile ? s.profile.pool.program_id : "-"),
    metaRow("Pool ELF SHA-256", s.profile ? s.profile.pool.elf_sha256 : "-"),
    metaRow("Escrow program", s.profile ? `${s.profile.escrow.program_id} (${s.profile.escrow.deployer_fee_bps} bps)` : "-"),
    metaRow("Oracle root", s.profile ? s.profile.oracle_root_pubkey : "-"),
    metaRow("Directory key", s.profile ? s.profile.directory_pubkey : "-"),
    metaRow("Prover key SHA-256", s.profile ? s.profile.prover_pk_sha256 : "-"),
    metaRow("Build features", s.features || "none"),
  );
}

function renderEndpoints(eps, gate) {
  const body = $("ep-body");
  body.replaceChildren(
    ...(eps || []).map((e) => {
      const rm = el("button", { class: "ghost small", type: "button" }, "Remove");
      rm.addEventListener("click", () => act(async () => update(await call("remove-endpoint", { url: e.url }))));
      return el(
        "tr",
        { class: e.live ? "" : "row-dead" },
        el("td", {}, e.url),
        el("td", {}, e.operator_id),
        el("td", {}, e.has_token ? "header" : "none"),
        el("td", {}, e.status),
        el("td", {}, rm),
      );
    }),
  );
  renderGate(gate);
}

function renderGate(gate) {
  const ok = !!(gate && gate.shielded_spends_allowed);
  setPill("pill-quorum", gate ? `RPC quorum ${gate.diverse_legs}/2` : "RPC quorum unchecked", ok ? "ok" : "bad");
  alertBox("quorum-alert", gate && !ok ? `${gate.reason} Add a second RPC endpoint from another operator below.` : "");
  alertBox("spend-blocked", gate && !ok ? `Shielded spends are blocked: ${gate.reason}` : "");
  for (const b of document.querySelectorAll("button.spend")) b.disabled = !ok;
}

function renderLocked() {
  $("wallet-locked").hidden = false;
  $("wallet-open").hidden = true;
  $("export-out").hidden = true;
  $("export-out").textContent = "";
}

function renderOpen(w, autoLockS) {
  $("wallet-locked").hidden = true;
  $("wallet-open").hidden = false;
  $("w-kind").textContent = w.kind === "external" ? "derived from a Solana wallet (Section 8.1)" : "recovery phrase (24 words)";
  $("w-address").textContent = w.solana_address;
  $("w-autolock").textContent = `${autoLockS} s of inactivity`;
}

function renderShielded(b) {
  if (!b) return;
  $("b-shielded").textContent = sol(b.spendable_lamports);
  $("b-notes").textContent = `${b.unspent_note_count} (next leaf ${b.next_leaf_index}, slot ${b.last_slot})`;
}

function update(r) {
  if (r && r.endpoints) renderEndpoints(r.endpoints, r.gate);
}

function logTx(label, r) {
  const li = el("li", {}, `${fmtUtc(Math.floor(Date.now() / 1000))} ${label}: ${r.signature} (${r.acks} acks)`);
  $("tx-log").prepend(li);
}

async function act(fn) {
  try {
    await fn();
  } catch (e) {
    say(e.code ? `${e.message}` : String(e.message || e));
  }
}

function takeValue(id) {
  const v = $(id).value;
  $(id).value = "";
  return v;
}

// ------------------------------------------------------------- handlers ---

async function refreshStatus() {
  renderStatus(await call("status"));
}

async function afterUnlock(info) {
  renderOpen(info, view.status ? view.status.auto_lock_s : 300);
  say("Wallet unlocked.");
  await refreshStatus();
}

function wire() {
  $("unlock-btn").addEventListener("click", () => act(async () => afterUnlock(await call("unlock", { password: takeValue("unlock-pass") }))));
  $("create-btn").addEventListener("click", () =>
    act(async () => {
      const info = await call("create", { password: takeValue("new-pass") });
      await afterUnlock(info);
      say("Wallet created. Back up the recovery phrase now: enter your password under Backup and export.");
    }),
  );
  $("restore-btn").addEventListener("click", () =>
    act(async () => afterUnlock(await call("restore", { phrase: takeValue("restore-phrase"), password: takeValue("new-pass") }))),
  );
  $("lock-btn").addEventListener("click", () => act(async () => call("lock")));
  $("persist-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("request-persist");
      say(r.persisted ? "Persistent storage granted." : "The browser refused persistent storage: swaps stay blocked in this browser.");
      await refreshStatus();
    }),
  );
  $("export-phrase-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("export-phrase", { password: takeValue("export-pass") });
      const out = $("export-out");
      out.textContent = r.phrase;
      out.hidden = false;
      setTimeout(() => {
        out.textContent = "";
        out.hidden = true;
      }, 60000);
    }),
  );
  $("export-zph-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("export-zephyr", { password: takeValue("export-pass") });
      const out = $("export-out");
      out.textContent = `Zephyr private spend key (one-way export):\n${r.spend_key_hex}`;
      out.hidden = false;
      setTimeout(() => {
        out.textContent = "";
        out.hidden = true;
      }, 60000);
    }),
  );
  $("ep-add").addEventListener("click", () =>
    act(async () => {
      update(await call("add-endpoint", { url: takeValue("ep-url"), operator_id: $("ep-op").value }));
      $("ep-op").value = "";
    }),
  );
  $("probe-btn").addEventListener("click", () => act(async () => update(await call("probe"))));
  $("connect-btn").addEventListener("click", () =>
    act(async () => {
      say("Connecting: verifying program pins over the RPC quorum.");
      const r = await call("connect");
      renderGate(r.gate);
      const a = await call("shielded-address", { index: 0 });
      $("w-shielded").textContent = a.address;
      say("Connected. Program pins verified.");
      await refreshBalances();
    }),
  );
  $("refresh-btn").addEventListener("click", () => act(refreshBalances));
  $("sync-btn").addEventListener("click", () => act(async () => call("sync", { slice: 25 })));
  $("shield-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("shield", { lamports: lamportsOf($("shield-amt").value), keyIndex: 0 });
      logTx("shield", r);
      say(`Shield sent: ${r.signature}`);
    }),
  );
  $("xfer-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("transfer", { to: $("xfer-to").value.trim(), lamports: lamportsOf($("xfer-amt").value), changeIndex: 1 });
      logTx("private transfer", r);
      say(`Private transfer sent: ${r.signature}`);
    }),
  );
  $("unshield-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("unshield", { to: $("unshield-to").value.trim(), lamports: lamportsOf($("unshield-amt").value), changeIndex: 2 });
      logTx("unshield", r);
      say(`Unshield sent: ${r.signature}`);
    }),
  );
  $("fund-btn").addEventListener("click", () => act(fundFromWallet));
  $("ext-btn").addEventListener("click", () => act(deriveFromWallet));
  $("quotes-btn").addEventListener("click", () => act(fetchQuotes));
  $("memo-toggle").addEventListener("change", () => act(renderMemoOutcome));
  $("swap-amt").addEventListener("change", () => act(renderPlan));
  $("ics-btn").addEventListener("click", () => act(downloadIcs));
  $("oracle-btn").addEventListener("click", () => act(refreshOracle));
  $("faucet-sol").addEventListener("click", () =>
    act(async () => {
      $("faucet-out").textContent = "Solving the proof of work in the Worker.";
      const r = await call("faucet-drip", { kind: "sol", api: svc("/faucet") });
      $("faucet-out").textContent = `Faucet: ${r.message || "sent"}${r.signature ? ` (${r.signature})` : ""}`;
    }),
  );
  $("faucet-redeem").addEventListener("click", () =>
    act(async () => {
      $("faucet-out").textContent = "Solving the proof of work in the Worker.";
      const r = await call("faucet-drip", { kind: "redeem", api: svc("/faucet"), code: takeValue("faucet-code"), zephyr_address: $("faucet-zaddr").value.trim() });
      $("faucet-out").textContent = `Starter Pack: ${r.message || "redeemed"}`;
    }),
  );
}

async function refreshBalances() {
  const b = await call("balances");
  $("b-public").textContent = `${sol(b.public_lamports)}${b.view_only ? " (unverified single-RPC view)" : ""}`;
  if (b.shielded) renderShielded(b.shielded);
}

// ------------------------------------------------------- Wallet Standard ---

const wallets = [];
function registerWallet(...ws) {
  for (const w of ws) if (!wallets.includes(w)) wallets.push(w);
  renderWallets();
  return () => {};
}
window.addEventListener("wallet-standard:register-wallet", (ev) => {
  try {
    ev.detail({ register: registerWallet });
  } catch (_) {
    /* misbehaving wallet */
  }
});
window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: { register: registerWallet } }));

function solanaWallets() {
  return wallets.filter((w) => w.features && w.features["solana:signMessage"] && w.features["standard:connect"]);
}

function renderWallets() {
  const sel = $("ext-wallets");
  if (!sel) return;
  const list = solanaWallets();
  sel.replaceChildren(...(list.length ? list.map((w, i) => el("option", { value: String(i) }, w.name)) : [el("option", { value: "" }, "no Solana wallet detected")]));
}

async function connectedAccount() {
  const w = solanaWallets()[Number($("ext-wallets").value)];
  if (!w) throw new Error("no Solana wallet selected");
  const { accounts } = await w.features["standard:connect"].connect();
  if (!accounts || !accounts.length) throw new Error("the wallet returned no account");
  return { w, account: accounts[0] };
}

async function deriveFromWallet() {
  const password = $("new-pass").value;
  const { w, account } = await connectedAccount();
  const { message } = await call("external-message", { wallet: account.address });
  const sign = async () => {
    const [out] = await w.features["solana:signMessage"].signMessage({ account, message: new Uint8Array(message) });
    return Array.from(out.signature);
  };
  say("Asking the wallet to sign the derivation message (1 of 2).");
  const sig1 = await sign();
  say("Asking the wallet to sign the same message again (2 of 2): an honest wallet returns the identical signature.");
  const sig2 = await sign();
  const info = await call("external-finish", {
    wallet: account.address,
    sig1,
    sig2,
    passphrase: takeValue("ext-pass"),
    allowSignatureOnly: $("ext-sigonly").checked,
    password,
  });
  $("new-pass").value = "";
  await afterUnlock(info);
}

async function fundFromWallet() {
  const { w, account } = await connectedAccount();
  if (!w.features["solana:signTransaction"]) throw new Error("the wallet cannot sign transactions");
  const lamports = lamportsOf($("fund-amt").value);
  const m = await call("funding-message", { from: account.address, lamports });
  // A legacy message with one signer: the wire transaction is
  // shortvec(1) || zero signature || message, which the wallet signs.
  const msg = new Uint8Array(m.message);
  const wireIn = new Uint8Array(1 + 64 + msg.length);
  wireIn[0] = 1;
  wireIn.set(msg, 65);
  const [out] = await w.features["solana:signTransaction"].signTransaction({ account, transaction: wireIn, chain: "solana:devnet" });
  const signature = Array.from(out.signedTransaction.slice(1, 65));
  const r = await call("funding-submit", { from: account.address, to: m.to, lamports, blockhash: m.blockhash, signature });
  say(`Funding transfer broadcast by the SDK (${r.acks} acks).`);
}

// ----------------------------------------------------------------- swap ---

async function fetchQuotes() {
  const q = await call("quotes", { api: svc("/maker") });
  view.quote = q;
  const ann = q.announcement_summary || q;
  const profiles = (ann.timelock_profiles || q.timelock_profiles || []).slice();
  profiles.sort((a, b) => b.t2_offset - a.t2_offset);
  view.profile = profiles[0] || null;
  $("q-best").textContent = q.bid_e8 && q.ask_e8 ? `bid ${q.bid_e8} / ask ${q.ask_e8} (ZPH per SOL x 1e8)` : JSON.stringify(q).slice(0, 120);
  await renderPlan();
  await renderMemoOutcome();
}

async function renderPlan() {
  if (!view.profile) {
    const b = await call("swap-blockers");
    renderBlockers(b.blockers, false);
    return;
  }
  let payout = 0;
  try {
    payout = lamportsOf($("swap-amt").value);
  } catch (_) {
    payout = 0;
  }
  const plan = await call("swap-plan", { profile: view.profile, payout_lamports: payout });
  view.plan = plan;
  $("q-profile").textContent = `t0 +${view.profile.t0_offset} s, claim window ${view.profile.claim_window} s, t2 +${view.profile.t2_offset} s`;
  $("q-return").replaceChildren(timeVal(plan.latest_safe_return), ` (${plan.role}: ${plan.why})`);
  $("q-cap").textContent = plan.cap_ok ? `within the ${sol(plan.cap_lamports)} Devnet cap` : `above the ${sol(plan.cap_lamports)} Devnet cap`;
  $("ics-btn").disabled = false;
  renderBlockers(plan.blockers.concat(plan.cap_ok ? [] : ["the payout exceeds the Devnet per-swap cap"]), true);
}

function renderBlockers(blockers, quoted) {
  $("swap-blockers").replaceChildren(...blockers.map((b) => el("li", {}, b)));
  $("swap-btn").disabled = blockers.length > 0 || !quoted;
}

async function renderMemoOutcome() {
  const local = $("memo-toggle").checked;
  const peer = view.quote ? view.quote.include_oracle_memo !== false : null;
  if (peer === null) {
    $("memo-outcome").textContent = local ? "you opt in; waiting for the counterparty" : "off: you opted out (neither side publishes)";
    return;
  }
  $("memo-outcome").textContent =
    local && peer ? "on: both sides publish the same signed quote memo" : !peer ? "off because the counterparty opted out" : "off because you opted out";
}

function downloadIcs() {
  const p = view.plan;
  if (!p) return;
  const stamp = (e) => fmtUtc(e).replace(/[-: ]/g, "").replace("UTC", "Z").replace(/^(\d{8})(\d{6})Z$/, "$1T$2Z");
  const ics = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Parnote//Wallet//EN",
    "BEGIN:VEVENT",
    `UID:parnote-swap-${p.t2}@wallet-dev.parnote.org`,
    `DTSTAMP:${stamp(Math.floor(Date.now() / 1000))}`,
    `DTSTART:${stamp(p.latest_safe_return)}`,
    `DTEND:${stamp(p.deadline)}`,
    "SUMMARY:Parnote swap: open the wallet tab before this time",
    `DESCRIPTION:Latest safe return for the ${p.role} side. Deadline ${fmtUtc(p.deadline)} (${p.deadline}).`,
    "END:VEVENT",
    "END:VCALENDAR",
    "",
  ].join("\r\n");
  const a = el("a", { download: "parnote-swap.ics" });
  a.href = URL.createObjectURL(new Blob([ics], { type: "text/calendar" }));
  document.body.append(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(a.href);
    a.remove();
  }, 1000);
}

// --------------------------------------------------------------- oracle ---

async function refreshOracle() {
  const v = await call("oracle", { api: svc("/oracle") });
  const box = $("oracle-meta");
  if (!v.verified) {
    alertBox("oracle-alert", `Snapshot rejected by the Worker: ${v.error}`);
    box.replaceChildren();
    return;
  }
  alertBox("oracle-alert", v.alerts.length ? `Non-OK status: ${v.alerts.join("; ")}` : "");
  box.replaceChildren(
    metaRow("Sequence", String(v.sequence)),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, "Signed at"), el("span", { class: "meta-val" }, timeVal(v.timestamp))),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, "Expires"), el("span", { class: "meta-val" }, timeVal(v.expires_at))),
    metaRow("SOL/USD", v.sol_usd_status),
    ...v.assets.map((a) =>
      el(
        "div",
        { class: `meta-row${a.status === "OK" ? "" : " row-alert"}` },
        el("span", { class: "meta-key" }, a.asset),
        el("span", { class: "meta-val" }, `${a.status}${a.spot_sol_e8 ? `, spot ${a.spot_sol_e8} per SOL x 1e8` : ", no price"}`),
      ),
    ),
  );
}

// ----------------------------------------------------------------- boot ---

async function main() {
  wire();
  renderWallets();
  try {
    await startWorker();
    const params = new URLSearchParams(location.search);
    const autoLock = params.get("autolock");
    const s = await call("boot", { autoLockS: autoLock ? Number(autoLock) : undefined });
    renderStatus(s);
    const v = await call("vault-status");
    say(v.exists ? "Enter your password to unlock." : "Create a wallet or restore one from its recovery phrase.");
    update(await call("probe"));
  } catch (e) {
    setPill("pill-integrity", "Build verification failed", "bad");
    say(`Startup failed: ${e.message || e}`);
  }
}

main();
