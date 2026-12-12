// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: page (UI thread). Holds no secret: every key, proof
// and log lives in the wallet Worker. The page sends what the user types
// (passwords, a recovery phrase on restore) to the Worker and clears the
// field once the Worker accepted it (a refused entry stays for correction;
// every sensitive field is cleared on lock); it receives public data and
// signatures, the recovery phrase only on an explicit, password
// re-authenticated export, and encrypted wallet file bytes (ciphertext)
// only on an explicit export, which it hands straight to a download. Views
// switch with the `hidden` attribute and ARIA state only (strict CSP: no
// style attribute anywhere, no HTML sink).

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
const LAMPORTS = 1_000_000_000n;
/** The slippage the user accepts between the displayed indicative price and
 *  the maker's binding quote (W2-01): 1.00%, in basis points. */
const SWAP_SLIPPAGE_BPS = 100n;
/** The highest claim stipend a swap may carry (W2-01): 0.01 SOL. */
const MAX_CLAIM_STIPEND_LAMPORTS = 10_000_000n;
/** Indicative prices are whole asset units per SOL x 1e8; a Zephyr asset has
 *  12 decimals: atomic = lamports x price_e8 / 1e5. */
const E8_LAMPORTS_PER_ATOMIC = 100_000n;
const E8 = 100_000_000n;
const FEE_RESERVE = 5_000_000n; // ~0.005 SOL kept public for network fees
const SOLANA_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SHIELDED_RE = /^[1-9A-HJ-NP-Za-km-z]{85,100}$/;
const ZEPHYR_RE = /^ZEPHYR[1-9A-HJ-NP-Za-km-z]{89,114}$/;
const CODE_RE = /^PF-ZPH-[0-9A-Z]{4}-[0-9A-Z]{4}$/;
const MIN_PASSWORD = 10;
const READ_ONLY_TEXT = "This tab is read-only: another Parnote Wallet tab is open. Switch to that tab, or close it and reload this one.";

// ------------------------------------------------------------- formatting -

export function fmtUtc(epoch) {
  if (epoch === null || epoch === undefined || !Number.isFinite(Number(epoch))) return "-";
  const d = new Date(Number(epoch) * 1000);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

function fmtLocal(epoch) {
  const d = new Date(Number(epoch) * 1000);
  try {
    return `${d.toLocaleString(undefined, { weekday: "short", year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })} local`;
  } catch (_) {
    return d.toString();
  }
}

/** 3600 -> "1 h", 1800 -> "30 min", 604800 -> "7 d", 5400 -> "1 h 30 min". */
function fmtDuration(seconds) {
  let s = Math.max(0, Math.floor(Number(seconds) || 0));
  if (s < 60) return `${s} s`;
  const parts = [];
  for (const [unit, n] of [["d", 86400], ["h", 3600], ["min", 60]]) {
    if (s >= n) {
      parts.push(`${Math.floor(s / n)} ${unit}`);
      s %= n;
    }
  }
  return parts.slice(0, 2).join(" ");
}

// Amounts are exact integers end to end: BigInt here, decimal strings to
// the Worker (a JavaScript number is exact only up to 2^53).
function big(v) {
  if (v === null || v === undefined) return null;
  try {
    return BigInt(v);
  } catch (_) {
    return null;
  }
}

function sol(lamports) {
  const n = big(lamports);
  if (n === null) return "-";
  const frac = (n % LAMPORTS).toString().padStart(9, "0").replace(/0+$/, "");
  return `${n / LAMPORTS}${frac ? `.${frac}` : ""} SOL`;
}

function coded(code, message) {
  const e = new Error(`${code}: ${message}`);
  e.code = code;
  return e;
}

function lamportsOf(text) {
  const t = String(text).trim();
  if (!/^\d{1,11}(\.\d{1,9})?$/.test(t)) throw coded("AMOUNT", "enter an amount in SOL with at most 9 decimals");
  const [w, f = ""] = t.split(".");
  return (BigInt(w) * LAMPORTS + BigInt((f + "000000000").slice(0, 9))).toString();
}

/** A `1e8` fixed-point integer as a readable decimal: 2 decimals from 1
 *  upwards, else 4 significant digits (BigInt, rounded half up). */
export function fmtE8(v) {
  const n = big(v);
  if (n === null || n < 0n) return "-";
  let dp = 2;
  if (n < E8) {
    dp = 4;
    for (let t = n * 10n; t < E8 && dp < 8; t *= 10n) dp++;
  }
  const scale = 10n ** BigInt(8 - dp);
  const r = (n + scale / 2n) / scale;
  const unit = 10n ** BigInt(dp);
  const whole = (r / unit).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${whole}.${(r % unit).toString().padStart(dp, "0")}`;
}

function shortSig(s) {
  const t = String(s || "");
  return t.length > 20 ? `${t.slice(0, 8)}...${t.slice(-8)}` : t;
}

function short(a) {
  return `${a.slice(0, 4)}${a.slice(-4)}`;
}

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "title") e.title = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children) if (c !== null && c !== undefined) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}

function metaRow(key, val, title) {
  const v = el("span", { class: "meta-val" }, val);
  if (title) v.title = title;
  return el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, key), v);
}

function timeVal(epoch) {
  // Local time first, then UTC with the raw epoch for auditors.
  return el("span", {}, fmtLocal(epoch), " · ", fmtUtc(epoch), " ", el("span", { class: "epoch" }, `(${epoch})`));
}

function setPill(id, text, kind) {
  const p = $(id);
  p.textContent = text;
  p.className = `pill${kind ? ` pill-${kind}` : ""}`;
}

// ---------------------------------------------------------------- messages -

const FRIENDLY = {
  UNLOCK_FAILED: "Wrong password: the wallet did not unlock.",
  REAUTH_FAILED: "Wrong password.",
  READ_ONLY: READ_ONLY_TEXT,
  LOCKED: "The wallet is locked. Unlock it first.",
};

/** A Worker or page error as a plain sentence for people, plus its code
 *  (kept in `data-code` for tests and support, never shown as a prefix). */
function humanError(e) {
  let msg = String((e && e.message) || e || "unknown error");
  let code = e && e.code && e.code !== "ERROR" ? e.code : null;
  const prefix = /^([A-Z][A-Z0-9_]{2,}): /;
  const m = prefix.exec(msg);
  if (m && !code) code = m[1];
  while (prefix.test(msg)) msg = msg.replace(prefix, "");
  let text = FRIENDLY[code] || msg;
  if (code === "QUORUM_BLOCKED") text = `Shielded spends are blocked: ${msg}`;
  if (code === "ZEPHYR") text = zephyrErrorText(msg);
  text = text.charAt(0).toUpperCase() + text.slice(1);
  if (!/[.!?)]$/.test(text)) text += ".";
  return { code: code || "ERROR", text };
}

/** Fixed myzephyr-ts codes (`CODE/DIAGNOSTIC`) in plain language. */
function zephyrErrorText(msg) {
  const [code, diag] = msg.split("/");
  if (code === "DAEMON_ERROR") return `the Zephyr Devnet daemon is unreachable or refused the request (${diag || code})`;
  if (code === "NATIVE_ERROR" && /^WASM_/.test(diag || "")) return `the Zephyr wallet module could not start (${diag})`;
  if (code === "INSUFFICIENT_FUNDS" || /NOT_ENOUGH/.test(diag || "")) return "the Zephyr wallet has not enough unlocked funds of this asset";
  return `the Zephyr wallet reported ${msg}`;
}

function setCode(node, code) {
  if (code) node.dataset.code = code;
  else delete node.dataset.code;
}

/** The status line: `kind` "ok" or "err" colours it. */
function say(text, kind = "", code = "") {
  const s = $("status-line");
  s.textContent = text;
  s.className = `status-line${kind === "ok" ? " status-ok" : kind === "err" ? " status-err" : ""}`;
  setCode(s, code);
}

/** Inline feedback inside a form or card. */
function formMsg(id, text, kind = "", code = "") {
  const m = $(id);
  if (!m) return;
  m.replaceChildren(...(Array.isArray(text) ? text : [text || ""]));
  m.className = `form-msg${kind === "ok" ? " is-ok" : kind === "err" ? " is-err" : ""}${m.classList.contains("faucet-out") ? " faucet-out" : ""}`;
  setCode(m, code);
}

function alertBox(id, text) {
  const a = $(id);
  a.hidden = !text;
  a.textContent = text || "";
}

/** A button's busy state: disabled, `aria-busy`, and its `data-busy` label. */
function setBusy(btn, on) {
  if (!btn) return;
  if (on) {
    if (btn.dataset.label === undefined) btn.dataset.label = btn.textContent;
    if (btn.dataset.busy) btn.textContent = btn.dataset.busy;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  } else {
    if (btn.dataset.label !== undefined) btn.textContent = btn.dataset.label;
    delete btn.dataset.label;
    btn.removeAttribute("aria-busy");
    btn.disabled = false;
    applyGates();
  }
}

/** Runs a user action: busy button, inline message, plain-language errors. */
async function act(fn, { btn = null, msg = null, writer = false } = {}) {
  if (btn && btn.getAttribute("aria-busy") === "true") return;
  if (writer && !writerOk(msg)) return;
  if (msg) formMsg(msg, "");
  setBusy(btn, true);
  try {
    await fn();
  } catch (e) {
    const h = humanError(e);
    say(h.text, "err", h.code);
    if (msg) formMsg(msg, h.text, "err", h.code);
  } finally {
    setBusy(btn, false);
  }
}

// ----------------------------------------------------------------- worker -

let worker = null;
let nextId = 1;
const pending = new Map();

function call(op, args = {}, transfer = []) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, ...args }, transfer);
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
    say(`The wallet Worker failed: ${ev.message || "error"}.`, "err");
    setPill("pill-worker", "Worker failed", "bad");
  };
}

const view = {
  status: null,
  stage: "boot", // "boot" | "locked" | "backup" | "open"
  wallets: [],
  lastUsed: null,
  wallet: null,
  address: null,
  kind: null,
  quote: null,
  plan: null,
  profile: null,
  swapLoaded: false,
  oracle: null,
  balances: null,
  conn: "none", // "none" | "connecting" | "connected" | "blocked" | "error"
  connText: "",
  syncing: false,
  syncError: "",
  synced: false,
  gateOk: false,
  spendBusy: null,
  assets: {
    prover: { state: "idle", loadedBytes: 0, totalBytes: null, cached: false, message: "" },
    zephyr: { state: "idle", loadedBytes: 0, totalBytes: null, cached: false, message: "" },
  },
  zephyr: null,
  step: null,
  mode: "create",
  // Live swaps (W-2): swap id -> the Worker's public view.
  swaps: new Map(),
  negotiation: null,
};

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
    refreshVault().catch(() => {});
  } else if (m.type === "quorum") {
    // A leg answered 401 / 403 / 410 mid-session: the Worker dropped it.
    renderEndpoints(m.endpoints, m.gate);
    say(`RPC leg ${m.dead} answered ${m.status}: it is no longer counted.${m.gate && m.gate.shielded_spends_allowed ? "" : " Shielded spends and swaps are blocked."}`, "err");
  } else if (m.type === "disconnected") {
    resetConnected();
    setConn("error", `Disconnected: ${m.reason}`);
    say(`Disconnected: ${m.reason}. Press Reconnect.`, "err");
  } else if (m.type === "secret") {
    $("secret-banner").hidden = !m.in_flight;
  } else if (m.type === "asset") {
    view.assets[m.name] = m;
    renderAssets(m.name);
  } else if (m.type === "zephyr") {
    renderZephyr(m);
  } else if (m.type === "swap") {
    renderSwap(m.swap);
  } else if (m.type === "swap-progress") {
    renderNegotiation(m);
  } else if (m.type === "swap-error") {
    say(`Swap: ${humanError(m).text}`, "err");
  } else if (m.type === "zephyr-step") {
    formMsg("zw-msg", `Zephyr ${m.kind}: ${ZEPHYR_STAGE_TEXT[m.stage] || m.stage}${m.status ? ` (${m.status})` : ""}`, m.status && m.status !== "complete" ? "err" : "");
  } else if (m.type === "progress") {
    // Background progress goes to its own strip, never over the status line.
    if (m.what === "sync") setSyncing(true);
    else if (m.what === "pow") formMsg("faucet-out", `Solving the proof of work in the Worker (${m.message.replace(/^proof of work: /, "")}).`);
    else if (m.what === "step") setStep(m.step);
  } else if (m.type === "synced") {
    renderShielded(m.balance);
    view.synced = true;
    view.syncError = "";
    view.lastSync = m.summary;
    setSyncing(false);
  } else if (m.type === "sync-error") {
    view.syncError = humanError(m).text;
    setSyncing(false);
  } else if (m.type === "integrity") {
    say(`Discarded a cached file that failed verification and fetched it again: ${m.path}`);
  } else if (m.type === "error") {
    const h = humanError(m);
    say(h.text, "err", h.code);
  }
}

// Inactivity tracking for the Worker's auto-lock (no data, only a ping).
let lastPing = 0;
for (const ev of ["pointerdown", "keydown"]) {
  document.addEventListener(
    ev,
    () => {
      const now = Date.now();
      if (worker && now - lastPing > 2000) {
        lastPing = now;
        worker.postMessage({ op: "activity" });
      }
    },
    { passive: true },
  );
}

// ------------------------------------------------------- read-only tabs ---

// Buttons that change stored state: in a read-only tab they stay focusable
// (`aria-disabled`) so a click can explain why nothing happens.
const WRITER_BUTTONS = ["create-btn", "restore-btn", "import-btn", "ext-btn", "ep-add", "ep-defaults", "fund-btn", "faucet-sol", "faucet-zph", "faucet-redeem", "rename-btn", "bk-continue", "shield-btn", "xfer-btn", "unshield-btn"];

function isWriter() {
  return !view.status || view.status.writer !== false;
}

function writerOk(msgId) {
  if (isWriter()) return true;
  if (msgId) formMsg(msgId, READ_ONLY_TEXT, "err", "READ_ONLY");
  say(READ_ONLY_TEXT, "err", "READ_ONLY");
  return false;
}

function applyWriterGuard() {
  const ro = !isWriter();
  $("tab-banner").hidden = !ro;
  for (const id of WRITER_BUTTONS) {
    if (ro) $(id).setAttribute("aria-disabled", "true");
    else $(id).removeAttribute("aria-disabled");
  }
}

// ------------------------------------------------------------------ render -

function renderStatus(s) {
  view.status = s;
  setPill("pill-integrity", s.manifest ? `Build verified (${s.manifest.files} files)` : "Build unverified", s.manifest ? "ok" : "bad");
  setPill("pill-worker", "Keys in Worker", "ok");
  setPill("pill-storage", s.opfs ? (s.persisted ? "Storage persistent" : "Storage not persistent") : "Storage ephemeral", s.opfs && s.persisted ? "ok" : "warn");
  setPill("pill-tab", s.writer ? "This tab writes" : "Read-only tab", s.writer ? "ok" : "warn");
  $("integrity-summary").textContent = s.manifest
    ? `Build verified: ${s.manifest.files} files signed with the pinned Devnet manifest key. Keys stay inside the wallet Worker.`
    : "The build could not be verified: do not use this page.";
  $("integrity-summary").className = `summary-line${s.manifest ? " is-ok" : " is-err"}`;
  $("network-badge").hidden = !(s.profile && s.profile.network === "devnet");
  applyWriterGuard();
  renderEndpoints(s.endpoints, s.gate);
  renderIntegrity(s);
  renderPersist(s.persisted, s.opfs);
  if (s.assets) for (const [k, v] of Object.entries(s.assets)) view.assets[k] = v;
  renderAssets();
  if (s.syncing !== undefined) setSyncing(!!s.syncing);
  if (s.unlocked && s.wallet) routeUnlocked(s.wallet, s.auto_lock_s, s.connected, s.auto_lock_text);
  else if (view.stage !== "locked") renderLocked();
}

function renderPersist(persisted, opfs) {
  const b = $("persist-btn");
  b.textContent = persisted ? "Persistent storage granted" : "Request persistent storage";
  b.disabled = !!persisted || !opfs;
}

/** The saved wallets: the unlock selector and the onboarding tabs. */
function renderVault(v) {
  view.wallets = v.wallets || [];
  view.lastUsed = v.last_used || null;
  const has = view.wallets.length > 0;
  const sel = $("unlock-wallet");
  const prev = sel.value;
  sel.replaceChildren(
    ...view.wallets.map((w) => el("option", { value: w.id }, w.address ? `${w.name} (${w.address.slice(0, 4)}...${w.address.slice(-4)})` : w.name)),
  );
  if (view.wallets.some((w) => w.id === prev)) sel.value = prev;
  else if (view.lastUsed) sel.value = view.lastUsed;
  $("ob-tab-unlock").hidden = !has;
  if (!has && view.mode === "unlock") showMode("create");
}

async function refreshVault() {
  const v = await call("vault-status");
  renderVault(v);
  return v;
}

const MODE_TITLES = {
  unlock: "Unlock your wallet",
  create: "Create a new wallet",
  import: "Open a wallet file",
  restore: "Restore from a recovery phrase",
  external: "Connect a Solana wallet",
};

/** Onboarding mode: unlock, create, restore, import (a wallet file) or
 *  external (a Solana wallet). Only the chosen panel is shown; the shared
 *  new-wallet fields move into the chosen form, so Enter submits it. */
function showMode(mode, focus = false) {
  view.mode = mode;
  for (const m of ["unlock", "create", "restore", "import", "external"]) $(`ob-${m}`).hidden = m !== mode;
  for (const b of document.querySelectorAll(".segmented .seg")) {
    const on = b.dataset.mode === mode;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on || (mode === "external" && b.dataset.mode === "create") ? 0 : -1;
  }
  $("ob-tab-external").setAttribute("aria-expanded", String(mode === "external"));
  $("ob-tab-external").hidden = mode === "external";
  const row = $("new-pass-row");
  const slot = document.querySelector(`#ob-${mode} .form-slot`);
  if (slot) {
    slot.append(row);
    row.hidden = false;
  } else row.hidden = true;
  $("onboard-title").textContent = MODE_TITLES[mode];
  if (focus) {
    const first = mode === "unlock" ? $("unlock-pass") : mode === "restore" ? $("restore-phrase") : mode === "import" ? $("import-file") : mode === "external" ? $("ext-wallets") : $("new-name");
    first.focus();
  }
}

/** Unlocked app tabs. Opening a tab never sends a network request, except
 *  Swap, whose first opening asks the Worker for the indicative quote and
 *  the verified oracle snapshot. */
function showTab(name, focus = false) {
  for (const b of document.querySelectorAll(".tabs .tab")) {
    const on = b.dataset.tab === name;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.getAttribute("aria-controls")).hidden = !on;
    if (on && focus) b.focus();
  }
  if (name === "swap" && !view.swapLoaded) {
    view.swapLoaded = true;
    // Each part reports its own failure in its own row (never swallowed).
    Promise.all([fetchQuotes(), refreshOracle().catch(() => null)]).catch(() => null);
    // The browser Zephyr wallet library downloads here, never at boot or
    // unlock; its indicator shows the progress and any failure.
    call("zephyr-prefetch").catch(() => null);
  }
}

/** Arrow keys, Home and End move between the tabs of a tablist (the
 *  selection follows the focus); hidden tabs are skipped. */
function wireTablist(list, activate) {
  list.addEventListener("keydown", (ev) => {
    const tabs = [...list.querySelectorAll('[role="tab"]')].filter((t) => !t.hidden);
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    let j = null;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") j = (i + 1) % tabs.length;
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") j = (i - 1 + tabs.length) % tabs.length;
    else if (ev.key === "Home") j = 0;
    else if (ev.key === "End") j = tabs.length - 1;
    if (j === null) return;
    ev.preventDefault();
    activate(tabs[j]);
    tabs[j].focus();
  });
}

/** One inline action panel at a time under the Wallet tab. */
function toggleAction(id) {
  let opened = null;
  for (const [btn, panel] of [["receive-btn", "receive-panel"], ["act-shield", "panel-shield"], ["act-send", "panel-send"], ["act-unshield", "panel-unshield"]]) {
    const open = panel === id ? $(panel).hidden : false;
    $(panel).hidden = !open;
    $(btn).setAttribute("aria-expanded", String(open));
    if (open) opened = $(panel);
  }
  if (opened) {
    const first = opened.querySelector("input:not([type=hidden]), select, button:not([disabled])");
    if (first) first.focus();
  }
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
  const ro = !isWriter();
  body.replaceChildren(
    ...(eps || []).map((e) => {
      const rm = el("button", { class: "ghost small", type: "button", "aria-label": `Remove ${e.url}` }, "Remove");
      rm.disabled = ro;
      if (ro) rm.title = READ_ONLY_TEXT;
      rm.addEventListener("click", () => act(async () => update(await call("remove-endpoint", { url: e.url })), { btn: rm, msg: "ep-msg", writer: true }));
      return el(
        "tr",
        { class: e.live ? "" : "row-dead" },
        el("td", { "data-label": "Endpoint" }, e.url),
        el("td", { "data-label": "Operator" }, e.operator_id),
        el("td", { "data-label": "Token" }, e.same_origin ? "server-side" : e.has_token ? "header" : "none"),
        el("td", { "data-label": "Status" }, e.status),
        el("td", { "data-label": "" }, rm),
      );
    }),
  );
  renderGate(gate);
}

function renderGate(gate) {
  // Driven only by the Worker's gate: green only with >= 2 diverse live legs.
  const ok = !!(gate && gate.shielded_spends_allowed && gate.diverse_legs >= 2);
  view.gateOk = ok;
  view.gate = gate || null;
  setPill("pill-quorum", gate ? `RPC quorum ${gate.diverse_legs}/2` : "RPC quorum unchecked", ok ? "ok" : "bad");
  $("pill-quorum").classList.add("quorum-pill");
  const reason = gate && gate.reason ? gate.reason.charAt(0).toUpperCase() + gate.reason.slice(1) : "";
  alertBox("quorum-alert", gate && !ok ? `${reason}. Add a second RPC endpoint from another operator below.` : "");
  renderBlocked();
  applyGates();
}

/** The spend-blocked row (with Reconnect) on the Wallet tab. */
function renderBlocked() {
  const gate = view.gate;
  let text = "";
  if (gate && !view.gateOk) text = `Shielded spends are blocked: ${gate.reason}.`;
  else if (view.stage === "open" && view.conn === "error") text = `${view.connText}.`;
  $("spend-blocked").textContent = text;
  $("spend-blocked-row").hidden = !text || view.stage !== "open";
}

/** Disabled states that depend on the gate and on a running spend. */
function applyGates() {
  for (const b of document.querySelectorAll("button.spend")) {
    if (b.getAttribute("aria-busy") === "true") continue;
    b.disabled = !view.gateOk || !!view.spendBusy;
  }
}

/** Clears every value that belongs to one wallet's connected session, so a
 *  stale address or balance never bleeds into another wallet's view. */
function resetConnected() {
  $("w-shielded").textContent = "connect first";
  $("copy-shielded").disabled = true;
  for (const id of ["b-public", "b-shielded", "b-notes", "b-sync"]) $(id).textContent = "-";
  $("b-notes").removeAttribute("title");
  view.balances = null;
  view.synced = false;
  view.syncError = "";
  view.conn = "none";
  view.connText = "";
  $("b-shielded-hint").hidden = true;
  $("wallet-hint").hidden = true;
  renderAvailable();
}

const SESSION_INPUTS = ["zw-pass", "export-pass", "xfer-to", "unshield-to", "faucet-addr", "faucet-zaddr", "faucet-code", "ep-url", "ep-op", "bk-pass", "shield-amt", "xfer-amt", "unshield-amt", "unlock-pass", "new-pass", "new-pass2", "new-name", "restore-phrase", "import-pass", "import-name", "ext-pass", "ext-pass2", "wallet-name"];
const FORM_MSGS = ["zw-msg", "unlock-msg", "create-msg", "restore-msg", "import-msg", "ext-msg", "bk-msg", "fund-msg", "shield-msg", "xfer-msg", "unshield-msg", "rename-msg", "export-msg", "ep-msg", "faucet-out"];

function renderLocked() {
  view.swaps.clear();
  view.negotiation = null;
  renderSwapCards();
  const wasOpen = view.stage === "open" || view.stage === "backup";
  view.stage = "locked";
  $("wallet-locked").hidden = false;
  $("wallet-open").hidden = true;
  $("wallet-backup").hidden = true;
  $("lock-btn").hidden = true;
  hideExport();
  hidePhrase("bk");
  $("tx-log").replaceChildren();
  $("tx-empty").hidden = false;
  for (const id of SESSION_INPUTS) $(id).value = "";
  $("import-file").value = "";
  for (const id of FORM_MSGS) formMsg(id, "");
  updatePhraseCount();
  updatePasswordHint();
  resetConnected();
  view.address = null;
  view.kind = null;
  view.wallet = null;
  view.swapLoaded = false;
  renderZephyr(null);
  view.spendBusy = null;
  setStep(null);
  renderBlocked();
  if (wasOpen) {
    if (view.wallets.length) showMode("unlock");
    const f = view.mode === "unlock" ? $("unlock-pass") : $("onboard-title");
    f.focus();
  }
}

/** Routes an unlocked wallet: a new wallet without a confirmed backup goes
 *  to Step 2 first, every other wallet to the dashboard. */
function routeUnlocked(w, autoLockS, connected, autoText) {
  if (w.kind !== "external" && w.backed_up === false) renderBackupStep(w);
  else renderOpen(w, autoLockS, connected, autoText);
}

function renderBackupStep(w) {
  const fresh = view.stage !== "backup";
  view.stage = "backup";
  view.wallet = w;
  view.address = w.solana_address;
  view.kind = w.kind;
  $("wallet-locked").hidden = true;
  $("wallet-open").hidden = true;
  $("wallet-backup").hidden = false;
  $("lock-btn").hidden = false;
  if (fresh) {
    $("bk-ack").checked = false;
    $("bk-ack").disabled = true;
    $("bk-ack-text").textContent = "I have saved my backup.";
    $("bk-continue").disabled = true;
    formMsg("bk-msg", "");
    hidePhrase("bk");
    $("backup-title").focus();
  }
  renderBlocked();
}

function renderOpen(w, autoLockS, connected, autoText) {
  const switched = view.address !== w.solana_address;
  // A connection made in the background (for example during Step 2) stays.
  if (switched || (!connected && view.conn === "connected")) resetConnected();
  const fromElsewhere = view.stage !== "open";
  view.stage = "open";
  view.wallet = w;
  view.address = w.solana_address;
  view.kind = w.kind;
  $("wallet-locked").hidden = true;
  $("wallet-backup").hidden = true;
  $("wallet-open").hidden = false;
  $("lock-btn").hidden = false;
  if (switched) {
    showTab("wallet");
    toggleAction(null);
  }
  // The faucet starts with this wallet's own public address.
  if (switched || !$("faucet-addr").value) $("faucet-addr").value = w.solana_address;
  const external = w.kind === "external";
  $("w-name").textContent = w.name || "";
  if (document.activeElement !== $("wallet-name")) $("wallet-name").value = w.name || "";
  $("w-kind").textContent = external ? "derived from a Solana wallet and a passphrase" : "recovery phrase (24 words)";
  // An external-wallet vault has no local phrase: no phrase, no wallet file.
  $("backup-local").hidden = external;
  $("backup-file-warn").hidden = external;
  $("backup-external").hidden = !external;
  $("backup-reminder").hidden = !(w.kind !== "external" && w.backed_up === null);
  $("w-address").textContent = w.solana_address;
  if (autoLockS) renderAutoLock(autoLockS, autoText);
  renderBlocked();
  renderAvailable();
  if (fromElsewhere) $("tab-wallet").focus();
}

function renderAutoLock(seconds, text) {
  $("w-autolock").textContent = `${text || `${seconds} seconds`} of inactivity`;
  const sel = $("autolock-sel");
  if ([...sel.options].some((o) => o.value === String(seconds))) sel.value = String(seconds);
}

function renderShielded(b) {
  if (!b) return;
  view.balances = { ...(view.balances || {}), shielded: b };
  $("b-shielded").textContent = sol(b.spendable_lamports);
  $("b-notes").title = `next leaf ${b.next_leaf_index}, slot ${b.last_slot}`;
  renderNotesLine();
  renderAvailable();
  renderHints();
}

function renderNotesLine() {
  const b = view.balances && view.balances.shielded;
  if (!b) {
    $("b-notes").textContent = view.syncing ? "Syncing..." : "-";
    return;
  }
  const n = Number(b.unspent_note_count) || 0;
  const state = view.syncing ? "Syncing..." : view.syncError ? "Sync failed" : view.synced ? "Synced" : "Not synced yet";
  $("b-notes").textContent = `${n} private note${n === 1 ? "" : "s"} · ${state}`;
}

function setConn(conn, text) {
  view.conn = conn;
  view.connText = text;
  renderSyncLine();
  renderBlocked();
}

function renderSyncLine() {
  let t = view.connText || "-";
  if (view.syncError) t += ` · Sync failed: ${view.syncError}`;
  $("b-sync").textContent = t;
}

function setSyncing(on) {
  view.syncing = on;
  const b = $("sync-btn");
  b.textContent = on ? "Syncing..." : "Sync notes";
  b.disabled = on;
  if (on) b.setAttribute("aria-busy", "true");
  else b.removeAttribute("aria-busy");
  renderNotesLine();
  renderSyncLine();
}

function update(r) {
  if (r && r.endpoints) renderEndpoints(r.endpoints, r.gate);
  if (r && r.connected === false && view.stage === "open") {
    resetConnected();
    setConn("error", "Not connected: the RPC endpoint set changed");
  }
  if (r && r.reconnected) {
    say("RPC endpoints changed: reconnected and program pins verified again.", "ok");
    setConn("connected", "Connected (pins verified)");
  }
}

function logTx(label, r, lamports) {
  const sig = (r && r.signature) || "";
  const time = new Date().toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const copy = el("button", { class: "ghost small", type: "button", "aria-label": `Copy the ${label} signature` }, "Copy");
  copy.addEventListener("click", () => act(() => copyText(copy, sig)));
  const li = el(
    "li",
    { class: "tx-row" },
    el("span", { class: "tx-time" }, time),
    el("span", { class: "tx-label" }, `${label}${lamports ? ` ${sol(lamports)}` : ""}`),
    el("span", { class: "tx-sig", title: `${sig}${r && r.acks ? ` (${r.acks} acks)` : ""}` }, shortSig(sig) || "sent"),
    sig ? copy : null,
  );
  $("tx-log").prepend(li);
  $("tx-empty").hidden = true;
}

async function copyText(btn, value) {
  await navigator.clipboard.writeText(value);
  const label = btn.dataset.copyLabel || btn.textContent;
  btn.dataset.copyLabel = label;
  btn.textContent = "Copied";
  clearTimeout(btn.copyTimer);
  btn.copyTimer = setTimeout(() => {
    btn.textContent = label;
  }, 1500);
}

// -------------------------------------------------------------- assets ----

const ASSET_LABELS = { prover: "Proving key", zephyr: "Zephyr wallet library" };
const ASSET_IDLE_HINT = { prover: "fetched on the first private transaction", zephyr: "fetched when the Swap tab opens" };

function mb(bytes) {
  return (Number(bytes) / 1e6).toFixed(1);
}

function assetText(name, a) {
  const label = ASSET_LABELS[name] || name;
  const total = a.totalBytes ? `${mb(a.totalBytes)} MB` : "";
  if (a.state === "downloading") {
    const pct = a.totalBytes ? Math.min(100, Math.floor((Number(a.loadedBytes) * 100) / Number(a.totalBytes))) : null;
    return `Downloading ${label.toLowerCase()}: ${mb(a.loadedBytes)}${total ? ` / ${total}` : " MB"}${pct === null ? "" : ` (${pct}%)`}`;
  }
  if (a.state === "ready") return a.cached ? `${label} ready (cached locally)` : `${label} ready (this browser did not cache it)`;
  if (a.state === "error") return `${label} download failed: ${humanError(a).text}`;
  return `${label} not downloaded yet${total ? ` (${total}; ${ASSET_IDLE_HINT[name] || "fetched on first use"})` : ""}`;
}

/** The reusable red / amber / green indicator with an inline progress bar
 *  and MB counter (any large artifact the Worker reports). */
function renderAsset(box, name) {
  const a = view.assets[name] || { state: "idle" };
  const dot = a.state === "ready" ? "green" : a.state === "downloading" ? "amber" : "red";
  const bar = el("progress", { class: "asset-bar", "aria-label": `${ASSET_LABELS[name] || name} download` });
  if (a.state === "downloading" && a.totalBytes) {
    bar.max = Number(a.totalBytes);
    bar.value = Math.min(Number(a.loadedBytes) || 0, Number(a.totalBytes));
  }
  bar.hidden = a.state !== "downloading";
  box.dataset.state = a.state;
  box.replaceChildren(el("span", { class: `dot dot-${dot}`, "aria-hidden": "true" }), el("span", { class: "asset-text" }, assetText(name, a)), bar);
}

function renderAssets(name = null) {
  for (const box of document.querySelectorAll(".asset-status[data-asset]")) {
    if (!name || box.dataset.asset === name) renderAsset(box, box.dataset.asset);
  }
  const p = view.assets.prover;
  $("prefetch-btn").disabled = !!p && (p.state === "downloading" || p.state === "ready");
}

// --------------------------------------------------------------- spends ---

const SPENDS = {
  shield: { form: "panel-shield", btn: "shield-btn", amt: "shield-amt", to: null, msg: "shield-msg", prog: "shield-progress", avail: "shield-avail", op: "shield", label: "Shield", done: "Shielded" },
  xfer: { form: "panel-send", btn: "xfer-btn", amt: "xfer-amt", to: "xfer-to", toKind: "shielded", msg: "xfer-msg", prog: "xfer-progress", avail: "xfer-avail", op: "transfer", label: "Private transfer", done: "Sent privately" },
  unshield: { form: "panel-unshield", btn: "unshield-btn", amt: "unshield-amt", to: "unshield-to", toKind: "solana", msg: "unshield-msg", prog: "unshield-progress", avail: "unshield-avail", op: "unshield", label: "Unshield", done: "Unshielded" },
};
const STEPS = [
  ["download", "Downloading proving key..."],
  ["prove", "Generating zero-knowledge proof..."],
  ["submit", "Submitting transaction..."],
];

function publicLamports() {
  return view.balances ? big(view.balances.public) : null;
}

function shieldedLamports() {
  return view.balances && view.balances.shielded ? big(view.balances.shielded.spendable_lamports) : null;
}

function renderAvailable() {
  const pub = publicLamports();
  const sh = shieldedLamports();
  $("shield-avail").textContent = `Available: ${pub === null ? "-" : sol(pub)}`;
  $("xfer-avail").textContent = `Available: ${sh === null ? "-" : sol(sh)}`;
  $("unshield-avail").textContent = `Available: ${sh === null ? "-" : sol(sh)}`;
}

/** Quiet onboarding hints from the balances (never a popup). */
function renderHints() {
  const pub = publicLamports();
  const sh = shieldedLamports();
  $("b-shielded-hint").hidden = sh !== 0n;
  const hint = $("wallet-hint");
  if (pub === 0n && (sh === 0n || sh === null)) {
    $("wallet-hint-text").textContent = "This wallet is empty. Get free Devnet SOL from the Faucet tab, then shield it to make it private.";
    $("wallet-hint-btn").textContent = "Open Faucet";
    $("wallet-hint-btn").dataset.go = "faucet";
    hint.hidden = false;
  } else if (pub !== null && pub > FEE_RESERVE && sh === 0n) {
    $("wallet-hint-text").textContent = "You have public SOL. Shield some of it to make it private.";
    $("wallet-hint-btn").textContent = "Shield now";
    $("wallet-hint-btn").dataset.go = "shield";
    hint.hidden = false;
  } else hint.hidden = true;
}

/** Local checks before the Worker is asked anything (no proving-key
 *  download for an entry that can only fail). */
function spendArgs(key) {
  const c = SPENDS[key];
  const lamports = lamportsOf($(c.amt).value);
  const n = BigInt(lamports);
  if (n <= 0n) throw coded("AMOUNT", "enter an amount above 0");
  let to = null;
  if (c.to) {
    to = $(c.to).value.trim();
    if (c.toKind === "shielded" && !SHIELDED_RE.test(to)) throw coded("ADDRESS", "enter a Parnote shielded address (about 95 characters, from the recipient's Receive panel)");
    if (c.toKind === "solana" && !SOLANA_RE.test(to)) throw coded("ADDRESS", "enter a base58 Solana address (32 to 44 characters)");
  }
  if (key === "shield") {
    const pub = publicLamports();
    if (pub !== null && n > pub) throw coded("AMOUNT", `that is more than your public balance (${sol(pub)})`);
    if (pub !== null && n + FEE_RESERVE > pub) throw coded("AMOUNT", `keep about 0.005 SOL public for network fees: shield at most ${sol(pub > FEE_RESERVE ? pub - FEE_RESERVE : 0n)}`);
  } else {
    const sh = shieldedLamports();
    if (sh !== null && n > sh) throw coded("AMOUNT", `that is more than your shielded balance (${sol(sh)})`);
  }
  if (key === "shield") return { lamports, keyIndex: 0 };
  return key === "xfer" ? { to, lamports, changeIndex: 1 } : { to, lamports, changeIndex: 2 };
}

function setStep(step) {
  view.step = step;
  const key = view.spendBusy;
  for (const [k, c] of Object.entries(SPENDS)) {
    const box = $(c.prog);
    if (k !== key || step === null) {
      box.hidden = true;
      box.replaceChildren();
      continue;
    }
    const idx = STEPS.findIndex(([s]) => s === step);
    const skipDownload = idx > 0 && view.assets.prover && view.assets.prover.state === "ready" && !view.downloadedThisSpend;
    if (step === "download") view.downloadedThisSpend = true;
    const items = STEPS.map(([s, text], i) => {
      const state = i < idx ? "done" : i === idx ? "now" : "todo";
      const li = el("li", { class: `step step-${state}`, "aria-current": state === "now" ? "step" : null }, i === 0 && skipDownload ? "Proving key ready (cached locally)" : text);
      return li;
    });
    const lead = idx < 0 ? el("p", { class: "step-lead" }, "Checking the RPC quorum...") : null;
    const asset = el("div", { class: "asset-status", "data-asset": "prover" });
    box.replaceChildren(...[lead, el("ol", { class: "steps" }, ...items), asset].filter(Boolean));
    renderAsset(asset, "prover");
    box.hidden = false;
  }
}

async function runSpend(key) {
  const c = SPENDS[key];
  const btn = $(c.btn);
  if (view.spendBusy) return;
  if (!writerOk(c.msg)) return;
  formMsg(c.msg, "");
  let args;
  try {
    args = spendArgs(key);
  } catch (e) {
    const h = humanError(e);
    formMsg(c.msg, h.text, "err", h.code);
    say(h.text, "err", h.code);
    return;
  }
  view.spendBusy = key;
  view.downloadedThisSpend = false;
  say(`${c.label} of ${sol(args.lamports)} in progress: keep this tab open.`);
  setBusy(btn, true);
  applyGates();
  setStep("check");
  try {
    const r = await call(c.op, args);
    logTx(c.label, r, args.lamports);
    say(`${c.label} sent: ${r.signature}`, "ok");
    const copy = el("button", { class: "ghost small", type: "button", "aria-label": "Copy the transaction signature" }, "Copy");
    copy.addEventListener("click", () => act(() => copyText(copy, r.signature)));
    formMsg(c.msg, [`${c.done} ${sol(args.lamports)}. Transaction `, el("span", { class: "tx-sig", title: r.signature }, shortSig(r.signature)), " ", copy], "ok");
    $(c.amt).value = "";
    if (c.to) $(c.to).value = "";
    refreshSoon();
    syncNotes().catch(() => null);
  } catch (e) {
    const h = humanError(e);
    say(h.text, "err", h.code);
    formMsg(c.msg, h.text, "err", h.code);
  } finally {
    view.spendBusy = null;
    setStep(null);
    setBusy(btn, false);
    applyGates();
  }
}

async function syncNotes() {
  const r = await call("sync", { slice: 25 });
  if (r && r.started) setSyncing(true);
}

// ------------------------------------------------------------- handlers ---

async function refreshStatus() {
  renderStatus(await call("status"));
}

async function afterUnlock(info, how) {
  view.balances = null;
  await refreshVault();
  await refreshStatus();
  const text = {
    unlocked: "Wallet unlocked.",
    created: "Wallet created. Step 2: save its backup.",
    restored: "Wallet restored. Balance and notes reappear after chain sync.",
    imported: "Wallet imported from the encrypted file. Balance and notes reappear after chain sync.",
    derived: "Wallet derived from your Solana wallet.",
  }[how];
  say(text, "ok");
  // Not awaited: the unlocked view never waits for the network.
  autoConnect(info.solana_address);
}

/** The Connect path, started on unlock in the background: the Worker probes
 *  the legs, verifies the program pins over the quorum and starts a
 *  background sync. Below the quorum nothing connects and spends stay
 *  blocked, but the public balance is still read (an unverified single-RPC
 *  view). Results go to the quorum pill, the balance card and the sync
 *  strip, never over the status line. */
async function autoConnect(address) {
  setConn("connecting", "Connecting to the RPC quorum...");
  try {
    const r = await call("auto-connect");
    if (view.address !== address) return;
    if (r.endpoints) renderEndpoints(r.endpoints, r.gate);
    if (!r.connected) {
      setConn("blocked", "Not connected: fewer than 2 independent RPC legs are live (Settings, Network)");
      // Viewing stays available: one live leg is enough for the public balance.
      try {
        const b = await call("balances");
        if (view.address === address) renderBalances(b);
      } catch (_) {
        /* no live leg at all */
      }
      return;
    }
    renderGate(r.gate);
    setShielded(r.shielded_address);
    setConn("connected", "Connected (pins verified)");
    if (r.sync_started) setSyncing(true);
    const b = await call("balances");
    if (view.address === address) renderBalances(b);
  } catch (e) {
    if (view.address === address && !/^(LOCKED|ABORTED)$/.test(e.code || "")) setConn("error", `Not connected: ${humanError(e).text.replace(/\.$/, "")}`);
  }
}

function setShielded(addr) {
  $("w-shielded").textContent = addr;
  $("copy-shielded").disabled = !addr;
}

function download(bytes, name, type) {
  const a = el("a", { download: name });
  a.href = URL.createObjectURL(new Blob([bytes], { type }));
  document.body.append(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(a.href);
    a.remove();
  }, 1500);
}

function walletFileName(address) {
  return `parnote-wallet-devnet-${short(address)}.parnote`;
}

// The shared new-wallet password, checked locally before the Worker (and
// its scrypt) is involved.
function newPassword() {
  const p = $("new-pass").value;
  if ([...p].length < MIN_PASSWORD) throw coded("PASSWORD", `the wallet password needs at least ${MIN_PASSWORD} characters`);
  if (p !== $("new-pass2").value) throw coded("PASSWORD_MISMATCH", "the two password entries differ");
  return p;
}

function updatePasswordHint() {
  const p = $("new-pass").value;
  const p2 = $("new-pass2").value;
  const h = $("new-pass-hint");
  const n = [...p].length;
  if (!p && !p2) {
    h.textContent = "The password encrypts this wallet in this browser. It cannot be recovered.";
    h.className = "field-hint";
  } else if (n < MIN_PASSWORD) {
    h.textContent = `${MIN_PASSWORD - n} more character${MIN_PASSWORD - n === 1 ? "" : "s"} needed.`;
    h.className = "field-hint is-err";
  } else if (!p2) {
    h.textContent = "Long enough. Confirm it below.";
    h.className = "field-hint";
  } else if (p !== p2) {
    h.textContent = "The passwords do not match yet.";
    h.className = "field-hint is-err";
  } else {
    h.textContent = "Passwords match.";
    h.className = "field-hint is-ok";
  }
}

function clearNewWalletFields() {
  for (const id of ["new-pass", "new-pass2", "new-name"]) $(id).value = "";
  updatePasswordHint();
}

function phraseWords() {
  return $("restore-phrase").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
}

function updatePhraseCount() {
  const n = phraseWords().length;
  $("restore-count").textContent = `${n} / 24 words`;
  $("restore-count").className = `counter${n === 24 ? " is-ok" : n > 24 ? " is-err" : ""}`;
}

async function unlockWallet() {
  const password = $("unlock-pass").value;
  if (!password) throw coded("PASSWORD", "enter your wallet password");
  let info;
  try {
    info = await call("unlock", { password, walletId: $("unlock-wallet").value || undefined });
  } catch (e) {
    $("unlock-pass").select();
    throw e;
  }
  $("unlock-pass").value = "";
  await afterUnlock(info, "unlocked");
}

async function createWallet() {
  const password = newPassword();
  const info = await call("create", { password, name: $("new-name").value });
  clearNewWalletFields();
  await afterUnlock(info, "created");
}

async function restoreWallet() {
  const words = phraseWords();
  if (words.length !== 24) throw coded("PHRASE", `a recovery phrase has 24 words; this one has ${words.length}`);
  const password = newPassword();
  const info = await call("restore", { phrase: words.join(" "), password, name: $("new-name").value });
  $("restore-phrase").value = "";
  updatePhraseCount();
  clearNewWalletFields();
  await afterUnlock(info, "restored");
}

/** Opens a `parnote-wallet-v1` file. The size is checked before reading;
 *  the bytes are transferred to the Worker, which decrypts and verifies the
 *  address before anything is stored. The wallet is added to the saved
 *  wallets (a saved wallet is never replaced). */
async function importWalletFile() {
  const f = $("import-file").files && $("import-file").files[0];
  if (!f) throw coded("FILE_FORMAT", "choose a wallet file first");
  if (f.size > 65536) throw coded("FILE_TOO_LARGE", "the wallet file is larger than 64 KiB");
  const password = $("import-pass").value;
  if (!password) throw coded("PASSWORD", "enter the wallet file password");
  const buf = await f.arrayBuffer();
  say("Decrypting and verifying the wallet file in the Worker.");
  const info = await call("import-file", { file: buf, password, name: $("import-name").value }, [buf]);
  $("import-pass").value = "";
  $("import-name").value = "";
  $("import-file").value = "";
  await afterUnlock(info, "imported");
}

// --------------------------------------------------------- backup views ---

// One timer for every revealed secret (Step 2 phrase, Settings exports).
let exportClearTimer = null;

function stopExportTimer() {
  if (exportClearTimer) clearInterval(exportClearTimer);
  exportClearTimer = null;
}

function startExportTimer(timerId, onEnd) {
  stopExportTimer();
  let left = 600;
  $(timerId).textContent = `Hides automatically in ${left}s`;
  exportClearTimer = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      onEnd();
      return;
    }
    $(timerId).textContent = `Hides automatically in ${left}s`;
  }, 1000);
}

/** A 24-word phrase in the numbered 01..24 grid. */
function renderWords(list, phrase) {
  const words = String(phrase).trim().split(/\s+/);
  list.replaceChildren(...words.map((w, i) => el("li", {}, el("span", { class: "idx" }, String(i + 1).padStart(2, "0")), el("span", { class: "word" }, w))));
}

function hidePhrase(prefix) {
  if (prefix === "bk") {
    $("bk-words").replaceChildren();
    $("bk-phrase").hidden = true;
  }
  stopExportTimer();
}

function hideExport() {
  stopExportTimer();
  $("export-words").replaceChildren();
  $("export-key").textContent = "";
  $("export-key").hidden = true;
  $("export-out").hidden = true;
}

function showExportPhrase(phrase) {
  hidePhrase("bk");
  hideExport();
  renderWords($("export-words"), phrase);
  $("export-words").hidden = false;
  $("export-out").hidden = false;
  startExportTimer("export-timer", hideExport);
}

function showExportKey(text) {
  hidePhrase("bk");
  hideExport();
  $("export-words").hidden = true;
  $("export-key").textContent = text;
  $("export-key").hidden = false;
  $("export-out").hidden = false;
  startExportTimer("export-timer", hideExport);
}

function enableBackupAck(text) {
  $("bk-ack").disabled = false;
  $("bk-ack-text").textContent = text;
}

async function backupFile() {
  const password = $("bk-pass").value;
  if (!password) throw coded("PASSWORD", "enter your wallet password first");
  const r = await call("export-file", { password });
  $("bk-pass").value = "";
  download(r.file, walletFileName(r.address), "application/octet-stream");
  formMsg("bk-msg", `Wallet file downloaded: ${walletFileName(r.address)}. Keep it apart from the password.`, "ok");
  enableBackupAck("I saved the wallet file, and I remember its password.");
}

async function backupPhrase() {
  const password = $("bk-pass").value;
  if (!password) throw coded("PASSWORD", "enter your wallet password first");
  const r = await call("export-phrase", { password });
  $("bk-pass").value = "";
  hideExport();
  renderWords($("bk-words"), r.phrase);
  $("bk-phrase").hidden = false;
  startExportTimer("bk-timer", () => hidePhrase("bk"));
  formMsg("bk-msg", "Write the 24 words down on paper, in order, and keep them offline.", "ok");
  enableBackupAck("I wrote down all 24 words, in order, and keep them offline.");
}

async function finishBackup() {
  if (!$("bk-ack").checked) throw coded("BACKUP", "confirm that you saved your backup first");
  const info = await call("mark-backed-up");
  hidePhrase("bk");
  $("bk-pass").value = "";
  const s = await call("status");
  view.status = s;
  renderOpen(info, s.auto_lock_s, s.connected, s.auto_lock_text);
  // The background connection started at Step 1 normally finished already.
  if (!s.connected && view.conn === "none") autoConnect(info.solana_address);
  refreshBalances().catch(() => null);
  say("Backup confirmed. Your wallet is ready.", "ok");
}

function wireForm(id, handler) {
  $(id).addEventListener("submit", (ev) => {
    ev.preventDefault();
    handler(ev);
  });
}

function wire() {
  for (const b of document.querySelectorAll(".segmented .seg")) b.addEventListener("click", () => showMode(b.dataset.mode, true));
  wireTablist(document.querySelector(".segmented"), (t) => showMode(t.dataset.mode));
  $("ob-tab-external").addEventListener("click", () => showMode("external", true));
  for (const b of document.querySelectorAll(".tabs .tab")) b.addEventListener("click", () => showTab(b.dataset.tab));
  wireTablist(document.querySelector(".tabs"), (t) => showTab(t.dataset.tab));
  $("pill-quorum").addEventListener("click", () => {
    if ($("wallet-open").hidden) return;
    showTab("settings");
    $("network").scrollIntoView({ block: "start" });
  });
  $("tab-reload").addEventListener("click", () => location.reload());
  $("receive-btn").addEventListener("click", () => toggleAction("receive-panel"));
  $("act-shield").addEventListener("click", () => toggleAction("panel-shield"));
  $("act-send").addEventListener("click", () => toggleAction("panel-send"));
  $("act-unshield").addEventListener("click", () => toggleAction("panel-unshield"));
  $("act-swap").addEventListener("click", () => showTab("swap", true));
  $("wallet-hint-btn").addEventListener("click", () => {
    if ($("wallet-hint-btn").dataset.go === "faucet") showTab("faucet", true);
    else if ($("panel-shield").hidden) toggleAction("panel-shield");
  });
  $("backup-reminder-btn").addEventListener("click", () => view.wallet && renderBackupStep(view.wallet));
  // Explicit per-address copy only (never on open; never a secret).
  for (const [btn, src] of [["copy-public", "w-address"], ["copy-shielded", "w-shielded"]]) {
    $(btn).addEventListener("click", () =>
      act(async () => {
        const v = $(src).textContent.trim();
        if (!/^[1-9A-HJ-NP-Za-km-z]{32,}$/.test(v)) throw coded("ADDRESS", "no address to copy yet");
        await copyText($(btn), v);
        say("Address copied.", "ok");
      }),
    );
  }

  // Onboarding forms (Enter submits; form-action 'none' never navigates).
  wireForm("ob-unlock", () => act(unlockWallet, { btn: $("unlock-btn"), msg: "unlock-msg" }));
  wireForm("ob-create", () => act(createWallet, { btn: $("create-btn"), msg: "create-msg", writer: true }));
  wireForm("ob-restore", () => act(restoreWallet, { btn: $("restore-btn"), msg: "restore-msg", writer: true }));
  wireForm("ob-import", () => act(importWalletFile, { btn: $("import-btn"), msg: "import-msg", writer: true }));
  wireForm("ob-external", () => act(deriveFromWallet, { btn: $("ext-btn"), msg: "ext-msg", writer: true }));
  for (const id of ["new-pass", "new-pass2"]) $(id).addEventListener("input", updatePasswordHint);
  $("restore-phrase").addEventListener("input", updatePhraseCount);
  $("restore-phrase").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      $("ob-restore").requestSubmit();
    }
  });
  $("restore-mask").addEventListener("change", () => $("restore-phrase").classList.toggle("masked", $("restore-mask").checked));

  // Step 2.
  wireForm("bk-form", () => act(backupFile, { btn: $("bk-file-btn"), msg: "bk-msg" }));
  $("bk-phrase-btn").addEventListener("click", () => act(backupPhrase, { btn: $("bk-phrase-btn"), msg: "bk-msg" }));
  $("bk-hide").addEventListener("click", () => hidePhrase("bk"));
  $("bk-ack").addEventListener("change", () => {
    $("bk-continue").disabled = !$("bk-ack").checked;
  });
  $("bk-continue").addEventListener("click", () => act(finishBackup, { btn: $("bk-continue"), msg: "bk-msg", writer: true }));

  // Settings: this wallet, backup and export.
  wireForm("rename-form", () =>
    act(
      async () => {
        const r = await call("rename-wallet", { name: $("wallet-name").value });
        renderVault(r);
        if (r.wallet) {
          view.wallet = r.wallet;
          $("w-name").textContent = r.wallet.name;
          $("wallet-name").value = r.wallet.name;
        }
        formMsg("rename-msg", "Wallet renamed.", "ok");
      },
      { btn: $("rename-btn"), msg: "rename-msg", writer: true },
    ),
  );
  wireForm("export-form", () =>
    act(
      async () => {
        const password = $("export-pass").value;
        if (!password) throw coded("PASSWORD", "enter your wallet password");
        say("Encrypting the wallet file in the Worker.");
        const r = await call("export-file", { password });
        $("export-pass").value = "";
        download(r.file, walletFileName(r.address), "application/octet-stream");
        formMsg("export-msg", `Downloaded ${walletFileName(r.address)}.`, "ok");
        say("Encrypted wallet file downloaded. It is protected only by your wallet password; keep the file and the password apart.", "ok");
      },
      { btn: $("export-file-btn"), msg: "export-msg" },
    ),
  );
  $("export-phrase-btn").addEventListener("click", () =>
    act(
      async () => {
        const password = $("export-pass").value;
        if (!password) throw coded("PASSWORD", "enter your wallet password");
        const r = await call("export-phrase", { password });
        $("export-pass").value = "";
        showExportPhrase(r.phrase);
        formMsg("export-msg", "");
      },
      { btn: $("export-phrase-btn"), msg: "export-msg" },
    ),
  );
  $("export-zph-btn").addEventListener("click", () =>
    act(
      async () => {
        const password = $("export-pass").value;
        if (!password) throw coded("PASSWORD", "enter your wallet password above first");
        const r = await call("export-zephyr", { password });
        $("export-pass").value = "";
        showExportKey(`Zephyr private spend key (one-way export):\n${r.spend_key_hex}`);
      },
      { btn: $("export-zph-btn"), msg: "export-msg" },
    ),
  );
  $("export-hide").addEventListener("click", hideExport);
  $("autolock-sel").addEventListener("change", () =>
    act(async () => {
      const r = await call("set-autolock", { seconds: Number($("autolock-sel").value) });
      renderAutoLock(r.seconds, r.text);
      say(`Auto-lock set to ${r.text} of inactivity.`, "ok");
    }),
  );

  // Network.
  wireForm("ep-form", () =>
    act(
      async () => {
        const url = $("ep-url").value;
        update(await call("add-endpoint", { url, operator_id: $("ep-op").value }));
        $("ep-url").value = "";
        $("ep-op").value = "";
        formMsg("ep-msg", "RPC endpoint added.", "ok");
      },
      { btn: $("ep-add"), msg: "ep-msg", writer: true },
    ),
  );
  $("probe-btn").addEventListener("click", () => act(async () => update(await call("probe")), { btn: $("probe-btn"), msg: "ep-msg" }));
  $("ep-defaults").addEventListener("click", () =>
    act(
      async () => {
        update(await call("reset-endpoints"));
        formMsg("ep-msg", "Default RPC endpoints restored.", "ok");
      },
      { btn: $("ep-defaults"), msg: "ep-msg", writer: true },
    ),
  );
  $("connect-btn").addEventListener("click", () =>
    act(
      async () => {
        say("Connecting: verifying program pins over the RPC quorum.");
        setConn("connecting", "Connecting to the RPC quorum...");
        const r = await call("connect");
        renderGate(r.gate);
        const a = await call("shielded-address", { index: 0 });
        setShielded(a.address);
        setConn("connected", "Connected (pins verified)");
        say("Connected. Program pins verified.", "ok");
        await refreshBalances();
      },
      { btn: $("connect-btn"), msg: "ep-msg" },
    ),
  );
  $("reconnect-btn").addEventListener("click", () =>
    act(async () => {
      if (view.address) await autoConnect(view.address);
    }, { btn: $("reconnect-btn") }),
  );
  $("refresh-btn").addEventListener("click", () => act(refreshBalances, { btn: $("refresh-btn") }));
  $("sync-btn").addEventListener("click", () => act(syncNotes));
  for (const key of Object.keys(SPENDS)) wireForm(SPENDS[key].form, () => runSpend(key));
  wireForm("fund-form", () => act(fundFromWallet, { btn: $("fund-btn"), msg: "fund-msg", writer: true }));

  // Swap.
  $("quotes-btn").addEventListener("click", () => act(fetchQuotes, { btn: $("quotes-btn") }));
  $("swap-asset").addEventListener("change", () => {
    renderZephyrSelected();
    act(fetchQuotes);
  });
  $("memo-toggle").addEventListener("change", () => act(renderMemoOutcome));
  let planTimer = null;
  $("swap-amt").addEventListener("input", () => {
    clearTimeout(planTimer);
    if (checkSwapAmount() !== null) planTimer = setTimeout(() => act(renderPlan), 250);
    else act(renderPlan);
  });
  $("swap-amt").addEventListener("change", () => act(renderPlan));
  $("swap-dir").addEventListener("change", () => {
    pickProfile();
    act(renderPlan);
  });
  $("swap-btn").addEventListener("click", () => act(startSwap, { btn: $("swap-btn"), msg: "swap-msg", writer: true }));
  $("ics-btn").addEventListener("click", () => act(downloadIcs));
  wireForm("zw-form", () => act(openZephyr, { btn: $("zw-open"), msg: "zw-msg" }));
  $("zw-refresh").addEventListener("click", () => act(async () => renderZephyr(await call("zephyr-sync")), { btn: $("zw-refresh"), msg: "zw-msg" }));
  $("zw-copy").addEventListener("click", () => act(() => copyText($("zw-copy"), $("zw-address").textContent)));

  // Security.
  $("oracle-btn").addEventListener("click", () => act(refreshOracle, { btn: $("oracle-btn") }));
  $("persist-btn").addEventListener("click", () =>
    act(async () => {
      const r = await call("request-persist");
      say(r.persisted ? "Persistent storage granted." : "The browser refused persistent storage: swaps stay blocked in this browser.", r.persisted ? "ok" : "err");
      await refreshStatus();
    }),
  );
  $("prefetch-btn").addEventListener("click", () => act(async () => call("prefetch-prover")));

  // Faucet.
  $("faucet-use-mine").addEventListener("click", () => {
    if (view.address) $("faucet-addr").value = view.address;
  });
  wireForm("faucet-sol-form", () => act(faucetSol, { btn: $("faucet-sol"), msg: "faucet-out", writer: true }));
  wireForm("faucet-zph-form", () => act(faucetZph, { btn: $("faucet-zph"), msg: "faucet-out", writer: true }));
  wireForm("faucet-redeem-form", () => act(faucetRedeem, { btn: $("faucet-redeem"), msg: "faucet-out", writer: true }));

  $("lock-btn").addEventListener("click", () => act(async () => call("lock")));
}

function renderBalances(b) {
  view.balances = { ...(view.balances || {}), public: b.public_lamports };
  $("b-public").textContent = `${sol(b.public_lamports)}${b.view_only ? " (unverified single-RPC view)" : ""}`;
  if (b.shielded) renderShielded(b.shielded);
  renderAvailable();
  renderHints();
}

async function refreshBalances() {
  renderBalances(await call("balances"));
}

/** Reads the balances now and once more after a transaction had time to
 *  finalize (a finalized read lags the submission by several seconds). */
function refreshSoon() {
  const address = view.address;
  refreshBalances().catch(() => null);
  setTimeout(() => {
    if (view.address === address && view.stage === "open") refreshBalances().catch(() => null);
  }, 20000);
}

// ---------------------------------------------------------------- faucet ---

async function faucetSol() {
  const a = $("faucet-addr").value.trim() || view.address || "";
  if (!SOLANA_RE.test(a)) throw coded("ADDRESS", "enter a base58 Solana address (or press Use my address)");
  formMsg("faucet-out", "Solving the proof of work in the Worker.");
  const r = await call("faucet-drip", { kind: "sol", api: svc("/faucet"), address: a });
  formMsg("faucet-out", `Faucet: ${r.message || "sent"}${r.signature ? ` (${r.signature})` : ""}`, "ok");
  say("Devnet SOL requested.", "ok");
  if (a === view.address) refreshSoon();
}

async function faucetZph() {
  const z = $("faucet-zaddr").value.trim();
  if (!ZEPHYR_RE.test(z)) throw coded("ADDRESS", "enter a Devnet Zephyr address (it starts with ZEPHYR)");
  formMsg("faucet-out", "Solving the proof of work in the Worker.");
  const r = await call("faucet-drip", { kind: "zph", api: svc("/faucet"), zephyr_address: z });
  formMsg("faucet-out", `ZPH drip: ${r.message || "sent"}`, "ok");
}

async function faucetRedeem() {
  const code = $("faucet-code").value.trim().toUpperCase();
  const z = $("faucet-zaddr").value.trim();
  if (!CODE_RE.test(code)) throw coded("CODE", "enter a Starter Pack code like PF-ZPH-AB12-CD34");
  if (!ZEPHYR_RE.test(z)) throw coded("ADDRESS", "enter the Devnet Zephyr address that receives the Starter Pack (it starts with ZEPHYR)");
  formMsg("faucet-out", "Solving the proof of work in the Worker.");
  const r = await call("faucet-drip", { kind: "redeem", api: svc("/faucet"), code, zephyr_address: z });
  $("faucet-code").value = "";
  formMsg("faucet-out", `Starter Pack: ${r.message || "redeemed"}`, "ok");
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
  const list = solanaWallets();
  for (const id of ["ext-wallets", "fund-wallet"]) {
    const sel = $(id);
    if (!sel) continue;
    const prev = sel.value;
    sel.replaceChildren(...(list.length ? list.map((w, i) => el("option", { value: String(i) }, w.name)) : [el("option", { value: "" }, "no Solana wallet detected")]));
    if (prev && [...sel.options].some((o) => o.value === prev)) sel.value = prev;
  }
  if (!$("fund-form")) return;
  // Funding needs a wallet that can sign a transaction.
  const funders = list.filter((w) => w.features["solana:signTransaction"]);
  $("fund-none").hidden = funders.length > 0;
  $("fund-form").hidden = funders.length === 0;
}

async function connectedAccount(selectId) {
  const w = solanaWallets()[Number($(selectId).value)];
  if (!w) throw coded("WALLET", "no Solana browser wallet selected");
  const { accounts } = await w.features["standard:connect"].connect();
  if (!accounts || !accounts.length) throw coded("WALLET", "the browser wallet returned no account");
  return { w, account: accounts[0] };
}

async function deriveFromWallet() {
  // Every local check runs before the wallet is asked for a signature: a
  // signature requested for a setup that is then refused is a signature
  // handed out for nothing.
  const password = newPassword();
  const sigOnly = $("ext-sigonly").checked;
  const passphrase = $("ext-pass").value;
  if (!passphrase && !sigOnly) {
    throw coded("PASSPHRASE_REQUIRED", "a wallet-derived root needs a passphrase (a signature alone can be phished by any website), or the explicit signature-only opt-in");
  }
  if (passphrase !== $("ext-pass2").value) throw coded("PASSPHRASE_MISMATCH", "the two passphrase entries differ");
  const { w, account } = await connectedAccount("ext-wallets");
  if (!Array.isArray(account.chains) || !account.chains.some((c) => String(c).startsWith("solana:"))) {
    throw coded("WRONG_CHAIN", "the connected account is not a Solana account");
  }
  const { message } = await call("external-message", { wallet: account.address });
  const outs = [];
  const sign = async () => {
    const [out] = await w.features["solana:signMessage"].signMessage({ account, message: new Uint8Array(message) });
    outs.push(out.signature);
    return Array.from(out.signature);
  };
  say("Asking the wallet to sign the derivation message (1 of 2).");
  const sig1 = await sign();
  say("Asking the wallet to sign the same message again (2 of 2): an honest wallet returns the identical signature.");
  const sig2 = await sign();
  let info;
  try {
    // R2-N2: the passphrase validated before signing is the one sent; the
    // field is not re-read after the wallet popup closed.
    info = await call("external-finish", {
      wallet: account.address,
      sig1,
      sig2,
      passphrase,
      allowSignatureOnly: sigOnly,
      password,
      name: $("new-name").value,
    });
  } finally {
    // The signatures are root material: overwrite the page's copies.
    sig1.fill(0);
    sig2.fill(0);
    for (const o of outs) if (o && typeof o.fill === "function") o.fill(0);
  }
  $("ext-pass").value = "";
  $("ext-pass2").value = "";
  clearNewWalletFields();
  await afterUnlock(info, "derived");
}

async function fundFromWallet() {
  const { w, account } = await connectedAccount("fund-wallet");
  if (!w.features["solana:signTransaction"]) throw coded("WALLET", "this browser wallet cannot sign transactions");
  const lamports = lamportsOf($("fund-amt").value);
  if (BigInt(lamports) <= 0n) throw coded("AMOUNT", "enter an amount above 0");
  // The Worker always pays the wallet's own derived main account.
  const m = await call("funding-message", { from: account.address, lamports });
  // A legacy message with one signer: the wire transaction is
  // shortvec(1) || zero signature || message, which the wallet signs.
  const msg = new Uint8Array(m.message);
  const wireIn = new Uint8Array(1 + 64 + msg.length);
  wireIn[0] = 1;
  wireIn.set(msg, 65);
  const [out] = await w.features["solana:signTransaction"].signTransaction({ account, transaction: wireIn, chain: "solana:devnet" });
  const signature = Array.from(out.signedTransaction.slice(1, 65));
  const r = await call("funding-submit", { from: account.address, lamports: m.lamports, blockhash: m.blockhash, signature });
  logTx("Funding", r, m.lamports);
  formMsg("fund-msg", `Funding transfer of ${sol(m.lamports)} sent.`, "ok");
  say(`Funding transfer broadcast by the SDK (${r.acks} acks).`, "ok");
  refreshSoon();
}

// ----------------------------------------------------------------- swap ---

/** The selected swap asset tag (`zephyr:ZPH`, `zephyr:ZSD`, ...) and its ticker. */
function selectedAsset() {
  const tag = $("swap-asset").value;
  return { tag, ticker: tag.replace(/^zephyr:/, "") };
}

/** Shows the maker status of the selected asset: `OK`, a widened spread with
 *  its reserve ratio, or a non-OK notice (paused, stale feed, unserved). */
function renderAssetStatus(text, ok) {
  $("q-status").textContent = text;
  $("q-status-row").className = ok ? "meta-row" : "meta-row row-alert";
}

function reserveRatioText(bps) {
  if (bps === undefined || bps === null) return "";
  const n = Number(bps);
  return `, reserve ratio ${Math.floor(n / 100)}.${String(n % 100).padStart(2, "0")}%`;
}

/** `asset_status` values the page renders (`spec/MAKER_API.md`, Section 4.1);
 *  the Worker already maps anything else to `UNAVAILABLE`, and the page
 *  re-checks so a raw maker string is never shown. */
const QUOTABLE_STATUSES = new Set(["OK", "RESERVE_RATIO_WIDENED"]);
const ROLE_TEXT = { alice: "SOL sender", bob: "SOL receiver" };

function clearQuoteView() {
  view.quote = null;
  view.profile = null;
  view.plan = null;
  for (const id of ["q-best", "q-receive", "q-bound", "q-direction", "q-profile", "q-return", "q-cap"]) {
    $(id).textContent = "-";
    $(id).removeAttribute("title");
  }
  $("ics-btn").disabled = true;
}

async function fetchQuotes() {
  const { tag, ticker } = selectedAsset();
  $("q-asset").textContent = tag;
  // No quote, profile or status of a previous asset or attempt may outlive
  // this fetch.
  clearQuoteView();
  renderAssetStatus("-", true);
  renderOracleLine();
  let q;
  try {
    q = await call("quotes", { api: svc("/maker"), asset: tag });
  } catch (e) {
    if ($("swap-asset").value !== tag) return;
    const t = humanError(e).text;
    renderAssetStatus(`Quote refused: ${t.charAt(0).toLowerCase()}${t.slice(1)}`, false);
    await renderPlan();
    await renderMemoOutcome();
    return;
  }
  if ($("swap-asset").value !== tag) return; // the selection moved on meanwhile
  if (q.ok && !QUOTABLE_STATUSES.has(q.asset_status)) {
    // "UNAVAILABLE", or anything unknown: no price is shown or used.
    renderAssetStatus("UNAVAILABLE: the maker reports no quote for this asset", false);
    await renderPlan();
    await renderMemoOutcome();
    return;
  }
  if (!q.ok) {
    renderAssetStatus(`${q.code}: ${q.notice}`, false);
    await renderPlan();
    await renderMemoOutcome();
    return;
  }
  view.quote = q;
  pickProfile();
  $("q-best").textContent = `Bid ${fmtE8(q.bid_e8)} / ask ${fmtE8(q.ask_e8)} ${ticker} per SOL (indicative)`;
  $("q-best").title = `bid_e8 ${q.bid_e8}, ask_e8 ${q.ask_e8} (${ticker} per SOL x 1e8)`;
  renderAssetStatus(`${q.asset_status}${reserveRatioText(q.reserve_ratio_bps)}`, q.asset_status === "OK");
  renderOracleLine();
  await renderPlan();
  await renderMemoOutcome();
}

/** The selected direction's timelock profile: the longest the maker
 *  publishes for it, or (a maker that publishes none) the spec defaults,
 *  shown as estimates until the signed terms fix them. */
function pickProfile() {
  const q = view.quote;
  const { ticker } = selectedAsset();
  const sending = $("swap-dir").value !== "zph_to_sol";
  const dirNum = sending ? 1 : 2;
  if (!q) {
    view.profile = null;
    $("q-direction").textContent = "-";
    return;
  }
  const ann = q.announcement_summary || q;
  const all = (ann.timelock_profiles || q.timelock_profiles || []).slice();
  const mine = all.filter((p) => p.direction === dirNum);
  const list = mine.length ? mine : all.map((p) => ({ ...p, direction: dirNum }));
  list.sort((a, b) => b.t2_offset - a.t2_offset);
  view.profile = list[0] || { direction: dirNum, t0_offset: 3600, claim_window: 1800, t2_offset: 14400, estimated: true };
  $("q-direction").textContent = sending ? `You send SOL and receive ${ticker} (you are the SOL sender)` : `You send ${ticker} and receive SOL (you are the SOL receiver)`;
}

/** The SOL amount of the swap form, or `null` (with an inline message) when
 *  it is not a valid amount: never coerced to 0. */
function checkSwapAmount() {
  const input = $("swap-amt");
  try {
    const l = lamportsOf(input.value);
    if (BigInt(l) <= 0n) throw coded("AMOUNT", "enter an amount above 0");
    input.removeAttribute("aria-invalid");
    formMsg("swap-amt-msg", "");
    return l;
  } catch (e) {
    input.setAttribute("aria-invalid", "true");
    formMsg("swap-amt-msg", humanError(e).text, "err", "AMOUNT");
    return null;
  }
}

/** The indicative receive amount for the entered SOL amount (BigInt). */
function renderReceive(lamports) {
  const q = view.quote;
  const out = $("q-receive");
  out.removeAttribute("title");
  if (!q || !view.profile || lamports === null) {
    out.textContent = "-";
    return;
  }
  const { ticker } = selectedAsset();
  const sending = view.profile.direction === 1;
  const price = BigInt(sending ? q.bid_e8 : q.ask_e8);
  const assetE8 = (BigInt(lamports) * price) / LAMPORTS;
  out.textContent = sending
    ? `About ${fmtE8(assetE8)} ${ticker} for ${sol(lamports)} (at the bid, before the escrow fee)`
    : `${sol(lamports)} for about ${fmtE8(assetE8)} ${ticker} (at the ask, before the escrow fee)`;
  out.title = `${assetE8} ${ticker} x 1e8`;
}

/** The price bounds the user approves with `Start swap` (W2-01), from the
 *  displayed indicative quote: sending SOL, the binding quote must give at
 *  least the bid amount less the slippage; sending the Zephyr asset, it may
 *  ask at most the ask amount plus the slippage. `null` without a quote. */
function priceBounds(lamports) {
  const q = view.quote;
  if (!q || !view.profile || lamports === null) return null;
  const sending = view.profile.direction === 1;
  const atomic = (BigInt(lamports) * BigInt(sending ? q.bid_e8 : q.ask_e8)) / E8_LAMPORTS_PER_ATOMIC;
  const bounds = { max_claim_stipend_lamports: MAX_CLAIM_STIPEND_LAMPORTS.toString() };
  if (sending) bounds.min_target_amount = ((atomic * (10_000n - SWAP_SLIPPAGE_BPS)) / 10_000n).toString();
  else bounds.max_target_amount = ((atomic * (10_000n + SWAP_SLIPPAGE_BPS) + 9_999n) / 10_000n).toString();
  return bounds;
}

function renderBound(lamports) {
  const out = $("q-bound");
  const b = priceBounds(lamports);
  if (!b) {
    out.textContent = "-";
    return;
  }
  const { ticker } = selectedAsset();
  const pct = `${SWAP_SLIPPAGE_BPS / 100n}.${String(SWAP_SLIPPAGE_BPS % 100n).padStart(2, "0")}%`;
  out.textContent = b.min_target_amount
    ? `At least ${fmtAtomic(b.min_target_amount)} ${ticker} (indicative less ${pct}), claim stipend at most ${sol(MAX_CLAIM_STIPEND_LAMPORTS)}`
    : `At most ${fmtAtomic(b.max_target_amount)} ${ticker} (indicative plus ${pct}), claim stipend at most ${sol(MAX_CLAIM_STIPEND_LAMPORTS)}`;
}

async function renderPlan() {
  const lamports = checkSwapAmount();
  renderReceive(lamports);
  renderBound(lamports);
  if (!view.profile || lamports === null) {
    const b = await call("swap-blockers");
    renderBlockers(b.blockers.concat(lamports === null ? ["enter a valid SOL amount"] : []), false);
    $("ics-btn").disabled = true;
    return;
  }
  const plan = await call("swap-plan", { profile: view.profile, payout_lamports: lamports });
  view.plan = plan;
  const p = view.profile;
  $("q-profile").textContent = `t0 +${fmtDuration(p.t0_offset)} (${p.t0_offset} s), claim window ${fmtDuration(p.claim_window)} (${p.claim_window} s), t2 +${fmtDuration(p.t2_offset)} (${p.t2_offset} s)`;
  $("q-return").replaceChildren(timeVal(plan.latest_safe_return), el("span", { class: "role-line" }, `As the ${ROLE_TEXT[plan.role] || plan.role}: ${plan.why}.`));
  $("q-cap").textContent = plan.cap_ok ? `within the ${sol(plan.cap_lamports)} Devnet cap` : `above the ${sol(plan.cap_lamports)} Devnet cap`;
  const blockers = plan.blockers.concat(plan.cap_ok ? [] : ["the amount exceeds the Devnet per-swap cap"]);
  $("ics-btn").disabled = blockers.length > 0;
  renderBlockers(blockers, true);
}

// --------------------------------------------------------- zephyr (W-1) ---

const ZEPHYR_STAGE_TEXT = {
  build: "building the transaction in the Worker",
  log: "writing the swap log before relay",
  relay: "relaying to the Zephyr daemon",
  logged: "outcome written to the swap log",
  done: "finished",
  sync: "scanning the swap address",
};

async function openZephyr() {
  const password = $("zw-pass").value;
  if (!password) throw coded("PASSWORD", "enter this wallet's password to derive its Zephyr keys");
  formMsg("zw-msg", "Opening the browser Zephyr wallet in the Worker...");
  const z = await call("zephyr-open", { password, api: svc("/zephyr") });
  $("zw-pass").value = "";
  renderZephyr(z);
  formMsg("zw-msg", "Zephyr wallet open. Scanning the Devnet chain for its balances.", "ok");
}

/** The public view of the browser Zephyr wallet (`null` after a lock). */
function renderZephyr(z) {
  view.zephyr = z;
  const open = !!z && z.state === "ready";
  $("zw-form").hidden = open;
  $("zw-box").hidden = !open;
  $("zw-frame").dataset.state = z ? z.state : "closed";
  $("zw-address").textContent = open ? z.address : "";
  for (const a of ["ZPH", "ZSD", "ZRS", "ZYS"]) {
    const b = open && z.balances ? z.balances[a] : null;
    $(`zw-b-${a}`).textContent = b ? zBalanceText(b, a) : open ? "not scanned yet" : "-";
  }
  let sync = "";
  if (open) {
    if (z.syncing) sync = z.progress ? `Scanning block ${z.progress.height} of ${z.progress.end_height} (${z.progress.percent}%).` : "Scanning the chain...";
    else if (z.sync_error) sync = `Scan failed: ${humanError({ message: z.sync_error }).text}`;
    else if (z.synced_at) sync = `Scanned to height ${z.height}${z.daemon_height ? ` of ${z.daemon_height}` : ""} at ${fmtUtc(z.synced_at)}.`;
  }
  $("zw-sync").textContent = sync;
  $("zw-sync").className = `note${open && z.sync_error ? " is-err" : ""}`;
  if (!open && z && z.state === "error" && z.error) formMsg("zw-msg", humanError({ message: z.error }).text, "err");
  const zph = open && z.balances ? z.balances.ZPH : null;
  $("b-zph").textContent = zph ? zBalanceText(zph, "ZPH") : open ? "scanning..." : "open the Zephyr wallet in the Swap tab";
  renderZephyrSelected();
}

function zBalanceText(b, ticker) {
  const total = fmtAtomic(b.total);
  return b.unlocked === b.total ? `${total} ${ticker}` : `${total} ${ticker} (${fmtAtomic(b.unlocked)} unlocked)`;
}

/** Atomic units (decimal string, 12 decimals) as text. */
function fmtAtomic(v) {
  const s = String(v).padStart(13, "0");
  const frac = s.slice(-12).replace(/0+$/, "");
  return `${s.slice(0, -12).replace(/^0+(?=\d)/, "")}${frac ? `.${frac}` : ""}`;
}

/** The selected swap asset's balance in the browser Zephyr wallet. */
function renderZephyrSelected() {
  const out = $("q-zbal");
  if (!out) return;
  const z = view.zephyr;
  const ticker = $("swap-asset").value.replace(/^zephyr:/, "");
  for (const row of document.querySelectorAll("[data-zasset]")) row.classList.toggle("is-selected", row.dataset.zasset === ticker);
  if (!z || z.state !== "ready") out.textContent = "open the Zephyr wallet below";
  else if (!z.balances) out.textContent = z.sync_error ? "scan failed (see below)" : "scanning...";
  else out.textContent = zBalanceText(z.balances[ticker], ticker);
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
  $("memo-outcome").textContent = local && peer ? "on: both sides publish the same signed quote memo" : !peer ? "off because the counterparty opted out" : "off because you opted out";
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
    `DESCRIPTION:Latest safe return for the ${ROLE_TEXT[p.role] || p.role}. Deadline ${fmtUtc(p.deadline)} (${p.deadline}).`,
    "END:VEVENT",
    "END:VCALENDAR",
    "",
  ].join("\r\n");
  download(ics, "parnote-swap.ics", "text/calendar");
}

// ------------------------------------------------------------ live swaps ---

const PHASE_TEXT = {
  quote: "Quote",
  negotiate: "Negotiate",
  lock: "Lock",
  confirming: "Confirming",
  ready: "Ready",
  claim: "Claim / Settle",
  complete: "Complete",
  refunded: "Refunded",
};
const PHASE_ORDER = ["quote", "negotiate", "lock", "confirming", "ready", "claim", "complete"];
const SOLANA_EXPLORER = "https://explorer.solana.com/tx/";
const ACTION_TEXT = {
  open_swap_public: "Escrow opened",
  set_ready: "Set ready",
  claim: "Claim",
  refund: "Refund",
  punish: "Punish",
  settle_public: "Settlement",
  close_unfunded: "Close",
  close_settled_state: "Close",
};

async function startSwap() {
  const lamports = checkSwapAmount();
  if (lamports === null) throw coded("AMOUNT", "enter a valid SOL amount");
  const { tag } = selectedAsset();
  const direction = $("swap-dir").value === "zph_to_sol" ? "zph_to_sol" : "sol_to_zph";
  // The bounds shown under "Price bound" are the ones approved here: a
  // binding quote or signed terms outside them are refused in the Worker.
  const bounds = priceBounds(lamports);
  if (!bounds || (view.profile.direction === 1) !== (direction === "sol_to_zph")) throw coded("SWAP_BOUNDS", "refresh the quote before starting a swap");
  formMsg("swap-msg", "Asking the maker for a binding quote...");
  view.negotiation = { stage: "quote", asset: tag, direction, payout: lamports };
  renderSwapCards();
  try {
    const v = await call("swap-start", { asset: tag, direction, payout_lamports: lamports, ...bounds, memo: $("memo-toggle").checked, api: svc("/maker") });
    view.negotiation = null;
    renderSwap(v);
    formMsg("swap-msg", `Swap ${v.swap_id.slice(0, 12)}... started. It runs in the Worker; keep this tab open.`, "ok");
  } catch (e) {
    view.negotiation = null;
    renderSwapCards();
    throw e;
  }
}

function renderNegotiation(m) {
  if (m.stage === "started") {
    view.negotiation = null;
  } else if (view.negotiation) {
    view.negotiation.stage = m.stage;
    formMsg("swap-msg", m.stage === "negotiate" ? `Negotiating: solving the maker's proof of work (${m.pow_bits} bits) and checking the signed terms...` : "Asking the maker for a binding quote...");
  }
  renderSwapCards();
}

function renderSwap(v) {
  if (!v || !v.swap_id) return;
  view.swaps.set(v.swap_id, v);
  renderSwapCards();
}

function stepper(phase) {
  const refunded = phase === "refunded";
  const at = refunded ? PHASE_ORDER.length - 1 : PHASE_ORDER.indexOf(phase);
  return el(
    "ol",
    { class: "stepper", "aria-label": "Swap progress" },
    ...PHASE_ORDER.map((p, i) => {
      const last = i === PHASE_ORDER.length - 1;
      const cls = refunded && last ? "is-refunded" : i < at || (phase === "complete" && last) ? "is-done" : i === at ? "is-current" : "";
      const label = refunded && last ? PHASE_TEXT.refunded : PHASE_TEXT[p];
      return el("li", { class: cls || null, "data-phase": p, "aria-current": i === at && !refunded ? "step" : null }, label);
    }),
  );
}

function pairText(direction, asset) {
  const t = String(asset || "").replace(/^zephyr:/, "");
  return direction === "zph_to_sol" ? `${t} to SOL` : `SOL to ${t}`;
}

function swapStatusText(v) {
  if (v.error) return `Retrying after an error: ${humanError({ message: v.error }).text}`;
  if (v.needs_user) return `Needs your decision: ${v.needs_user}`;
  if (v.phase === "complete") return v.outcome === "alice_got_target" ? "Complete: the swept funds are in your browser Zephyr wallet." : "Complete: the SOL is in your wallet.";
  if (v.phase === "refunded") return `Ended without the exchange (${String(v.outcome || "").replace(/_/g, " ")}).`;
  if (v.waiting_for) return `Waiting: ${v.waiting_for}.`;
  const a = v.action || {};
  if (a.type === "escrow") return `${ACTION_TEXT[a.kind] || a.kind} sent.`;
  if (a.type === "deferred") return "Running the Zephyr leg in the Worker...";
  return "Running.";
}

function lockText(v) {
  const l = v.lock;
  if (!l || !l.verdict) return "not observed yet";
  if (l.verdict === "confirmed") return `confirmed${l.tx_hash ? ` (${l.tx_hash.slice(0, 16)}...)` : ""}`;
  if (l.verdict === "pending") return `seen, ${l.confirmations ?? 0} confirmations${l.tx_hash ? ` (${l.tx_hash.slice(0, 16)}...)` : ""}`;
  if (l.verdict === "rejected") return "rejected (an output that does not match the swap)";
  return "not found yet";
}

function txList(v) {
  const items = [];
  for (const t of v.txs || []) {
    const label = ACTION_TEXT[t.kind] || t.kind;
    items.push(el("li", {}, `${label}: `, el("a", { href: `${SOLANA_EXPLORER}${t.signature}?cluster=devnet`, target: "_blank", rel: "noopener noreferrer", title: t.signature }, `${t.signature.slice(0, 16)}...`)));
  }
  for (const t of v.zephyr_txs || []) items.push(el("li", { title: t.hash }, `Zephyr ${t.kind} (${t.status}): ${t.hash.slice(0, 16)}...`));
  return items.length ? el("ol", { class: "swap-txs" }, ...items) : el("span", {}, "none yet");
}

function swapCard(v) {
  const card = el(
    "article",
    { class: "swap-card", "data-swap": v.swap_id, "data-phase": v.phase },
    el("div", { class: "swap-card-head" }, el("h4", {}, pairText(v.direction, v.asset)), el("span", { class: `pill ${v.phase === "complete" ? "pill-ok" : v.phase === "refunded" || v.error ? "pill-warn" : ""}` }, PHASE_TEXT[v.phase] || v.phase)),
    stepper(v.phase),
    el(
      "div",
      { class: "meta-grid single" },
      metaRow("Swap ID", `${v.swap_id.slice(0, 16)}...`, v.swap_id),
      metaRow("Amount", `${sol(v.payout_lamports)} for ${fmtAtomic(v.target_amount)} ${String(v.asset).replace(/^zephyr:/, "")}`),
      metaRow("Role", v.role === "alice" ? "SOL sender" : "SOL receiver"),
      metaRow("Status", swapStatusText(v)),
      metaRow("Zephyr lock", lockText(v)),
      el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, "Transactions"), el("span", { class: "meta-val" }, txList(v))),
      v.resumed ? metaRow("Resumed", "from the swap log after a reload") : null,
    ),
  );
  if (v.needs_user) {
    const b = el("button", { type: "button", class: "ghost", "data-refund": v.swap_id }, "Refund without the full timer");
    b.addEventListener("click", () => act(async () => renderSwap(await call("swap-refund-confirm", { swapId: v.swap_id })), { btn: b, writer: true }));
    card.append(el("div", { class: "row-actions" }, b));
  }
  return card;
}

function renderSwapCards() {
  const cards = [];
  const n = view.negotiation;
  if (n) {
    cards.push(
      el(
        "article",
        { class: "swap-card", "data-swap": "negotiating", "data-phase": n.stage },
        el("div", { class: "swap-card-head" }, el("h4", {}, pairText(n.direction, n.asset)), el("span", { class: "pill" }, PHASE_TEXT[n.stage] || n.stage)),
        stepper(n.stage),
      ),
    );
  }
  const list = [...view.swaps.values()].sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  for (const v of list) cards.push(swapCard(v));
  $("swap-cards").replaceChildren(...cards);
  $("swap-live").hidden = cards.length === 0;
}

// --------------------------------------------------------------- oracle ---

function spotText(a) {
  return a.spot_sol_e8 ? `spot ${fmtE8(a.spot_sol_e8)} per SOL` : "no price";
}

/** The verified oracle line for the selected asset. A snapshot without an
 *  entry for it (the Devnet oracle indexes `ZPH` only unless configured) or
 *  with a non-OK status is shown as an alert. */
function renderOracleLine() {
  const v = view.oracle;
  const out = $("swap-oracle");
  if (!v || !v.verified) return;
  const { ticker } = selectedAsset();
  const a = v.assets.find((x) => x.asset === ticker);
  const line = a ? `${ticker} ${a.status}${a.spot_sol_e8 ? `, ${spotText(a)}` : ""}` : `no ${ticker} entry in the oracle snapshot`;
  const gap = v.unverified_gap ? " (chain gap not verified)" : "";
  out.textContent = `Snapshot ${v.sequence}: ${line}${v.alerts.length ? ` (non-OK entries: ${v.alerts.length})` : ""}${gap}`;
  out.title = a && a.spot_sol_e8 ? `spot_sol_e8 ${a.spot_sol_e8}` : "";
  out.parentElement.className = a && a.status === "OK" && !v.unverified_gap ? "meta-row" : "meta-row row-alert";
}

async function refreshOracle() {
  let v;
  try {
    v = await call("oracle", { api: svc("/oracle") });
  } catch (e) {
    const t = humanError(e).text;
    $("swap-oracle").textContent = `Unavailable: ${t.charAt(0).toLowerCase()}${t.slice(1)}`;
    $("swap-oracle").parentElement.className = "meta-row row-alert";
    throw e;
  }
  const box = $("oracle-meta");
  if (!v.verified) {
    alertBox("oracle-alert", `Snapshot rejected by the Worker: ${v.error}`);
    $("swap-oracle").textContent = `rejected by the Worker: ${v.error}`;
    box.replaceChildren(el("p", { class: "note quiet" }, "No verified oracle snapshot."));
    return;
  }
  // A sequence gap the Worker could not bridge: the snapshot is signed and
  // fresh, but equivocation across the gap was not ruled out (Razzer R2 N1).
  const notes = [v.alerts.length ? `Non-OK status: ${v.alerts.join("; ")}` : "", v.unverified_gap ? `Chain gap not verified: ${v.chain_note}` : ""];
  alertBox("oracle-alert", notes.filter(Boolean).join(" "));
  view.oracle = v;
  renderOracleLine();
  box.replaceChildren(
    metaRow("Sequence", String(v.sequence)),
    el(
      "div",
      { class: `meta-row${v.unverified_gap ? " row-alert" : ""}` },
      el("span", { class: "meta-key" }, "Hash chain"),
      el("span", { class: "meta-val" }, v.unverified_gap ? "gap not verified" : !v.chain_anchored ? "first snapshot this session" : v.gap_bridged ? `linked (${v.gap_bridged} missed snapshots verified)` : "linked"),
    ),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, "Signed at"), el("span", { class: "meta-val" }, timeVal(v.timestamp))),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, "Expires"), el("span", { class: "meta-val" }, timeVal(v.expires_at))),
    metaRow("SOL/USD", v.sol_usd_status),
    ...v.assets.map((a) =>
      el(
        "div",
        { class: `meta-row${a.status === "OK" ? "" : " row-alert"}` },
        el("span", { class: "meta-key" }, a.asset),
        el("span", { class: "meta-val", title: a.spot_sol_e8 ? `spot_sol_e8 ${a.spot_sol_e8}` : null }, `${a.status}, ${spotText(a)}`),
      ),
    ),
  );
}

// ----------------------------------------------------------------- boot ---

async function main() {
  wire();
  showMode("create");
  renderWallets();
  renderAssets();
  updatePasswordHint();
  updatePhraseCount();
  try {
    await startWorker();
    // Honoured only by the local end-to-end build's Worker; a published
    // Worker ignores it (auto-lock changes only through set-autolock after
    // unlock).
    const autoLock = new URLSearchParams(location.search).get("autolock");
    const s = await call("boot", { autoLockS: autoLock ? Number(autoLock) : undefined });
    const v = await refreshVault();
    if (v.exists) showMode("unlock");
    view.stage = "locked";
    renderStatus(s);
    if (s.writer) say(v.exists ? "Choose a wallet and enter its password to unlock." : "Create a wallet, open a wallet file or restore one from its recovery phrase.");
    else say(READ_ONLY_TEXT, "err", "READ_ONLY");
    update(await call("probe"));
  } catch (e) {
    setPill("pill-integrity", "Build verification failed", "bad");
    const h = humanError(e);
    say(`Startup failed: ${h.text}`, "err", h.code);
  }
}

main();
