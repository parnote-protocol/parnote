// SPDX-License-Identifier: AGPL-3.0-or-later
// Parnote web wallet: page (UI thread). Holds no secret: every key, proof
// and log lives in the wallet Worker. The page sends what the user types
// (passwords, a recovery phrase on restore) to the Worker and clears the
// field; it receives public data and signatures, the recovery phrase only
// on an explicit, password re-authenticated export, and encrypted wallet
// file bytes (ciphertext) only on an explicit export, which it hands
// straight to a download. Views switch with the `hidden` attribute and ARIA
// state only (strict CSP: no style attribute anywhere).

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

// ------------------------------------------------------------- formatting -

export function fmtUtc(epoch) {
  if (epoch === null || epoch === undefined || !Number.isFinite(Number(epoch))) return "-";
  const d = new Date(Number(epoch) * 1000);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

// Amounts are exact integers end to end: BigInt here, decimal strings to
// the Worker (a JavaScript number is exact only up to 2^53).
function sol(lamports) {
  if (lamports === null || lamports === undefined) return "-";
  let n;
  try {
    n = BigInt(lamports);
  } catch (_) {
    return "-";
  }
  const frac = (n % LAMPORTS).toString().padStart(9, "0").replace(/0+$/, "");
  return `${n / LAMPORTS}${frac ? `.${frac}` : ""} SOL`;
}

function lamportsOf(text) {
  const t = String(text).trim();
  if (!/^\d{1,11}(\.\d{1,9})?$/.test(t)) throw new Error("enter an amount in SOL with at most 9 decimals");
  const [w, f = ""] = t.split(".");
  return (BigInt(w) * LAMPORTS + BigInt((f + "000000000").slice(0, 9))).toString();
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
    say(`Worker failed: ${ev.message || "error"}`);
    setPill("pill-worker", "Worker failed", "bad");
  };
}

const view = { status: null, quote: null, plan: null, vaultExists: false, address: null, kind: null, swapLoaded: false, oracle: null };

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
  } else if (m.type === "quorum") {
    // A leg answered 401 / 403 / 410 mid-session: the Worker dropped it.
    renderEndpoints(m.endpoints, m.gate);
    say(`RPC leg ${m.dead} answered ${m.status}: it is no longer counted.${m.gate && m.gate.shielded_spends_allowed ? "" : " Shielded spends and swaps are blocked."}`);
  } else if (m.type === "disconnected") {
    resetConnected();
    say(`Disconnected: ${m.reason}. Press Connect again.`);
  } else if (m.type === "secret") {
    $("secret-banner").hidden = !m.in_flight;
  } else if (m.type === "progress") {
    // Background progress goes to its own strip, never over the status line.
    if (m.what === "sync") $("b-sync").textContent = "syncing notes in the background";
    else if (m.what === "pow") $("faucet-out").textContent = `Solving the proof of work in the Worker (${m.message.replace(/^proof of work: /, "")}).`;
    else say(m.message);
  } else if (m.type === "synced") {
    renderShielded(m.balance);
    $("b-sync").textContent = `synced: ${m.summary.records_applied} records, leaf ${m.summary.next_leaf_index}, verified ${m.summary.verified}`;
  } else if (m.type === "sync-error") {
    $("b-sync").textContent = `sync failed: ${m.message}`;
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
    for (const id of ["create-btn", "restore-btn", "import-btn", "ext-btn", "ep-add", "fund-btn", "faucet-sol", "faucet-zph", "faucet-redeem"]) $(id).disabled = true;
    say("Another tab holds this wallet. This tab is read-only: you can view, but not change anything.");
  }
  if (s.unlocked) renderOpen(s.wallet, s.auto_lock_s, s.connected);
  else renderLocked();
}

/** With a stored vault, creating, restoring or deriving another wallet is
 *  hidden behind "Replace wallet..." plus an explicit acknowledgement. */
function renderVault(exists) {
  view.vaultExists = !!exists;
  $("unlock-card").hidden = !exists;
  $("replace-frame").hidden = !exists;
  $("wallet-new").hidden = !!exists;
  $("replace-warn").hidden = true;
  $("replace-ack-row").hidden = true;
  $("replace-ack").checked = false;
  $("replace-toggle").setAttribute("aria-expanded", "false");
  $("onboard-title").textContent = exists ? "Replace or import another wallet" : "Get started";
}

/** Onboarding mode: create, restore, import (a wallet file) or external
 *  (a Solana wallet, Section 8.1). Only the chosen panel is shown. */
function showMode(mode) {
  for (const m of ["create", "restore", "import", "external"]) $(`ob-${m}`).hidden = m !== mode;
  for (const b of document.querySelectorAll(".segmented .seg")) b.setAttribute("aria-selected", String(b.dataset.mode === mode));
  $("ob-tab-external").setAttribute("aria-expanded", String(mode === "external"));
  // The import password is the file's own; every other mode sets a new one.
  $("new-pass-row").hidden = mode === "import";
}

/** Unlocked app tabs. Opening a tab never sends a network request, except
 *  Swap, whose first opening asks the Worker for the indicative quote and
 *  the verified oracle snapshot. */
function showTab(name) {
  for (const b of document.querySelectorAll(".tabs .tab")) {
    const on = b.dataset.tab === name;
    b.setAttribute("aria-selected", String(on));
    $(b.getAttribute("aria-controls")).hidden = !on;
  }
  if (name === "swap" && !view.swapLoaded) {
    view.swapLoaded = true;
    act(async () => {
      await Promise.allSettled([fetchQuotes(), refreshOracle()]);
      await renderPlan();
    });
  }
}

/** One inline action panel at a time under the Wallet tab. */
function toggleAction(id) {
  for (const [btn, panel] of [["receive-btn", "receive-panel"], ["act-shield", "panel-shield"], ["act-send", "panel-send"], ["act-unshield", "panel-unshield"]]) {
    const open = panel === id ? $(panel).hidden : false;
    $(panel).hidden = !open;
    $(btn).setAttribute("aria-expanded", String(open));
  }
}

function confirmOverwrite() {
  return view.vaultExists && $("replace-ack").checked;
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
        el("td", {}, e.same_origin ? "server-side" : e.has_token ? "header" : "none"),
        el("td", {}, e.status),
        el("td", {}, rm),
      );
    }),
  );
  renderGate(gate);
}

function renderGate(gate) {
  // Driven only by the Worker's gate: green only with >= 2 diverse live legs.
  const ok = !!(gate && gate.shielded_spends_allowed && gate.diverse_legs >= 2);
  setPill("pill-quorum", gate ? `RPC quorum ${gate.diverse_legs}/2` : "RPC quorum unchecked", ok ? "ok" : "bad");
  $("pill-quorum").classList.add("quorum-pill");
  alertBox("quorum-alert", gate && !ok ? `${gate.reason}. Add a second RPC endpoint from another operator below.` : "");
  alertBox("spend-blocked", gate && !ok ? `Shielded spends are blocked: ${gate.reason}` : "");
  for (const b of document.querySelectorAll("button.spend")) b.disabled = !ok;
}

/** Clears every value that belongs to one wallet's connected session, so a
 *  stale address or balance never bleeds into another wallet's view. */
function resetConnected() {
  $("w-shielded").textContent = "connect first";
  for (const id of ["b-public", "b-shielded", "b-notes", "b-sync"]) $(id).textContent = "-";
}

function renderLocked() {
  $("wallet-locked").hidden = false;
  $("wallet-open").hidden = true;
  $("lock-btn").hidden = true;
  $("export-out").hidden = true;
  $("export-out").textContent = "";
  resetConnected();
  view.address = null;
  view.kind = null;
  view.swapLoaded = false;
}

function renderOpen(w, autoLockS, connected) {
  if (view.address !== w.solana_address || !connected) resetConnected();
  const switched = view.address !== w.solana_address;
  view.address = w.solana_address;
  view.kind = w.kind;
  $("wallet-locked").hidden = true;
  $("wallet-open").hidden = false;
  $("lock-btn").hidden = false;
  if (switched) {
    showTab("wallet");
    toggleAction(null);
  }
  const external = w.kind === "external";
  $("w-kind").textContent = external ? "derived from a Solana wallet (Section 8.1)" : "recovery phrase (24 words)";
  // An external-wallet vault has no local phrase: no phrase, no wallet file.
  $("backup-local").hidden = external;
  $("backup-file-warn").hidden = external;
  $("backup-external").hidden = !external;
  $("w-address").textContent = w.solana_address;
  $("w-autolock").textContent = `${autoLockS} s of inactivity`;
  const sel = $("autolock-sel");
  if ([...sel.options].some((o) => o.value === String(autoLockS))) sel.value = String(autoLockS);
}

function renderShielded(b) {
  if (!b) return;
  $("b-shielded").textContent = sol(b.spendable_lamports);
  $("b-notes").textContent = `${b.unspent_note_count} (next leaf ${b.next_leaf_index}, slot ${b.last_slot})`;
}

function update(r) {
  if (r && r.endpoints) renderEndpoints(r.endpoints, r.gate);
  if (r && r.connected === false) resetConnected();
  if (r && r.reconnected) say("RPC endpoints changed: reconnected and program pins verified again.");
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
  renderOpen(info, view.status ? view.status.auto_lock_s : 300, false);
  say("Wallet unlocked.");
  renderVault((await call("vault-status")).exists);
  await refreshStatus();
  // Not awaited: the unlocked view never waits for the network.
  autoConnect(info.solana_address);
}

/** The Connect path, started on unlock in the background: the Worker probes
 *  the legs, verifies the program pins over the quorum and starts a
 *  background sync. Below the quorum nothing connects and spends stay
 *  blocked. Results go to the quorum pill, the balance card and the sync
 *  strip, never over the status line. */
async function autoConnect(address) {
  $("b-sync").textContent = "connecting to the RPC quorum in the background";
  try {
    const r = await call("auto-connect");
    if (view.address !== address) return;
    if (r.endpoints) renderEndpoints(r.endpoints, r.gate);
    if (!r.connected) {
      $("b-sync").textContent = "not connected: fewer than 2 diverse RPC legs are live (Settings, Network)";
      return;
    }
    renderGate(r.gate);
    $("w-shielded").textContent = r.shielded_address;
    $("b-sync").textContent = r.sync_started ? "connected: pins verified, syncing notes in the background" : "connected: pins verified";
    const b = await call("balances");
    if (view.address === address) renderBalances(b);
  } catch (e) {
    if (view.address === address && !/^(LOCKED|ABORTED)$/.test(e.code || "")) $("b-sync").textContent = `not connected: ${e.message}`;
  }
}

function short(a) {
  return `${a.slice(0, 4)}${a.slice(-4)}`;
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

/** The replacement confirmation: resolves `true` only on the explicit
 *  "Replace stored wallet" button. */
function confirmReplace(text, address) {
  const d = $("confirm-dialog");
  $("confirm-text").textContent = text;
  $("confirm-address").textContent = address;
  return new Promise((resolve) => {
    const done = (v) => {
      $("confirm-yes").removeEventListener("click", yes);
      $("confirm-no").removeEventListener("click", no);
      d.removeEventListener("cancel", no);
      d.close();
      resolve(v);
    };
    const yes = () => done(true);
    const no = () => done(false);
    $("confirm-yes").addEventListener("click", yes);
    $("confirm-no").addEventListener("click", no);
    d.addEventListener("cancel", no);
    d.showModal();
  });
}

/** Imports a `parnote-wallet-v1` file. The size is checked before reading;
 *  the bytes are transferred to the Worker, which decrypts and verifies the
 *  address before any overwrite check or storage write. With a stored
 *  vault, the explicit replacement acknowledgement is needed first, and the
 *  verified address is confirmed in a dialog before anything is written. */
async function importWalletFile() {
  const f = $("import-file").files && $("import-file").files[0];
  if (!f) throw new Error("FILE_FORMAT: choose a wallet file first");
  if (f.size > 65536) throw new Error("FILE_TOO_LARGE: the wallet file is larger than 64 KiB");
  if (view.vaultExists && !$("replace-ack").checked) {
    throw new Error("VAULT_EXISTS: a wallet is already stored in this browser; confirm the replacement under Replace or import another wallet first");
  }
  const password = $("import-pass").value;
  let confirmOverwrite = false;
  for (;;) {
    const buf = await f.arrayBuffer();
    say("Decrypting and verifying the wallet file in the Worker.");
    const r = await call("import-file", { file: buf, password, confirmOverwrite }, [buf]);
    if (!r.needs_confirmation) {
      $("import-pass").value = "";
      $("import-file").value = "";
      await afterUnlock(r);
      say("Wallet imported from the encrypted file. Balance and notes reappear after chain sync.");
      return;
    }
    const ok = await confirmReplace(
      "The file decrypted and its wallet was verified. Importing it replaces the wallet stored in this browser: without that wallet's recovery phrase or wallet file, its funds are lost.",
      r.address,
    );
    if (!ok) {
      say("Import cancelled: the stored wallet was not changed.");
      return;
    }
    confirmOverwrite = true;
  }
}

function wire() {
  for (const b of document.querySelectorAll(".segmented .seg")) b.addEventListener("click", () => showMode(b.dataset.mode));
  $("ob-tab-external").addEventListener("click", () => showMode("external"));
  for (const b of document.querySelectorAll(".tabs .tab")) b.addEventListener("click", () => showTab(b.dataset.tab));
  $("pill-quorum").addEventListener("click", () => {
    if ($("wallet-open").hidden) return;
    showTab("settings");
    $("network").scrollIntoView({ block: "start" });
  });
  $("receive-btn").addEventListener("click", () => toggleAction("receive-panel"));
  $("act-shield").addEventListener("click", () => toggleAction("panel-shield"));
  $("act-send").addEventListener("click", () => toggleAction("panel-send"));
  $("act-unshield").addEventListener("click", () => toggleAction("panel-unshield"));
  $("act-swap").addEventListener("click", () => showTab("swap"));
  // Explicit per-address copy only (never on open; never a secret).
  for (const [btn, src] of [["copy-public", "w-address"], ["copy-shielded", "w-shielded"]]) {
    $(btn).addEventListener("click", () =>
      act(async () => {
        const v = $(src).textContent.trim();
        if (!/^[1-9A-HJ-NP-Za-km-z]{32,}$/.test(v)) throw new Error("no address to copy yet");
        await navigator.clipboard.writeText(v);
        say("Address copied.");
      }),
    );
  }
  $("import-btn").addEventListener("click", () => act(importWalletFile));
  $("export-file-btn").addEventListener("click", () =>
    act(async () => {
      say("Encrypting the wallet file in the Worker.");
      const r = await call("export-file", { password: takeValue("export-pass") });
      download(r.file, `parnote-wallet-devnet-${short(r.address)}.json`, "application/octet-stream");
      say("Encrypted wallet file downloaded. It is protected only by your wallet password; keep the file and the password apart.");
    }),
  );
  $("autolock-sel").addEventListener("change", () =>
    act(async () => {
      const r = await call("set-autolock", { seconds: Number($("autolock-sel").value) });
      $("w-autolock").textContent = `${r.seconds} s of inactivity`;
    }),
  );
  $("faucet-use-mine").addEventListener("click", () => {
    if (view.address) $("faucet-addr").value = view.address;
  });
  $("faucet-zph").addEventListener("click", () =>
    act(async () => {
      $("faucet-out").textContent = "Solving the proof of work in the Worker.";
      const r = await call("faucet-drip", { kind: "zph", api: svc("/faucet"), zephyr_address: $("faucet-zaddr").value.trim() });
      $("faucet-out").textContent = `ZPH drip: ${r.message || "sent"}`;
    }),
  );
  $("unlock-btn").addEventListener("click", () => act(async () => afterUnlock(await call("unlock", { password: takeValue("unlock-pass") }))));
  $("create-btn").addEventListener("click", () =>
    act(async () => {
      const info = await call("create", { password: takeValue("new-pass"), confirmOverwrite: confirmOverwrite() });
      await afterUnlock(info);
      say("Wallet created. Back it up now: Settings, Backup and export (recovery phrase or encrypted wallet file).");
    }),
  );
  $("restore-btn").addEventListener("click", () =>
    act(async () =>
      afterUnlock(await call("restore", { phrase: takeValue("restore-phrase"), password: takeValue("new-pass"), confirmOverwrite: confirmOverwrite() })),
    ),
  );
  $("replace-toggle").addEventListener("click", () => {
    const open = $("wallet-new").hidden;
    $("wallet-new").hidden = !open;
    $("replace-warn").hidden = !open;
    $("replace-ack-row").hidden = !open;
    $("replace-ack").checked = false;
    $("replace-toggle").setAttribute("aria-expanded", String(open));
  });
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
  $("swap-asset").addEventListener("change", () => act(fetchQuotes));
  $("memo-toggle").addEventListener("change", () => act(renderMemoOutcome));
  $("swap-amt").addEventListener("change", () => act(renderPlan));
  $("ics-btn").addEventListener("click", () => act(downloadIcs));
  $("oracle-btn").addEventListener("click", () => act(refreshOracle));
  $("faucet-sol").addEventListener("click", () =>
    act(async () => {
      $("faucet-out").textContent = "Solving the proof of work in the Worker.";
      const r = await call("faucet-drip", { kind: "sol", api: svc("/faucet"), address: $("faucet-addr").value.trim() });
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

function renderBalances(b) {
  $("b-public").textContent = `${sol(b.public_lamports)}${b.view_only ? " (unverified single-RPC view)" : ""}`;
  if (b.shielded) renderShielded(b.shielded);
}

async function refreshBalances() {
  renderBalances(await call("balances"));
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
  // Every local check runs before the wallet is asked for a signature: a
  // signature requested for a setup that is then refused is a signature
  // handed out for nothing.
  const password = $("new-pass").value;
  if (password.length < 10) throw new Error("PASSWORD: the new wallet password needs at least 10 characters");
  const sigOnly = $("ext-sigonly").checked;
  const passphrase = $("ext-pass").value;
  if (!passphrase && !sigOnly) {
    throw new Error("PASSPHRASE_REQUIRED: a wallet-derived root needs a passphrase (a signature alone can be phished by any website), or the explicit signature-only opt-in");
  }
  if (passphrase !== $("ext-pass2").value) throw new Error("PASSPHRASE_MISMATCH: the two passphrase entries differ");
  if (view.vaultExists && !$("replace-ack").checked) {
    throw new Error("VAULT_EXISTS: a wallet is already stored in this browser; confirm the replacement under Replace wallet first");
  }
  const { w, account } = await connectedAccount();
  if (!Array.isArray(account.chains) || !account.chains.some((c) => String(c).startsWith("solana:"))) {
    throw new Error("WRONG_CHAIN: the connected account is not a Solana account");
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
      confirmOverwrite: confirmOverwrite(),
    });
  } finally {
    // The signatures are root material: overwrite the page's copies.
    sig1.fill(0);
    sig2.fill(0);
    for (const o of outs) if (o && typeof o.fill === "function") o.fill(0);
    $("ext-pass").value = "";
    $("ext-pass2").value = "";
  }
  $("new-pass").value = "";
  await afterUnlock(info);
}

async function fundFromWallet() {
  const { w, account } = await connectedAccount();
  if (!w.features["solana:signTransaction"]) throw new Error("the wallet cannot sign transactions");
  const lamports = lamportsOf($("fund-amt").value);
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
  say(`Funding transfer broadcast by the SDK (${r.acks} acks).`);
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

async function fetchQuotes() {
  const { tag, ticker } = selectedAsset();
  $("q-asset").textContent = tag;
  view.quote = null;
  $("q-best").textContent = "-";
  // No status of a previous asset or attempt may outlive this fetch.
  renderAssetStatus("-", true);
  const q = await call("quotes", { api: svc("/maker"), asset: tag });
  if ($("swap-asset").value !== tag) return; // the selection moved on meanwhile
  if (q.ok && !QUOTABLE_STATUSES.has(q.asset_status)) {
    // "UNAVAILABLE", or anything unknown: no price is shown or used.
    renderAssetStatus("UNAVAILABLE: the maker reports no quote for this asset", false);
    view.profile = null;
    await renderPlan();
    await renderMemoOutcome();
    return;
  }
  if (!q.ok) {
    renderAssetStatus(`${q.code}: ${q.notice}`, false);
    view.profile = null;
    await renderPlan();
    await renderMemoOutcome();
    return;
  }
  view.quote = q;
  const ann = q.announcement_summary || q;
  const profiles = (ann.timelock_profiles || q.timelock_profiles || []).slice();
  profiles.sort((a, b) => b.t2_offset - a.t2_offset);
  view.profile = profiles[0] || null;
  $("q-best").textContent = `bid ${q.bid_e8} / ask ${q.ask_e8} (${ticker} per SOL x 1e8, indicative)`;
  renderAssetStatus(`${q.asset_status}${reserveRatioText(q.reserve_ratio_bps)}`, q.asset_status === "OK");
  renderOracleLine();
  await renderPlan();
  await renderMemoOutcome();
}

async function renderPlan() {
  if (!view.profile) {
    const b = await call("swap-blockers");
    renderBlockers(b.blockers, false);
    return;
  }
  let payout = "0";
  try {
    payout = lamportsOf($("swap-amt").value);
  } catch (_) {
    payout = "0";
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

/** The verified oracle line for the selected asset. A snapshot without an
 *  entry for it (the Devnet oracle indexes `ZPH` only unless configured) or
 *  with a non-OK status is shown as an alert. */
function renderOracleLine() {
  const v = view.oracle;
  if (!v || !v.verified) return;
  const { ticker } = selectedAsset();
  const a = v.assets.find((x) => x.asset === ticker);
  const line = a
    ? `${ticker} ${a.status}${a.spot_sol_e8 ? `, spot ${a.spot_sol_e8} per SOL x 1e8` : ""}`
    : `no ${ticker} entry in the oracle snapshot`;
  $("swap-oracle").textContent = `sequence ${v.sequence}, ${line}${v.alerts.length ? ` (non-OK: ${v.alerts.length})` : ""}`;
  $("swap-oracle").parentElement.className = a && a.status === "OK" ? "meta-row" : "meta-row row-alert";
}

async function refreshOracle() {
  let v;
  try {
    v = await call("oracle", { api: svc("/oracle") });
  } catch (e) {
    $("swap-oracle").textContent = `unavailable: ${e.message}`;
    throw e;
  }
  const box = $("oracle-meta");
  if (!v.verified) {
    alertBox("oracle-alert", `Snapshot rejected by the Worker: ${v.error}`);
    $("swap-oracle").textContent = `rejected by the Worker: ${v.error}`;
    box.replaceChildren();
    return;
  }
  alertBox("oracle-alert", v.alerts.length ? `Non-OK status: ${v.alerts.join("; ")}` : "");
  view.oracle = v;
  renderOracleLine();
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
  showMode("create");
  renderWallets();
  try {
    await startWorker();
    // Honoured only by the local end-to-end build's Worker; a published
    // Worker ignores it (auto-lock changes only through set-autolock after
    // unlock).
    const autoLock = new URLSearchParams(location.search).get("autolock");
    const s = await call("boot", { autoLockS: autoLock ? Number(autoLock) : undefined });
    renderStatus(s);
    const v = await call("vault-status");
    renderVault(v.exists);
    say(v.exists ? "Enter your password to unlock." : "Create a wallet or restore one from its recovery phrase.");
    update(await call("probe"));
  } catch (e) {
    setPill("pill-integrity", "Build verification failed", "bad");
    say(`Startup failed: ${e.message || e}`);
  }
}

main();
