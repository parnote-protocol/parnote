// SPDX-License-Identifier: AGPL-3.0-or-later
// Static transparency dashboard for keyless read-only parnote-oracle-api.
// Security invariants (O-07, O-13, M3-P1-04):
// - DEV banner and robots meta are static deployment properties and are NEVER
//   toggled off by untrusted API JSON.
// - Never interpolates untrusted del.root_pubkey, p.cluster_genesis_hash, or
//   p.timestamp into the CLI verification command.
// - Validates sequence (/^[0-9]{1,20}$/), env ({"dev","prod"}), and safe URL
//   origin, and POSIX single-quotes every CLI argument.
// - Displays prominent UNVERIFIED - run oracle-verify badge unless verified.
"use strict";

const UI_CONFIG = Object.freeze({
  ENV: "dev",
  PINNED_DEV_ROOT_PUBKEY: "5oNDL3swdJJF1g9DzJiZ4ynHXgszjAEpUkxVYejchzrY",
  PINNED_PROD_ROOT_PUBKEY: "UNPINNED_PHASE5_PROD_ROOT_PUBKEY",
  PINNED_DEV_GENESIS: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  PINNED_PROD_GENESIS: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
});

function shellQuote(value) {
  const s = String(value);
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function validateSafeOrigin(apiBase) {
  let parsed;
  try {
    parsed = new URL(String(apiBase));
  } catch {
    throw new Error("Invalid API URL");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (!isHttps && !isLoopbackHttp) {
    throw new Error("API URL must use https: (or http: loopback)");
  }
  if (parsed.username || parsed.password) {
    throw new Error("API URL must not contain credentials");
  }
  if (/[\s'"`$&;|<>\\]/.test(parsed.origin)) {
    throw new Error("API URL origin contains disallowed characters");
  }
  return parsed.origin;
}

function buildVerifyCliCommand(envelope, apiBase, uiConfig) {
  const cfg = uiConfig || UI_CONFIG;
  const p = (envelope && envelope.payload) || {};
  const seqStr = String(p.sequence);
  if (!/^[0-9]{1,20}$/.test(seqStr)) {
    throw new Error("Invalid snapshot sequence token");
  }
  const envStr = String(cfg.ENV);
  if (envStr !== "dev" && envStr !== "prod") {
    throw new Error("Invalid static UI_CONFIG.ENV");
  }
  const safeOrigin = validateSafeOrigin(apiBase);
  const pinnedRoot =
    envStr === "prod" ? cfg.PINNED_PROD_ROOT_PUBKEY : cfg.PINNED_DEV_ROOT_PUBKEY;
  const pinnedGenesis =
    envStr === "prod" ? cfg.PINNED_PROD_GENESIS : cfg.PINNED_DEV_GENESIS;
  const snapFile = `snapshot_${seqStr}.json`;
  const snapUrl = `${safeOrigin}/snapshot/${seqStr}`;

  return [
    `# Pinned ${envStr} root=${pinnedRoot} genesis=${pinnedGenesis}`,
    `curl -fsSL ${shellQuote(snapUrl)} -o ${shellQuote(snapFile)} && \\`,
    `oracle-verify replay \\`,
    `  --snapshot-file ${shellQuote(snapFile)} \\`,
    `  --adapters-file ${shellQuote("oracle-adapters.json")} \\`,
    `  --env ${shellQuote(envStr)} \\`,
    `  --now-utc "$(date +%s)" \\`,
    `  --rpc ${shellQuote("https://rpc1.example.com")} \\`,
    `  --rpc ${shellQuote("https://rpc2.example.org")}`,
  ].join("\n");
}

function fmtE8(val) {
  if (val === null || val === undefined) {
    return "null";
  }
  const s = String(val).padStart(9, "0");
  const whole = s.slice(0, s.length - 8);
  const frac = s.slice(s.length - 8);
  return `${whole}.${frac}`;
}

// Unix epoch seconds as "YYYY-MM-DD HH:MM:SS UTC (<epoch>)" for humans and auditors. Anything that
// is not a plain non-negative integer (or is outside the Date range) is shown raw, never reinterpreted.
function fmtUtc(epoch) {
  const s = String(epoch);
  if (!/^[0-9]{1,15}$/.test(s)) return s;
  const d = new Date(Number(s) * 1000);
  if (Number.isNaN(d.getTime())) return s;
  const iso = d.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC (${s})`;
}

function fmtSol(lamportsStr) {
  if (!lamportsStr) return "0";
  const s = String(lamportsStr).padStart(10, "0");
  const whole = s.slice(0, s.length - 9);
  const frac = s.slice(s.length - 9, s.length - 6);
  return `${whole}.${frac} SOL`;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function renderSnapshot(envelope, apiBase) {
  const p = (envelope && envelope.payload) || {};

  // Verification badge remains UNVERIFIED in static browser view.
  const verifyBadge = document.getElementById("verify-badge");
  if (verifyBadge) {
    verifyBadge.textContent = "UNVERIFIED - run oracle-verify";
  }

  const metaGrid = document.getElementById("meta-grid");
  metaGrid.replaceChildren();
  const metaRows = [
    ["Pinned UI Env", UI_CONFIG.ENV],
    ["Reported Payload Env", p.env],
    ["Sequence", p.sequence],
    ["Timestamp (UTC)", fmtUtc(p.timestamp)],
    ["Expires At (UTC)", fmtUtc(p.expires_at)],
    ["Window Slots", `${p.window_start_slot} .. ${p.finalized_slot}`],
    ["Claims Root SHA-256", p.claims_root_sha256],
    ["Adapters Registry SHA-256", p.registry_sha256],
    ["Prev Snapshot SHA-256", p.prev_snapshot_sha256],
    ["SOL/USD", `${fmtE8(p.sol_usd && p.sol_usd.price_e8)} (${p.sol_usd && p.sol_usd.status})`],
    ["Pyth Cluster / Slot", `${p.sol_usd && p.sol_usd.pyth_cluster} / ${p.sol_usd && p.sol_usd.pyth_slot}`],
  ];
  for (const [k, v] of metaRows) {
    const row = el("div", "meta-row");
    row.appendChild(el("span", "meta-key", k));
    row.appendChild(el("code", "meta-val", v));
    metaGrid.appendChild(row);
  }

  const assetsBox = document.getElementById("assets-container");
  assetsBox.replaceChildren();
  for (const asset of p.assets || []) {
    const wrap = el("div", "asset-card");
    const warn = asset.status !== "OK" || asset.sol_drift_since_last_swap;
    const heading = el("h3", "asset-title");
    if (warn) {
      heading.appendChild(el("span", "warn-badge", "!"));
    }
    heading.appendChild(
      document.createTextNode(
        ` ${asset.asset} - ${asset.status} | Spot: ${fmtE8(asset.spot_sol_e8)} ${asset.asset}/SOL ($${fmtE8(asset.spot_usd_e8)}) | 24h MA: ${fmtE8(asset.ma_24h_sol_e8)}`
      )
    );
    wrap.appendChild(heading);

    const stats = el(
      "p",
      "asset-stats",
      `Eligible swaps: ${asset.eligible_swap_count} | Bilateral memos: ${asset.bilateral_memo_swap_count} | Coverage: ${(asset.memo_coverage_bps / 100).toFixed(2)}% | One-sided memos: ${asset.one_sided_memo_count} | Cost to move: ${fmtSol(asset.cost_to_move_sol_lamports)} | SOL drift: ${asset.sol_drift_bps} bps (flag=${asset.sol_drift_since_last_swap})`
    );
    wrap.appendChild(stats);

    const table = el("table", "sources-table");
    const thead = el("thead");
    const hr = el("tr");
    for (const h of [
      "Adapter ID",
      "Status",
      "Fee (bps)",
      "Weight (bps)",
      "Deploy Slot",
      "Swaps (Bilateral/Elig)",
      "Spot (E8)",
      "Quarantine Reason",
    ]) {
      hr.appendChild(el("th", "", h));
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const src of asset.sources || []) {
      const tr = el("tr", src.status === "QUARANTINED" ? "row-quarantined" : "");
      tr.appendChild(el("td", "", src.adapter_id));
      tr.appendChild(el("td", "", src.status));
      tr.appendChild(el("td", "", src.deployer_fee_bps));
      tr.appendChild(el("td", "", src.weight_applied_bps));
      tr.appendChild(el("td", "", src.program_data_slot));
      tr.appendChild(el("td", "", `${src.bilateral_memo_swaps}/${src.eligible_swaps}`));
      tr.appendChild(el("td", "", fmtE8(src.spot_sol_e8)));
      tr.appendChild(el("td", "", src.quarantine_reason || "-"));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    assetsBox.appendChild(wrap);
  }

  const verifyEl = document.getElementById("verify-cmd");
  try {
    verifyEl.textContent = buildVerifyCliCommand(envelope, apiBase, UI_CONFIG);
  } catch (err) {
    verifyEl.textContent = `Refused to construct CLI command: ${err.message}`;
  }
}

async function refresh() {
  const rawInput = document.getElementById("api-url").value.trim();
  let safeOrigin;
  try {
    safeOrigin = validateSafeOrigin(rawInput);
  } catch (err) {
    document.getElementById("meta-grid").textContent = `Rejected unsafe API URL: ${err.message}`;
    return;
  }
  try {
    const resp = await fetch(`${safeOrigin}/latest`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    renderSnapshot(data, safeOrigin);
  } catch (err) {
    document.getElementById("meta-grid").textContent = `Failed to load snapshot from ${safeOrigin}/latest: ${err}`;
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  document.getElementById("refresh-btn").addEventListener("click", refresh);
  document.getElementById("copy-cmd-btn").addEventListener("click", () => {
    const txt = document.getElementById("verify-cmd").textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(txt);
  });
  window.addEventListener("DOMContentLoaded", refresh);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    UI_CONFIG,
    shellQuote,
    validateSafeOrigin,
    buildVerifyCliCommand,
    fmtUtc,
  };
}
