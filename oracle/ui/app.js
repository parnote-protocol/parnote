// SPDX-License-Identifier: AGPL-3.0-or-later
// Static transparency dashboard for keyless read-only parnote-oracle-api.
// Security invariants (O-07, O-13, M3-P1-04):
// - DEV banner and robots meta are static deployment properties and are NEVER
//   toggled off by untrusted API JSON.
// - Never interpolates untrusted del.root_pubkey, p.cluster_genesis_hash, or
//   p.timestamp into the CLI verification command.
// - Validates sequence (/^[0-9]{1,20}$/), env ({"dev","prod"}), and safe URL
//   origin, and POSIX single-quotes every CLI argument.
// - Displays prominent Browser preview - verify locally with oracle-verify badge unless verified.
"use strict";

const UI_CONFIG = Object.freeze({
  ENV: "dev",
  PINNED_DEV_ROOT_PUBKEY: "5oNDL3swdJJF1g9DzJiZ4ynHXgszjAEpUkxVYejchzrY",
  PINNED_PROD_ROOT_PUBKEY: "UNPINNED_PHASE5_PROD_ROOT_PUBKEY",
  PINNED_DEV_GENESIS: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  PINNED_PROD_GENESIS: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
});

// The browser never checks signatures or replays the chain, so everything shown is unverified.
const VERIFY_BADGE_TITLE =
  "This page does not check the snapshot signature or replay the chain. Trust a price only after oracle-verify (command below) passes on your own machine.";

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

function isPresent(val) {
  return val !== null && val !== undefined;
}

// Exact 8-decimal rendering of an integer `e8` string ("72859193885" -> "728.59193885").
// String arithmetic only: no float ever touches a signed price. Anything that is not a
// plain non-negative integer is shown raw, never reinterpreted.
function fmtE8(val, fallback = "No data") {
  if (!isPresent(val)) {
    return fallback;
  }
  const raw = String(val);
  if (!/^[0-9]{1,20}$/.test(raw)) return raw;
  const s = raw.padStart(9, "0");
  const whole = s.slice(0, s.length - 8);
  const frac = s.slice(s.length - 8);
  return `${whole}.${frac}`;
}

// Compact at-a-glance rendering of an integer `e8` string, rounded half-up with BigInt:
// about 5 significant digits, at least 2 decimals, trailing zeros trimmed, thousands grouped
// ("72859193885" -> "728.59", "8129000" -> "0.08129", "123456789012345" -> "1,234,567.89").
// The exact value is always shown next to it by priceNode(). Returns null for non-integers.
function fmtCompactE8(val) {
  const raw = String(val);
  if (!isPresent(val) || !/^[0-9]{1,20}$/.test(raw)) return null;
  const n = BigInt(raw);
  const wholeDigits = (n / 100000000n).toString();
  let decimals;
  if (wholeDigits !== "0") {
    decimals = Math.max(2, 5 - wholeDigits.length);
  } else {
    const frac = raw.padStart(8, "0");
    const leadingZeros = frac.length - frac.replace(/^0+/, "").length;
    decimals = Math.min(8, leadingZeros + 4);
  }
  const scale = 10n ** BigInt(8 - decimals);
  const unit = 10n ** BigInt(decimals);
  const q = (n + scale / 2n) / scale;
  const whole = (q / unit).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  let frac = (q % unit).toString().padStart(decimals, "0");
  while (frac.length > 2 && frac.endsWith("0")) frac = frac.slice(0, -1);
  return `${whole}.${frac}`;
}

function exactE8Title(val) {
  return `exact ${fmtE8(val)} (${String(val)} e8)`;
}

// Why an asset has no price, in plain English (ORACLE_AND_MEMO.md Section 9.5 item 6).
function noPriceText(status) {
  if (status === "UNINITIALIZED") return "No swaps observed yet";
  if (status === "STALE") return "No swaps in the last 24h";
  return "Not available";
}

// Plain-English reasons for a non-OK asset status, recomputed from the same published fields
// the oracle state machine uses. Display only: the signed status string stays authoritative.
function statusNotes(asset, solUsd) {
  const a = asset || {};
  const name = String(a.asset);
  const solUsdStatus = solUsd && isPresent(solUsd.status) ? String(solUsd.status) : "missing";
  switch (a.status) {
    case "OK":
      return [];
    case "UNINITIALIZED":
      return [`No eligible ${name} swap has settled through a tracked adapter yet. Prices appear after the first one.`];
    case "STALE":
      return [`No eligible ${name} swap settled in the last 24h, so no price is published.`];
    case "DIVERGENT":
      return [
        `Adapter divergence ${a.adapter_divergence_bps} bps (limit 300), spot vs 24h MA ${a.spot_vs_ma_divergence_bps} bps (limit 500), or an adapter was newly quarantined. Treat these prices with caution.`,
      ];
    case "DEGRADED": {
      const notes = [];
      const lowCoverage = Number(a.eligible_swap_count) >= 4 && Number(a.memo_coverage_bps) < 5000;
      const drift = a.sol_drift_since_last_swap === true;
      if (lowCoverage) notes.push("Fewer than half of the eligible swaps carry matching bilateral memos.");
      if (drift) notes.push(`SOL/USD moved ${a.sol_drift_bps} bps since the last swap (limit 300).`);
      if (solUsdStatus !== "OK") {
        notes.push(
          !lowCoverage && !drift
            ? `The on-chain ${name} per SOL rate is unaffected: the status is DEGRADED only because the external SOL/USD reference is ${solUsdStatus}.`
            : `The external SOL/USD reference is ${solUsdStatus}.`
        );
      }
      return notes;
    }
    default:
      return [];
  }
}

// One-line SOL/USD reference summary: compact price, exact price, status, and what OK needs.
function solUsdSummary(solUsd) {
  const su = solUsd || {};
  const status = isPresent(su.status) ? String(su.status) : "STALE";
  const feeds = Array.isArray(su.feeds_used) ? su.feeds_used : [];
  const names = feeds.map((f) => String(f && f.source)).join(", ");
  const sources = `${feeds.length} fresh source${feeds.length === 1 ? "" : "s"}${names ? ` (${names})` : ""}`;
  const need = status === "OK" ? "" : "; OK needs 3 within 300 bps, including Pyth";
  const compact = fmtCompactE8(su.price_e8);
  if (compact === null) {
    return `Unavailable - ${status}: ${sources}${need}`;
  }
  return `$${compact} - ${status}${names ? ` (${names})` : `: ${sources}`}${need}`;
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

// A price as "<compact> <unit>" with the exact 8-decimal value beside it and in the tooltip.
// Values that are not plain integers are shown raw (textContent only, never markup).
function priceNode(e8, prefix, unit) {
  const line = el("span", "price-line");
  const compact = fmtCompactE8(e8);
  if (compact === null) {
    line.appendChild(el("span", "price-main", `${prefix}${String(e8)}${unit}`));
    return line;
  }
  const main = el("span", "price-main", `${prefix}${compact}${unit}`);
  main.title = exactE8Title(e8);
  line.appendChild(main);
  line.appendChild(el("span", "price-exact", `exact ${prefix}${fmtE8(e8)}`));
  return line;
}

function renderSnapshot(envelope, apiBase) {
  const p = (envelope && envelope.payload) || {};

  // Verification badge remains UNVERIFIED in static browser view.
  const verifyBadge = document.getElementById("verify-badge");
  if (verifyBadge) {
    verifyBadge.textContent = "Browser preview - verify locally with oracle-verify";
    verifyBadge.title = VERIFY_BADGE_TITLE;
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
    ["SOL/USD Reference", solUsdSummary(p.sol_usd)],
    ["Pyth Cluster / Slot", `${(p.sol_usd && p.sol_usd.pyth_cluster) || "-"} / ${p.sol_usd && isPresent(p.sol_usd.pyth_slot) ? p.sol_usd.pyth_slot : "no fresh Pyth sample"}`],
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
    heading.appendChild(document.createTextNode(String(asset.asset)));
    heading.appendChild(el("span", asset.status === "OK" ? "status-pill" : "status-pill status-warn", asset.status));
    wrap.appendChild(heading);

    const prices = el("div", "price-grid");
    for (const [label, solE8, usdE8] of [
      ["Spot (4h)", asset.spot_sol_e8, asset.spot_usd_e8],
      ["24h MA", asset.ma_24h_sol_e8, asset.ma_24h_usd_e8],
    ]) {
      const cell = el("div", "price-cell");
      cell.appendChild(el("span", "price-label", label));
      if (isPresent(solE8)) {
        cell.appendChild(priceNode(solE8, "", ` ${asset.asset} per SOL`));
        if (isPresent(usdE8)) {
          cell.appendChild(priceNode(usdE8, "$", ` per ${asset.asset}`));
        } else {
          cell.appendChild(el("span", "price-none", "USD value unavailable (no SOL/USD reference)"));
        }
      } else {
        cell.appendChild(el("span", "price-none", noPriceText(asset.status)));
      }
      prices.appendChild(cell);
    }
    wrap.appendChild(prices);

    for (const note of statusNotes(asset, p.sol_usd)) {
      wrap.appendChild(el("p", "asset-note", note));
    }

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
      "Spot per SOL (exact)",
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
      tr.appendChild(el("td", "", fmtE8(src.spot_sol_e8, "No swaps")));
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
    renderSnapshot,
    fmtE8,
    fmtCompactE8,
    exactE8Title,
    noPriceText,
    statusNotes,
    solUsdSummary,
  };
}
