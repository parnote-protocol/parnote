// SPDX-License-Identifier: AGPL-3.0-or-later
// Static transparency dashboard for keyless read-only parnote-oracle-api.
"use strict";

function fmtE8(val) {
  if (val === null || val === undefined) {
    return "null";
  }
  const s = String(val).padStart(9, "0");
  const whole = s.slice(0, s.length - 8);
  const frac = s.slice(s.length - 8);
  return `${whole}.${frac}`;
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
  const p = envelope.payload || {};
  const del = (envelope.delegation && envelope.delegation.payload) || {};

  const devBanner = document.getElementById("dev-banner");
  const robotsMeta = document.getElementById("robots-meta");
  const isDev = p.env !== "prod";
  devBanner.hidden = !isDev;
  robotsMeta.setAttribute("content", isDev ? "noindex, nofollow" : "index, follow");

  const metaGrid = document.getElementById("meta-grid");
  metaGrid.replaceChildren();
  const metaRows = [
    ["Environment", p.env],
    ["Sequence", p.sequence],
    ["Timestamp (UTC)", p.timestamp],
    ["Expires At (UTC)", p.expires_at],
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

  const cliCmd = [
    `curl -fsSL ${apiBase}/snapshot/${p.sequence} -o snapshot_${p.sequence}.json && \\`,
    `oracle-verify replay \\`,
    `  --snapshot-file snapshot_${p.sequence}.json \\`,
    `  --env ${p.env} \\`,
    `  --dev-root-pubkey ${del.root_pubkey || "<DEV_ROOT_PUBKEY>"} \\`,
    `  --prod-root-pubkey <PROD_ROOT_PUBKEY> \\`,
    `  --expected-genesis-hash ${p.cluster_genesis_hash || "<GENESIS_HASH>"} \\`,
    `  --now-utc ${p.timestamp} \\`,
    `  --rpc https://rpc1.example.com \\`,
    `  --rpc https://rpc2.example.org`,
  ].join("\n");
  document.getElementById("verify-cmd").textContent = cliCmd;
}

async function refresh() {
  const apiBase = document.getElementById("api-url").value.replace(/\/+$/, "");
  try {
    const resp = await fetch(`${apiBase}/latest`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    renderSnapshot(data, apiBase);
  } catch (err) {
    document.getElementById("meta-grid").textContent = `Failed to load snapshot from ${apiBase}/latest: ${err}`;
  }
}

document.getElementById("refresh-btn").addEventListener("click", refresh);
document.getElementById("copy-cmd-btn").addEventListener("click", () => {
  const txt = document.getElementById("verify-cmd").textContent;
  if (navigator.clipboard) navigator.clipboard.writeText(txt);
});

window.addEventListener("DOMContentLoaded", refresh);
